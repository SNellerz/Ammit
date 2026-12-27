// Command ammit is an extremely lightweight container debugging sidecar.
//
// It attaches (logically, via the Docker API) to a target container and
// reports its configuration, networks, memory and IO usage, offers tuning
// recommendations, and runs security scans - all from a single static binary
// that runs on any distribution.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/output"
	"github.com/SNellerz/Ammit/internal/policy"
	"github.com/SNellerz/Ammit/internal/render"
	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
)

// version is overridable at build time:
//
//	go build -ldflags "-X main.version=1.2.3" ./cmd/ammit
var (
	version    = "0.1.0"
	commit     = "unknown"
	build_date = "unknown"
)

const appName = "ammit"

const (
	errInvalidFlags    = "AMMIT_E_INVALID_FLAGS"
	errUnknownCommand  = "AMMIT_E_UNKNOWN_COMMAND"
	errTargetRequired  = "AMMIT_E_TARGET_REQUIRED"
	errTargetNotFound  = "AMMIT_E_TARGET_NOT_FOUND"
	errTargetAmbiguous = "AMMIT_E_TARGET_AMBIGUOUS"
	errDockerHost      = "AMMIT_E_DOCKER_HOST"
	errDockerConnect   = "AMMIT_E_DOCKER_CONNECT"
	errDockerAPI       = "AMMIT_E_DOCKER_API"
	errPolicy          = "AMMIT_E_POLICY"
	errPolicyFailed    = "AMMIT_E_POLICY_FAILED"
	errInternal        = "AMMIT_E_INTERNAL"
)

// exitInterrupted is the conventional exit status for SIGINT.
const exitInterrupted = 130

// cliJSON records whether the invocation asked for JSON so that main can
// format even flag-parse failures as an envelope.
var cliJSON bool

type appError struct {
	Code    string
	Message string
	Cause   error
}

func showVersion(format outputFormat, stdout io.Writer) error {
	data := map[string]string{
		"name":            appName,
		"version":         version,
		"commit":          commit,
		"build_date":      build_date,
		"go_version":      runtime.Version(),
		"ruleset_version": scan.RULESET_VERSION,
		"schema_version":  schemaVersion,
	}
	if cliJSON {
		envelope := jsonEnvelope{
			Tool: appName, Version: version, OK: true,
			Command: "version",
			Data:    data,
		}
		if format == formatJSON {
			envelope.Output = appName + " " + version + "\n"
		}
		return emitJSON(envelope, stdout)
	}
	_, err := fmt.Fprintf(stdout, "%s %s\n", appName, version)
	return err
}

func (e *appError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return "unknown error"
}

func (e *appError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

type jsonEnvelope = report.Envelope

const schemaVersion = "1"

type jsonErrObj = report.JSONError

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := runWithIO(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if err == nil {
		return
	}
	if errors.Is(err, context.Canceled) {
		os.Exit(exitInterrupted)
	}
	if errorCode(err) == errPolicyFailed {
		os.Exit(exitCode(err))
	}
	if cliJSON {
		_ = emitJSON(jsonEnvelope{
			Tool:    appName,
			Version: version,
			OK:      false,
			Error: &jsonErrObj{
				Code:    errorCode(err),
				Message: err.Error(),
			},
		}, os.Stderr)
	} else {
		fmt.Fprintln(os.Stderr, render.Red("error: ")+"["+errorCode(err)+"] "+err.Error())
	}
	os.Exit(exitCode(err))
}

func usageText() string {
	return appName + ` ` + version + ` - devourer of unworthy containers

USAGE:
    ammit [flags] <command> [target] [flags]

COMMANDS:
    ls                 List containers (the targets you can debug)
    config <target>    Show configuration: image, env, mounts, caps, limits
    net <target>       Show network settings and live traffic counters
    stats <target>     Show live memory, CPU and IO usage with bars
    recommend <target> Suggest configuration and tuning improvements
    scan [target]      Security scan for one container, or all when omitted
    host               Security scan: Docker daemon and host posture
    all <target>       Run config, net, stats, recommend and scan together
    rules              List the complete registered security rule catalogue
    explain <ID|name>  Explain a registered rule and its remediation
    mcp                Run the read-only JSON-RPC MCP server on stdio
    version            Show version and build metadata
    help               Show this help

FLAGS (may appear before or after the command):
    -H, --host string          Docker host (default: $DOCKER_HOST or unix socket)
        --no-color             Disable coloured output
        --format string        Output format: text, json, json-compact, sarif (default: text)
        --json                 Alias for --format json
        --policy path          Policy file (default: ./.ammit.json or XDG config)
        --fail-on severity     Fail with exit 20 at CRITICAL, HIGH, MEDIUM, LOW, or INFO
        --min-severity level   Hide findings below CRITICAL, HIGH, MEDIUM, LOW, or INFO
        --no-pass              Omit passing checks from scan output
        --all                  Scan every container (scan command only)
        --cve                  In scan/all, also run CVE scan via trivy
        --trivy-scanners list  Trivy scanners: vuln,secret,misconfig (default: vuln)
        --trivy-timeout dur    Trivy scan timeout (default: 5m)
        --trivy-offline        Skip database updates and use Trivy offline scanning
        --trivy-severity list  Limit Trivy results by severity
        --timeout dur          Docker API request timeout (default: 30s)
        --image-max-age dur    Maximum container image age in scan/all (default: 180d)
        --watch                Stream live stats (stats command only)
        --watch-interval dur   Refresh interval for --watch (default: 2s)
    -h, --help                 Show this help
    -v, --version              Show version

EXAMPLES:
    ammit ls
    ammit all my-api
    ammit stats 3f9a
    ammit stats 3f9a --watch
    ammit stats 3f9a --watch --watch-interval 1s
    ammit scan nginx-prod --cve
    ammit scan --all --format sarif --fail-on HIGH
    ammit host
    ammit --json scan api

ENVIRONMENT:
    DOCKER_HOST                     Daemon address (unix:///path, tcp://host:port)
    NO_COLOR                        Disable coloured output
    AMMIT_INSECURE_DOCKER_HOST=1    Allow plain-HTTP tcp:// hosts
    AMMIT_MASK_ENV=strict           Mask every env value unless allow-listed
    AMMIT_ENV_MASK=A,B              Always mask these env keys
    AMMIT_ENV_UNMASK=C,D            Never mask these env keys

The target is a container name or (short) ID.
`
}

type options struct {
	host          string
	noColor       bool
	showVersion   bool
	withCVE       bool
	jsonOut       bool
	watch         bool
	watchInterval time.Duration
	timeout       time.Duration
	imageMaxAge   time.Duration
	format        string
	failOn        string
	policyPath    string
	minSeverity   string
	noPass        bool
	allContainers bool
	trivyScanners string
	trivyTimeout  time.Duration
	trivyOffline  bool
	trivySeverity string
}

type outputFormat string

const (
	formatText        outputFormat = "text"
	formatJSON        outputFormat = "json"
	formatJSONCompact outputFormat = "json-compact"
	formatSARIF       outputFormat = "sarif"
)

type durationValue struct {
	value     *time.Duration
	allowDays bool
}

func (v durationValue) String() string {
	if v.value == nil {
		return ""
	}
	return v.value.String()
}

func (v durationValue) Set(raw string) error {
	duration, err := time.ParseDuration(raw)
	if err != nil && v.allowDays && strings.HasSuffix(strings.ToLower(raw), "d") {
		days, parseErr := strconv.ParseFloat(strings.TrimSpace(raw[:len(raw)-1]), 64)
		if parseErr == nil {
			duration = time.Duration(days * float64(24*time.Hour))
			err = nil
		}
	}
	if err != nil {
		return err
	}
	*v.value = duration
	return nil
}

// parseArgs parses flags and positionals, allowing flags to appear after the
// command and target (Go's flag package stops at the first positional).
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var positionals []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		consumed := len(args) - len(rest)
		if consumed > 0 && args[consumed-1] == "--" {
			return append(positionals, rest...), nil
		}
		i := 0
		for i < len(rest) && (rest[i] == "-" || !strings.HasPrefix(rest[i], "-")) {
			positionals = append(positionals, rest[i])
			i++
		}
		if i == len(rest) {
			return positionals, nil
		}
		args = rest[i:]
	}
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	return runWithIO(ctx, args, strings.NewReader(""), stdout, io.Discard)
}

func runWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cliJSON = wantsJSON(args)
	render.SetOutput(stdout)
	defer render.SetOutput(nil)

	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	var opt options
	opt.watchInterval = 2 * time.Second
	opt.timeout = 30 * time.Second
	opt.imageMaxAge = 180 * 24 * time.Hour
	opt.trivyScanners = "vuln"
	opt.trivyTimeout = 5 * time.Minute
	opt.format = string(formatText)
	fs.StringVar(&opt.host, "host", "", "Docker host")
	fs.StringVar(&opt.host, "H", "", "Docker host (shorthand)")
	fs.BoolVar(&opt.noColor, "no-color", false, "disable colour")
	fs.BoolVar(&opt.jsonOut, "json", false, "emit json output")
	fs.StringVar(&opt.format, "format", opt.format, "output format")
	fs.StringVar(&opt.failOn, "fail-on", "", "exit 20 for findings at or above severity")
	fs.StringVar(&opt.policyPath, "policy", "", "policy file path")
	fs.StringVar(&opt.minSeverity, "min-severity", "", "minimum finding severity")
	fs.BoolVar(&opt.noPass, "no-pass", false, "omit passing checks")
	fs.BoolVar(&opt.allContainers, "all", false, "scan all containers")
	fs.BoolVar(&opt.showVersion, "version", false, "show version")
	fs.BoolVar(&opt.showVersion, "v", false, "show version")
	fs.BoolVar(&opt.withCVE, "cve", false, "run CVE scan via trivy")
	fs.StringVar(&opt.trivyScanners, "trivy-scanners", opt.trivyScanners, "Trivy scanners (vuln,secret,misconfig)")
	fs.DurationVar(&opt.trivyTimeout, "trivy-timeout", opt.trivyTimeout, "Trivy scan timeout")
	fs.BoolVar(&opt.trivyOffline, "trivy-offline", false, "skip Trivy database updates and scan offline")
	fs.StringVar(&opt.trivySeverity, "trivy-severity", "", "Trivy severity filter")
	fs.BoolVar(&opt.watch, "watch", false, "stream live stats (stats command only)")
	fs.DurationVar(&opt.watchInterval, "watch-interval", opt.watchInterval, "refresh interval for --watch")
	fs.DurationVar(&opt.timeout, "timeout", opt.timeout, "Docker API request timeout")
	fs.Var(durationValue{value: &opt.imageMaxAge, allowDays: true}, "image-max-age", "maximum image age for image checks")

	positionals, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			format, formatErr := parseOutputFormat(opt.format, opt.jsonOut)
			if formatErr != nil {
				return formatErr
			}
			if err := validateSARIFCommand(format, "help"); err != nil {
				return err
			}
			return showHelp(format, stdout)
		}
		return &appError{Code: errInvalidFlags, Message: err.Error() + "; run 'ammit --help' for usage", Cause: err}
	}
	cliJSON = opt.jsonOut
	format, err := parseOutputFormat(opt.format, opt.jsonOut)
	if err != nil {
		return err
	}
	cliJSON = format == formatJSON || format == formatJSONCompact
	failOn, err := parseSeverityFlag("--fail-on", opt.failOn)
	if err != nil {
		return err
	}
	minSeverity, err := parseSeverityFlag("--min-severity", opt.minSeverity)
	if err != nil {
		return err
	}
	if cliJSON || format == formatSARIF || opt.noColor {
		render.SetColor(false)
	}

	if opt.showVersion {
		if err := validateSARIFCommand(format, "version"); err != nil {
			return err
		}
		return showVersion(format, stdout)
	}

	if len(positionals) == 0 {
		if err := validateSARIFCommand(format, "help"); err != nil {
			return err
		}
		return showHelp(format, stdout)
	}
	cmd := positionals[0]
	target := ""
	if len(positionals) > 1 {
		target = positionals[1]
	}
	if len(positionals) > 2 {
		return &appError{Code: errInvalidFlags, Message: fmt.Sprintf("unexpected extra arguments: %s", strings.Join(positionals[2:], " "))}
	}

	switch cmd {
	case "help":
		if err := validateSARIFCommand(format, cmd); err != nil {
			return err
		}
		return showHelp(format, stdout)
	case "version":
		if err := validateSARIFCommand(format, cmd); err != nil {
			return err
		}
		if target != "" {
			return &appError{Code: errInvalidFlags, Message: "version command does not accept a target"}
		}
		return showVersion(format, stdout)
	case "ls", "config", "net", "stats", "recommend", "scan", "host", "all", "rules", "explain", "mcp":
	default:
		return &appError{Code: errUnknownCommand, Message: fmt.Sprintf("unknown command %q; run 'ammit --help' for usage", cmd)}
	}
	if err := validateSARIFCommand(format, cmd); err != nil {
		return err
	}
	if cmd == "mcp" {
		if target != "" {
			return &appError{Code: errInvalidFlags, Message: "mcp command does not accept a target"}
		}
		if format != formatText || opt.jsonOut {
			return &appError{Code: errInvalidFlags, Message: "mcp output is protocol-only; do not set --format or --json"}
		}
		if opt.watch || opt.allContainers || opt.withCVE || opt.failOn != "" || opt.minSeverity != "" || opt.noPass {
			return &appError{Code: errInvalidFlags, Message: "MCP tool options are supplied per tools/call request"}
		}
		if opt.timeout <= 0 {
			return &appError{Code: errInvalidFlags, Message: "--timeout must be greater than 0"}
		}
		if opt.imageMaxAge <= 0 {
			return &appError{Code: errInvalidFlags, Message: "--image-max-age must be greater than 0"}
		}
		if opt.trivyScanners != "vuln" || opt.trivyTimeout != 5*time.Minute || opt.trivyOffline || opt.trivySeverity != "" {
			return &appError{Code: errInvalidFlags, Message: "Trivy options are not exposed by ammit mcp"}
		}
		return runMCP(ctx, stdin, stdout, stderr, opt)
	}
	if opt.watch && cmd != "stats" {
		return &appError{Code: errInvalidFlags, Message: "--watch is only supported with the stats command"}
	}
	if opt.watch && format != formatText {
		return &appError{Code: errInvalidFlags, Message: "--watch requires text output"}
	}
	if opt.watch && opt.watchInterval <= 0 {
		return &appError{Code: errInvalidFlags, Message: "--watch-interval must be greater than 0"}
	}
	if opt.timeout <= 0 {
		return &appError{Code: errInvalidFlags, Message: "--timeout must be greater than 0"}
	}
	if opt.imageMaxAge <= 0 {
		return &appError{Code: errInvalidFlags, Message: "--image-max-age must be greater than 0"}
	}
	if opt.trivyTimeout <= 0 {
		return &appError{Code: errInvalidFlags, Message: "--trivy-timeout must be greater than 0"}
	}
	trivyOptions := scan.TrivyOptions{
		Scanners: opt.trivyScanners, Timeout: opt.trivyTimeout,
		Offline: opt.trivyOffline, Severity: opt.trivySeverity,
	}
	if err := scan.ValidateTrivyOptions(trivyOptions); err != nil {
		return &appError{Code: errInvalidFlags, Message: err.Error(), Cause: err}
	}
	if cmd == "host" && target != "" {
		return &appError{Code: errInvalidFlags, Message: "host command does not accept a target"}
	}
	if opt.allContainers && cmd != "scan" {
		return &appError{Code: errInvalidFlags, Message: "--all is only supported with the scan command"}
	}
	if cmd == "rules" {
		if target != "" {
			return &appError{Code: errInvalidFlags, Message: "rules command does not accept a target"}
		}
		if format == formatSARIF {
			return &appError{Code: errInvalidFlags, Message: "--format sarif is only supported for scan, host, and all"}
		}
		rep := collectRules()
		return emitReport(stdout, format, cmd, "", func() error { return renderRules(rep) }, rep)
	}
	if cmd == "explain" {
		if target == "" {
			return &appError{Code: errTargetRequired, Message: "explain requires a rule ID or name"}
		}
		if format == formatSARIF {
			return &appError{Code: errInvalidFlags, Message: "--format sarif is only supported for scan, host, and all"}
		}
		rule, ok := scan.Lookup(target)
		if !ok {
			return &appError{Code: errInvalidFlags, Message: fmt.Sprintf("unknown rule %q", target)}
		}
		rep := catalogRule(rule)
		return emitReport(stdout, format, cmd, target, func() error { return renderExplanation(rep) }, rep)
	}

	var activePolicy *policy.Policy
	if cmd == "scan" || cmd == "host" || cmd == "all" {
		cwd, err := os.Getwd()
		if err != nil {
			return &appError{Code: errInternal, Message: "determine current directory", Cause: err}
		}
		activePolicy, err = policy.Discover(opt.policyPath, cwd)
		if err != nil {
			return &appError{Code: errPolicy, Message: err.Error(), Cause: err}
		}
		if failOn == "" && activePolicy != nil && activePolicy.FailOn != "" {
			failOn = scan.Severity(activePolicy.FailOn)
		}
	} else if opt.policyPath != "" {
		return &appError{Code: errInvalidFlags, Message: "--policy is only supported with scan, host, and all"}
	}

	cli, err := docker.New(opt.host, docker.WithTimeout(opt.timeout))
	if err != nil {
		return &appError{Code: errDockerHost, Message: err.Error(), Cause: err}
	}
	if err := cli.Ping(ctx); err != nil {
		return &appError{
			Code:    errDockerConnect,
			Message: fmt.Sprintf("cannot reach Docker daemon: %v\nMount the socket with -v /var/run/docker.sock:/var/run/docker.sock", err),
			Cause:   err,
		}
	}

	emit := func(renderFn func() error, data any) error {
		// Collectors degrade gracefully on partial failures (e.g. stats
		// unavailable), but an interrupted run must not masquerade as success.
		if err := ctx.Err(); err != nil {
			return err
		}
		return emitReport(stdout, format, cmd, target, renderFn, data)
	}

	if cmd == "ls" {
		rep, err := collectLs(ctx, cli)
		if err != nil {
			return err
		}
		return emit(func() error { return renderLs(rep) }, rep)
	}
	if cmd == "host" {
		rep, err := collectHost(ctx, cli, opt.imageMaxAge, scanRunOptions{
			MinSeverity: minSeverity, IncludePass: !opt.noPass, FailOn: failOn, Policy: activePolicy,
		})
		if err != nil {
			return err
		}
		err = emit(func() error { renderHost(rep); return nil }, rep)
		return policyError(err, rep.Policy)
	}
	if cmd == "scan" && (target == "" || opt.allContainers) {
		if target != "" && opt.allContainers {
			return &appError{Code: errInvalidFlags, Message: "scan target and --all are mutually exclusive"}
		}
		rep, err := collectScanAll(ctx, cli, opt.imageMaxAge, scanRunOptions{
			WithCVE: opt.withCVE, MinSeverity: minSeverity, IncludePass: !opt.noPass, Trivy: trivyOptions,
			Policy: activePolicy, FailOn: failOn,
		})
		if err != nil {
			return err
		}
		rep.Policy = nil
		if failOn != "" {
			rep.Policy = &policyReport{FailOn: string(failOn)}
			for _, result := range rep.Results {
				mergePolicy(&rep.Policy, result.Policy)
			}
		}
		err = emit(func() error { renderScanAll(rep); return nil }, rep)
		return policyError(err, rep.Policy)
	}

	ins, err := resolveInspection(ctx, cli, target)
	if err != nil {
		return err
	}
	s := newSession(ctx, cli, ins, opt.imageMaxAge)

	switch cmd {
	case "config":
		rep := s.collectConfig()
		return emit(func() error { renderConfig(rep); return nil }, rep)
	case "net":
		rep := s.collectNet()
		return emit(func() error { renderNet(rep); return nil }, rep)
	case "stats":
		if opt.watch {
			return runWatch(ctx, s, opt.watchInterval)
		}
		rep, err := s.collectStats()
		if err != nil {
			return err
		}
		return emit(func() error { renderStats(rep); return nil }, rep)
	case "recommend":
		rep := s.collectRecommend()
		return emit(func() error { renderRecommend(rep); return nil }, rep)
	case "scan":
		rep := s.collectScan(scanRunOptions{
			WithCVE: opt.withCVE, MinSeverity: minSeverity, IncludePass: !opt.noPass, Trivy: trivyOptions,
			Policy: activePolicy, FailOn: failOn,
		})
		err := emit(func() error { renderScan(rep); return nil }, rep)
		return policyError(err, rep.Policy)
	case "all":
		rep := s.collectAll(scanRunOptions{
			WithCVE: opt.withCVE, MinSeverity: minSeverity, IncludePass: !opt.noPass, Trivy: trivyOptions,
			Policy: activePolicy, FailOn: failOn,
		})
		err := emit(func() error { renderAll(rep); return nil }, rep)
		return policyError(err, rep.Scan.Policy)
	}
	return &appError{Code: errInternal, Message: "unreachable command dispatch"}
}

// runWatch re-samples and re-renders live stats until the context is
// cancelled (Ctrl+C) or the daemon returns an error.
func runWatch(ctx context.Context, s *session, interval time.Duration) error {
	rep, err := s.collectStats()
	if err != nil {
		return err
	}
	renderStats(rep)
	if !rep.Running {
		return nil
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ts := <-ticker.C:
			s.resample()
			rep, err := s.collectStats()
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return nil
				}
				return err
			}
			renderWatchTick(ts)
			renderStats(rep)
		}
	}
}

// emitReport renders a report as text, or - in JSON mode - captures that text
// and wraps it together with the typed data in a single envelope.
func emitReport(stdout io.Writer, format outputFormat, cmd, target string, renderFn func() error, data any) error {
	switch format {
	case formatText:
		return renderFn()
	case formatSARIF:
		targets := sarifTargets(target, data)
		return output.WriteSARIFTargets(stdout, version, targets)
	}
	var buf bytes.Buffer
	envelope := jsonEnvelope{
		Tool: appName, Version: version, OK: true, Command: cmd, Target: target, Data: data,
	}
	if format == formatJSON {
		render.SetOutput(&buf)
		err := renderFn()
		render.SetOutput(stdout)
		if err != nil {
			return err
		}
		envelope.Output = buf.String()
	}
	return emitJSON(envelope, stdout)
}

func showHelp(format outputFormat, stdout io.Writer) error {
	if format == formatJSON || format == formatJSONCompact {
		envelope := jsonEnvelope{
			Tool: appName, Version: version, OK: true,
			Command: "help",
			Data:    helpData(),
		}

		if format == formatJSON {
			envelope.Output = usageText()
		}
		return emitJSON(envelope, stdout)
	}
	_, err := io.WriteString(stdout, usageText())
	return err
}

type helpCommand struct {
	Name    string `json:"name"`
	Usage   string `json:"usage"`
	Summary string `json:"summary"`
}

type helpFlag struct {
	Name    string `json:"name"`
	Usage   string `json:"usage"`
	Default string `json:"default,omitempty"`
}

type helpExitCode struct {
	Code int    `json:"code"`
	Name string `json:"name"`
	When string `json:"when"`
}

func helpData() any {
	return struct {
		Usage     string         `json:"usage"`
		Commands  []helpCommand  `json:"commands"`
		Flags     []helpFlag     `json:"flags"`
		ExitCodes []helpExitCode `json:"exit_codes"`
	}{
		Usage: usageText(),
		Commands: []helpCommand{
			{"ls", "ammit ls", "List available containers"},
			{"config", "ammit config <target>", "Show container configuration"},
			{"net", "ammit net <target>", "Show networking and traffic"},
			{"stats", "ammit stats <target>", "Show live resource usage"},
			{"recommend", "ammit recommend <target>", "Suggest configuration improvements"},
			{"scan", "ammit scan [target] [--all]", "Run registered security rules"},
			{"host", "ammit host", "Scan Docker daemon posture"},
			{"all", "ammit all <target>", "Collect every container report"},
			{"rules", "ammit rules [--format json]", "List the complete rule catalogue"},
			{"explain", "ammit explain <ID|name>", "Explain a rule and remediation"},
			{"mcp", "ammit mcp", "Run the read-only newline-delimited MCP server"},
			{"version", "ammit version [--format json]", "Show version and build metadata"},
			{"help", "ammit help", "Show command help"},
		},
		Flags: []helpFlag{
			{"-H, --host", "Docker host", "$DOCKER_HOST"},
			{"--no-color", "Disable coloured output", "false"},
			{"--format", "text, json, json-compact, or sarif", "text"},
			{"--json", "Alias for --format json", "false"},
			{"--policy", "Policy file path", "auto-discover"},
			{"--fail-on", "Policy severity threshold", "none"},
			{"--min-severity", "Hide lower-severity findings", "none"},
			{"--no-pass", "Omit passing findings", "false"},
			{"--all", "Scan every container", "false"},
			{"--cve", "Run Trivy image scanning", "false"},
			{"--trivy-scanners", "vuln, secret, and/or misconfig", "vuln"},
			{"--trivy-timeout", "Trivy execution timeout", "5m"},
			{"--trivy-offline", "Use Trivy offline mode", "false"},
			{"--trivy-severity", "Trivy severity filter", "all"},
			{"--timeout", "Docker API timeout", "30s"},
			{"--image-max-age", "Maximum image age", "180d"},
			{"--watch", "Stream stats", "false"},
			{"--watch-interval", "Stats refresh interval", "2s"},
		},
		ExitCodes: []helpExitCode{
			{0, "success", "Command completed successfully"},
			{1, "internal", "Unexpected internal failure"},
			{2, "invalid", "Invalid flags or policy"},
			{3, "unknown-command", "Unknown command"},
			{4, "target-required", "A required target was omitted"},
			{5, "target-not-found", "Container target was not found"},
			{6, "target-ambiguous", "Container target matched multiple containers"},
			{10, "docker-host", "Docker host address is invalid"},
			{11, "docker-connect", "Docker daemon cannot be reached"},
			{12, "docker-api", "Docker API request failed"},
			{20, "policy-failed", "A finding met the --fail-on threshold"},
			{130, "interrupted", "Process received SIGINT or SIGTERM"},
		},
	}
}

func emitJSON(v jsonEnvelope, out io.Writer) error {
	v.SchemaVersion = schemaVersion
	v.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return &appError{Code: errInternal, Message: "failed to encode json output", Cause: err}
	}
	return nil
}

func errorCode(err error) string {
	var ae *appError
	if errors.As(err, &ae) && ae.Code != "" {
		return ae.Code
	}
	return errInternal
}

func exitCode(err error) int {
	switch errorCode(err) {
	case errInvalidFlags:
		return 2
	case errUnknownCommand:
		return 3
	case errTargetRequired:
		return 4
	case errTargetNotFound:
		return 5
	case errTargetAmbiguous:
		return 6
	case errDockerHost:
		return 10
	case errDockerConnect:
		return 11
	case errDockerAPI:
		return 12
	case errPolicy:
		return 2
	case errPolicyFailed:
		return 20
	default:
		return 1
	}
}

// wantsJSON pre-scans raw args so that even flag-parse errors are reported as
// JSON when the caller asked for it.
func wantsJSON(args []string) bool {
	for i, a := range args {
		if a == "--" {
			return false
		}
		switch strings.TrimLeft(a, "-") {
		case "json", "json=true", "json=1":
			if strings.HasPrefix(a, "-") {
				return true
			}
		}
		if a == "--format=json" || a == "--format=json-compact" {
			return true
		}
		if (a == "--format" || a == "-format") && i+1 < len(args) {
			return args[i+1] == "json" || args[i+1] == "json-compact"
		}
	}
	return false
}

func parseOutputFormat(value string, jsonAlias bool) (outputFormat, error) {
	format := outputFormat(strings.ToLower(strings.TrimSpace(value)))
	if jsonAlias {
		if format != formatText && format != formatJSON {
			return "", &appError{Code: errInvalidFlags, Message: "--json cannot be combined with --format " + value}
		}
		format = formatJSON
	}
	switch format {
	case formatText, formatJSON, formatJSONCompact, formatSARIF:
		return format, nil
	default:
		return "", &appError{Code: errInvalidFlags, Message: "invalid --format value; expected text, json, json-compact, or sarif"}
	}
}

func parseSeverityFlag(name, value string) (scan.Severity, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	if value == "" {
		return "", nil
	}
	severity := scan.NormalizeSeverity(value)
	if severity.Rank() == 0 || severity == scan.SeverityInfo && value != string(scan.SeverityInfo) {
		return "", &appError{Code: errInvalidFlags, Message: fmt.Sprintf("%s must be CRITICAL, HIGH, MEDIUM, LOW, or INFO", name)}
	}
	return severity, nil
}

func validateSARIFCommand(format outputFormat, command string) error {
	if format != formatSARIF {
		return nil
	}
	switch command {
	case "scan", "host", "all":
		return nil
	default:
		return &appError{Code: errInvalidFlags, Message: "--format sarif is only supported for scan, host, and all"}
	}
}

func policyError(err error, policy *policyReport) error {
	if err != nil {
		return err
	}
	if policy != nil && policy.Failed {
		return &appError{Code: errPolicyFailed, Message: "security policy failed"}
	}
	return nil
}

func cveRows(report scanReport) []findingRow {
	if report.CVEFindings == nil {
		return nil
	}
	return *report.CVEFindings
}

func sarifTargets(target string, data any) []output.SARIFTarget {
	switch report := data.(type) {
	case scanReport:
		return []output.SARIFTarget{{
			Name:     report.Name,
			Findings: rowsToFindings(append(append([]findingRow{}, report.ConfigFindings...), cveRows(report)...)),
		}}
	case scanAllReport:
		targets := make([]output.SARIFTarget, 0, len(report.Results))
		for _, result := range report.Results {
			targets = append(targets, output.SARIFTarget{
				Name:     result.Name,
				Findings: rowsToFindings(append(append([]findingRow{}, result.ConfigFindings...), cveRows(result)...)),
			})
		}
		return targets
	case hostReport:
		return []output.SARIFTarget{{Name: "docker-host", Findings: rowsToFindings(report.Findings)}}
	case allReport:
		return sarifTargets(target, report.Scan)
	default:
		return []output.SARIFTarget{{Name: target}}
	}
}

func rowsToFindings(rows []findingRow) []scan.Finding {
	findings := make([]scan.Finding, 0, len(rows))
	for _, row := range rows {
		severity := scan.NormalizeSeverity(row.Severity)
		if row.Severity == "PASS" {
			if rule, ok := scan.Lookup(row.ID); ok {
				severity = rule.Severity
			}
		}
		findings = append(findings, scan.Finding{
			ID: row.ID, Name: row.Name, Severity: severity,
			Status: row.Status, Title: row.Check, Detail: row.Detail, Evidence: row.Evidence,
			Remediation: row.Remediation, References: row.References, Suppression: row.Suppression,
		})
	}
	return findings
}
