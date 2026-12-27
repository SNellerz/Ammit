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
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SNellerz/Ammit/internal/baseline"
	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/output"
	"github.com/SNellerz/Ammit/internal/policy"
	"github.com/SNellerz/Ammit/internal/remediation"
	"github.com/SNellerz/Ammit/internal/render"
	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
	"github.com/SNellerz/Ammit/internal/source"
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
    audit [target]     Canonical AI-ready security audit, or all when omitted
    attack-paths <target> Explain evidence-backed paths to host or cluster impact
    diff <before> <after> Compare two saved audit baselines
    plan-remediation <target> Plan a source-aware fix for a finding
    verify-remediation <target> Verify a finding after remediation
    scan [target]      Security scan for one container, or all when omitted
    host               Security scan: Docker daemon and host posture
    all <target>       Run config, net, stats, recommend and scan together
    rules              List the complete registered security rule catalogue
    standards          List standards/control mappings for registered rules
    conformance        Run the public synthetic conformance corpus
    explain <ID|name>  Explain a registered rule and its remediation
    mcp                Run the read-only JSON-RPC MCP server on stdio
    version            Show version and build metadata
    help               Show this help

FLAGS (may appear before or after the command):
    -H, --host string          Docker/Podman host (default: source-specific endpoint)
        --no-color             Disable coloured output
        --format string        Output format: text, json, json-compact, ai, sarif (default: text)
        --json                 Alias for --format json
        --policy path          Policy file (default: ./.ammit.json or XDG config)
        --fail-on severity     Fail with exit 20 at CRITICAL, HIGH, MEDIUM, LOW, or INFO
        --min-severity level   Hide findings below CRITICAL, HIGH, MEDIUM, LOW, or INFO
        --no-pass              Omit passing checks from scan/audit output
        --all                  Audit or scan all supported targets
        --cve                  In scan/all, also run CVE scan via trivy
        --trivy-scanners list  Trivy scanners: vuln,secret,misconfig (default: vuln)
        --trivy-timeout dur    Trivy scan timeout (default: 5m)
        --trivy-offline        Skip database updates and use Trivy offline scanning
        --trivy-severity list  Limit Trivy results by severity
        --timeout dur          Runtime API and helper CLI timeout (default: 30s)
        --image-max-age dur    Maximum container image age in scan/all (default: 180d)
        --source string        Audit source: docker, podman, oci, compose, containerd, or kubernetes
        --selector string      Compose service or Kubernetes label selector
        --cri-endpoint string  CRI runtime endpoint (for mcp: used by all audits)
        --namespace string     Kubernetes namespace
        --context string       Kubernetes context
        --kubeconfig path      Kubernetes kubeconfig path (for mcp: used by all audits)
        --baseline path        Compare a single audit with a baseline
        --save-baseline path   Save a schema-versioned audit baseline
        --finding ID           Finding ID for remediation operations
        --conformance path     Public conformance corpus path
        --strict               Fail if conformance cases fail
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
    ammit audit nginx-prod --format ai
    ammit scan nginx-prod --cve
    ammit scan --all --format sarif --fail-on HIGH
    ammit host
    ammit --json scan api

ENVIRONMENT:
    DOCKER_HOST                     Docker daemon address
    CONTAINER_HOST                  Podman-compatible API address
    CONTAINER_RUNTIME_ENDPOINT      Default CRI endpoint used by crictl
    NO_COLOR                        Disable coloured output
    AMMIT_INSECURE_DOCKER_HOST=1    Allow plain-HTTP tcp:// hosts
    DOCKER_CERT_PATH                Directory with ca.pem, cert.pem, key.pem for TLS
    DOCKER_TLS_VERIFY               Use TLS certificates from ~/.docker by default
    AMMIT_MASK_ENV=strict           Mask every env value unless allow-listed
    AMMIT_ENV_MASK=A,B              Always mask these env keys
    AMMIT_ENV_UNMASK=C,D            Never mask these env keys

The target is a container name or (short) ID.
`
}

type options struct {
	host            string
	noColor         bool
	showVersion     bool
	withCVE         bool
	jsonOut         bool
	watch           bool
	watchInterval   time.Duration
	timeout         time.Duration
	imageMaxAge     time.Duration
	format          string
	failOn          string
	policyPath      string
	minSeverity     string
	noPass          bool
	allContainers   bool
	trivyScanners   string
	trivyTimeout    time.Duration
	trivyOffline    bool
	trivySeverity   string
	source          string
	selector        string
	criEndpoint     string
	namespace       string
	context         string
	kubeconfig      string
	baselinePath    string
	saveBaseline    string
	findingID       string
	conformancePath string
	strict          bool
}

type outputFormat string

const (
	formatText        outputFormat = "text"
	formatJSON        outputFormat = "json"
	formatJSONCompact outputFormat = "json-compact"
	formatAI          outputFormat = "ai"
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
	fs.StringVar(&opt.source, "source", "docker", "audit source")
	fs.StringVar(&opt.selector, "selector", "", "Compose service selector")
	fs.StringVar(&opt.criEndpoint, "cri-endpoint", "", "CRI runtime endpoint")
	fs.StringVar(&opt.namespace, "namespace", "", "Kubernetes namespace")
	fs.StringVar(&opt.context, "context", "", "Kubernetes context")
	fs.StringVar(&opt.kubeconfig, "kubeconfig", "", "Kubernetes kubeconfig path")
	fs.StringVar(&opt.baselinePath, "baseline", "", "baseline file to compare")
	fs.StringVar(&opt.saveBaseline, "save-baseline", "", "save audit baseline to file")
	fs.StringVar(&opt.findingID, "finding", "", "finding ID to verify or plan")
	fs.StringVar(&opt.conformancePath, "conformance", "", "conformance corpus path")
	fs.BoolVar(&opt.strict, "strict", false, "fail when conformance cases fail")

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
	cliJSON = format == formatJSON || format == formatJSONCompact || format == formatAI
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
		if err := validateAICommand(format, "version"); err != nil {
			return err
		}
		if err := validateSARIFCommand(format, "version"); err != nil {
			return err
		}
		return showVersion(format, stdout)
	}

	if len(positionals) == 0 {
		if err := validateAICommand(format, "help"); err != nil {
			return err
		}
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
	if len(positionals) > 2 && positionals[0] != "diff" {
		return &appError{Code: errInvalidFlags, Message: fmt.Sprintf("unexpected extra arguments: %s", strings.Join(positionals[2:], " "))}
	}
	// Checked before dispatch so no command silently ignores a baseline flag.
	if opt.baselinePath != "" && cmd != "audit" && cmd != "verify-remediation" {
		return &appError{Code: errInvalidFlags, Message: "--baseline is only supported with audit or verify-remediation"}
	}
	if opt.saveBaseline != "" && cmd != "audit" {
		return &appError{Code: errInvalidFlags, Message: "--save-baseline is only supported with audit"}
	}
	if (opt.baselinePath != "" || opt.saveBaseline != "") && opt.allContainers {
		return rejectAggregateBaseline(opt)
	}

	switch cmd {
	case "help":
		if err := validateAICommand(format, cmd); err != nil {
			return err
		}
		if err := validateSARIFCommand(format, cmd); err != nil {
			return err
		}
		return showHelp(format, stdout)
	case "version":
		if err := validateAICommand(format, cmd); err != nil {
			return err
		}
		if err := validateSARIFCommand(format, cmd); err != nil {
			return err
		}
		if target != "" {
			return &appError{Code: errInvalidFlags, Message: "version command does not accept a target"}
		}
		return showVersion(format, stdout)
	case "ls", "config", "net", "stats", "recommend", "audit", "attack-paths", "diff", "plan-remediation", "verify-remediation", "scan", "host", "all", "rules", "standards", "conformance", "explain", "mcp":
	default:
		return &appError{Code: errUnknownCommand, Message: fmt.Sprintf("unknown command %q; run 'ammit --help' for usage", cmd)}
	}
	if err := validateSARIFCommand(format, cmd); err != nil {
		return err
	}
	if err := validateAICommand(format, cmd); err != nil {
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
	sourceKind, err := parseSourceFlag(opt.source)
	if err != nil {
		return err
	}
	if opt.source == "docker" && (strings.HasPrefix(target, "oci-layout://") || strings.HasPrefix(target, "oci-archive://")) {
		sourceKind = snapshot.SourceOCI
	}
	if opt.source == "docker" && strings.HasPrefix(target, "podman://") {
		sourceKind = snapshot.SourcePodman
	}
	if opt.source == "docker" && strings.HasPrefix(target, "compose://") {
		sourceKind = snapshot.SourceCompose
	}
	if opt.source == "docker" && strings.HasPrefix(target, "containerd://") {
		sourceKind = snapshot.SourceContainerd
	}
	if opt.source == "docker" && strings.HasPrefix(target, "kubernetes://") {
		sourceKind = snapshot.SourceKubernetes
	}
	auditBased := cmd == "audit" || cmd == "attack-paths" || cmd == "plan-remediation" || cmd == "verify-remediation"
	if !auditBased && sourceKind != snapshot.SourceDocker {
		return &appError{Code: errInvalidFlags, Message: "--source is only supported with audit, attack-paths, plan-remediation, and verify-remediation"}
	}
	if cmd == "host" && target != "" {
		return &appError{Code: errInvalidFlags, Message: "host command does not accept a target"}
	}
	if opt.allContainers && cmd != "scan" && cmd != "audit" {
		return &appError{Code: errInvalidFlags, Message: "--all is only supported with the scan or audit command"}
	}
	if opt.selector != "" && sourceKind != snapshot.SourceCompose && sourceKind != snapshot.SourceKubernetes {
		return &appError{Code: errInvalidFlags, Message: "--selector is only supported with Compose or Kubernetes sources"}
	}
	if opt.criEndpoint != "" && sourceKind != snapshot.SourceContainerd {
		return &appError{Code: errInvalidFlags, Message: "--cri-endpoint is only supported with --source containerd"}
	}
	if sourceKind != snapshot.SourceKubernetes && (opt.namespace != "" || opt.context != "" || opt.kubeconfig != "") {
		return &appError{Code: errInvalidFlags, Message: "--namespace, --context, and --kubeconfig are only supported with --source kubernetes"}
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
	if cmd == "standards" {
		if target != "" {
			return &appError{Code: errInvalidFlags, Message: "standards command does not accept a target"}
		}
		rep := collectStandards()
		return emitReport(stdout, format, cmd, "", func() error { return renderStandards(rep) }, rep)
	}
	if cmd == "conformance" {
		return runConformance(stdout, opt.conformancePath, opt.strict)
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
	if auditBased || cmd == "scan" || cmd == "host" || cmd == "all" {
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
		return &appError{Code: errInvalidFlags, Message: "--policy is only supported with audit, scan, host, and all"}
	}

	if cmd == "attack-paths" {
		if target == "" {
			return &appError{Code: errTargetRequired, Message: "attack-paths requires an audit target"}
		}
		return runAttackPaths(ctx, stdout, format, target, opt, failOn)
	}
	if cmd == "diff" {
		return runBaselineDiff(stdout, format, positionals, target)
	}
	if cmd == "plan-remediation" {
		return runPlanRemediation(ctx, stdout, format, target, opt, failOn)
	}
	if cmd == "verify-remediation" {
		return runVerifyRemediation(ctx, stdout, format, target, opt, failOn)
	}

	snapshotOptions := scanRunOptions{
		MinSeverity: minSeverity, IncludePass: !opt.noPass,
		Policy: activePolicy, FailOn: failOn, ImageMaxAge: opt.imageMaxAge,
	}
	if cmd == "audit" && sourceKind == snapshot.SourceOCI {
		if opt.allContainers {
			return &appError{Code: errInvalidFlags, Message: "--source oci does not support --all"}
		}
		if target == "" {
			return &appError{Code: errTargetRequired, Message: "OCI audit requires a layout directory or archive target"}
		}
		if opt.withCVE {
			return &appError{Code: errInvalidFlags, Message: "--cve is not supported with --source oci"}
		}
		collector := &source.OCICollector{AmmitVersion: version, Ruleset: scan.RULESET_VERSION}
		targets, err := collector.Resolve(ctx, target, source.ResolveOptions{})
		if err != nil {
			return &appError{Code: errTargetNotFound, Message: err.Error(), Cause: err}
		}
		snap, err := collector.Collect(ctx, targets[0])
		if err != nil {
			return &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
		}
		rep := collectSnapshotAudit(snap, snapshotOptions)
		if err := finalizeAuditBaseline(&rep, opt); err != nil {
			return err
		}
		err = emitReport(stdout, format, cmd, target, func() error { renderAudit(rep); return nil }, rep)
		return policyError(err, rep.Policy)
	}
	if cmd == "audit" && sourceKind == snapshot.SourcePodman {
		if target == "" && !opt.allContainers {
			return &appError{Code: errTargetRequired, Message: "Podman audit requires a container target"}
		}
		if opt.withCVE {
			return &appError{Code: errInvalidFlags, Message: "--cve is not supported with --source podman yet"}
		}
		collector, err := source.NewPodmanCollector(opt.host, docker.WithTimeout(opt.timeout), version, scan.RULESET_VERSION)
		if err != nil {
			return &appError{Code: errDockerHost, Message: err.Error(), Cause: err}
		}
		if err := collector.Client.Ping(ctx); err != nil {
			return &appError{Code: errDockerConnect, Message: fmt.Sprintf("cannot reach Podman API: %v", err), Cause: err}
		}
		var targets []snapshot.TargetRef
		if opt.allContainers {
			targets, err = collector.List(ctx)
		} else {
			ref := strings.TrimPrefix(target, "podman://")
			targets, err = collector.Resolve(ctx, ref, source.ResolveOptions{})
		}
		if err != nil {
			return appTargetError(err)
		}
		if opt.allContainers {
			reports := make([]auditReport, 0, len(targets))
			aggregate := auditAllReport{
				Results: reports, Summary: map[string]int{}, Verdict: scan.VerdictWorthy,
				Coverage: snapshot.Coverage{
					Overall: snapshot.CoverageComplete, Confidence: snapshot.ConfidenceDefinitive,
				},
			}
			for _, target := range targets {
				snap, collectErr := collector.Collect(ctx, target)
				if collectErr != nil {
					return &appError{Code: errDockerAPI, Message: collectErr.Error(), Cause: collectErr}
				}
				result := collectSnapshotAudit(snap, snapshotOptions)
				aggregate.Results = append(aggregate.Results, result)
				aggregate.Summary = mergeSummaries(aggregate.Summary, &result.Summary)
				aggregate.Verdict = combineVerdicts(aggregate.Verdict, result.Verdict)
				aggregate.Coverage.Overall = lowerCoverageState(aggregate.Coverage.Overall, result.Coverage.Overall)
				aggregate.Coverage.Confidence = lowerSnapshotConfidence(aggregate.Coverage.Confidence, result.Coverage.Confidence)
				aggregate.Coverage.Domains = append(aggregate.Coverage.Domains, result.Coverage.Domains...)
				aggregate.Coverage.Unknowns = append(aggregate.Coverage.Unknowns, result.Coverage.Unknowns...)
				mergePolicy(&aggregate.Policy, result.Policy)
			}
			err = emitReport(stdout, format, cmd, target, func() error { renderAuditAll(aggregate); return nil }, aggregate)
			return policyError(err, aggregate.Policy)
		}
		snap, err := collector.Collect(ctx, targets[0])
		if err != nil {
			return &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
		}
		rep := collectSnapshotAudit(snap, snapshotOptions)
		if err := finalizeAuditBaseline(&rep, opt); err != nil {
			return err
		}
		err = emitReport(stdout, format, cmd, target, func() error { renderAudit(rep); return nil }, rep)
		return policyError(err, rep.Policy)
	}
	if cmd == "audit" && sourceKind == snapshot.SourceCompose {
		if target == "" {
			return &appError{Code: errTargetRequired, Message: "Compose audit requires a Compose file or URI"}
		}
		if opt.withCVE {
			return &appError{Code: errInvalidFlags, Message: "--cve is not supported with --source compose"}
		}
		collector := &source.ComposeCollector{AmmitVersion: version, Ruleset: scan.RULESET_VERSION, Timeout: opt.timeout}
		targets, err := collector.Resolve(ctx, target, source.ResolveOptions{Selector: opt.selector})
		if err != nil {
			return &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
		}
		reports := make([]auditReport, 0, len(targets))
		aggregate := auditAllReport{
			Results: reports, Summary: map[string]int{}, Verdict: scan.VerdictWorthy,
			Coverage: snapshot.Coverage{
				Overall: snapshot.CoverageComplete, Confidence: snapshot.ConfidenceDefinitive,
			},
		}
		for _, targetRef := range targets {
			snap, collectErr := collector.Collect(ctx, targetRef)
			if collectErr != nil {
				return &appError{Code: errDockerAPI, Message: collectErr.Error(), Cause: collectErr}
			}
			result := collectSnapshotAudit(snap, snapshotOptions)
			aggregate.Results = append(aggregate.Results, result)
			aggregate.Summary = mergeSummaries(aggregate.Summary, &result.Summary)
			aggregate.Verdict = combineVerdicts(aggregate.Verdict, result.Verdict)
			aggregate.Coverage.Overall = lowerCoverageState(aggregate.Coverage.Overall, result.Coverage.Overall)
			aggregate.Coverage.Confidence = lowerSnapshotConfidence(aggregate.Coverage.Confidence, result.Coverage.Confidence)
			aggregate.Coverage.Domains = append(aggregate.Coverage.Domains, result.Coverage.Domains...)
			aggregate.Coverage.Unknowns = append(aggregate.Coverage.Unknowns, result.Coverage.Unknowns...)
			mergePolicy(&aggregate.Policy, result.Policy)
		}
		// A compose://file#service URI names one service, as --selector does.
		selected := opt.selector != "" || strings.HasPrefix(target, "compose://") && strings.Contains(target, "#")
		if len(aggregate.Results) == 1 && selected {
			result := aggregate.Results[0]
			if err := finalizeAuditBaseline(&result, opt); err != nil {
				return err
			}
			err = emitReport(stdout, format, cmd, target, func() error { renderAudit(result); return nil }, result)
			return policyError(err, result.Policy)
		}
		if err := rejectAggregateBaseline(opt); err != nil {
			return err
		}
		err = emitReport(stdout, format, cmd, target, func() error { renderAuditAll(aggregate); return nil }, aggregate)
		return policyError(err, aggregate.Policy)
	}
	if cmd == "audit" && sourceKind == snapshot.SourceContainerd {
		if target == "" && !opt.allContainers {
			return &appError{Code: errTargetRequired, Message: "containerd audit requires a container target or --all"}
		}
		collector := &source.ContainerdCollector{
			AmmitVersion: version, Ruleset: scan.RULESET_VERSION, Endpoint: opt.criEndpoint, Timeout: opt.timeout,
		}
		var targets []snapshot.TargetRef
		if opt.allContainers {
			targets, err = collector.List(ctx)
		} else {
			targets, err = collector.Resolve(ctx, target, source.ResolveOptions{})
		}
		if err != nil {
			return &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
		}
		results := make([]auditReport, 0, len(targets))
		for _, targetRef := range targets {
			snap, collectErr := collector.Collect(ctx, targetRef)
			if collectErr != nil {
				return &appError{Code: errDockerAPI, Message: collectErr.Error(), Cause: collectErr}
			}
			results = append(results, collectSnapshotAudit(snap, snapshotOptions))
		}
		if len(results) == 1 && !opt.allContainers {
			if err := finalizeAuditBaseline(&results[0], opt); err != nil {
				return err
			}
			err = emitReport(stdout, format, cmd, target, func() error { renderAudit(results[0]); return nil }, results[0])
			return policyError(err, results[0].Policy)
		}
		aggregate := auditAllFromReports(results)
		err = emitReport(stdout, format, cmd, target, func() error { renderAuditAll(aggregate); return nil }, aggregate)
		return policyError(err, aggregate.Policy)
	}
	if cmd == "audit" && sourceKind == snapshot.SourceKubernetes {
		collector := &source.KubernetesCollector{
			AmmitVersion: version, Ruleset: scan.RULESET_VERSION,
			Namespace: opt.namespace, Context: opt.context, Selector: opt.selector,
			Kubeconfig: opt.kubeconfig, Timeout: opt.timeout,
		}
		resolveTarget := target
		if opt.allContainers && resolveTarget == "" {
			resolveTarget = "*"
		}
		targets, err := collector.Resolve(ctx, resolveTarget, source.ResolveOptions{})
		if err != nil {
			return &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
		}
		results := make([]auditReport, 0, len(targets))
		for _, targetRef := range targets {
			snap, collectErr := collector.Collect(ctx, targetRef)
			if collectErr != nil {
				return &appError{Code: errDockerAPI, Message: collectErr.Error(), Cause: collectErr}
			}
			results = append(results, collectSnapshotAudit(snap, snapshotOptions))
		}
		if len(results) == 1 && !opt.allContainers && opt.selector == "" {
			if err := finalizeAuditBaseline(&results[0], opt); err != nil {
				return err
			}
			err = emitReport(stdout, format, cmd, target, func() error { renderAudit(results[0]); return nil }, results[0])
			return policyError(err, results[0].Policy)
		}
		if err := rejectAggregateBaseline(opt); err != nil {
			return err
		}
		aggregate := auditAllFromReports(results)
		err = emitReport(stdout, format, cmd, target, func() error { renderAuditAll(aggregate); return nil }, aggregate)
		return policyError(err, aggregate.Policy)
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
	if cmd == "audit" && (target == "" || opt.allContainers) {
		if target != "" && opt.allContainers {
			return &appError{Code: errInvalidFlags, Message: "audit target and --all are mutually exclusive"}
		}
		if err := rejectAggregateBaseline(opt); err != nil {
			return err
		}
		rep, err := collectAuditAll(ctx, cli, opt.imageMaxAge, scanRunOptions{
			WithCVE: opt.withCVE, MinSeverity: minSeverity, IncludePass: !opt.noPass, Trivy: trivyOptions,
			Policy: activePolicy, FailOn: failOn,
		})
		if err != nil {
			return err
		}
		if failOn != "" {
			rep.Policy = &policyReport{FailOn: string(failOn)}
			for _, result := range rep.Results {
				mergePolicy(&rep.Policy, result.Policy)
			}
		}
		err = emit(func() error { renderAuditAll(rep); return nil }, rep)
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
	case "audit":
		rep := s.collectAudit(scanRunOptions{
			WithCVE: opt.withCVE, MinSeverity: minSeverity, IncludePass: !opt.noPass, Trivy: trivyOptions,
			Policy: activePolicy, FailOn: failOn,
		})
		if err := attachBaselineDiff(opt.baselinePath, &rep); err != nil {
			return &appError{Code: errInvalidFlags, Message: err.Error(), Cause: err}
		}
		if err := persistAuditBaseline(opt.saveBaseline, rep); err != nil {
			return &appError{Code: errInternal, Message: "save baseline: " + err.Error(), Cause: err}
		}
		err := emit(func() error { renderAudit(rep); return nil }, rep)
		return policyError(err, rep.Policy)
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
	case formatAI:
		switch rep := data.(type) {
		case auditReport:
			return emitJSONValue(auditAIReport(rep), stdout)
		case auditAllReport:
			reports := make([]aiReport, 0, len(rep.Results))
			for _, result := range rep.Results {
				reports = append(reports, auditAIReport(result))
			}
			return emitJSONValue(aiAllReport{
				SchemaVersion: schemaVersion, Tool: appName, Command: "audit",
				Verdict: rep.Verdict, Coverage: rep.Coverage, Summary: rep.Summary,
				Results: reports, Policy: rep.Policy,
			}, stdout)
		default:
			return &appError{Code: errInvalidFlags, Message: "--format ai is only supported with audit"}
		}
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
			{"audit", "ammit audit [target] [--all]", "Run a canonical security audit with coverage"},
			{"attack-paths", "ammit attack-paths <target>", "Explain evidence-backed attack paths"},
			{"diff", "ammit diff <before.json> <after.json>", "Compare saved audit baselines"},
			{"plan-remediation", "ammit plan-remediation <target> --finding ID", "Plan a source-aware remediation"},
			{"verify-remediation", "ammit verify-remediation <target> --finding ID --baseline file", "Verify remediation against a baseline"},
			{"scan", "ammit scan [target] [--all]", "Run registered security rules"},
			{"host", "ammit host", "Scan Docker daemon posture"},
			{"all", "ammit all <target>", "Collect every container report"},
			{"rules", "ammit rules [--format json]", "List the complete rule catalogue"},
			{"standards", "ammit standards [--format json]", "List rule-to-standards mappings"},
			{"conformance", "ammit conformance [--strict]", "Run the public conformance corpus"},
			{"explain", "ammit explain <ID|name>", "Explain a rule and remediation"},
			{"mcp", "ammit mcp", "Run the read-only newline-delimited MCP server"},
			{"version", "ammit version [--format json]", "Show version and build metadata"},
			{"help", "ammit help", "Show command help"},
		},
		Flags: []helpFlag{
			{"-H, --host", "Docker/Podman host", "$DOCKER_HOST / $CONTAINER_HOST"},
			{"--no-color", "Disable coloured output", "false"},
			{"--format", "text, json, json-compact, ai, or sarif", "text"},
			{"--json", "Alias for --format json", "false"},
			{"--policy", "Policy file path", "auto-discover"},
			{"--fail-on", "Policy severity threshold", "none"},
			{"--min-severity", "Hide lower-severity findings", "none"},
			{"--no-pass", "Omit passing findings", "false"},
			{"--all", "Audit or scan all supported targets", "false"},
			{"--cve", "Run Trivy image scanning", "false"},
			{"--trivy-scanners", "vuln, secret, and/or misconfig", "vuln"},
			{"--trivy-timeout", "Trivy execution timeout", "5m"},
			{"--trivy-offline", "Use Trivy offline mode", "false"},
			{"--trivy-severity", "Trivy severity filter", "all"},
			{"--timeout", "Runtime API and helper CLI timeout", "30s"},
			{"--image-max-age", "Maximum image age", "180d"},
			{"--source", "Audit source: docker, podman, oci, compose, containerd, or kubernetes", "docker"},
			{"--selector", "Compose service selector", "all"},
			{"--cri-endpoint", "CRI runtime endpoint", "$CONTAINER_RUNTIME_ENDPOINT"},
			{"--namespace", "Kubernetes namespace", "current context default"},
			{"--context", "Kubernetes context", "current context"},
			{"--kubeconfig", "Kubernetes kubeconfig path", "$KUBECONFIG"},
			{"--baseline", "Compare an audit against a saved baseline", "none"},
			{"--save-baseline", "Save the audit baseline", "none"},
			{"--finding", "Finding ID for remediation verification", "none"},
			{"--conformance", "Public conformance corpus path", "test/conformance/corpus.json"},
			{"--strict", "Fail on conformance mismatches", "false"},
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
	return emitJSONValue(v, out)
}

func emitJSONValue(v any, out io.Writer) error {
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
		if a == "--format=json" || a == "--format=json-compact" || a == "--format=ai" {
			return true
		}
		if (a == "--format" || a == "-format") && i+1 < len(args) {
			return args[i+1] == "json" || args[i+1] == "json-compact" || args[i+1] == "ai"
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
	case formatText, formatJSON, formatJSONCompact, formatAI, formatSARIF:
		return format, nil
	default:
		return "", &appError{Code: errInvalidFlags, Message: "invalid --format value; expected text, json, json-compact, ai, or sarif"}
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

func parseSourceFlag(value string) (snapshot.SourceKind, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", string(snapshot.SourceDocker):
		return snapshot.SourceDocker, nil
	case string(snapshot.SourceOCI):
		return snapshot.SourceOCI, nil
	case string(snapshot.SourcePodman):
		return snapshot.SourcePodman, nil
	case string(snapshot.SourceCompose):
		return snapshot.SourceCompose, nil
	case string(snapshot.SourceContainerd):
		return snapshot.SourceContainerd, nil
	case string(snapshot.SourceKubernetes):
		return snapshot.SourceKubernetes, nil
	default:
		return "", &appError{Code: errInvalidFlags, Message: "--source must be docker, podman, oci, compose, containerd, or kubernetes"}
	}
}

func appTargetError(err error) error {
	switch {
	case errors.Is(err, docker.ErrAmbiguous):
		return &appError{Code: errTargetAmbiguous, Message: err.Error(), Cause: err}
	case errors.Is(err, docker.ErrNotFound):
		return &appError{Code: errTargetNotFound, Message: err.Error(), Cause: err}
	default:
		return &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
	}
}

func runAttackPaths(ctx context.Context, stdout io.Writer, format outputFormat, target string, opt options, failOn scan.Severity) error {
	results, err := auditTargetReports(ctx, target, opt, failOn)
	if err != nil && errorCode(err) != errPolicyFailed {
		return err
	}
	pathReport := attackPathReport{Target: results[0].Target, Source: results[0].Source}
	if len(results) > 1 {
		pathReport.Target = target
	}
	for _, result := range results {
		pathReport.Graph.Paths = append(pathReport.Graph.Paths, result.AttackPaths...)
	}
	var emitErr error
	switch format {
	case formatAI, formatJSON, formatJSONCompact:
		emitErr = emitJSONValue(pathReport, stdout)
	default:
		emitErr = renderAttackPaths(pathReport)
	}
	if emitErr != nil {
		return emitErr
	}
	return err
}

func rejectAggregateBaseline(opt options) error {
	if opt.baselinePath == "" && opt.saveBaseline == "" {
		return nil
	}
	return &appError{Code: errInvalidFlags, Message: "baseline flags require a single audit target"}
}

func persistAuditBaseline(path string, audit auditReport) error {
	if path == "" {
		return nil
	}
	return baseline.Save(path, baseline.Capture(audit, time.Now().UTC()))
}

func attachBaselineDiff(path string, audit *auditReport) error {
	if path == "" {
		return nil
	}
	before, err := baseline.Load(path)
	if err != nil {
		return err
	}
	audit.Diff = baseline.Compare(before, baseline.Capture(*audit, time.Now().UTC()))
	return nil
}

func finalizeAuditBaseline(audit *auditReport, opt options) error {
	if err := attachBaselineDiff(opt.baselinePath, audit); err != nil {
		return &appError{Code: errInvalidFlags, Message: err.Error(), Cause: err}
	}
	if err := persistAuditBaseline(opt.saveBaseline, *audit); err != nil {
		return &appError{Code: errInternal, Message: "save baseline: " + err.Error(), Cause: err}
	}
	return nil
}

func runBaselineDiff(stdout io.Writer, format outputFormat, positionals []string, _ string) error {
	if len(positionals) != 3 {
		return &appError{Code: errInvalidFlags, Message: "diff requires before and after baseline paths"}
	}
	before, err := baseline.Load(positionals[1])
	if err != nil {
		return &appError{Code: errInvalidFlags, Message: err.Error(), Cause: err}
	}
	after, err := baseline.Load(positionals[2])
	if err != nil {
		return &appError{Code: errInvalidFlags, Message: err.Error(), Cause: err}
	}
	diff := baseline.Compare(before, after)
	return emitReport(stdout, format, "diff", "", func() error { return renderBaselineDiff(diff) }, diff)
}

func runVerifyRemediation(ctx context.Context, stdout io.Writer, format outputFormat, target string, opt options, failOn scan.Severity) error {
	if target == "" {
		return &appError{Code: errTargetRequired, Message: "verify-remediation requires a target"}
	}
	if opt.findingID == "" {
		return &appError{Code: errInvalidFlags, Message: "--finding is required"}
	}
	if opt.baselinePath == "" {
		return &appError{Code: errInvalidFlags, Message: "--baseline is required"}
	}
	original, err := baseline.Load(opt.baselinePath)
	if err != nil {
		return &appError{Code: errInvalidFlags, Message: err.Error(), Cause: err}
	}
	current, err := auditSingleTarget(ctx, target, opt, failOn)
	if err != nil {
		return err
	}
	before := auditReportFromBaseline(original, current)
	verified := remediation.Verify(before, current, opt.findingID)
	return emitReport(stdout, format, "verify-remediation", target, func() error { return renderVerification(verified) }, verified)
}

func runPlanRemediation(ctx context.Context, stdout io.Writer, format outputFormat, target string, opt options, failOn scan.Severity) error {
	if target == "" {
		return &appError{Code: errTargetRequired, Message: "plan-remediation requires a target"}
	}
	if opt.findingID == "" {
		return &appError{Code: errInvalidFlags, Message: "--finding is required"}
	}
	audit, err := auditSingleTarget(ctx, target, opt, failOn)
	if err != nil {
		return err
	}
	plan, err := remediation.ForFinding(audit, opt.findingID)
	if err != nil {
		return &appError{Code: errInvalidFlags, Message: err.Error(), Cause: err}
	}
	return emitReport(stdout, format, "plan-remediation", target, func() error { return renderRemediationPlan(plan) }, plan)
}

func auditSingleTarget(ctx context.Context, target string, opt options, failOn scan.Severity) (auditReport, error) {
	results, err := auditTargetReports(ctx, target, opt, failOn)
	if err != nil && errorCode(err) != errPolicyFailed {
		return auditReport{}, err
	}
	if len(results) != 1 {
		return auditReport{}, &appError{Code: errInvalidFlags, Message: "remediation requires a single audit target"}
	}
	return results[0], nil
}

// auditTargetReports runs `audit` for the commands built on top of it, without
// display filters. An audit covering several containers or services yields one
// report each. A policy failure is returned together with the reports.
func auditTargetReports(ctx context.Context, target string, opt options, failOn scan.Severity) ([]auditReport, error) {
	args := []string{
		"--format", "json-compact", "--source", opt.source, "--host", opt.host,
		"--timeout", opt.timeout.String(), "--image-max-age", opt.imageMaxAge.String(),
	}
	for flag, value := range map[string]string{
		"--selector": opt.selector, "--cri-endpoint": opt.criEndpoint,
		"--namespace": opt.namespace, "--context": opt.context, "--kubeconfig": opt.kubeconfig,
		"--policy": opt.policyPath, "--fail-on": string(failOn),
	} {
		if value != "" {
			args = append(args, flag, value)
		}
	}
	// "--" keeps a target that starts with "-" from being read as a flag.
	args = append(args, "--", "audit", target)

	// The nested run changes process-wide output settings; restore them.
	previousOutput, previousColor, previousJSON := render.Output(), render.ColorEnabled(), cliJSON
	var buffer bytes.Buffer
	runErr := runWithIO(ctx, args, strings.NewReader(""), &buffer, io.Discard)
	render.SetOutput(previousOutput)
	render.SetColor(previousColor)
	cliJSON = previousJSON
	if runErr != nil && errorCode(runErr) != errPolicyFailed {
		return nil, runErr
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(buffer.Bytes(), &envelope); err != nil {
		return nil, &appError{Code: errInternal, Message: "decode audit report", Cause: err}
	}
	var aggregate struct {
		Results []auditReport `json:"results"`
	}
	if err := json.Unmarshal(envelope.Data, &aggregate); err != nil {
		return nil, &appError{Code: errInternal, Message: "decode audit report data", Cause: err}
	}
	if len(aggregate.Results) > 0 {
		return aggregate.Results, runErr
	}
	var audit auditReport
	if err := json.Unmarshal(envelope.Data, &audit); err != nil {
		return nil, &appError{Code: errInternal, Message: "decode audit report data", Cause: err}
	}
	return []auditReport{audit}, runErr
}

func auditReportFromBaseline(value baseline.Baseline, current auditReport) auditReport {
	findings := make([]findingRow, 0, len(value.Findings))
	for _, fingerprint := range value.Findings {
		findings = append(findings, findingRow{
			ID: fingerprint.ID, Name: fingerprint.Name, Severity: string(fingerprint.Severity),
			Status: fingerprint.Status, Detail: fingerprint.Detail, Evidence: fingerprint.Evidence,
		})
	}
	return auditReport{
		Target: current.Target, Source: value.Target.Source, Name: value.Target.Name,
		Image: value.Target.Image, Ruleset: value.Ruleset, Coverage: value.Coverage,
		Findings: findings,
	}
}

func validateSARIFCommand(format outputFormat, command string) error {
	if format != formatSARIF {
		return nil
	}
	switch command {
	case "audit", "scan", "host", "all":
		return nil
	default:
		return &appError{Code: errInvalidFlags, Message: "--format sarif is only supported for audit, scan, host, and all"}
	}
}

func validateAICommand(format outputFormat, command string) error {
	if format == formatAI && command != "audit" && command != "attack-paths" {
		return &appError{Code: errInvalidFlags, Message: "--format ai is only supported with audit or attack-paths"}
	}
	return nil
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
	case auditReport:
		return []output.SARIFTarget{{Name: report.Name, URI: artifactURI(report.Target), Findings: rowsToFindings(report.Findings)}}
	case auditAllReport:
		targets := make([]output.SARIFTarget, 0, len(report.Results))
		for _, result := range report.Results {
			targets = append(targets, output.SARIFTarget{
				Name: result.Name, URI: artifactURI(result.Target), Findings: rowsToFindings(result.Findings),
			})
		}
		return targets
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

// artifactURI returns the file behind a file-based audit target, relative to
// the working directory, or "" when there is none.
func artifactURI(target string) string {
	var file string
	if rest, ok := strings.CutPrefix(target, "compose://"); ok {
		file, _, _ = strings.Cut(rest, "#")
	} else if rest, ok := strings.CutPrefix(target, "oci-layout://"); ok {
		file = filepath.Join(rest, "index.json")
	} else if rest, ok := strings.CutPrefix(target, "oci-archive://"); ok {
		file = rest
	} else {
		return ""
	}
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	relative, err := filepath.Rel(cwd, filepath.FromSlash(file))
	if err != nil || !filepath.IsLocal(relative) {
		return ""
	}
	return (&url.URL{Path: filepath.ToSlash(relative)}).EscapedPath()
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
