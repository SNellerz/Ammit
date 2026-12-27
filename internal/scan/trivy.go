package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	TrivyVulnerabilityID = "AMMIT-CVE-001"
	TrivySecretID        = "AMMIT-CVE-SECRET"
	TrivyMisconfigID     = "AMMIT-CVE-MISCONFIG"
)

// TrivyOptions controls an optional Trivy image scan.
type TrivyOptions struct {
	Scanners string
	Timeout  time.Duration
	Offline  bool
	Severity string
}

func (o TrivyOptions) withDefaults() TrivyOptions {
	if strings.TrimSpace(o.Scanners) == "" {
		o.Scanners = "vuln"
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Minute
	}
	return o
}

type trivyReport struct {
	Results []struct {
		Target            string                  `json:"Target"`
		Class             string                  `json:"Class"`
		Type              string                  `json:"Type"`
		Vulnerabilities   []trivyVulnerability    `json:"Vulnerabilities"`
		Secrets           []trivySecret           `json:"Secrets"`
		Misconfigurations []trivyMisconfiguration `json:"Misconfigurations"`
	} `json:"Results"`
}

type trivyLayer struct {
	Digest string `json:"Digest"`
}

type trivyCVSS struct {
	V2Vector string  `json:"V2Vector"`
	V3Vector string  `json:"V3Vector"`
	V2Score  float64 `json:"V2Score"`
	V3Score  float64 `json:"V3Score"`
}

type trivyVulnerability struct {
	VulnerabilityID  string               `json:"VulnerabilityID"`
	PkgName          string               `json:"PkgName"`
	PkgPath          string               `json:"PkgPath"`
	InstalledVersion string               `json:"InstalledVersion"`
	FixedVersion     string               `json:"FixedVersion"`
	Severity         string               `json:"Severity"`
	Title            string               `json:"Title"`
	PrimaryURL       string               `json:"PrimaryURL"`
	PublishedDate    string               `json:"PublishedDate"`
	Status           string               `json:"Status"`
	Layer            trivyLayer           `json:"Layer"`
	CVSS             map[string]trivyCVSS `json:"CVSS"`
}

type trivySecret struct {
	RuleID    string     `json:"RuleID"`
	Category  string     `json:"Category"`
	Severity  string     `json:"Severity"`
	Title     string     `json:"Title"`
	StartLine int        `json:"StartLine"`
	EndLine   int        `json:"EndLine"`
	Layer     trivyLayer `json:"Layer"`
}

type trivyMisconfiguration struct {
	Type        string     `json:"Type"`
	ID          string     `json:"ID"`
	AVDID       string     `json:"AVDID"`
	Title       string     `json:"Title"`
	Description string     `json:"Description"`
	Message     string     `json:"Message"`
	Resolution  string     `json:"Resolution"`
	Severity    string     `json:"Severity"`
	PrimaryURL  string     `json:"PrimaryURL"`
	References  []string   `json:"References"`
	Status      string     `json:"Status"`
	Layer       trivyLayer `json:"Layer"`
}

// ValidateTrivyOptions validates the comma-separated scanner and severity
// filters before a Trivy process is started.
func ValidateTrivyOptions(opts TrivyOptions) error {
	opts = opts.withDefaults()
	scanners := splitCommaList(opts.Scanners)
	if len(scanners) == 0 {
		return fmt.Errorf("at least one Trivy scanner is required")
	}
	for _, scanner := range scanners {
		switch scanner {
		case "vuln", "secret", "misconfig":
		default:
			return fmt.Errorf("invalid Trivy scanner %q (want vuln, secret, or misconfig)", scanner)
		}
	}
	for _, severity := range splitCommaList(opts.Severity) {
		switch strings.ToUpper(severity) {
		case "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL":
		default:
			return fmt.Errorf("invalid Trivy severity %q", severity)
		}
	}
	return nil
}

func splitCommaList(value string) []string {
	var values []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			values = append(values, item)
		}
	}
	return values
}

// TrivyAvailable reports whether the trivy binary is on PATH.
func TrivyAvailable() bool {
	_, err := exec.LookPath("trivy")
	return err == nil
}

// TrivyVersion returns the installed Trivy version for scan provenance.
func TrivyVersion(ctx context.Context, timeout time.Duration) string {
	if timeout <= 0 || timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "trivy", "--version").Output()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	return strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
}

// CVEs runs a Trivy image scan and converts its supported results to findings.
// The name is retained for backwards compatibility; scanners may include
// secrets and misconfigurations in addition to vulnerabilities.
func CVEs(ctx context.Context, image string, options ...TrivyOptions) ([]Finding, error) {
	opts := TrivyOptions{}
	if len(options) > 0 {
		opts = options[0]
	}
	if !TrivyAvailable() {
		return nil, fmt.Errorf("trivy not found on PATH")
	}
	opts = opts.withDefaults()
	if err := ValidateTrivyOptions(opts); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "trivy", trivyArgs(image, opts)...)
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			msg := strings.TrimSpace(string(bytes.TrimSpace(exitErr.Stderr)))
			if len(msg) > 512 {
				msg = msg[:512] + "..."
			}
			return nil, fmt.Errorf("running trivy: %w: %s", err, msg)
		}
		return nil, fmt.Errorf("running trivy: %w", err)
	}
	return parseTrivyReport(out)
}

func trivyArgs(image string, opts TrivyOptions) []string {
	opts = opts.withDefaults()
	scanners := strings.Join(splitCommaList(opts.Scanners), ",")
	args := []string{
		"image", "--quiet", "--format", "json",
		"--scanners", scanners,
	}
	if opts.Offline {
		args = append(args, "--skip-db-update", "--offline-scan")
	}
	if strings.TrimSpace(opts.Severity) != "" {
		severities := splitCommaList(opts.Severity)
		for i := range severities {
			severities[i] = strings.ToUpper(severities[i])
		}
		args = append(args, "--severity", strings.Join(severities, ","))
	}
	return append(args, image)
}

func parseTrivyReport(out []byte) ([]Finding, error) {
	var rep trivyReport
	if err := json.Unmarshal(out, &rep); err != nil {
		return nil, fmt.Errorf("parsing trivy output: %w", err)
	}

	var findings []Finding
	for _, result := range rep.Results {
		for _, vulnerability := range result.Vulnerabilities {
			fix := "no fix available"
			if vulnerability.FixedVersion != "" {
				fix = "fixed in " + vulnerability.FixedVersion
			}
			evidence := map[string]any{
				"target":            result.Target,
				"vulnerability_id":  vulnerability.VulnerabilityID,
				"package":           vulnerability.PkgName,
				"package_path":      vulnerability.PkgPath,
				"installed_version": vulnerability.InstalledVersion,
				"fixed_version":     vulnerability.FixedVersion,
				"primary_url":       vulnerability.PrimaryURL,
				"published_date":    vulnerability.PublishedDate,
				"status":            vulnerability.Status,
				"layer_digest":      vulnerability.Layer.Digest,
			}
			if len(vulnerability.CVSS) > 0 {
				cvss := make(map[string]any, len(vulnerability.CVSS))
				for source, score := range vulnerability.CVSS {
					cvss[source] = map[string]any{
						"v2_score": score.V2Score, "v2_vector": score.V2Vector,
						"v3_score": score.V3Score, "v3_vector": score.V3Vector,
					}
				}
				evidence["cvss"] = cvss
			}
			finding := Finding{
				ID: TrivyVulnerabilityID, Name: "image_vulnerability",
				Severity: NormalizeSeverity(vulnerability.Severity), Status: StatusFail,
				Title:    "Image vulnerability",
				Detail:   fmt.Sprintf("%s (%s): installed %s, %s", vulnerability.VulnerabilityID, vulnerability.PkgName, vulnerability.InstalledVersion, fix),
				Evidence: evidence,
			}
			if vulnerability.PrimaryURL != "" {
				finding.References = []string{vulnerability.PrimaryURL}
			}
			findings = append(findings, finding)
		}
		for _, secret := range result.Secrets {
			detail := fmt.Sprintf("%s detected in %s", secret.Title, result.Target)
			if secret.Title == "" {
				detail = fmt.Sprintf("Secret rule %s detected in %s", secret.RuleID, result.Target)
			}
			findings = append(findings, Finding{
				ID: TrivySecretID, Name: "image_secret", Severity: NormalizeSeverity(secret.Severity),
				Status: StatusFail, Title: "Secret detected in image",
				Detail: detail,
				Evidence: map[string]any{
					"target": result.Target, "rule_id": secret.RuleID, "category": secret.Category,
					"start_line": secret.StartLine, "end_line": secret.EndLine,
					"layer_digest": secret.Layer.Digest,
				},
			})
		}
		for _, misconfiguration := range result.Misconfigurations {
			identifier := misconfiguration.ID
			if identifier == "" {
				identifier = misconfiguration.AVDID
			}
			references := append([]string(nil), misconfiguration.References...)
			if misconfiguration.PrimaryURL != "" {
				references = append([]string{misconfiguration.PrimaryURL}, references...)
			}
			detail := misconfiguration.Message
			if detail == "" {
				detail = misconfiguration.Description
			}
			if detail == "" {
				detail = misconfiguration.Title
			}
			findings = append(findings, Finding{
				ID: TrivyMisconfigID, Name: "image_misconfiguration",
				Severity: NormalizeSeverity(misconfiguration.Severity), Status: StatusFail,
				Title:  "Image misconfiguration",
				Detail: detail,
				Evidence: map[string]any{
					"target": result.Target, "type": misconfiguration.Type, "misconfiguration_id": identifier,
					"status": misconfiguration.Status, "description": misconfiguration.Description,
					"resolution": misconfiguration.Resolution, "layer_digest": misconfiguration.Layer.Digest,
				},
				References: references,
			})
		}
	}
	return findings, nil
}
