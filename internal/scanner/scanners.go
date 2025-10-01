package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Finding is a simplified, normalized report item across tools
type Finding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Category string `json:"category"`
}

type ScanOutput struct {
	Category string    `json:"category"`
	Findings []Finding `json:"findings"`
}

// RunSAST executes Semgrep (if available) and parses JSON output
func RunSAST(repoDir string) ScanOutput {
	findings := []Finding{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// Prefer explicit config if user sets SEMGREP_RULES, otherwise auto
	// Remove deprecated/unsupported flags for broader Semgrep compatibility
	args := []string{"--config", "auto", "--json", "--quiet", repoDir}
	semgrepCmd := getToolCmd("SEMGREP_CMD", "semgrep")
	out, err := runTool(ctx, repoDir, semgrepCmd, args...)
	if err != nil && isNotFoundErr(err) {
		// fallback to docker image
		dargs := []string{"--config", "auto", "--json", "--quiet", "."}
		if dout, derr := runToolDocker(ctx, repoDir, "returntocorp/semgrep:latest", "semgrep", dargs...); derr == nil {
			out, err = dout, nil
		}
	}
	if err != nil {
		// tool missing or failed; emit informational finding instead of crashing
		findings = append(findings, Finding{ID: "semgrep.error", Title: shortToolError("semgrep", err), Severity: "low", Category: "sast"})
		return ScanOutput{Category: "sast", Findings: findings}
	}
	// Semgrep JSON schema (results array)
	var sg struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Extra   struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
			} `json:"extra"`
		} `json:"results"`
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return ScanOutput{Category: "sast", Findings: findings}
	}
	if err := json.Unmarshal(out, &sg); err != nil {
		findings = append(findings, Finding{ID: "semgrep.parse_error", Title: err.Error(), Severity: "low", Category: "sast"})
		return ScanOutput{Category: "sast", Findings: findings}
	}
	for _, r := range sg.Results {
		sev := normalizeSeverity(r.Extra.Severity)
		title := r.Extra.Message
		if r.Path != "" {
			title = r.Path + ": " + title
		}
		findings = append(findings, Finding{ID: r.CheckID, Title: title, Severity: sev, Category: "sast"})
	}
	return ScanOutput{Category: "sast", Findings: findings}
}

// RunSCA executes Trivy filesystem scan and parses vulnerabilities
func RunSCA(repoDir string) ScanOutput {
	findings := []Finding{}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	// Trivy fs for dependencies and OS packages in repo (lockfiles, SBOMs, etc.)
	args := []string{"fs", "--security-checks", "vuln", "--format", "json", "--quiet", repoDir}
	trivyCmd := getToolCmd("TRIVY_CMD", "trivy")
	out, err := runTool(ctx, repoDir, trivyCmd, args...)
	if err != nil && isNotFoundErr(err) {
		dargs := []string{"fs", "--security-checks", "vuln", "--format", "json", "--quiet", "."}
		if dout, derr := runToolDocker(ctx, repoDir, "aquasec/trivy:latest", "trivy", dargs...); derr == nil {
			out, err = dout, nil
		}
	}
	if err != nil {
		findings = append(findings, Finding{ID: "trivy.error", Title: shortToolError("trivy", err), Severity: "low", Category: "sca"})
		return ScanOutput{Category: "sca", Findings: findings}
	}
	// Trivy JSON: array of Results with Vulnerabilities
	var tv struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				Title            string `json:"Title"`
				Severity         string `json:"Severity"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return ScanOutput{Category: "sca", Findings: findings}
	}
	if err := json.Unmarshal(out, &tv); err != nil {
		findings = append(findings, Finding{ID: "trivy.parse_error", Title: err.Error(), Severity: "low", Category: "sca"})
		return ScanOutput{Category: "sca", Findings: findings}
	}
	for _, res := range tv.Results {
		for _, v := range res.Vulnerabilities {
			id := v.VulnerabilityID
			sev := normalizeSeverity(v.Severity)
			titleParts := []string{}
			if v.PkgName != "" || v.InstalledVersion != "" {
				titleParts = append(titleParts, v.PkgName+"@"+v.InstalledVersion)
			}
			if v.Title != "" {
				titleParts = append(titleParts, v.Title)
			}
			if res.Target != "" {
				titleParts = append(titleParts, "in "+res.Target)
			}
			title := strings.TrimSpace(strings.Join(titleParts, " - "))
			findings = append(findings, Finding{ID: id, Title: title, Severity: sev, Category: "sca"})
		}
	}
	return ScanOutput{Category: "sca", Findings: findings}
}

// RunSecrets executes Gitleaks on the working directory
func RunSecrets(repoDir string) ScanOutput {
	findings := []Finding{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	args := []string{"detect", "--no-git", "-s", repoDir, "-f", "json"}
	gitleaksCmd := getToolCmd("GITLEAKS_CMD", "gitleaks")
	out, err := runTool(ctx, repoDir, gitleaksCmd, args...)
	if err != nil && isNotFoundErr(err) {
		dargs := []string{"detect", "--no-git", "-s", ".", "-f", "json"}
		if dout, derr := runToolDocker(ctx, repoDir, "zricethezav/gitleaks:latest", "gitleaks", dargs...); derr == nil {
			out, err = dout, nil
		}
	}
	if err != nil {
		findings = append(findings, Finding{ID: "gitleaks.error", Title: shortToolError("gitleaks", err), Severity: "low", Category: "secrets"})
		return ScanOutput{Category: "secrets", Findings: findings}
	}
	// Gitleaks JSON can be either [] or {"findings": []} depending on version; handle both
	// shape 1: array of findings
	type glFinding struct {
		Rule        string  `json:"Rule"`
		Description string  `json:"Description"`
		File        string  `json:"File"`
		Secret      string  `json:"Secret"`
		Entropy     float64 `json:"Entropy"`
	}
	var arr []glFinding
	if len(bytes.TrimSpace(out)) == 0 {
		return ScanOutput{Category: "secrets", Findings: findings}
	}
	if err := json.Unmarshal(out, &arr); err == nil {
		for _, f := range arr {
			title := f.File
			if f.Description != "" {
				title = title + ": " + f.Description
			}
			id := f.Rule
			if id == "" {
				id = "gitleaks.rule"
			}
			findings = append(findings, Finding{ID: id, Title: title, Severity: "high", Category: "secrets"})
		}
		return ScanOutput{Category: "secrets", Findings: findings}
	}
	// shape 2: object with findings field
	var obj struct {
		Findings []glFinding `json:"findings"`
	}
	if err := json.Unmarshal(out, &obj); err != nil {
		findings = append(findings, Finding{ID: "gitleaks.parse_error", Title: err.Error(), Severity: "low", Category: "secrets"})
		return ScanOutput{Category: "secrets", Findings: findings}
	}
	for _, f := range obj.Findings {
		title := f.File
		if f.Description != "" {
			title = title + ": " + f.Description
		}
		id := f.Rule
		if id == "" {
			id = "gitleaks.rule"
		}
		findings = append(findings, Finding{ID: id, Title: title, Severity: "high", Category: "secrets"})
	}
	return ScanOutput{Category: "secrets", Findings: findings}
}

// RunContainer executes Trivy config scan for IaC and Dockerfile issues
func RunContainer(repoDir string) ScanOutput {
	findings := []Finding{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// If no Dockerfile or IaC files, Trivy may still find issues; run config scan
	args := []string{"config", "--format", "json", "--quiet", repoDir}
	out, err := runTool(ctx, repoDir, "trivy", args...)
	if err != nil && isNotFoundErr(err) {
		dargs := []string{"config", "--format", "json", "--quiet", "."}
		if dout, derr := runToolDocker(ctx, repoDir, "aquasec/trivy:latest", "trivy", dargs...); derr == nil {
			out, err = dout, nil
		}
	}
	if err != nil {
		findings = append(findings, Finding{ID: "trivy.config_error", Title: shortToolError("trivy", err), Severity: "low", Category: "container"})
		return ScanOutput{Category: "container", Findings: findings}
	}
	// Trivy config JSON uses Results with Misconfigurations
	var tc struct {
		Results []struct {
			Target            string `json:"Target"`
			Misconfigurations []struct {
				ID       string `json:"ID"`
				Title    string `json:"Title"`
				Severity string `json:"Severity"`
			} `json:"Misconfigurations"`
		} `json:"Results"`
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return ScanOutput{Category: "container", Findings: findings}
	}
	if err := json.Unmarshal(out, &tc); err != nil {
		findings = append(findings, Finding{ID: "trivy.config_parse_error", Title: err.Error(), Severity: "low", Category: "container"})
		return ScanOutput{Category: "container", Findings: findings}
	}
	for _, res := range tc.Results {
		for _, m := range res.Misconfigurations {
			sev := normalizeSeverity(m.Severity)
			title := strings.TrimSpace(res.Target + ": " + m.Title)
			findings = append(findings, Finding{ID: m.ID, Title: title, Severity: sev, Category: "container"})
		}
	}
	return ScanOutput{Category: "container", Findings: findings}
}

// Aggregate minimal SARIF-like summary
type Aggregated struct {
	Summary map[string]any   `json:"summary"`
	Runs    []map[string]any `json:"runs"`
}

func Aggregate(outputs []ScanOutput) Aggregated {
	bySeverity := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	byCategory := map[string]int{"sast": 0, "sca": 0, "secrets": 0, "container": 0}
	total := 0
	runs := make([]map[string]any, 0, len(outputs))
	for _, o := range outputs {
		byCategory[o.Category] += len(o.Findings)
		for _, f := range o.Findings {
			bySeverity[f.Severity]++
			total++
		}
		run := map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": o.Category, "version": "external-cli"}},
			"results": findingsToResults(o.Findings),
		}
		runs = append(runs, run)
	}
	return Aggregated{
		Summary: map[string]any{
			"total_vulnerabilities": total,
			"by_severity":           bySeverity,
			"by_category":           byCategory,
		},
		Runs: runs,
	}
}

func findingsToResults(ff []Finding) []map[string]any {
	res := make([]map[string]any, 0, len(ff))
	for _, f := range ff {
		res = append(res, map[string]any{
			"ruleId":  f.ID,
			"level":   levelFromSeverity(f.Severity),
			"message": map[string]string{"text": f.Title},
		})
	}
	return res
}

func levelFromSeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical", "high":
		return "error"
	case "medium", "moderate":
		return "warning"
	default:
		return "note"
	}
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical", "blocker":
		return "critical"
	case "high", "error", "major":
		return "high"
	case "medium", "warning", "moderate":
		return "medium"
	default:
		return "low"
	}
}

// helpers for debugging
func toJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// runTool executes an external CLI within a working directory and returns stdout
func runTool(ctx context.Context, workdir, name string, args ...string) ([]byte, error) {
	if name == "" {
		return nil, errors.New("empty tool name")
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = workdir
	// Many tools expect to run with repoDir as target; already included in args
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// include a bit of stderr for troubleshooting
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return stdout.Bytes(), nil
}

func shortToolError(tool string, err error) string {
	if err == nil {
		return tool + ": ok"
	}
	msg := err.Error()
	if strings.Contains(msg, "executable file not found") || strings.Contains(strings.ToLower(msg), "not recognized as") {
		return tool + " not found; install it to enable this scan"
	}
	if len(msg) > 240 {
		msg = msg[:240] + "..."
	}
	return tool + " error: " + msg
}

func getToolCmd(envKey, defaultCmd string) string {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		return v
	}
	return defaultCmd
}

func isNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "executable file not found") || strings.Contains(msg, "not recognized as") || strings.Contains(msg, "no such file or directory")
}

// runToolDocker runs a tool inside a docker container, mounting repoDir at /scan
func runToolDocker(ctx context.Context, repoDir, image, entrypoint string, args ...string) ([]byte, error) {
	// Require docker to be available
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, errors.New("docker not available for fallback")
	}
	// Windows paths: Docker Desktop supports drive sharing; pass as-is
	// docker run --rm -v repoDir:/scan -w /scan image entrypoint args...
	baseArgs := []string{"run", "--rm", "-v", repoDir + ":/scan", "-w", "/scan", image, entrypoint}
	fullArgs := append(baseArgs, args...)
	return runTool(ctx, repoDir, "docker", fullArgs...)
}
