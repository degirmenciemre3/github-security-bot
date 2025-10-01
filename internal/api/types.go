package api

import "time"

type CreateScanRequest struct {
	Repository  Repository  `json:"repository"`
	ScanOptions ScanOptions `json:"scan_options"`
}

type Repository struct {
	URL    string `json:"url"`
	Branch string `json:"branch,omitempty"`
	Commit string `json:"commit,omitempty"`
}

type ScanOptions struct {
	ScanTypes         []string `json:"scan_types"`
	SeverityThreshold string   `json:"severity_threshold,omitempty"`
	ExcludePaths      []string `json:"exclude_paths,omitempty"`
}

type CreateScanResponse struct {
	ScanID    string    `json:"scan_id"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	Links     Links     `json:"links"`
}

type Links struct {
	Self    string `json:"self"`
	Status  string `json:"status"`
	Results string `json:"results"`
}

type Scan struct {
	ID         string      `json:"scan_id"`
	Status     string      `json:"status"`
	CreatedAt  time.Time   `json:"created_at"`
	Repository Repository  `json:"repository"`
	Options    ScanOptions `json:"scan_options"`
}

type ResultsResponse struct {
	ScanID  string           `json:"scan_id"`
	Status  string           `json:"status"`
	Summary map[string]any   `json:"summary"`
	Runs    []map[string]any `json:"runs"`
}

func mockResults(id string) ResultsResponse {
	return ResultsResponse{
		ScanID: id,
		Status: "completed",
		Summary: map[string]any{
			"total_vulnerabilities": 3,
			"by_severity":           map[string]int{"critical": 0, "high": 1, "medium": 1, "low": 1},
			"by_category":           map[string]int{"sast": 1, "sca": 1, "secrets": 1, "container": 0},
		},
		Runs: []map[string]any{
			{"tool": map[string]any{"driver": map[string]any{"name": "Semgrep", "version": "mock"}}, "results": []map[string]any{{"ruleId": "mock.rule", "level": "warning"}}},
		},
	}
}

func errorObj(code, msg string) map[string]any {
	return map[string]any{"error": map[string]any{"code": code, "message": msg}}
}
