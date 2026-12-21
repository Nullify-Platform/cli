package main

import (
	"regexp"
	"strconv"
	"strings"
)

const (
	statusPass = "pass"
	statusFail = "fail"
	statusSkip = "skip"

	kindCommand         = "command"
	kindCommandContract = "command_contract"
	kindMCPTool         = "mcp_tool"
	kindMCPSurface      = "mcp_surface"
	kindWriteShape      = "write_shape"
	kindMCPWriteShape   = "mcp_write_shape"

	maxErrorLen = 300
)

// Result is the outcome of one command or MCP tool.
type Result struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Error      string `json:"error,omitempty"`
	// ServiceSpec is the route prefix of the service spec a command contract
	// was checked against. It is empty when the bundle was used.
	ServiceSpec string `json:"service_spec,omitempty"`
	// Target is "hosted" for a check of the MCP server at --mcp-url, and
	// "bridge" for a check of that server through the CLI's relay. It is
	// empty for a check of the CLI binary.
	Target     string `json:"target,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// Report is the outcome of one run.
type Report struct {
	Binary  string         `json:"binary"`
	Totals  map[string]int `json:"totals"`
	Results []Result       `json:"results"`
	// Coverage is set only when the run has a spec.
	Coverage *Coverage `json:"coverage,omitempty"`
}

func newReport(bin string, results []Result) Report {
	totals := map[string]int{statusPass: 0, statusFail: 0, statusSkip: 0}
	for _, r := range results {
		totals[r.Status]++
	}
	return Report{Binary: bin, Totals: totals, Results: results}
}

var apiErrorPattern = regexp.MustCompile(`API error (\d{3}) on `)

// httpStatusOf returns the HTTP status in an API error message, 0 when there is none.
func httpStatusOf(text string) int {
	m := apiErrorPattern.FindStringSubmatch(text)
	if m == nil {
		return 0
	}
	status, _ := strconv.Atoi(m[1])
	return status
}

// sanitize removes the token from text and shortens it, so that no secret and
// no long response body goes into the report.
func sanitize(text, token string) string {
	if token != "" {
		text = strings.ReplaceAll(text, token, "[redacted]")
	}
	text = strings.Join(strings.Fields(text), " ")
	if runes := []rune(text); len(runes) > maxErrorLen {
		text = string(runes[:maxErrorLen]) + "..."
	}
	return text
}
