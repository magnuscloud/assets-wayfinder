// Package check holds doctor results and prints them.
package check

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Status of one check.
type Status string

const (
	Pass Status = "pass"
	Warn Status = "warn"
	Fail Status = "fail"
	Skip Status = "skip"
)

// Result is one doctor check. Hint says what to do when it did not pass.
type Result struct {
	Section string `json:"section"`
	Name    string `json:"name"`
	Status  Status `json:"status"`
	Detail  string `json:"detail,omitempty"`
	Hint    string `json:"hint,omitempty"`
}

// Report is the outcome of a doctor run.
type Report struct {
	Client  string   `json:"client"`
	Account string   `json:"account"`
	Results []Result `json:"results"`
}

// Add appends a result.
func (r *Report) Add(res Result) { r.Results = append(r.Results, res) }

// Count returns how many results have the given status.
func (r *Report) Count(s Status) int {
	n := 0
	for _, res := range r.Results {
		if res.Status == s {
			n++
		}
	}
	return n
}

// OK reports whether nothing failed.
func (r *Report) OK() bool { return r.Count(Fail) == 0 }

// WriteText prints the report for a terminal. It uses plain ASCII so it reads
// correctly in every Windows console.
func (r *Report) WriteText(w io.Writer) {
	fmt.Fprintf(w, "Wayfinder doctor: client %s, account %s\n", r.Client, r.Account)
	section := ""
	for _, res := range r.Results {
		if res.Section != section {
			section = res.Section
			fmt.Fprintf(w, "\n%s\n", section)
		}
		line := fmt.Sprintf("  [%s] %s", strings.ToUpper(string(res.Status)), res.Name)
		if res.Detail != "" {
			line += ": " + res.Detail
		}
		fmt.Fprintln(w, line)
		if res.Hint != "" && res.Status != Pass {
			fmt.Fprintf(w, "         -> %s\n", res.Hint)
		}
	}
	fmt.Fprintf(w, "\n%d passed, %d warnings, %d failed, %d skipped\n",
		r.Count(Pass), r.Count(Warn), r.Count(Fail), r.Count(Skip))
}

// WriteJSON prints the report as JSON, for scripts and the local UI.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
