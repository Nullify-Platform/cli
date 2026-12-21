package main

import (
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/commands"
	"github.com/nullify-platform/cli/scripts/internal/apiexclude"
)

const classUncovered = "uncovered"

// Coverage lists the spec operations that no command in the command surface
// routes to. An operation the command generator leaves out on purpose has
// the classification "excluded: <reason>" and is not counted as uncovered.
type Coverage struct {
	Uncovered  int                 `json:"uncovered"`
	Excluded   int                 `json:"excluded"`
	Operations []CoverageOperation `json:"operations"`
}

// CoverageOperation is one spec operation, as "METHOD /path", that no
// command routes to.
type CoverageOperation struct {
	Operation      string `json:"operation"`
	Classification string `json:"classification"`
}

func checkCoverage(surface []commands.SurfaceEntry, spec *apiSpec) *Coverage {
	routed := map[string]bool{}
	for _, entry := range surface {
		if entry.Route != "" {
			routed[strings.Join(strings.Fields(entry.Route), " ")] = true
		}
	}

	coverage := &Coverage{Operations: []CoverageOperation{}}
	for _, route := range spec.routes {
		methods := make([]string, 0, len(route.methods))
		for method := range route.methods {
			methods = append(methods, method)
		}
		slices.Sort(methods)

		for _, method := range methods {
			operation := method + " " + route.template
			if routed[operation] {
				continue
			}
			class := classUncovered
			if reason, ok := apiexclude.Reason(method, route.template); ok {
				class = "excluded: " + reason
				coverage.Excluded++
			} else {
				coverage.Uncovered++
			}
			coverage.Operations = append(coverage.Operations, CoverageOperation{Operation: operation, Classification: class})
		}
	}
	return coverage
}
