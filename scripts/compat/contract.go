package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/commands"
)

var routeTemplatePattern = regexp.MustCompile(`^/(([^/{}?#[:space:]]+|\{[^/{}?#[:space:]]+\})(/([^/{}?#[:space:]]+|\{[^/{}?#[:space:]]+\}))*)?$`)

func checkCommandContracts(surface []commands.SurfaceEntry, spec *apiSpec) []Result {
	var results []Result
	for _, entry := range surface {
		if entry.Route == "" {
			continue
		}
		result := Result{Name: entry.Command, Kind: kindCommandContract, Status: statusPass}
		parts := strings.Fields(entry.Route)
		switch {
		case len(parts) != 2 || !slices.Contains(httpMethods, strings.ToLower(parts[0])) || parts[0] != strings.ToUpper(parts[0]) || !routeTemplatePattern.MatchString(parts[1]):
			result.Error = "invalid method/path template in command surface"
		default:
			result.ServiceSpec = spec.serviceFor(parts[1])
			source := "the spec"
			if result.ServiceSpec != "" {
				source = "the " + result.ServiceSpec + " service spec"
			}
			var route *specRoute
			for i := range spec.routes {
				if spec.routes[i].template == parts[1] {
					route = &spec.routes[i]
					break
				}
			}
			switch route {
			case nil:
				result.Error = fmt.Sprintf("%s: path not in %s", entry.Route, source)
			default:
				if _, ok := route.methods[parts[0]]; !ok {
					result.Error = fmt.Sprintf("%s: method not in %s for this path", entry.Route, source)
				}
			}
		}
		if result.Error != "" {
			result.Status = statusFail
		}
		results = append(results, result)
	}
	return results
}
