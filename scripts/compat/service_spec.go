package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/commands"
)

// serviceSpecFlag collects --service-spec values of the form <prefix>=<file>.
type serviceSpecFlag []serviceSpec

type serviceSpec struct {
	prefix string
	file   string
}

func (f *serviceSpecFlag) String() string {
	parts := make([]string, len(*f))
	for i, s := range *f {
		parts[i] = s.prefix + "=" + s.file
	}
	return strings.Join(parts, ",")
}

func (f *serviceSpecFlag) Set(value string) error {
	prefix, file, ok := strings.Cut(value, "=")
	if !ok || file == "" {
		return fmt.Errorf("want <route prefix>=<OpenAPI file>, got %q", value)
	}
	if !routeTemplatePattern.MatchString(prefix) || prefix == "/" || strings.ContainsAny(prefix, "{}") {
		return fmt.Errorf("route prefix %q must be a static path such as /pkgfirewall", prefix)
	}
	for _, s := range *f {
		if underPrefix(prefix, s.prefix) || underPrefix(s.prefix, prefix) {
			return fmt.Errorf("route prefix %q overlaps %q", prefix, s.prefix)
		}
	}
	*f = append(*f, serviceSpec{prefix: prefix, file: file})
	return nil
}

// underPrefix reports whether path is prefix or a path below it.
func underPrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// serviceFor returns the service prefix whose spec owns path, or "" when the
// main bundle owns it.
func (s *apiSpec) serviceFor(path string) string {
	for _, prefix := range s.services {
		if underPrefix(path, prefix) {
			return prefix
		}
	}
	return ""
}

// withServiceSpecs returns a spec in which each service spec alone owns the
// routes under its prefix. Routes of the main bundle under a service prefix
// are dropped, and service spec routes outside their prefix are ignored. Each
// prefix must own at least one route of the command surface and of its spec.
func withServiceSpecs(main *apiSpec, services []serviceSpec, surface []commands.SurfaceEntry) (*apiSpec, error) {
	if len(services) == 0 {
		return main, nil
	}
	combined := &apiSpec{}
	for _, svc := range services {
		combined.services = append(combined.services, svc.prefix)
	}
	for _, route := range main.routes {
		if combined.serviceFor(route.template) == "" {
			combined.routes = append(combined.routes, route)
		}
	}

	for _, svc := range services {
		used := slices.ContainsFunc(surface, func(entry commands.SurfaceEntry) bool {
			parts := strings.Fields(entry.Route)
			return len(parts) == 2 && underPrefix(parts[1], svc.prefix)
		})
		if !used {
			return nil, fmt.Errorf("--service-spec %s: no command route in the command surface is under this prefix", svc.prefix)
		}

		spec, err := loadSpec(svc.file)
		if err != nil {
			return nil, fmt.Errorf("--service-spec %s: %w", svc.prefix, err)
		}
		owned := 0
		for _, route := range spec.routes {
			if combined.serviceFor(route.template) == svc.prefix {
				combined.routes = append(combined.routes, route)
				owned++
			}
		}
		if owned == 0 {
			return nil, fmt.Errorf("--service-spec %s: %s has no path under this prefix", svc.prefix, svc.file)
		}
	}

	slices.SortFunc(combined.routes, func(a, b specRoute) int { return strings.Compare(a.template, b.template) })
	return combined, nil
}
