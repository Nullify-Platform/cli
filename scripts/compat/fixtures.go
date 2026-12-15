package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/nullify-platform/cli/internal/commands"
)

type readFixture struct {
	Args  []string          `json:"args"`
	Flags map[string]string `json:"flags"`
}

type readFixtures map[string]readFixture

func loadReadFixtures(path string, surface []commands.SurfaceEntry, spec *apiSpec) (readFixtures, error) {
	if path == "" {
		return nil, nil
	}
	if spec == nil {
		return nil, errors.New("--fixtures requires --spec")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open read fixtures")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("invalid read fixtures JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var fixtures readFixtures
	if err := dec.Decode(&fixtures); err != nil || fixtures == nil {
		return nil, errors.New("invalid read fixtures JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("invalid read fixtures JSON")
	}
	entries := make(map[string]commands.SurfaceEntry, len(surface))
	for _, e := range surface {
		entries[e.Command] = e
	}
	for name, fixture := range fixtures {
		e, ok := entries[name]
		if !ok || !strings.HasPrefix(name, "nullify api ") || writeReason(e) != "" {
			return nil, errors.New("read fixtures must name known read-only API commands")
		}
		if err := validateReadFixture(e, fixture, spec); err != nil {
			return nil, err
		}
	}
	return fixtures, nil
}

func validateReadFixture(e commands.SurfaceEntry, fixture readFixture, spec *apiSpec) error {
	_, path, _ := strings.Cut(e.Route, " ")
	if !routeTemplatePattern.MatchString(path) {
		return errors.New("invalid fixture route template")
	}
	var route *specRoute
	for i := range spec.routes {
		if spec.routes[i].template == path {
			route = &spec.routes[i]
			break
		}
	}
	if route == nil {
		return errors.New("fixture route is absent from the bundle")
	}
	if _, ok := route.methods["GET"]; !ok {
		return errors.New("fixture GET method is absent from the bundle")
	}
	names := strings.Fields(e.Args)
	if len(fixture.Args) != len(names) || len(names) != strings.Count(path, "{") {
		return errors.New("invalid fixture argument count")
	}
	for i, arg := range fixture.Args {
		if !strings.HasPrefix(names[i], "<") || !strings.HasSuffix(names[i], ">") || arg == "" || arg == "." || arg == ".." || strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, "/\\%?#") || strings.ContainsFunc(arg, unicode.IsControl) {
			return errors.New("invalid fixture path argument")
		}
	}
	query := make(map[string]bool)
	for _, p := range route.readParameters {
		if p.Ref != "" {
			return errors.New("fixture parameter references are not supported")
		}
		if p.In == "query" {
			query[fixtureFlagName(p.Name)] = p.Required
		}
	}
	for name, value := range fixture.Flags {
		_, known := query[name]
		if !known || !slices.Contains(e.Flags, name) || unsafeFixtureFlag(name) || value == "" || strings.ContainsFunc(value, unicode.IsControl) {
			return errors.New("invalid or unsafe fixture flag")
		}
	}
	for name, required := range query {
		if required && fixture.Flags[name] == "" {
			return errors.New("fixture is missing a required query flag")
		}
	}
	return nil
}

func unsafeFixtureFlag(name string) bool {
	return slices.Contains([]string{"host", "nullify-token", "github-token", "github-installation-id", "org", "ca-bundle", "output", "output-file", "data", "data-file", "config", "debug", "verbose"}, name)
}

func fixtureFlagName(name string) string {
	var out strings.Builder
	for i, r := range name {
		if unicode.IsUpper(r) && i > 0 {
			out.WriteByte('-')
		}
		out.WriteRune(unicode.ToLower(r))
	}
	return strings.ReplaceAll(out.String(), "_", "-")
}

func (f readFixture) arguments() []string {
	var args []string
	names := make([]string, 0, len(f.Flags))
	for name := range f.Flags {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		args = append(args, "--"+name+"="+f.Flags[name])
	}
	args = append(args, "--")
	return append(args, f.Args...)
}

func hasFixture(fixtures readFixtures, command string) bool {
	_, ok := fixtures[command]
	return ok
}

func checkFixtureCommand(ctx context.Context, command string, fixture readFixture, run runFunc, token string, timeout time.Duration) Result {
	result := checkCommand(ctx, command, func(ctx context.Context, args []string) (string, error) {
		return run(ctx, append(args, fixture.arguments()...))
	}, token, timeout)
	if result.Status != statusPass {
		result.Status = statusFail
		result.Error = "fixture read command failed"
	}
	return result
}
