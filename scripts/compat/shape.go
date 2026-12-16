package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/nullify-platform/cli/internal/commands"
)

const (
	// shapeToken is the only token a write command gets, so the configured
	// token never reaches the capture server.
	shapeToken = "compat-shape-check-token"

	// shapeArg fills every path argument of a write command. It parses as a
	// number for arguments that take one.
	shapeArg = "1"

	maxCapturedBody = 1 << 20
	maxShapeErrors  = 5
)

var httpMethods = []string{"get", "put", "post", "delete", "patch", "head", "options"}

// apiSpec holds the routes of an OpenAPI bundle and the top-level fields of
// each route's JSON request body. services lists the route prefixes whose
// routes come from a separate service spec instead of the bundle.
type apiSpec struct {
	routes   []specRoute
	services []string
}

type specRoute struct {
	template       string
	segments       []string
	methods        map[string]*bodyFields
	readParameters []readParameter
}

// bodyFields is the set of top-level properties of a JSON request body. A nil
// value means the route takes no body this check can read, so any body
// passes.
type bodyFields struct {
	names map[string]bool
}

type openAPIDoc struct {
	Paths      map[string]map[string]yaml.Node `yaml:"paths"`
	Components struct {
		Schemas map[string]openAPISchema `yaml:"schemas"`
	} `yaml:"components"`
}

type readParameter struct {
	Ref      string `yaml:"$ref"`
	Name     string `yaml:"name"`
	In       string `yaml:"in"`
	Required bool   `yaml:"required"`
}

type openAPIOperation struct {
	Parameters  []readParameter `yaml:"parameters"`
	RequestBody *struct {
		Content map[string]struct {
			Schema openAPISchema `yaml:"schema"`
		} `yaml:"content"`
	} `yaml:"requestBody"`
}

type openAPISchema struct {
	Ref                  string               `yaml:"$ref"`
	Properties           map[string]yaml.Node `yaml:"properties"`
	AdditionalProperties any                  `yaml:"additionalProperties"`
}

func loadSpec(path string) (*apiSpec, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc openAPIDoc
	if err := yaml.Unmarshal(text, &doc); err != nil {
		return nil, fmt.Errorf("read spec %s: %w", path, err)
	}
	if len(doc.Paths) == 0 {
		return nil, fmt.Errorf("spec %s has no paths", path)
	}

	spec := &apiSpec{}
	for template, item := range doc.Paths {
		route := specRoute{template: template, segments: splitPath(template), methods: map[string]*bodyFields{}}
		for _, method := range httpMethods {
			node, ok := item[method]
			if !ok {
				continue
			}
			var op openAPIOperation
			if err := node.Decode(&op); err != nil {
				return nil, fmt.Errorf("read spec %s: %s %s: %w", path, strings.ToUpper(method), template, err)
			}
			route.methods[strings.ToUpper(method)] = requestFields(op, doc.Components.Schemas)
			if method == "get" {
				if params, ok := item["parameters"]; ok {
					if err := params.Decode(&route.readParameters); err != nil {
						return nil, fmt.Errorf("read path parameters: %w", err)
					}
				}
				route.readParameters = append(route.readParameters, op.Parameters...)
			}
		}
		spec.routes = append(spec.routes, route)
	}
	slices.SortFunc(spec.routes, func(a, b specRoute) int { return strings.Compare(a.template, b.template) })
	return spec, nil
}

// requestFields returns the fields of op's JSON request body, or nil when the
// body is absent, not an object with properties, or open to other fields.
func requestFields(op openAPIOperation, schemas map[string]openAPISchema) *bodyFields {
	if op.RequestBody == nil {
		return nil
	}
	content, ok := op.RequestBody.Content["application/json"]
	if !ok {
		return nil
	}

	schema := content.Schema
	for range 10 {
		if schema.Ref == "" {
			break
		}
		schema, ok = schemas[strings.TrimPrefix(schema.Ref, "#/components/schemas/")]
		if !ok {
			return nil
		}
	}
	if schema.Ref != "" || (len(schema.Properties) == 0 && schema.AdditionalProperties == nil) {
		return nil
	}
	if open, isBool := schema.AdditionalProperties.(bool); schema.AdditionalProperties != nil && (!isBool || open) {
		return nil
	}

	fields := &bodyFields{names: map[string]bool{}}
	for name := range schema.Properties {
		fields.names[name] = true
	}
	return fields
}

func splitPath(path string) []string {
	return strings.Split(strings.Trim(path, "/"), "/")
}

// match returns the route that serves path, preferring the route with the
// most literal segments, and whether any route serves path at all.
func (s *apiSpec) match(method, path string) (route specRoute, pathKnown, methodKnown bool) {
	segments := splitPath(path)
	best := -1
	for _, r := range s.routes {
		literals, ok := matchSegments(r.segments, segments)
		if !ok {
			continue
		}
		pathKnown = true
		if _, ok := r.methods[method]; ok && literals > best {
			route, best, methodKnown = r, literals, true
		}
	}
	return route, pathKnown, methodKnown
}

func matchSegments(template, path []string) (literals int, ok bool) {
	if len(template) != len(path) {
		return 0, false
	}
	for i, t := range template {
		switch {
		case strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}"):
			if path[i] == "" {
				return 0, false
			}
		case t == path[i]:
			literals++
		default:
			return 0, false
		}
	}
	return literals, true
}

// check returns what in the request the spec does not serve.
func (s *apiSpec) check(req capturedRequest) []string {
	route, pathKnown, methodKnown := s.match(req.Method, req.Path)
	switch {
	case !pathKnown:
		return []string{fmt.Sprintf("%s %s: path not in the spec", req.Method, req.Path)}
	case !methodKnown:
		return []string{fmt.Sprintf("%s %s: method not in the spec for this path", req.Method, req.Path)}
	}

	fields := route.methods[req.Method]
	if fields == nil || len(req.Body) == 0 {
		return nil
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(req.Body, &body); err != nil {
		return nil
	}
	var unknown []string
	for name := range body {
		if !fields.names[name] {
			unknown = append(unknown, name)
		}
	}
	slices.Sort(unknown)

	problems := make([]string, 0, len(unknown))
	for _, name := range unknown {
		problems = append(problems, fmt.Sprintf("%s %s: body field %q not in the spec", req.Method, route.template, name))
	}
	return problems
}

type capturedRequest struct {
	Method string
	Path   string
	Body   []byte
}

// captureServer is a local TLS server that records each request and answers
// {}. Each command gets its own path prefix, so commands can run at the same
// time and each request is credited to the command that sent it.
type captureServer struct {
	srv    *httptest.Server
	caFile string

	mu       sync.Mutex
	next     int
	requests map[string][]capturedRequest
}

// newCaptureServer starts the server and writes its certificate to a PEM file
// in dir, for the CLI's --ca-bundle.
func newCaptureServer(dir string) (*captureServer, error) {
	c := &captureServer{requests: map[string][]capturedRequest{}}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(c.record))

	c.caFile = filepath.Join(dir, "capture-ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.srv.Certificate().Raw})
	if err := os.WriteFile(c.caFile, certPEM, 0o600); err != nil {
		c.srv.Close()
		return nil, err
	}
	return c, nil
}

func (c *captureServer) Close() {
	c.srv.Close()
}

func (c *captureServer) record(w http.ResponseWriter, r *http.Request) {
	slot, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	path, ok := strings.CutPrefix(rest, "api/")
	body, err := io.ReadAll(io.LimitReader(r.Body, maxCapturedBody))
	if !ok || err != nil {
		http.Error(w, "not a compat request", http.StatusBadRequest)
		return
	}

	c.mu.Lock()
	c.requests[slot] = append(c.requests[slot], capturedRequest{Method: r.Method, Path: "/" + path, Body: body})
	c.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

// slot returns a new path prefix and the host that sends requests to it.
func (c *captureServer) slot() (id, host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next++
	id = "c" + strconv.Itoa(c.next)
	return id, c.srv.URL + "/" + id + "/api"
}

func (c *captureServer) take(id string) []capturedRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	requests := c.requests[id]
	delete(c.requests, id)
	return requests
}

// hostRunFunc runs the CLI against host and returns what it wrote to stderr.
type hostRunFunc func(ctx context.Context, args []string, host string) (stderr string, err error)

// shapeRunner runs bin with only the environment a write check needs: the
// capture server's host and certificate, a dummy token and an empty home.
// The configured host and token never reach the child.
func shapeRunner(bin, home, caFile string, extraEnv ...string) hostRunFunc {
	return func(ctx context.Context, args []string, host string) (string, error) {
		env := append([]string{
			"HOME=" + home,
			"PATH=" + os.Getenv("PATH"),
			"NULLIFY_HOST=" + host,
			"NULLIFY_TOKEN=" + shapeToken,
			"NULLIFY_CA_BUNDLE=" + caFile,
		}, extraEnv...)
		return runProcess(ctx, bin, args, env)
	}
}

// shapeChecker runs write commands against a capture server and checks what
// they send against a spec. No write reaches a real instance.
type shapeChecker struct {
	spec    *apiSpec
	capture *captureServer
	run     hostRunFunc
}

func (s *shapeChecker) check(ctx context.Context, e commands.SurfaceEntry, timeout time.Duration) Result {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := strings.Fields(e.Command)[1:]
	for range strings.Fields(e.Args) {
		args = append(args, shapeArg)
	}

	id, host := s.capture.slot()
	start := time.Now()
	stderr, err := s.run(ctx, args, host)
	requests := s.capture.take(id)
	result := Result{Name: e.Command, Kind: kindWriteShape, DurationMS: time.Since(start).Milliseconds()}

	if len(requests) == 0 {
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			result.Status = statusFail
			result.Error = "timed out after " + timeout.String()
		case strings.Contains(stderr, "required flag(s)"):
			result.Status = statusSkip
			result.Error = "needs a required flag"
		default:
			result.Status = statusSkip
			result.Error = "sent no request"
			if err != nil {
				result.Error += ": " + sanitize(stderr, shapeToken)
			}
		}
		return result
	}

	var problems []string
	for _, req := range requests {
		problems = append(problems, s.spec.check(req)...)
	}
	if len(problems) == 0 {
		result.Status = statusPass
		return result
	}
	if len(problems) > maxShapeErrors {
		problems = append(problems[:maxShapeErrors], fmt.Sprintf("and %d more", len(problems)-maxShapeErrors))
	}
	result.Status = statusFail
	result.Error = sanitize(strings.Join(problems, "; "), shapeToken)
	return result
}
