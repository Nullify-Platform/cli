package guestcli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/internal/output"
)

// forwardedHeaders are the request headers that the relay passes on. The
// command refuses any other header, so nobody believes that it was sent.
var forwardedHeaders = []string{"Accept", "Content-Type", "If-None-Match", "If-Modified-Since"}

var nextLink = regexp.MustCompile(`<([^>]*)>\s*;[^,]*\brel="?next"?`)

func newGitHubCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "gh",
		Short:   "Call the API of the Git provider, as 'gh api' does",
		Long:    "Call the REST and GraphQL API of the Git provider with the access of this session. Only the api command of gh is available, and no login is needed.",
		Example: "  nullify gh api repos/<owner>/<repo>/pulls --paginate",
	}
	cmd.AddCommand(newGitHubAPICmd())
	return cmd
}

type providerFlags struct {
	provider   string
	method     string
	rawFields  []string
	fields     []string
	headers    []string
	input      string
	body       string
	paginate   bool
	maxBytes   int
	json       bool
	approvalID string
	wait       time.Duration
}

func newGitHubAPICmd() *cobra.Command {
	var f providerFlags
	cmd := &cobra.Command{
		Use:   "api <path>",
		Short: "Send one request to the API of the Git provider",
		Long: "Send one request to the API of the Git provider and print the answer of the provider.\n\n" +
			"The method is GET, or POST when there are fields or a body. Fields of a GET go into the query. --paginate reads the next pages and joins lists into one list; other pages become a list of pages.",
		Example: "  nullify gh api repos/<owner>/<repo>/pulls -X GET -f state=open --paginate\n" +
			"  nullify gh api repos/<owner>/<repo>/issues/1/comments -f body='Looks good'\n" +
			"  nullify gh api graphql -f query='query { repository(owner: \"o\", name: \"r\") { id } }'\n" +
			"  nullify gh api projects/<id>/merge_requests --provider gitlab",
		Args: inputArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			req, err := f.request(args[0], cmd.InOrStdin())
			if err != nil {
				return err
			}
			c, err := newClient(os.Getenv)
			if err != nil {
				return err
			}
			return f.run(cmd, c, req)
		},
	}
	flags := cmd.Flags()
	flags.StringVarP(&f.method, "method", "X", "", "HTTP method")
	flags.StringArrayVarP(&f.rawFields, "raw-field", "f", nil, "Text field as name=value; repeat for more")
	flags.StringArrayVarP(&f.fields, "field", "F", nil, "Field as name=value; numbers, true, false and null keep their type, @file reads a file")
	flags.StringArrayVarP(&f.headers, "header", "H", nil, "Header as 'Name: value': "+strings.Join(forwardedHeaders, " | "))
	flags.StringVar(&f.input, "input", "", "File with the body, - for stdin")
	flags.StringVar(&f.body, "body", "", "Body as text")
	flags.BoolVar(&f.paginate, "paginate", false, "Read the next pages too")
	flags.IntVar(&f.maxBytes, "max-bytes", 4*defaultMaxBytes, "Stop reading more pages at this size; the first page is always complete")
	flags.StringVar(&f.provider, "provider", "github", "Git provider: github | gitlab | bitbucket | azure")
	flags.BoolVar(&f.json, "json", false, "Print JSON (the default when stdout is not a terminal)")
	registerApproval(flags, &f.approvalID, &f.wait)
	return cmd
}

// providerRequest is a request before its path gets the prefix of the
// gateway. The query changes from page to page.
type providerRequest struct {
	path  string
	query string
	http  request
}

func (f *providerFlags) request(target string, stdin io.Reader) (providerRequest, error) {
	path, query, err := splitPath(target)
	if err != nil {
		return providerRequest{}, err
	}
	fields, err := f.parseFields(stdin)
	if err != nil {
		return providerRequest{}, err
	}
	if f.input != "" && f.body != "" {
		return providerRequest{}, fmt.Errorf("%w: use --input or --body, not both", ErrInput)
	}
	body := []byte(f.body)
	if f.input != "" {
		if body, err = readInput(f.input, stdin); err != nil {
			return providerRequest{}, err
		}
	}

	method := strings.ToUpper(f.method)
	if method == "" {
		method = http.MethodGet
		if len(fields) > 0 || len(body) > 0 {
			method = http.MethodPost
		}
	}
	graphql := path == "/graphql"
	switch {
	case len(fields) == 0:
	case method == http.MethodGet || len(body) > 0:
		for name, value := range fields {
			query.Set(name, fmt.Sprint(value))
		}
	default:
		if graphql {
			fields = graphQLBody(fields)
		}
		if body, err = encode(fields); err != nil {
			return providerRequest{}, err
		}
	}

	header, err := f.parseHeaders()
	if err != nil {
		return providerRequest{}, err
	}
	if len(body) > 0 && header.Get("Content-Type") == "" {
		header.Set("Content-Type", "application/json")
	}
	return providerRequest{path: path, query: query.Encode(), http: request{
		method: method, header: header, body: body,
		read: method == http.MethodGet || method == http.MethodHead || (graphql && !strings.Contains(string(body), "mutation")),
	}}, nil
}

func (f *providerFlags) parseFields(stdin io.Reader) (map[string]any, error) {
	fields := map[string]any{}
	for i, pair := range slices.Concat(f.rawFields, f.fields) {
		name, text, ok := strings.Cut(pair, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("%w: a field is name=value, not %q", ErrInput, pair)
		}
		fields[name] = text
		if i < len(f.rawFields) {
			continue
		}
		if file, ok := strings.CutPrefix(text, "@"); ok {
			data, err := readInput(file, stdin)
			if err != nil {
				return nil, err
			}
			fields[name] = string(data)
			continue
		}
		value, err := convert("", text)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInput, err)
		}
		fields[name] = value
	}
	return fields, nil
}

// graphQLBody puts every field except query and operationName into the
// variables of the request.
func graphQLBody(fields map[string]any) map[string]any {
	body, variables := map[string]any{}, map[string]any{}
	for name, value := range fields {
		if name == "query" || name == "operationName" {
			body[name] = value
			continue
		}
		variables[name] = value
	}
	if len(variables) > 0 {
		body["variables"] = variables
	}
	return body
}

func (f *providerFlags) parseHeaders() (http.Header, error) {
	header := http.Header{}
	for _, line := range f.headers {
		name, value, ok := strings.Cut(line, ":")
		name = http.CanonicalHeaderKey(strings.TrimSpace(name))
		if !ok || !slices.Contains(forwardedHeaders, name) {
			return nil, fmt.Errorf("%w: the gateway passes on only the headers %s, and adds the login itself", ErrInput, strings.Join(forwardedHeaders, ", "))
		}
		header.Set(name, strings.TrimSpace(value))
	}
	return header, nil
}

func (f *providerFlags) send(cmd *cobra.Command, c *client, req providerRequest) (response, error) {
	r := req.http
	r.path = "/provider/" + url.PathEscape(f.provider) + req.path
	if req.query != "" {
		r.path += "?" + req.query
	}
	r.header = req.http.header.Clone()
	if f.approvalID != "" {
		r.header.Set(approvalHeader, f.approvalID)
	}
	return c.do(cmd.Context(), r)
}

func (f *providerFlags) run(cmd *cobra.Command, c *client, req providerRequest) error {
	deadline := time.Now().Add(f.wait)
	resp, err := f.send(cmd, c, req)
	for err == nil && needsApproval(resp) && time.Now().Add(approvalInterval).Before(deadline) {
		f.approvalID = cmp.Or(resp.header.Get(approvalHeader), f.approvalID)
		if err := sleep(cmd.Context(), approvalInterval); err != nil {
			return err
		}
		resp, err = f.send(cmd, c, req)
	}
	if err != nil {
		return err
	}
	if id := cmp.Or(resp.header.Get(approvalHeader), f.approvalID); id != "" && needsApproval(resp) {
		res, err := pending("", id, readRefusal(resp).sentence, f.command(req, id))
		if printErr := printDocument(cmd, f.json, res, func(io.Writer) error { return nil }); printErr != nil {
			return printErr
		}
		return err
	}
	if !resp.ok() {
		if err := writeText(cmd.OutOrStdout(), string(resp.body)); err != nil {
			return err
		}
		return statusError(resp, req.http.read)
	}

	pages := [][]byte{resp.body}
	size := len(resp.body)
	next := f.nextQuery(req, resp)
	for f.paginate && req.http.read && next != "" && next != req.query && size < f.maxBytes {
		req.query = next
		if resp, err = f.send(cmd, c, req); err == nil && !resp.ok() {
			err = statusError(resp, true)
		}
		if err != nil {
			break
		}
		pages = append(pages, resp.body)
		size += len(resp.body)
		next = f.nextQuery(req, resp)
	}
	if printErr := f.print(cmd, joinPages(pages)); printErr != nil {
		return printErr
	}
	if next != "" {
		req.query = next
		output.Msg(cmd, "There are more results. Run: %s", f.command(req, ""))
	}
	return err
}

func (f *providerFlags) print(cmd *cobra.Command, body []byte) error {
	if json.Valid(body) && (f.json || output.Format(cmd) != "table") {
		return printDocument(cmd, f.json, json.RawMessage(body), nil)
	}
	return writeText(cmd.OutOrStdout(), string(body))
}

func needsApproval(resp response) bool {
	return resp.status == http.StatusForbidden && readRefusal(resp).code == codeApprovalRequired
}

// command returns the command line that sends req again.
func (f *providerFlags) command(req providerRequest, approvalID string) string {
	target := strings.TrimPrefix(req.path, "/")
	if req.query != "" {
		target += "?" + req.query
	}
	parts := []string{"nullify gh api", shellQuote(target), "-X", req.http.method}
	if f.provider != "github" {
		parts = append(parts, "--provider", shellQuote(f.provider))
	}
	for _, line := range f.headers {
		parts = append(parts, "-H", shellQuote(line))
	}
	if len(req.http.body) > 0 {
		parts = append(parts, "--body", shellQuote(string(req.http.body)))
	}
	if f.paginate {
		parts = append(parts, "--paginate")
	}
	if approvalID != "" {
		parts = append(parts, "--approval-id", shellQuote(approvalID), "--wait")
	}
	return strings.Join(parts, " ")
}

// nextQuery returns the query of the page after resp, or nothing after the
// last page. The gateway serves the path that was asked for, and the link of
// a provider can name the same repository by its number, so only the query is
// used.
func (f *providerFlags) nextQuery(req providerRequest, resp response) string {
	switch f.provider {
	case "bitbucket":
		var page struct {
			Next string `json:"next"`
		}
		if err := json.Unmarshal(resp.body, &page); err != nil {
			return ""
		}
		return linkQuery(page.Next)
	case "azure":
		return azureNextQuery(req, resp)
	}
	match := nextLink.FindStringSubmatch(strings.Join(resp.header.Values("Link"), ", "))
	if match == nil {
		return ""
	}
	return linkQuery(match[1])
}

func linkQuery(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	return u.RawQuery
}

// joinPages returns one page as it is, joins pages that are lists into one
// list, and puts other JSON pages into a list.
func joinPages(pages [][]byte) []byte {
	if len(pages) == 1 {
		return pages[0]
	}
	items := make([]json.RawMessage, 0, len(pages))
	for _, page := range pages {
		var list []json.RawMessage
		if err := json.Unmarshal(page, &list); err != nil {
			list = []json.RawMessage{page}
		}
		items = append(items, list...)
	}
	joined, err := encode(items)
	if err != nil {
		return slices.Concat(pages...)
	}
	return joined
}
