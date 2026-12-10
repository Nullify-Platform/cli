package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/logger"
)

// Bounds of the Nullify context of a review.
const (
	maxContextFiles    = 20
	maxContextRows     = 50
	maxContextBody     = 4 << 20
	contextFetchLimit  = 20 * time.Second
	findingTypeSAST    = "SAST"
	findingTypeSecrets = "Secrets"
)

// ContextSource gives the Nullify context of a change: existing findings on the touched files and changed
// dependencies. A nil ContextSource means no Nullify context (--no-context).
type ContextSource interface {
	Context(ctx context.Context, s Scope) (Context, error)
}

// Context is the Nullify context of a change.
type Context struct {
	// Findings are open findings on the touched files, at most 50.
	Findings []ExistingFinding
	// Packages are the known facts about the added and bumped dependencies, at most 50.
	Packages []PackageFacts
}

// ExistingFinding is an open Nullify finding on a touched file. It holds no secret value.
type ExistingFinding struct {
	Type     string
	ID       string
	Severity string
	Priority string
	File     string
	Line     int
	Title    string
}

// PackageFacts is what Nullify knows about one added or bumped dependency.
type PackageFacts struct {
	Ecosystem      string
	Name           string
	Version        string
	AnalysisStatus string
	MalwareVerdict string
	Malicious      bool
	Allowlisted    bool
	// Vulnerabilities are advisory ids with their severity, such as "CVE-2021-23337 (HIGH)".
	Vulnerabilities []string
}

// NewAPIContextSource returns a ContextSource that reads the Nullify API with httpClient at baseURL, with the
// organisation query on every request.
func NewAPIContextSource(httpClient *http.Client, baseURL string, query map[string]string) ContextSource {
	return apiContextSource{httpClient: httpClient, baseURL: strings.TrimRight(baseURL, "/"), query: query}
}

type apiContextSource struct {
	httpClient *http.Client
	baseURL    string
	query      map[string]string
}

// Context reads the open SAST and secrets findings on the first 20 touched files and the facts of the changed
// dependencies. It returns what it could read and an error that names each part it could not read.
func (a apiContextSource) Context(ctx context.Context, s Scope) (Context, error) {
	ctx, cancel := context.WithTimeout(ctx, contextFetchLimit)
	defer cancel()

	var paths []string
	for _, f := range s.Files {
		if f.Status != "D" && len(paths) < maxContextFiles {
			paths = append(paths, f.Path)
		}
	}

	var out Context
	var errs []error
	if len(paths) > 0 {
		sast, err := a.findings(ctx, "/sast/findings/detailed", findingTypeSAST, paths, s.Repo)
		if err != nil {
			errs = append(errs, fmt.Errorf("SAST findings: %w", err))
		}
		secrets, err := a.findings(ctx, "/secrets/credentials/findings/detailed", findingTypeSecrets, paths, s.Repo)
		if err != nil {
			errs = append(errs, fmt.Errorf("secrets findings: %w", err))
		}
		out.Findings = append(sast, secrets...)
		out.Findings = out.Findings[:min(len(out.Findings), maxContextRows)]
	}

	packages, err := a.packages(ctx, s.Dependencies)
	if err != nil {
		errs = append(errs, fmt.Errorf("dependency facts: %w", err))
	}
	out.Packages = packages
	return out, errors.Join(errs...)
}

// apiFinding holds the fields of a SAST or secrets finding that the review uses. It leaves out the secret match.
type apiFinding struct {
	ID            string `json:"id"`
	FilePath      string `json:"filePath"`
	StartLine     int    `json:"startLine"`
	Severity      string `json:"severity"`
	SeverityLabel string `json:"severityLabel"`
	PriorityLabel string `json:"priorityLabel"`
	Title         string `json:"title"`
	SecretType    string `json:"secretType"`
	Repository    string `json:"repository"`
}

func (a apiContextSource) findings(ctx context.Context, endpoint, kind string, paths []string, repo string) ([]ExistingFinding, error) {
	query := url.Values{}
	for k, v := range a.query {
		query.Set(k, v)
	}
	for _, p := range paths {
		query.Add("filePath", p)
	}
	query.Set("isResolved", "false")
	query.Set("limit", fmt.Sprint(maxContextRows))

	var body struct {
		Findings []apiFinding `json:"findings"`
	}
	if err := a.do(ctx, http.MethodGet, endpoint+"?"+query.Encode(), nil, &body); err != nil {
		return nil, err
	}

	var out []ExistingFinding
	for _, f := range body.Findings {
		if !sameRepository(f.Repository, repo) {
			continue
		}
		severity := f.Severity
		if severity == "" {
			severity = f.SeverityLabel
		}
		title := f.Title
		if title == "" {
			title = f.SecretType
		}
		out = append(out, ExistingFinding{
			Type: kind, ID: chat.SafeLine(f.ID), Severity: chat.SafeLine(strings.ToUpper(severity)),
			Priority: chat.SafeLine(strings.ToUpper(f.PriorityLabel)), File: chat.SafeLine(f.FilePath), Line: f.StartLine,
			Title: chat.SafeLine(title),
		})
	}
	return out, nil
}

// sameRepository reports whether a finding's repository can be the local repository: the names match, or either
// one is unknown.
func sameRepository(findingRepo, localRepo string) bool {
	if findingRepo == "" || localRepo == "" {
		return true
	}
	return strings.EqualFold(path.Base(findingRepo), path.Base(localRepo))
}

type batchPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

type batchResult struct {
	Ecosystem       string `json:"ecosystem"`
	Name            string `json:"name"`
	Version         string `json:"version"`
	AnalysisStatus  string `json:"analysisStatus"`
	MalwareVerdict  string `json:"malwareVerdict"`
	IsMalicious     bool   `json:"isMalicious"`
	Allowlisted     bool   `json:"allowlisted"`
	Vulnerabilities []struct {
		AdvisoryID string `json:"advisoryId"`
		Severity   string `json:"severity"`
	} `json:"vulnerabilities"`
}

// packages asks the batch dependency query, a read-only lookup, about the added and bumped dependencies.
func (a apiContextSource) packages(ctx context.Context, deps []DependencyChange) ([]PackageFacts, error) {
	var request struct {
		Packages []batchPackage `json:"packages"`
	}
	for _, d := range deps {
		if d.Kind != "removed" && len(request.Packages) < maxContextRows {
			request.Packages = append(request.Packages, batchPackage{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version})
		}
	}
	if len(request.Packages) == 0 {
		return nil, nil
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}

	query := url.Values{}
	for k, v := range a.query {
		query.Set(k, v)
	}
	var response struct {
		Results []batchResult `json:"results"`
	}
	if err := a.do(ctx, http.MethodPost, "/scpm/dependencies/query/batch?"+query.Encode(), body, &response); err != nil {
		return nil, err
	}

	var out []PackageFacts
	for _, r := range response.Results[:min(len(response.Results), maxContextRows)] {
		facts := PackageFacts{
			Ecosystem: chat.SafeLine(r.Ecosystem), Name: chat.SafeLine(r.Name), Version: chat.SafeLine(r.Version),
			AnalysisStatus: chat.SafeLine(r.AnalysisStatus), MalwareVerdict: chat.SafeLine(r.MalwareVerdict),
			Malicious: r.IsMalicious, Allowlisted: r.Allowlisted,
		}
		for _, v := range r.Vulnerabilities[:min(len(r.Vulnerabilities), 10)] {
			facts.Vulnerabilities = append(facts.Vulnerabilities, chat.SafeLine(v.AdvisoryID+" ("+strings.ToUpper(v.Severity)+")"))
		}
		out = append(out, facts)
	}
	return out, nil
}

func (a apiContextSource) do(ctx context.Context, method, target string, body []byte, out any) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.baseURL+target, reader)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Nullify-CLI/"+logger.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return apierror.HandleError(resp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxContextBody))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}
