package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/gitsafe"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/scanfile"
)

type localSASTFinding struct {
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"`
	CWE      string `json:"cwe,omitempty"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Message  string `json:"message"`
	FixHint  string `json:"fixHint,omitempty"`
}

type diffSecurityResult struct {
	Root           string                       `json:"root"`
	Staged         bool                         `json:"staged"`
	FilesScanned   int                          `json:"filesScanned"`
	SecretFindings []scanfile.NormalizedFinding `json:"secretFindings"`
	SASTFindings   []localSASTFinding           `json:"sastFindings"`
	Skipped        []string                     `json:"skipped,omitempty"`
}

func registerCheckPackageTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("nullify_check_package",
			mcp.WithDescription("Evaluate an open-source package against the organization's Package Firewall policy."),
			mcp.WithString("ecosystem", mcp.Required(), mcp.Description("Package ecosystem (npm, pypi, pytorch, conda, go, cargo, gem, brew)")),
			mcp.WithString("name", mcp.Required(), mcp.Description("Package name")),
			mcp.WithString("version", mcp.Description("Package version (optional)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			eco := strings.ToLower(strings.TrimSpace(getStringArg(args, "ecosystem")))
			name := strings.TrimSpace(getStringArg(args, "name"))
			version := strings.TrimSpace(getStringArg(args, "version"))
			if eco == "" || name == "" {
				return toolError(errors.New("ecosystem and name are required")), nil
			}
			parsedEco, err := pkgpolicy.ParseEcosystem(eco)
			if err != nil {
				return toolError(err), nil
			}
			ecoStr := string(parsedEco)
			if err := checkSecretInput("name", name); err != nil {
				return toolError(err), nil
			}
			in := api.ListPkgfirewallExceptionRequestsExplainInput{
				Ecosystem: &ecoStr,
				Name:      &name,
			}
			if version != "" {
				in.Version = &version
			}
			return redactToolResult(wrapTyped(c.ListPkgfirewallExceptionRequestsExplain(ctx, in)))
		},
	)
}

func confineWorkspaceDir(root, candidate string) (string, error) {
	base := strings.TrimSpace(root)
	if base == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		base = cwd
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", fmt.Errorf("resolve workspace root: %w", err)
	}
	if realBase, err := filepath.EvalSymlinks(absBase); err == nil {
		absBase = realBase
	}
	if strings.TrimSpace(candidate) == "" {
		return absBase, nil
	}
	target := candidate
	if !filepath.IsAbs(target) {
		target = filepath.Join(absBase, target)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("resolve target directory: %w", err)
	}
	if realTarget, err := filepath.EvalSymlinks(absTarget); err == nil {
		absTarget = realTarget
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("dir %q is outside the trusted workspace root", candidate)
	}
	return absTarget, nil
}

func registerLocalSecurityAndSandboxReadTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerCheckPackageTool(s, c)

	s.AddTool(
		readOnlyTool("nullify_scan_diff_security",
			mcp.WithDescription("Run a fast local secret and SAST security check against uncommitted or staged git changes."),
			mcp.WithString("dir", mcp.Description("Repository directory within the trusted workspace root (defaults to workspace root)")),
			mcp.WithBoolean("staged", mcp.Description("When true, scan only staged changes instead of all working tree changes")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			dir, err := confineWorkspaceDir(d.WorkspaceDir, getStringArg(args, "dir"))
			if err != nil {
				return toolError(err), nil
			}
			staged, _ := getBoolArg(args, "staged")
			res, err := scanDiffSecurity(ctx, dir, staged)
			if err != nil {
				return toolError(err), nil
			}
			b, err := json.Marshal(res)
			if err != nil {
				return toolError(err), nil
			}
			return redactToolResult(toolResult(string(b)), nil)
		},
	)

	s.AddTool(
		readOnlyTool("nullify_list_sandboxes",
			mcp.WithDescription("List cloud agent sandboxes for the organization."),
			mcp.WithString("user_id", mcp.Description("Filter by user ID")),
			mcp.WithString("status", mcp.Description("Filter by sandbox status")),
			mcp.WithString("mode", mcp.Description("Filter by sandbox mode"), mcp.Enum("coding", "security")),
			mcp.WithString("repository_id", mcp.Description("Filter by repository ID")),
			mcp.WithNumber("limit", mcp.Description("Max sandboxes to return")),
			mcp.WithNumber("offset", mcp.Description("Pagination offset")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			params := url.Values{}
			if v := strings.TrimSpace(getStringArg(args, "user_id")); v != "" {
				params.Set("userId", v)
			}
			if v := strings.TrimSpace(getStringArg(args, "status")); v != "" {
				params.Set("status", v)
			}
			if v := strings.TrimSpace(getStringArg(args, "mode")); v != "" {
				params.Set("mode", v)
			}
			if v := strings.TrimSpace(getStringArg(args, "repository_id")); v != "" {
				params.Set("repositoryId", v)
			}
			if n := getIntArg(args, "limit", 0); n > 0 {
				params.Set("limit", strconv.Itoa(n))
			}
			if n := getIntArg(args, "offset", 0); n > 0 {
				params.Set("offset", strconv.Itoa(n))
			}
			data, err := doAPIGet(ctx, c, "/manager/sandboxes", params)
			return redactToolResult(wrapRaw(data, err))
		},
	)

	s.AddTool(
		readOnlyTool("nullify_get_sandbox_diff",
			mcp.WithDescription("Get the git diff produced inside a cloud agent sandbox."),
			mcp.WithString("sandbox_id", mcp.Required(), mcp.Description("Cloud sandbox session ID")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			id := strings.TrimSpace(getStringArg(req.GetArguments(), "sandbox_id"))
			if id == "" {
				return toolError(errors.New("sandbox_id is required")), nil
			}
			data, err := doAPIGet(ctx, c, "/manager/sandboxes/"+url.PathEscape(id)+"/diff", nil)
			return redactToolResult(wrapRaw(data, err))
		},
	)
}

func registerSandboxWriteTools(s *server.MCPServer, c *api.Client, d Defaults) {
	s.AddTool(
		writeTool("nullify_create_sandbox",
			mcp.WithDescription("Launch a new cloud agent sandbox for coding or security work."),
			mcp.WithString("prompt", mcp.Required(), mcp.Description("Task instructions for the sandbox agent")),
			mcp.WithString("mode", mcp.Description("Sandbox mode (default coding)"), mcp.Enum("coding", "security")),
			mcp.WithString("agent_backend", mcp.Description("Agent backend name (default nullify)"), mcp.Enum("nullify", "claude-code", "codex", "cursor-agent", "antigravity")),
			mcp.WithString("model", mcp.Description("Model identifier")),
			mcp.WithString("repository_id", mcp.Description("Internal repository ID")),
			mcp.WithString("repo_name", mcp.Description("Repository owner/name (defaults to server repository)")),
			mcp.WithString("branch", mcp.Description("Git branch name")),
			mcp.WithString("runtime_kind", mcp.Description("Sandbox runtime kind")),
			mcp.WithNumber("budget_limit_cents", mcp.Description("Optional AI spend limit in cents")),
			mcp.WithNumber("ttl_seconds", mcp.Description("Optional sandbox lifetime in seconds")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			prompt := strings.TrimSpace(getStringArg(args, "prompt"))
			if prompt == "" {
				return toolError(errors.New("prompt is required")), nil
			}
			if err := checkSecretInput("prompt", prompt); err != nil {
				return toolError(err), nil
			}
			mode := strings.TrimSpace(getStringArg(args, "mode"))
			if mode == "" {
				mode = "coding"
			}
			agentBackend := strings.TrimSpace(getStringArg(args, "agent_backend"))
			if agentBackend == "" {
				agentBackend = "nullify"
			}
			repoName := strings.TrimSpace(getStringArg(args, "repo_name"))
			if repoName == "" {
				repoName = d.Repository
			}

			body := map[string]any{
				"mode":         mode,
				"prompt":       prompt,
				"agentBackend": agentBackend,
			}
			if v := strings.TrimSpace(getStringArg(args, "model")); v != "" {
				body["model"] = v
			}
			if v := strings.TrimSpace(getStringArg(args, "repository_id")); v != "" {
				body["repositoryId"] = v
			}
			if repoName != "" {
				body["repoName"] = repoName
			}
			if v := strings.TrimSpace(getStringArg(args, "branch")); v != "" {
				body["branch"] = v
			}
			if v := strings.TrimSpace(getStringArg(args, "runtime_kind")); v != "" {
				body["runtimeKind"] = v
			}
			if n := getIntArg(args, "budget_limit_cents", 0); n > 0 {
				body["budgetLimitCents"] = n
			}
			if n := getIntArg(args, "ttl_seconds", 0); n > 0 {
				body["ttlSeconds"] = n
			}

			data, err := doAPIPost(ctx, c, "/manager/sandboxes", nil, body)
			return redactToolResult(wrapRaw(data, err))
		},
	)
}

func scanDiffSecurity(ctx context.Context, dir string, staged bool) (diffSecurityResult, error) {
	var (
		scan scanfile.ChangeScan
		err  error
	)
	if staged {
		scan, err = scanfile.ScanStaged(ctx, dir)
	} else {
		scan, err = scanfile.ScanChanges(ctx, dir)
	}
	if err != nil {
		return diffSecurityResult{}, err
	}

	secrets := scan.Findings
	if secrets == nil {
		secrets = []scanfile.NormalizedFinding{}
	}

	sast := scanGitDiffSAST(ctx, scan.Root, staged)
	if sast == nil {
		sast = []localSASTFinding{}
	}

	return diffSecurityResult{
		Root:           scan.Root,
		Staged:         staged,
		FilesScanned:   scan.Files,
		SecretFindings: secrets,
		SASTFindings:   sast,
		Skipped:        scan.Skipped,
	}, nil
}

func scanGitDiffSAST(ctx context.Context, root string, staged bool) []localSASTFinding {
	diffCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	safeOpts, err := gitsafe.Options(diffCtx, root)
	if err != nil {
		return nil
	}

	gitEnv := append(os.Environ(), gitsafe.Env...)
	gitEnv = append(gitEnv, "LC_ALL=C")

	gitArgs := append([]string{"-C", root}, safeOpts...)
	gitArgs = append(gitArgs, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv")
	if staged {
		gitArgs = append(gitArgs, "--cached")
	} else {
		revArgs := append([]string{"-C", root}, safeOpts...)
		revArgs = append(revArgs, "rev-parse", "--verify", "--quiet", "HEAD")
		revCmd := exec.CommandContext(diffCtx, "git", revArgs...)
		revCmd.Env = gitEnv
		if err := revCmd.Run(); err == nil {
			gitArgs = append(gitArgs, "HEAD")
		} else {
			gitArgs = append(gitArgs, "--cached")
		}
	}

	cmd := exec.CommandContext(diffCtx, "git", gitArgs...)
	cmd.Env = gitEnv
	out, err := cmd.Output()
	if err != nil {
		return nil
	}

	return scanUnifiedDiffSAST(string(out))
}

func scanUnifiedDiffSAST(diff string) []localSASTFinding {
	vulns := gitfirewall.ScanUnifiedDiffCodeVulns(diff, "")
	findings := make([]localSASTFinding, 0, len(vulns))
	for _, v := range vulns {
		findings = append(findings, localSASTFinding{
			RuleID:   v.RuleID,
			Severity: v.Severity,
			CWE:      v.CWE,
			File:     v.File,
			Line:     v.Line,
			Message:  v.Message,
			FixHint:  v.FixHint,
		})
	}
	return findings
}
