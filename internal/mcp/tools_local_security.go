package mcp

import (
	"context"
	"fmt"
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
	"github.com/nullify-platform/cli/internal/scanfile"
)

const scanDiffTool = "nullify_scan_diff_security"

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
	// NotScanned names each part of the change that the scan did not cover.
	NotScanned []string `json:"notScanned"`
	// Skipped names the files that the secret scan did not read.
	Skipped []string `json:"skipped,omitempty"`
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

func registerLocalSecurityTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerCheckPackageTool(s, c)

	s.AddTool(
		readOnlyTool(scanDiffTool,
			mcp.WithDescription("Call this before you finish or commit. It scans the lines that your git changes add, new files included, for secrets and unsafe code on this machine, and sends nothing to Nullify. "+
				"It is a fast pattern check, not a full scan. notScanned names every part that could not be scanned, so no findings means clean only when notScanned and skipped are empty."),
			mcp.WithOpenWorldHintAnnotation(false),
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
			return jsonResult(res)
		},
	)
}

func scanDiffSecurity(ctx context.Context, dir string, staged bool) (diffSecurityResult, error) {
	scanSecrets := scanfile.ScanChanges
	if staged {
		scanSecrets = scanfile.ScanStaged
	}
	scan, err := scanSecrets(ctx, dir)
	if err != nil {
		return diffSecurityResult{}, err
	}

	out := diffSecurityResult{
		Root: scan.Root, Staged: staged, FilesScanned: scan.Files, Skipped: scan.Skipped,
		SecretFindings: append([]scanfile.NormalizedFinding{}, scan.Findings...),
		SASTFindings:   []localSASTFinding{},
		NotScanned:     []string{},
	}
	parts := partNotes{}
	diff, err := changesDiff(ctx, scan.Root, staged)
	parts.failed("unsafe code", err)
	out.SASTFindings = append(out.SASTFindings, scanUnifiedDiffSAST(diff)...)

	if !staged {
		added, unread, err := newFilesDiff(ctx, scan.Root)
		parts.failed("unsafe code in new files", err)
		parts.notRead = append(parts.notRead, unread...)
		out.SASTFindings = append(out.SASTFindings, scanUnifiedDiffSAST(added)...)
	}
	out.NotScanned = append(out.NotScanned, parts.notRead...)
	return out, nil
}

// gitOutput runs a read-only git command in the repository at root, without the
// programs that the configuration of the repository names.
func gitOutput(ctx context.Context, root string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	options, err := gitsafe.Options(ctx, root)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "git", append(append([]string{"-C", root}, options...), args...)...)
	cmd.Env = append(append(os.Environ(), gitsafe.Env...), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return string(out), nil
}

// changesDiff returns the diff of the staged changes, or of every change to a
// tracked file.
func changesDiff(ctx context.Context, root string, staged bool) (string, error) {
	base := "HEAD"
	if _, err := gitOutput(ctx, root, "rev-parse", "--verify", "--quiet", "HEAD"); err != nil || staged {
		base = "--cached"
	}
	return gitOutput(ctx, root, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", base)
}

// newFilesDiff returns the untracked files that git does not ignore as a diff
// that adds every line, and names the files that it left out.
func newFilesDiff(ctx context.Context, root string) (diff string, unread []string, err error) {
	const maxFiles, maxFileBytes, maxBytes = 2000, 1 << 20, 20 << 20

	list, err := gitOutput(ctx, root, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return "", nil, err
	}
	files := strings.FieldsFunc(list, func(r rune) bool { return r == 0 })

	var text strings.Builder
	for i, name := range files {
		if i >= maxFiles || text.Len() >= maxBytes {
			unread = append(unread, fmt.Sprintf("unsafe code in %d more new files: there are too many to scan", len(files)-i))
			break
		}
		full := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(full)
		if err == nil && !info.Mode().IsRegular() {
			unread = append(unread, "unsafe code in "+oneLine(name, 200)+": not a regular file")
			continue
		}
		if err == nil && info.Size() > maxFileBytes {
			unread = append(unread, fmt.Sprintf("unsafe code in %s: larger than %d bytes", oneLine(name, 200), maxFileBytes))
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil {
			unread = append(unread, "unsafe code in "+oneLine(name, 200)+": "+oneLine(err.Error(), 200))
			continue
		}

		content := strings.TrimSuffix(string(data), "\n")
		fmt.Fprintf(&text, "+++ %s\n@@ -0,0 +1,%d @@\n+%s\n", strconv.Quote("b/"+name), strings.Count(content, "\n")+1, strings.ReplaceAll(content, "\n", "\n+"))
	}
	return text.String(), unread, nil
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
