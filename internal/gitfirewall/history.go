package gitfirewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"

	"github.com/nullify-platform/cli/internal/gitsafe"
)

const (
	maxCommits  = 512
	maxChanges  = 5000
	maxBytes    = 64 << 20
	maxMetadata = 8 << 20
)

var (
	errHistory = errors.New("cannot read the complete outgoing Git history")
	errLimit   = errors.New("outgoing history exceeds the scan limits")
	errCommits = fmt.Errorf("%w: more than %d commits are new. If the server already has them, run 'git fetch' for that remote and push again", errLimit, maxCommits)
	errInput   = errors.New("invalid Git pre-push input")
	objectID   = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)
)

// Update contains the object IDs and destination ref from one pre-push record.
type Update struct {
	New string `json:"new"`
	Old string `json:"old"`
	Ref string `json:"ref"`
}

// ParseUpdates validates the stream before any revisions are passed to Git.
func ParseUpdates(data []byte) ([]Update, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) > 1<<20 || data[len(data)-1] != '\n' {
		return nil, errInput
	}
	var updates []Update
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		parts := strings.Split(line, " ")
		if len(parts) != 4 || parts[0] == "" || !objectID.MatchString(parts[1]) || !objectID.MatchString(parts[3]) || len(parts[1]) != len(parts[3]) || !strings.HasPrefix(parts[2], "refs/") || strings.ContainsAny(parts[2], "\x00\t\r") || seen[parts[2]] || len(updates) >= 1024 {
			return nil, errInput
		}
		if len(updates) > 0 && len(updates[0].New) != len(parts[1]) || strings.Trim(parts[1]+parts[3], "0") == "" || !validRef(parts[2]) {
			return nil, errInput
		}
		seen[parts[2]] = true
		updates = append(updates, Update{New: parts[1], Ref: parts[2], Old: parts[3]})
	}
	return updates, nil
}

func validRef(ref string) bool {
	return plumbing.ReferenceName(ref).Validate() == nil
}

func matchesGitObject(kind, oid string, data []byte) bool {
	typ, err := plumbing.ParseObjectType(kind)
	if err != nil {
		return false
	}
	if len(oid) == 64 {
		h := sha256.New()
		_, _ = fmt.Fprintf(h, "%s %d%c", typ.String(), len(data), 0)
		_, _ = h.Write(data)
		return hex.EncodeToString(h.Sum(nil)) == oid
	}
	return plumbing.ComputeHash(typ, data).String() == oid
}

// Delete reports whether the update removes a remote ref.
func (u Update) Delete() bool { return strings.Trim(u.New, "0") == "" }

// Create reports whether the remote ref is new.
func (u Update) Create() bool { return strings.Trim(u.Old, "0") == "" }

type executableKey struct{}

// WithNativeGit selects the native Git executable for all repository checks.
func WithNativeGit(ctx context.Context, bin string) context.Context {
	return context.WithValue(ctx, executableKey{}, bin)
}

func gitExecutable(ctx context.Context) string {
	if bin, ok := ctx.Value(executableKey{}).(string); ok {
		return bin
	}
	return "git"
}

type repository struct {
	dir     string
	opts    []string
	receive bool
	// folder is set when the push goes to a folder on this computer.
	folder bool
}

type folderPush struct{}

// WithFolderPush returns a context for a push to a folder on this computer, which skips every commit that a remote has.
// Any other push also checks the commits that only a folder on this computer has.
func WithFolderPush(ctx context.Context) context.Context {
	return context.WithValue(ctx, folderPush{}, true)
}

// pushedRefs are the rev-list arguments that leave out the commits that were pushed before.
func (r repository) pushedRefs(ctx context.Context) ([]string, error) {
	if r.folder {
		return []string{"--not", "--remotes"}, nil
	}
	git := localGit{dir: r.dir}
	names, _, err := git.read(ctx, "remote")
	if err != nil {
		return nil, errHistory
	}
	args := []string{"--not"}
	for _, name := range strings.Fields(string(names)) {
		urls, _, err := git.read(ctx, "remote", "get-url", "--push", "--all", "--", name)
		if err == nil && !slices.ContainsFunc(strings.Split(strings.TrimSpace(string(urls)), "\n"), r.serverURL) {
			args = append(args, "--exclude="+name+"/*")
		}
	}
	return append(args, "--remotes"), nil
}

// serverURL reports whether the push URL of a remote is not a folder on this computer. A placeholder that disables the
// push, such as no_push, counts as a server, because the commits of that remote came from one.
func (r repository) serverURL(address string) bool {
	if LocalPath(address) || strings.HasPrefix(address, "file:") {
		return false
	}
	info, err := os.Stat(filepath.Join(r.dir, address))
	return err != nil || !info.IsDir()
}

func (r repository) git(ctx context.Context, input string, limit int, args ...string) ([]byte, error) {
	prefix := append([]string{"-C", r.dir, "--no-replace-objects"}, r.opts...)
	cmd := exec.CommandContext(ctx, gitExecutable(ctx), append(prefix, args...)...)
	env := slices.DeleteFunc(os.Environ(), func(v string) bool {
		return strings.HasPrefix(strings.ToUpper(v), "NULLIFY_")
	})
	cmd.Env = append(append(env, gitsafe.Env...), "GIT_NO_LAZY_FETCH=1", "GIT_GRAFT_FILE="+os.DevNull, "GIT_SHALLOW_FILE=", "LC_ALL=C")
	cmd.Stdin = strings.NewReader(input)
	reader, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, errHistory
	}
	data, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil || len(data) > limit {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errLimit
	}
	if cmd.Wait() != nil {
		return nil, errHistory
	}
	return data, nil
}

func (r repository) commits(ctx context.Context, updates []Update) ([]string, error) {
	var commits []string
	seen := make(map[string]bool)
	var pushed []string
	for _, u := range updates {
		if u.Delete() {
			continue
		}
		if !objectID.MatchString(u.New) || !objectID.MatchString(u.Old) {
			return nil, errInput
		}
		args := []string{"rev-list", "--topo-order", "--max-count=" + strconv.Itoa(maxCommits+1), u.New + "^{commit}"}
		if !u.Create() {
			args = append(args, "^"+u.Old+"^{commit}")
		} else if r.receive {
			args = append(args, "--not", "--all")
		} else {
			if pushed == nil {
				var err error
				if pushed, err = r.pushedRefs(ctx); err != nil {
					return nil, err
				}
			}
			args = append(args, pushed...)
		}
		data, err := r.git(ctx, "", maxMetadata, append(args, "--")...)
		if err != nil {
			return nil, err
		}
		for _, oid := range strings.Fields(string(data)) {
			if !objectID.MatchString(oid) {
				return nil, errHistory
			}
			if !seen[oid] {
				seen[oid] = true
				commits = append(commits, oid)
			}
			if len(commits) > maxCommits {
				return nil, errCommits
			}
		}
	}
	return commits, nil
}

func (r repository) objects(ctx context.Context, kind string, oids []string, limit int) (map[string][]byte, error) {
	out := make(map[string][]byte, len(oids))
	if len(oids) == 0 {
		return out, nil
	}
	raw, err := r.git(ctx, strings.Join(oids, "\n")+"\n", limit, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	for _, oid := range oids {
		header, rest, ok := bytes.Cut(raw, []byte("\n"))
		fields := strings.Fields(string(header))
		if !ok || len(fields) != 3 || fields[0] != oid || fields[1] != kind {
			return nil, errHistory
		}
		n, err := strconv.Atoi(fields[2])
		if err != nil || n < 0 || n >= len(rest) || rest[n] != '\n' {
			return nil, errHistory
		}
		if !matchesGitObject(kind, oid, rest[:n]) {
			return nil, errHistory
		}
		out[oid] = rest[:n:n]
		raw = rest[n+1:]
	}
	if len(raw) != 0 {
		return nil, errHistory
	}
	return out, nil
}

type commit struct {
	parent, author, committer string
	message                   []byte
}

func parseCommit(raw []byte) (commit, error) {
	header, msg, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		return commit{}, errHistory
	}
	c := commit{message: msg}
	author, committer := false, false
	for line := range strings.SplitSeq(string(header), "\n") {
		key, value, _ := strings.Cut(line, " ")
		switch key {
		case "parent":
			if !objectID.MatchString(value) {
				return commit{}, errHistory
			}
			if c.parent == "" {
				c.parent = value
			}
		case "author", "committer":
			_, tail, ok := strings.Cut(value, "<")
			email, _, end := strings.Cut(tail, ">")
			if !ok || !end || key == "author" && author || key == "committer" && committer {
				return commit{}, errHistory
			}
			if key == "author" {
				c.author, author = email, true
			} else {
				c.committer, committer = email, true
			}
		}
	}
	if !author || !committer {
		return commit{}, errHistory
	}
	return c, nil
}

func (r repository) changed(ctx context.Context, oid, parent string) ([]Change, error) {
	args := []string{"diff-tree", "--no-commit-id", "--no-abbrev", "--no-renames", "--no-ext-diff", "--no-textconv", "--ignore-submodules=none", "--raw", "-r", "-z"}
	if parent == "" {
		args = append(args, "--root")
	} else {
		args = append(args, parent)
	}
	data, err := r.git(ctx, "", maxMetadata, append(args, oid, "--")...)
	if err != nil {
		return nil, err
	}
	var out []Change
	for len(data) > 0 {
		header, rest, ok := bytes.Cut(data, []byte{0})
		file, rest, found := bytes.Cut(rest, []byte{0})
		fields := strings.Fields(string(header))
		if !ok || !found || len(file) == 0 || len(fields) != 5 || !objectID.MatchString(fields[2]) || !objectID.MatchString(fields[3]) {
			return nil, errHistory
		}
		c := Change{Commit: oid, Path: string(file), OldOID: fields[2], NewOID: fields[3]}
		if strings.Trim(c.OldOID, "0") == "" {
			c.OldOID = ""
		}
		if strings.Trim(c.NewOID, "0") == "" {
			c.NewOID = ""
		}
		out = append(out, c)
		if len(out) > maxChanges {
			return nil, errLimit
		}
		data = rest
	}
	return out, nil
}

func (r repository) loadBlobs(ctx context.Context, changes []Change) error {
	var ids []string
	seen := make(map[string]bool)
	for _, change := range changes {
		for _, oid := range []string{change.OldOID, change.NewOID} {
			if oid != "" && !seen[oid] {
				ids = append(ids, oid)
				seen[oid] = true
			}
		}
	}
	objects, err := r.objects(ctx, "blob", ids, maxBytes)
	if err != nil {
		return err
	}
	total := 0
	for i, c := range changes {
		changes[i].Before, changes[i].After = objects[c.OldOID], objects[c.NewOID]
		total += len(changes[i].Before) + len(changes[i].After)
		if total > maxBytes {
			return errLimit
		}
	}
	return nil
}

func (r repository) signature(ctx context.Context, oid, email string) bool {
	data, err := r.git(ctx, "", 65536, "log", "-1", "--no-patch", "--format=%G?%x00%GT%x00%GS", oid, "--")
	if err != nil {
		return false
	}
	fields := strings.Split(strings.TrimSuffix(string(data), "\n"), "\x00")
	if len(fields) != 3 || fields[0] != "G" || (fields[1] != "fully" && fields[1] != "ultimate") {
		return false
	}
	signer := fields[2]
	if _, tail, ok := strings.Cut(signer, "<"); ok && strings.HasSuffix(tail, ">") {
		signer = strings.TrimSuffix(tail, ">")
	}
	return email != "" && strings.EqualFold(signer, email)
}

func (r repository) trustedConfig(ctx context.Context) bool {
	data, err := r.git(ctx, "", maxMetadata, "config", "--show-scope", "--name-only", "-z", "--list")
	if err != nil {
		return false
	}
	fields := strings.Split(string(data), "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] != "system" && fields[i] != "global" && strings.HasPrefix(strings.ToLower(fields[i+1]), "gpg.") {
			return false
		}
	}
	return true
}

func sensitive(file string) bool {
	lower := strings.ToLower(file)
	switch path.Base(lower) {
	case "jenkinsfile", ".gitlab-ci.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".travis.yml", "codeowners", ".gitmodules", ".gitattributes", "action.yml", "action.yaml", "cloudbuild.yaml", "buildspec.yml":
		return true
	}
	for _, prefix := range []string{".github/workflows/", ".github/actions/", ".gitlab/ci/", ".circleci/", ".buildkite/", ".husky/", ".nullify/"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func (r repository) inspect(ctx context.Context, p Policy, updates []Update) (findings []Finding, changes []Change, err error) {
	commits, err := r.commits(ctx, updates)
	if err != nil {
		return nil, nil, err
	}
	raw, err := r.objects(ctx, "commit", commits, maxMetadata)
	if err != nil {
		return nil, nil, err
	}
	trusted := p.Signatures.Enabled() && r.trustedConfig(ctx)
	content := p.Secrets.Enabled() || p.CodeVulns.Enabled() || p.Packages.Enabled() || p.Dependencies.Enabled() || p.Integrity.Enabled()
	var messages []Change
	for _, oid := range commits {
		c, err := parseCommit(raw[oid])
		if err != nil {
			return findings, nil, err
		}
		if p.Author.Enabled() && !employee(c.author, p.Domains) {
			findings = append(findings, Finding{"author", fmt.Sprintf("Commit %.12s has an unapproved author domain.", oid)})
		}
		if p.Committer.Enabled() && !employee(c.committer, p.Domains) {
			findings = append(findings, Finding{"committer", fmt.Sprintf("Commit %.12s has an unapproved committer domain.", oid)})
		}
		if p.Signatures.Enabled() && (!trusted || !r.signature(ctx, oid, c.committer)) {
			findings = append(findings, Finding{"signatures", fmt.Sprintf("Commit %.12s lacks a trusted signature for its committer.", oid)})
		}
		if !content && !p.Automation.Enabled() {
			continue
		}
		files, err := r.changed(ctx, oid, c.parent)
		if err != nil {
			return findings, nil, err
		}
		if len(changes)+len(files) > maxChanges {
			return findings, nil, errLimit
		}
		changes = append(changes, files...)
		for _, file := range files {
			if sensitive(file.Path) {
				findings = append(findings, Finding{"automation", fmt.Sprintf("Commit %.12s changes automation or security controls.", oid)})
				break
			}
		}
		if p.Secrets.Enabled() {
			messages = append(messages, Change{Commit: oid, Path: "COMMIT_EDITMSG", NewOID: oid, After: c.message})
		}
	}
	if p.Secrets.Enabled() {
		tags, err := r.tagMessages(ctx, updates)
		if err != nil {
			return findings, nil, err
		}
		messages = append(messages, tags...)
	}
	if content {
		if err := r.loadBlobs(ctx, changes); err != nil {
			return findings, nil, err
		}
	}
	return findings, append(changes, messages...), nil
}

func (r repository) tagMessages(ctx context.Context, updates []Update) ([]Change, error) {
	var ids []string
	for _, u := range updates {
		if !u.Delete() {
			ids = append(ids, u.New)
		}
	}
	seen := make(map[string]bool)
	var changes []Change
	remaining := maxMetadata
	for depth := 0; len(ids) != 0; depth++ {
		if depth > 16 {
			return nil, errLimit
		}
		data, err := r.git(ctx, strings.Join(ids, "\n")+"\n", maxMetadata, "cat-file", "--batch-check=%(objectname) %(objecttype)")
		if err != nil {
			return nil, err
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		if len(lines) != len(ids) {
			return nil, errHistory
		}
		var tags []string
		for i, id := range ids {
			switch lines[i] {
			case id + " commit":
			case id + " tag":
				if !seen[id] {
					seen[id] = true
					tags = append(tags, id)
				}
			default:
				return nil, errHistory
			}
		}
		raw, err := r.objects(ctx, "tag", tags, remaining)
		if err != nil {
			return nil, err
		}
		ids = nil
		for _, tag := range tags {
			remaining -= len(raw[tag])
			line, _, ok := bytes.Cut(raw[tag], []byte("\n"))
			target, found := strings.CutPrefix(string(line), "object ")
			if !ok || !found || !objectID.MatchString(target) {
				return nil, errHistory
			}
			ids = append(ids, target)
			changes = append(changes, Change{Path: "TAG_EDITMSG", Commit: tag, NewOID: tag, After: raw[tag]})
		}
	}
	return changes, nil
}
