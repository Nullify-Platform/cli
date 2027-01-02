package gitfirewall

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"

	"github.com/nullify-platform/cli/internal/gitsafe"
)

const (
	maxCommits     = 512
	maxChanges     = 5000
	maxChangeBytes = 64 << 20
	maxScanBytes   = 256 << 20
	maxMetadata    = 8 << 20
	maxFetches     = 3
)

var (
	errHistory    = errors.New("cannot read the complete outgoing Git history")
	errLimit      = errors.New("outgoing history exceeds the scan limits")
	errCommits    = fmt.Errorf("%w: more than %d commits are on no branch or tag of the push destination. Run 'git fetch' for that remote if it changed, or push the older commits first", errLimit, maxCommits)
	errRemoteRefs = fmt.Errorf("%w: more than %d commits can be new, and Git cannot read the branches of the push destination. Check that 'git ls-remote' works for it without a prompt, then push again", errLimit, maxCommits)
	errInput      = errors.New("invalid Git pre-push input")
	objectID      = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)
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
}

type destinationKey struct{}

// WithDestination returns a context for a push to an address. The check skips the commits that the address already has,
// as its own refs show. Without an address, or when the refs cannot be read, it skips only the commits of the old tip.
func WithDestination(ctx context.Context, address string) context.Context {
	return context.WithValue(ctx, destinationKey{}, address)
}

func (r repository) git(ctx context.Context, input string, limit int, args ...string) ([]byte, error) {
	var data []byte
	err := r.readGit(ctx, input, func(reader io.Reader) error {
		var err error
		data, err = io.ReadAll(io.LimitReader(reader, int64(limit)+1))
		if err != nil || len(data) > limit {
			return errLimit
		}
		return nil
	}, args...)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func (r repository) readGit(ctx context.Context, input string, read func(io.Reader) error, args ...string) error {
	prefix := append([]string{"-C", r.dir, "--no-replace-objects", "-c", "core.commitGraph=false"}, r.opts...)
	cmd := exec.CommandContext(ctx, gitExecutable(ctx), append(prefix, args...)...)
	env := slices.DeleteFunc(os.Environ(), func(v string) bool {
		return strings.HasPrefix(strings.ToUpper(v), "NULLIFY_")
	})
	cmd.Env = append(append(env, gitsafe.Env...), "GIT_NO_LAZY_FETCH=1", "GIT_GRAFT_FILE="+os.DevNull, "GIT_SHALLOW_FILE=", "LC_ALL=C")
	cmd.Stdin = strings.NewReader(input)
	reader, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return errHistory
	}
	if err := read(reader); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	if cmd.Wait() != nil || ctx.Err() != nil {
		return errHistory
	}
	return nil
}

func (r repository) commits(ctx context.Context, updates []Update) ([]string, error) {
	var tips, known []string
	for _, u := range updates {
		if u.Delete() {
			continue
		}
		if !objectID.MatchString(u.New) || !objectID.MatchString(u.Old) {
			return nil, errInput
		}
		tips = append(tips, u.New+"^{commit}")
		if !u.Create() {
			known = append(known, u.Old+"^{commit}")
		}
	}
	if len(tips) == 0 {
		return nil, nil
	}

	var commits []string
	var err error
	if r.receive {
		commits, err = r.outgoing(ctx, tips, known, "--not", "--all")
	} else {
		commits, err = r.unpublished(ctx, tips, known)
	}
	if err == nil && len(commits) > maxCommits {
		return nil, errCommits
	}
	return commits, err
}

// outgoing lists at most maxCommits+1 commits that the tips reach and the known objects do not.
func (r repository) outgoing(ctx context.Context, tips, known []string, args ...string) ([]string, error) {
	var input strings.Builder
	for _, tip := range tips {
		input.WriteString(tip + "\n")
	}
	for _, oid := range known {
		input.WriteString("^" + oid + "\n")
	}
	args = append([]string{"rev-list", "--topo-order", "--max-count=" + strconv.Itoa(maxCommits+1), "--stdin"}, args...)
	data, err := r.git(ctx, input.String(), maxMetadata, args...)
	if err != nil {
		return nil, err
	}
	commits := strings.Fields(string(data))
	if slices.ContainsFunc(commits, func(oid string) bool { return !objectID.MatchString(oid) }) {
		return nil, errHistory
	}
	return commits, nil
}

// unpublished lists the commits that no ref of the push destination has. The remote-tracking refs can be old, forged or
// of a different remote, so they only show when it is useful to ask the destination. A new branch in a folder on this
// computer is the exception: it leaves out every commit that a remote-tracking ref has.
func (r repository) unpublished(ctx context.Context, tips, known []string) ([]string, error) {
	commits, err := r.outgoing(ctx, tips, known)
	if err != nil {
		return nil, err
	}
	untracked, err := r.outgoing(ctx, tips, known, "--not", "--remotes")
	if err != nil || slices.Equal(commits, untracked) && len(commits) <= maxCommits {
		return commits, err
	}

	address, _ := ctx.Value(destinationKey{}).(string)
	if LocalPath(address) && len(known) == 0 {
		return untracked, nil
	}
	git := localGit{dir: r.dir}
	refs, err := git.remoteRefs(ctx, address)
	if err != nil && len(commits) > maxCommits {
		return nil, errRemoteRefs
	}
	if err != nil {
		return commits, nil
	}
	for range maxFetches + 1 {
		published, missing, err := r.published(ctx, refs)
		if err != nil {
			return nil, err
		}
		if commits, err = r.outgoing(ctx, tips, append(slices.Clone(known), published...)); err != nil {
			return nil, err
		}
		i := slices.IndexFunc(commits, func(oid string) bool { return !slices.Contains(untracked, oid) })
		if i < 0 {
			break
		}
		branch := r.movedBranch(ctx, commits[i], refs, missing)
		if branch == "" || git.fetch(ctx, address, branch) != nil {
			break
		}
	}
	return commits, nil
}

// published returns the commits of the destination branches and tags that this repository has, and the refs whose
// object it lacks.
func (r repository) published(ctx context.Context, refs map[string]string) (commits []string, missing map[string]bool, err error) {
	names := slices.DeleteFunc(slices.Sorted(maps.Keys(refs)), func(name string) bool { return name == "HEAD" })
	if len(names) == 0 {
		return nil, nil, nil
	}
	var input strings.Builder
	for _, name := range names {
		input.WriteString(refs[name] + "\n")
	}
	data, err := r.git(ctx, input.String(), maxMetadata, "cat-file", "--batch-check=%(objectname) %(objecttype)")
	if err != nil {
		return nil, nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != len(names) {
		return nil, nil, errHistory
	}
	missing = map[string]bool{}
	for i, name := range names {
		switch lines[i] {
		case refs[name] + " commit":
			commits = append(commits, refs[name])
		case refs[name] + " missing":
			missing[name] = true
		}
	}
	return commits, missing, nil
}

// movedBranch returns a branch of the destination whose object this repository lacks and whose remote-tracking ref has
// the commit. It prefers the default branch.
func (r repository) movedBranch(ctx context.Context, oid string, refs map[string]string, missing map[string]bool) string {
	data, err := r.git(ctx, "", maxMetadata, "for-each-ref", "--format=%(refname)", "--contains="+oid, "refs/remotes")
	if err != nil {
		return ""
	}
	moved := ""
	for ref := range strings.FieldsSeq(string(data)) {
		name := strings.TrimPrefix(ref, "refs/remotes/")
		for i := range len(name) {
			if branch := "refs/heads/" + name[i+1:]; name[i] == '/' && missing[branch] && (moved == "" || refs[branch] == refs["HEAD"]) {
				moved = branch
			}
		}
	}
	return moved
}

func (r repository) objects(ctx context.Context, kind string, oids []string, limit int) (map[string][]byte, error) {
	out := make(map[string][]byte, len(oids))
	if len(oids) == 0 {
		return out, nil
	}
	err := r.readGit(ctx, strings.Join(oids, "\n")+"\n", func(reader io.Reader) error {
		return readObjects(ctx, bufio.NewReader(reader), kind, oids, limit, out)
	}, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	return out, nil
}

func readObjects(ctx context.Context, reader *bufio.Reader, kind string, oids []string, remaining int, out map[string][]byte) error {
	for _, oid := range oids {
		if ctx.Err() != nil {
			return errHistory
		}
		header, err := reader.ReadSlice('\n')
		fields := strings.Fields(string(header))
		if err != nil || len(fields) != 3 || fields[0] != oid || fields[1] != kind {
			return errHistory
		}
		n, err := strconv.Atoi(fields[2])
		if err != nil || n < 0 {
			return errHistory
		}
		if kind != "blob" {
			remaining -= len(header) + 1
		}
		if n > remaining || n > maxChangeBytes {
			return errLimit
		}
		remaining -= n
		data := make([]byte, n)
		if _, err := io.ReadFull(reader, data); err != nil {
			return errHistory
		}
		if end, err := reader.ReadByte(); err != nil || end != '\n' || !matchesGitObject(kind, oid, data) {
			return errHistory
		}
		out[oid] = data
	}
	if _, err := reader.ReadByte(); err != io.EOF || ctx.Err() != nil {
		return errHistory
	}
	return nil
}

type commit struct {
	parents           []string
	author, committer string
	message           []byte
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
			c.parents = append(c.parents, value)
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

// changed lists the files that a commit changes. For a merge, these are the files that differ from every parent, because
// the other files come unchanged from a parent, which the destination has or the push includes.
func (r repository) changed(ctx context.Context, oid string, parents []string) ([]Change, error) {
	args := []string{"diff-tree", "--no-commit-id", "--no-abbrev", "--no-renames", "--no-ext-diff", "--no-textconv", "--ignore-submodules=none", "--raw", "-r", "-z"}
	switch len(parents) {
	case 0:
		args = append(args, "--root")
	case 1:
		args = append(args, parents[0])
	default:
		args = append(args, "-c")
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
		sides := max(len(parents), 1)
		if !ok || !found || len(file) == 0 || len(fields) != 2*sides+3 || !objectID.MatchString(fields[sides+1]) || !objectID.MatchString(fields[2*sides+1]) {
			return nil, errHistory
		}
		c := Change{Commit: oid, Path: string(file), OldOID: blobID(fields[0], fields[sides+1]), NewOID: blobID(fields[sides], fields[2*sides+1])}
		out = append(out, c)
		if len(out) > maxChanges {
			return nil, errLimit
		}
		data = rest
	}
	return out, nil
}

// blobID returns the object of one side of a raw diff entry. It is empty when that side has no file: the file does not
// exist there, or it is a submodule, whose commit is in a different repository.
func blobID(mode, oid string) string {
	if strings.TrimLeft(mode, ":") == "160000" || strings.Trim(oid, "0") == "" {
		return ""
	}
	return oid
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
	objects, err := r.objects(ctx, "blob", ids, maxScanBytes)
	if err != nil {
		return err
	}
	return attachBlobs(changes, objects, maxChangeBytes, maxScanBytes)
}

func attachBlobs(changes []Change, objects map[string][]byte, perChange, remaining int) error {
	for i, c := range changes {
		before, after := objects[c.OldOID], objects[c.NewOID]
		if c.OldOID != "" && before == nil || c.NewOID != "" && after == nil {
			return errHistory
		}
		size := len(before) + len(after)
		if size > perChange || size > remaining {
			return errLimit
		}
		remaining -= size
		changes[i].Before, changes[i].After = before, after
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
		files, err := r.changed(ctx, oid, c.parents)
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
