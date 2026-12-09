package lib

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// DetectRepoFromGit reads the git remote origin URL of the repository around
// the working directory and extracts the repository name.
func DetectRepoFromGit() string {
	if gitConfig := findGitConfig(); gitConfig != "" {
		return ParseRepoFromGitConfig(gitConfig)
	}
	return ""
}

// DetectRepoFullNameFromGit returns the repository path from the git origin.
func DetectRepoFullNameFromGit() string {
	return ExtractRepoFullName(OriginURL(findGitConfig()))
}

// DetectOwnerFromGit reads the git remote origin URL of the repository around
// the working directory and extracts the organization that owns it.
func DetectOwnerFromGit() string {
	if gitConfig := findGitConfig(); gitConfig != "" {
		return ExtractRepoOwner(OriginURL(gitConfig))
	}
	return ""
}

func findGitConfig() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}

	for {
		if _, commonDir, ok := GitDirs(filepath.Join(dir, ".git")); ok {
			gitConfig := filepath.Join(commonDir, "config")
			if _, err := os.Stat(gitConfig); err == nil {
				return gitConfig
			}
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// maxGitFileBytes is the largest git file that ReadGitFile reads.
const maxGitFileBytes = 1 << 20

// ErrGitFile means a git file is a symbolic link that ReadGitFile refuses, is not a regular file, or is larger than
// the read functions read.
var ErrGitFile = errors.New("not a small regular git file")

// ReadGitFile reads a file of a git repository, such as HEAD, config or the .git file of a worktree. It refuses a
// symbolic link, a file that is not regular, such as a pipe or a device, and a file larger than 1 MiB, so that a
// repository that the user does not trust yet cannot make the CLI wait or use all memory.
func ReadGitFile(path string) ([]byte, error) {
	return readSmallRegularFile(path, false)
}

// ReadLinkedGitFile reads a git config file as git does: it follows symbolic links. It refuses a file that is not
// regular and a file larger than 1 MiB, as ReadGitFile does.
func ReadLinkedGitFile(path string) ([]byte, error) {
	return readSmallRegularFile(path, true)
}

// readSmallRegularFile checks the file before it opens it, so that it does not open a device. A file can change
// into a named pipe or a link after the check, so it opens the file without waiting for a writer and without
// following a link when follow is false (see openNoWait), and checks the open file again before it reads it.
func readSmallRegularFile(path string, follow bool) ([]byte, error) {
	stat := os.Lstat
	if follow {
		stat = os.Stat
	}
	info, err := stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxGitFileBytes {
		return nil, fmt.Errorf("%w: %s", ErrGitFile, path)
	}

	f, err := openNoWait(path, follow)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || opened.Size() > maxGitFileBytes || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%w: %s changed while it was opened", ErrGitFile, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxGitFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxGitFileBytes {
		return nil, fmt.Errorf("%w: %s", ErrGitFile, path)
	}
	return data, nil
}

// GitDirs returns the git folder and the common folder of the repository whose .git is at dotGit. In a plain clone
// .git is a folder and both are that folder. In a linked worktree or a submodule .git is a file that names the git
// folder, and a worktree's git folder names the common folder, which holds the config, in its commondir file. ok is
// false when dotGit names no repository.
func GitDirs(dotGit string) (gitDir, commonDir string, ok bool) {
	info, err := os.Stat(dotGit)
	if err != nil {
		return "", "", false
	}
	if info.IsDir() {
		return dotGit, dotGit, true
	}

	data, err := ReadGitFile(dotGit)
	if err != nil {
		return "", "", false
	}
	target, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
	if !ok {
		return "", "", false
	}
	gitDir = strings.TrimSpace(target)
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(filepath.Dir(dotGit), gitDir)
	}

	common, err := ReadGitFile(filepath.Join(gitDir, "commondir"))
	if err != nil {
		return gitDir, gitDir, true
	}
	commonDir = strings.TrimSpace(string(common))
	if !filepath.IsAbs(commonDir) {
		commonDir = filepath.Join(gitDir, commonDir)
	}
	return gitDir, filepath.Clean(commonDir), true
}

// ParseRepoFromGitConfig extracts the repo name from a .git/config file.
func ParseRepoFromGitConfig(path string) string {
	if url := OriginURL(path); url != "" {
		return ExtractRepoName(url)
	}
	return ""
}

// OriginURL returns the url of remote "origin" in a git config file, or "" when the file cannot be read with
// ReadGitFile or names no origin.
func OriginURL(path string) string {
	data, err := ReadGitFile(path)
	if err != nil {
		return ""
	}

	inOrigin := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inOrigin = line == `[remote "origin"]`
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if inOrigin && ok && strings.TrimSpace(key) == "url" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// ExtractRepoName extracts the repository name from a git remote URL.
// Handles both SSH (git@github.com:org/repo.git) and HTTPS (https://github.com/org/repo.git) formats.
func ExtractRepoName(remoteURL string) string {
	remoteURL = strings.TrimSuffix(remoteURL, ".git")

	if strings.Contains(remoteURL, ":") && strings.HasPrefix(remoteURL, "git@") {
		parts := strings.SplitN(remoteURL, ":", 2)
		if len(parts) == 2 {
			pathParts := strings.Split(parts[1], "/")
			if len(pathParts) > 0 {
				return pathParts[len(pathParts)-1]
			}
		}
	}

	parts := strings.Split(remoteURL, "/")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}

	return ""
}

// ExtractRepoOwner extracts the owning organization from a git remote URL: the
// first path segment after the host, which is the GitHub org, GitLab group,
// Bitbucket workspace or Azure DevOps organization. Handles SCP-style SSH
// (git@github.com:org/repo.git), ssh:// and https:// forms, and Azure's
// "v3/" SSH prefix. Returns "" when the URL names no owner.
func ExtractRepoOwner(remoteURL string) string {
	remoteURL = strings.TrimSpace(remoteURL)

	var path string
	if i := strings.Index(remoteURL, "://"); i >= 0 {
		rest := remoteURL[i+3:]
		slash := strings.Index(rest, "/")
		if slash < 0 {
			return ""
		}
		path = rest[slash+1:]
	} else if at := strings.Index(remoteURL, ":"); at >= 0 && !strings.Contains(remoteURL[:at], "/") {
		path = remoteURL[at+1:]
	} else {
		return ""
	}

	segments := strings.Split(strings.Trim(path, "/"), "/")
	if len(segments) > 1 && segments[0] == "v3" && strings.Contains(remoteURL, "dev.azure.com") {
		segments = segments[1:]
	}
	if len(segments) < 2 || segments[0] == "" {
		return ""
	}
	return segments[0]
}

// ExtractRepoFullName extracts the path of the repository from a git remote URL:
// owner/name for most hosts. It returns an empty string for an empty URL.
func ExtractRepoFullName(remoteURL string) string {
	remoteURL = strings.TrimSuffix(remoteURL, ".git")

	if strings.HasPrefix(remoteURL, "git@") {
		_, path, _ := strings.Cut(remoteURL, ":")
		return path
	}

	parsed, err := url.Parse(remoteURL)
	if err != nil {
		return ExtractRepoName(remoteURL)
	}
	return strings.Trim(parsed.Path, "/")
}

// ValidateGitRef rejects a revision that Git can read as an option.
func ValidateGitRef(ref string) error {
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("%w: %q", ErrGitRefOption, ref)
	}
	return nil
}
