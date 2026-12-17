// Command releaseversion prints the version of the next CLI release, or
// "undefined" when no release is due.
//
// It reads the commits of main after the tag of the latest release and the
// semantic version label of the pull request of each one. It does not compare
// times: a pull request that merges while a release builds is not in that
// release, and the next run must count it. It fails when it cannot tell
// whether a commit needs a release, so that no change stays out of the
// releases without a message.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// undefined is the output when no release is due.
const undefined = "undefined"

const noRelease = "no-release"

// levels are the labels that ask for a release, the highest first.
var levels = []string{"major", "minor", "patch"}

var versionTag = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

var (
	errNoPullRequest = errors.New("no merged pull request to main has this commit, so its release label is unknown")
	errLabels        = errors.New("a pull request needs exactly one of the labels major, minor, patch and no-release")
	errHistory       = errors.New("the latest release is not in the history of this commit")
	errTag           = errors.New("the tag of the latest release is not vMAJOR.MINOR.PATCH")
)

type pullRequest struct {
	Number   int     `json:"number"`
	Title    string  `json:"title"`
	MergedAt *string `json:"merged_at"`
	Base     struct {
		Ref string `json:"ref"`
	} `json:"base"`
	Labels []struct {
		Name string `json:"name"`
	} `json:"labels"`
}

// source reads the repository.
type source interface {
	// latestTag returns the tag of the latest published release.
	latestTag() (string, error)
	// commitsSince returns the commits of HEAD that tag does not contain.
	commitsSince(tag string) ([]string, error)
	pullRequests(commit string) ([]pullRequest, error)
	// tagOnAnotherCommit reports whether tag exists and does not name HEAD.
	tagOnAnotherCommit(tag string) (bool, error)
}

func main() {
	version, err := nextVersion(repository{name: os.Getenv("GITHUB_REPOSITORY")}, func(line string) { fmt.Fprintln(os.Stderr, line) })
	if err != nil {
		fmt.Fprintf(os.Stderr, "::error::%v\n", err)
		os.Exit(1)
	}
	fmt.Println(version)
}

// nextVersion returns the version after the latest release, from the highest
// label of the pull requests since its tag. A release that failed can leave a
// tag on another commit: that version is never used again. It reports each pull
// request to log.
func nextVersion(src source, log func(string)) (string, error) {
	tag, err := src.latestTag()
	if err != nil {
		return "", err
	}
	parts := versionTag.FindStringSubmatch(tag)
	if parts == nil {
		return "", fmt.Errorf("%w: %s", errTag, tag)
	}
	commits, err := src.commitsSince(tag)
	if err != nil {
		return "", err
	}

	highest := len(levels)
	var problems []error
	for _, commit := range commits {
		label, pr, err := releaseLabel(src, commit)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		log(fmt.Sprintf("%s #%d %s: %s", commit, pr.Number, label, pr.Title))
		if level := slices.Index(levels, label); level >= 0 {
			highest = min(highest, level)
		}
	}
	if err := errors.Join(problems...); err != nil {
		return "", err
	}
	if highest == len(levels) {
		log(fmt.Sprintf("no new version: no pull request since %s asks for a release", tag))
		return undefined, nil
	}

	numbers := make([]int, 3)
	for i := range numbers {
		if numbers[i], err = strconv.Atoi(parts[i+1]); err != nil {
			return "", fmt.Errorf("%w: %s", errTag, tag)
		}
	}
	numbers[highest]++
	clear(numbers[highest+1:])
	for {
		version := fmt.Sprintf("%d.%d.%d", numbers[0], numbers[1], numbers[2])
		taken, err := src.tagOnAnotherCommit("v" + version)
		if err != nil {
			return "", err
		}
		if !taken {
			return version, nil
		}
		log(fmt.Sprintf("v%s is a tag on another commit: using the next patch version", version))
		numbers[2]++
	}
}

func releaseLabel(src source, commit string) (string, pullRequest, error) {
	pulls, err := src.pullRequests(commit)
	if err != nil {
		return "", pullRequest{}, err
	}
	merged := slices.IndexFunc(pulls, func(pr pullRequest) bool { return pr.MergedAt != nil && pr.Base.Ref == "main" })
	if merged < 0 {
		return "", pullRequest{}, fmt.Errorf("%s: %w", commit, errNoPullRequest)
	}
	pr := pulls[merged]
	var found []string
	for _, label := range pr.Labels {
		if label.Name == noRelease || slices.Contains(levels, label.Name) {
			found = append(found, label.Name)
		}
	}
	if len(found) != 1 {
		return "", pr, fmt.Errorf("#%d: %w; it has %q", pr.Number, errLabels, found)
	}
	return found[0], pr, nil
}

// repository reads the checked out repository with git and its GitHub
// repository with gh.
type repository struct{ name string }

func (r repository) latestTag() (string, error) {
	out, err := run("gh", "api", "repos/"+r.name+"/releases/latest", "--jq", ".tag_name")
	return strings.TrimSpace(out), err
}

func (r repository) commitsSince(tag string) ([]string, error) {
	ref := "refs/tags/" + tag
	if _, err := run("git", "merge-base", "--is-ancestor", ref, "HEAD"); err != nil {
		if _, err := run("git", "merge-base", "--is-ancestor", "HEAD", ref); err == nil {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %s", errHistory, tag)
	}
	out, err := run("git", "rev-list", ref+"..HEAD")
	return strings.Fields(out), err
}

func (r repository) pullRequests(commit string) ([]pullRequest, error) {
	out, err := run("gh", "api", "repos/"+r.name+"/commits/"+commit+"/pulls")
	if err != nil {
		return nil, err
	}
	var pulls []pullRequest
	if err := json.Unmarshal([]byte(out), &pulls); err != nil {
		return nil, fmt.Errorf("decode the pull requests of %s: %w", commit, err)
	}
	return pulls, nil
}

func (r repository) tagOnAnotherCommit(tag string) (bool, error) {
	out, err := run("git", "tag", "--list", tag)
	if err != nil || strings.TrimSpace(out) == "" {
		return false, err
	}
	tagged, err := run("git", "rev-parse", "refs/tags/"+tag+"^{commit}")
	if err != nil {
		return false, err
	}
	head, err := run("git", "rev-parse", "HEAD")
	return tagged != head, err
}

func run(name string, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	command := exec.Command(name, args...)
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}
