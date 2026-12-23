package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

// approvalMaxBytes is the largest change or tool input that an approval
// request carries. A larger one is left out, and the request says so.
const approvalMaxBytes = 1 << 20

// approvalTooLarge says that an approval request leaves out what, which is
// n bytes, and so offers only Deny.
func approvalTooLarge(what string, n int) string {
	return fmt.Sprintf("%s is %d bytes, over the %d byte limit of an approval, so this request leaves it out and offers only Deny.", what, n, approvalMaxBytes)
}

// withNote adds note to question on a new line.
func withNote(question, note string) string {
	if note == "" {
		return question
	}
	if question == "" {
		return note
	}
	return question + "\n" + note
}

// denyOnly keeps the options that refuse. A request that does not show all
// of what it asks for offers only these: nobody approves what they did not
// see.
func denyOnly(options []agentwire.RequestOption) []agentwire.RequestOption {
	return slices.DeleteFunc(slices.Clone(options), func(o agentwire.RequestOption) bool {
		return o.Kind != agentwire.OptionRejectOnce && o.Kind != agentwire.OptionRejectAlways
	})
}

// realPath returns the path that a write to path changes after symbolic
// links resolve, or "" when it is path itself. A link whose target does not
// exist yet resolves to that target, and for a file or folders that do not
// exist yet the links of the nearest folder that exists resolve. ok is
// false when where the write lands is not known for certain: path is not
// absolute, it or a link on the way has a ".." part, or its links cannot
// be read or followed.
func realPath(path string) (real string, ok bool) {
	if !filepath.IsAbs(path) || goesUp(path) {
		return "", false
	}
	clean := filepath.Clean(path)
	real, err := resolveLinks(clean, 0)
	if err != nil {
		return "", false
	}
	if real == clean {
		return "", true
	}
	return real, true
}

// goesUp reports whether path has a ".." part. A ".." after a link goes up
// from where that link points, which cleaning the text does not follow.
func goesUp(path string) bool {
	return slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "..")
}

// maxLinks bounds the links that resolveLinks follows, as the system does.
const maxLinks = 40

// resolveLinks resolves the links of the clean, absolute path, also a link
// whose target is missing and the folders above a part that is missing.
func resolveLinks(path string, links int) (string, error) {
	if links > maxLinks {
		return "", errors.New("too many links")
	}
	real, err := filepath.EvalSymlinks(path)
	if !os.IsNotExist(err) {
		return real, err
	}
	if target, err := os.Readlink(path); err == nil {
		if goesUp(target) {
			return "", fmt.Errorf("the link %s goes up a folder", path)
		}
		if !filepath.IsAbs(target) {
			dir, err := filepath.EvalSymlinks(filepath.Dir(path))
			if err != nil {
				return "", err
			}
			target = filepath.Join(dir, target)
		}
		return resolveLinks(filepath.Clean(target), links+1)
	}
	dir := filepath.Dir(path)
	if dir == path {
		return path, nil
	}
	real, err = resolveLinks(dir, links)
	if err != nil {
		return "", err
	}
	return filepath.Join(real, filepath.Base(path)), nil
}

// linkNote returns where a write to path lands and what a request says
// about it: that path is a link, or that where it lands is not known, which
// makes the request offer only Deny.
func linkNote(path string) (real, note string, known bool) {
	real, ok := realPath(path)
	switch {
	case !ok:
		return "", "This request cannot tell where the change to " + path + " lands, so it offers only Deny.", false
	case real != "":
		return real, path + " is a link: this changes " + real + ".", true
	}
	return "", "", true
}

// linkMoved reports an error when a write to path no longer lands where a
// request showed: at shown, or at path itself when shown is "".
func linkMoved(path, shown string) error {
	now, ok := realPath(path)
	switch {
	case !ok:
		return fmt.Errorf("%w: where the change to %s lands is no longer known; deny it, and the agent can ask again", ErrInvalidAction, path)
	case now != shown:
		if now == "" {
			now = path
		}
		return fmt.Errorf("%w: %s now changes %s, which this request did not show; deny it, and the agent can ask again", ErrInvalidAction, path, now)
	}
	return nil
}
