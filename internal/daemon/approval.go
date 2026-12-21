package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"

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
		return o.ID != agentlink.OptionRejectOnce && o.ID != agentlink.OptionRejectAlways
	})
}

// realPath returns the path that a write to path changes after symbolic
// links resolve, or "" when it is path itself. For a file that does not
// exist yet, the links of its folder resolve.
func realPath(path string) string {
	if !filepath.IsAbs(path) {
		return ""
	}
	clean := filepath.Clean(path)
	real, err := filepath.EvalSymlinks(clean)
	if os.IsNotExist(err) {
		var dir string
		if dir, err = filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
			real = filepath.Join(dir, filepath.Base(clean))
		}
	}
	if err != nil || real == clean {
		return ""
	}
	return real
}
