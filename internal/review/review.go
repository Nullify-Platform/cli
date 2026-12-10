// Package review builds a security review of a local change for the Nullify chat and collects the findings that the
// chat agent submits through the review_finding and review_finish local tools.
//
// Resolve finds the change, Build makes the bounded review message, a Collector serves the review tools of one turn,
// and ExitCode and Render turn its Result into an exit code and a report.
package review

// ScopeOptions selects the change to review.
type ScopeOptions struct {
	// Base is the base ref. Empty means the CI base in CI, else merge-base(origin/HEAD, HEAD).
	Base string
	// Head is the head ref. Empty means the working tree, so uncommitted work is reviewed. In CI, empty means the
	// CI head commit.
	Head string
	// Staged reviews the index instead of the working tree.
	Staged bool
	// Paths limits the review to these path globs, relative to the repository root. Empty means every changed path.
	Paths []string
}

// Reasons why the content of a changed file is not sent. Lockfiles are summarised as dependency changes.
const (
	WithheldSensitive  = "sensitive name"
	WithheldBinary     = "binary"
	WithheldGenerated  = "generated or vendored"
	WithheldLockfile   = "lockfile"
	WithheldTooLarge   = "too large"
	WithheldUnreadable = "not readable"
)

// ChangedFile is one file of the change.
type ChangedFile struct {
	Path string
	// From is the old path of a renamed or copied file.
	From string
	// Status is the git status letter: A, M, D, R, C or T. A file that git does not track yet is A.
	Status  string
	Added   int
	Removed int
	// Withheld is why the content is not sent, for example "sensitive name", "generated", "binary". Empty means sent.
	Withheld string
}

// DependencyChange is one dependency that a changed lockfile adds, bumps or removes.
type DependencyChange struct {
	Ecosystem       string `json:"ecosystem"`
	Name            string `json:"name"`
	Version         string `json:"version,omitempty"`
	PreviousVersion string `json:"previousVersion,omitempty"`
	// Kind is added, bumped or removed.
	Kind string `json:"kind"`
	File string `json:"file"`
}

// Scope is the resolved change.
type Scope struct {
	Dir  string
	Repo string
	// Branch is the checked-out branch, or "" for a detached HEAD.
	Branch string
	// Base is the commit of the base ref.
	Base string
	// Head is the head commit, or "" when the working tree or the index is reviewed.
	Head string
	// Staged is set when the index is reviewed.
	Staged    bool
	MergeBase string
	PR        int
	Files     []ChangedFile
	// Dependencies are the dependency changes of the changed lockfiles.
	Dependencies []DependencyChange

	patches map[string]string
	changed map[string]map[int]bool
}

// HeadLabel returns the head for people: the head commit, "staged changes" or "working tree".
func (s Scope) HeadLabel() string {
	switch {
	case s.Head != "":
		return s.Head
	case s.Staged:
		return "staged changes"
	default:
		return "working tree"
	}
}

// SecretHit is one local secrets scanner hit on an added line. It never holds the secret value.
type SecretHit struct {
	RuleID string `json:"ruleId"`
	File   string `json:"file"`
	Line   int    `json:"line"`
}

// Message is the review message and what the local scan found.
type Message struct {
	Text         string
	LocalSecrets []SecretHit
	// ContextErr is why the Nullify context is missing or incomplete, or nil. The message says so too.
	ContextErr error
}
