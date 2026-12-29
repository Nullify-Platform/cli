package pkgpolicy

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// version is a version number with its release numbers. A pre-release, such as 1.0.0-beta.1, 2.0rc1 or 3.0.dev2,
// sorts before its release.
type version struct {
	nums []int
	rest string // what follows the release numbers, lower case
	pre  bool
}

func parseVersion(s string) (version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	i := 0
	for i < len(s) && (s[i] == '.' || (s[i] >= '0' && s[i] <= '9')) {
		i++
	}
	release := strings.TrimRight(s[:i], ".")
	if release == "" {
		return version{}, false
	}
	var v version
	for _, part := range strings.Split(release, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return version{}, false
		}
		v.nums = append(v.nums, n)
	}
	v.rest = strings.ToLower(s[len(release):])
	v.pre = v.rest != "" && !strings.HasPrefix(v.rest, "+") && !strings.Contains(v.rest, "post")
	return v, true
}

func (v version) num(i int) int {
	if i < len(v.nums) {
		return v.nums[i]
	}
	return 0
}

func compareVersions(a, b version) int {
	for i := range max(len(a.nums), len(b.nums)) {
		if a.num(i) != b.num(i) {
			if a.num(i) < b.num(i) {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.pre && !b.pre:
		return -1
	case !a.pre && b.pre:
		return 1
	case a.rest == b.rest:
		return 0
	case !a.pre && len(a.rest) != len(b.rest):
		if len(a.rest) < len(b.rest) {
			return -1
		}
		return 1
	case a.rest < b.rest:
		return -1
	default:
		return 1
	}
}

// NearestVersions returns the versions of candidates without duplicates, the nearest to from first: the same major
// number before the same minor number, and the newer of two that are equally near. It leaves out from itself, a
// candidate that is not a version number, and a pre-release unless from is one. When from is not a version
// number, the newest comes first.
func NearestVersions(from string, candidates []string) []string {
	target, known := parseVersion(from)
	type entry struct {
		raw string
		v   version
	}
	var entries []entry
	seen := map[string]bool{from: true}
	for _, raw := range candidates {
		v, ok := parseVersion(raw)
		if !ok || seen[raw] || (v.pre && !target.pre) {
			continue
		}
		seen[raw] = true
		entries = append(entries, entry{raw: raw, v: v})
	}

	slices.SortStableFunc(entries, func(a, b entry) int {
		for i := 0; known && i < max(len(a.v.nums), len(b.v.nums), len(target.nums)); i++ {
			x, y, want := a.v.num(i), b.v.num(i), target.num(i)
			if d := cmp.Or(cmp.Compare(distance(x, want), distance(y, want)), cmp.Compare(y, x)); d != 0 {
				return d
			}
		}
		return compareVersions(b.v, a.v)
	})

	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.raw
	}
	return out
}

func distance(a, b int) int { return max(a-b, b-a) }

// comparator is one condition on a version. With prefix set, == and != compare only the first len(v.nums) numbers,
// as in ==1.2.* .
type comparator struct {
	op     string
	v      version
	prefix bool
}

func (c comparator) matches(v version) bool {
	if c.prefix {
		same := len(v.nums) >= len(c.v.nums)
		for i := range c.v.nums {
			same = same && v.num(i) == c.v.nums[i]
		}
		if c.op == "!=" {
			return !same
		}
		return same
	}
	d := compareVersions(v, c.v)
	switch c.op {
	case "<":
		return d < 0
	case "<=":
		return d <= 0
	case ">":
		return d > 0
	case ">=":
		return d >= 0
	case "!=":
		return d != 0
	default:
		return d == 0
	}
}

// versionRange is a set of alternatives; a version matches when it meets every comparator of one alternative.
type versionRange struct {
	alts       [][]comparator
	allowsPre  bool
	textual    string
	anyVersion bool
}

func (r versionRange) matches(v version) bool {
	if v.pre && !r.allowsPre {
		return false
	}
	for _, alt := range r.alts {
		ok := true
		for _, c := range alt {
			ok = ok && c.matches(v)
		}
		if ok {
			return true
		}
	}
	return false
}

// pick returns preferred when it matches, else the highest matching version.
func (r versionRange) pick(versions []string, preferred string) (string, bool) {
	if v, ok := parseVersion(preferred); ok && r.matches(v) {
		return preferred, true
	}
	best, bestRaw := version{}, ""
	for _, raw := range versions {
		v, ok := parseVersion(raw)
		if !ok || !r.matches(v) {
			continue
		}
		if bestRaw == "" || compareVersions(v, best) > 0 {
			best, bestRaw = v, raw
		}
	}
	return bestRaw, bestRaw != ""
}

var npmOperatorSpace = regexp.MustCompile(`(>=|<=|>|<|=|\^|~>|~)\s+`)

// parseNPMRange parses an npm semver range, such as ^1.2.3, ~1.2, 1.x, >=1 <2, 1.2.3 - 2 or ^1 || ^2. Poetry uses
// the same caret and tilde forms.
func parseNPMRange(s string) (versionRange, bool) {
	s = strings.TrimSpace(s)
	r := versionRange{textual: s, allowsPre: strings.Contains(s, "-") && !strings.Contains(s, " - ")}
	if s == "" || s == "*" || s == "x" || s == "X" {
		return versionRange{alts: [][]comparator{{}}, anyVersion: true, textual: s}, true
	}
	for _, part := range strings.Split(s, "||") {
		part = strings.TrimSpace(npmOperatorSpace.ReplaceAllString(part, "$1"))
		var alt []comparator
		if lo, hi, ok := strings.Cut(part, " - "); ok {
			a, okA := npmComparators(">=", strings.TrimSpace(lo))
			b, okB := npmComparators("<=", strings.TrimSpace(hi))
			if !okA || !okB {
				return versionRange{}, false
			}
			alt = append(a, b...)
		} else {
			for _, tok := range strings.Fields(part) {
				op, rest := splitOperator(tok)
				cs, ok := npmComparators(op, rest)
				if !ok {
					return versionRange{}, false
				}
				alt = append(alt, cs...)
			}
		}
		r.alts = append(r.alts, alt)
	}
	return r, len(r.alts) > 0
}

func splitOperator(tok string) (op, rest string) {
	for _, o := range []string{">=", "<=", "~>", ">", "<", "=", "^", "~"} {
		if r, ok := strings.CutPrefix(tok, o); ok {
			return o, r
		}
	}
	return "", tok
}

// partial parses a version that may leave out numbers or use x or * for them. n is the count of numbers given.
func partial(s string) (nums [3]int, n int, rest string, ok bool) {
	s = strings.TrimPrefix(s, "v")
	core, pre, hasPre := strings.Cut(s, "-")
	core, _, _ = strings.Cut(core, "+")
	if hasPre {
		rest = "-" + pre
	}
	if core == "" || core == "*" || core == "x" || core == "X" {
		return nums, 0, "", true
	}
	parts := strings.Split(core, ".")
	if len(parts) > 3 {
		return nums, 0, "", false
	}
	for i, p := range parts {
		if p == "x" || p == "X" || p == "*" {
			return nums, i, "", true
		}
		v, err := strconv.Atoi(p)
		if err != nil {
			return nums, 0, "", false
		}
		nums[i] = v
		n = i + 1
	}
	return nums, n, rest, true
}

func npmComparators(op, s string) ([]comparator, bool) {
	nums, n, rest, ok := partial(s)
	if !ok {
		return nil, false
	}
	at := func(a, b, c int, pre string) version {
		return version{nums: []int{a, b, c}, rest: pre, pre: pre != ""}
	}
	lo := at(nums[0], nums[1], nums[2], rest)
	// upper returns the first version past the given numbers: 1.2 -> 1.3.0-0.
	upper := func(k int) version {
		switch k {
		case 1:
			return at(nums[0]+1, 0, 0, "-0")
		case 2:
			return at(nums[0], nums[1]+1, 0, "-0")
		default:
			return at(nums[0], nums[1], nums[2]+1, "-0")
		}
	}
	between := func(hi version) []comparator {
		return []comparator{{op: ">=", v: lo}, {op: "<", v: hi}}
	}
	if n == 0 {
		if op == "<" || op == ">" {
			return []comparator{{op: "<", v: at(0, 0, 0, "-0")}}, true
		}
		return []comparator{}, true
	}

	switch op {
	case "", "=":
		if n == 3 {
			return []comparator{{op: "==", v: lo}}, true
		}
		return between(upper(n)), true
	case "^":
		switch {
		case nums[0] > 0 || n == 1:
			return between(upper(1)), true
		case nums[1] > 0 || n == 2:
			return between(upper(2)), true
		default:
			return between(upper(3)), true
		}
	case "~", "~>":
		if n == 1 {
			return between(upper(1)), true
		}
		return between(upper(2)), true
	case ">":
		if n == 3 {
			return []comparator{{op: ">", v: lo}}, true
		}
		return []comparator{{op: ">=", v: upper(n)}}, true
	case ">=":
		return []comparator{{op: ">=", v: lo}}, true
	case "<":
		return []comparator{{op: "<", v: lo}}, true
	case "<=":
		if n == 3 {
			return []comparator{{op: "<=", v: lo}}, true
		}
		return []comparator{{op: "<", v: upper(n)}}, true
	}
	return nil, false
}

// parsePEP440 parses a Python version specifier, such as >=2.0,<3, ~=1.4.2, ==1.2.* or !=1.5. An empty specifier
// matches every version.
func parsePEP440(s string) (versionRange, bool) {
	s = strings.TrimSpace(s)
	r := versionRange{textual: s}
	var alt []comparator
	for _, clause := range strings.Split(s, ",") {
		clause = strings.TrimSpace(clause)
		if clause == "" {
			continue
		}
		op, rest := "", clause
		for _, o := range []string{"===", "~=", "==", "!=", "<=", ">=", "<", ">"} {
			if v, ok := strings.CutPrefix(clause, o); ok {
				op, rest = o, strings.TrimSpace(v)
				break
			}
		}
		if op == "" {
			return versionRange{}, false
		}
		if op == "===" {
			op = "=="
		}
		prefix := false
		if strings.HasSuffix(rest, ".*") && (op == "==" || op == "!=") {
			rest, prefix = strings.TrimSuffix(rest, ".*"), true
		}
		v, ok := parseVersion(rest)
		if !ok {
			return versionRange{}, false
		}
		r.allowsPre = r.allowsPre || v.pre
		if op == "~=" {
			if len(v.nums) < 2 {
				return versionRange{}, false
			}
			alt = append(alt, comparator{op: ">=", v: v},
				comparator{op: "==", v: version{nums: v.nums[:len(v.nums)-1]}, prefix: true})
			continue
		}
		alt = append(alt, comparator{op: op, v: v, prefix: prefix})
	}
	r.alts = [][]comparator{alt}
	r.anyVersion = len(alt) == 0
	return r, true
}

// parseCondaSpec parses a conda version: =1.26 matches 1.26.*, ==1.26.4 matches exactly, and >=, <, | and , work
// as in conda.
func parseCondaSpec(s string) (versionRange, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return versionRange{alts: [][]comparator{{}}, anyVersion: true, textual: s}, true
	}
	r := versionRange{textual: s}
	for _, part := range strings.Split(s, "|") {
		var alt []comparator
		for _, clause := range strings.Split(part, ",") {
			clause = strings.TrimSpace(clause)
			if v, ok := strings.CutPrefix(clause, "="); ok && !strings.HasPrefix(v, "=") {
				clause = "==" + strings.TrimSuffix(strings.TrimSuffix(v, "*"), ".") + ".*"
			} else if clause != "" && clause[0] >= '0' && clause[0] <= '9' {
				clause = "==" + clause
				if strings.HasSuffix(clause, "*") {
					clause = strings.TrimSuffix(strings.TrimSuffix(clause, "*"), ".") + ".*"
				}
			}
			pr, ok := parsePEP440(clause)
			if !ok {
				return versionRange{}, false
			}
			alt = append(alt, pr.alts[0]...)
			r.allowsPre = r.allowsPre || pr.allowsPre
		}
		r.alts = append(r.alts, alt)
	}
	return r, true
}

// rangeFor parses spec in the syntax of the ecosystem and of the file it came from.
func rangeFor(e Ecosystem, spec string) (versionRange, bool) {
	spec = strings.TrimSpace(spec)
	switch e {
	case EcosystemNPM:
		return parseNPMRange(spec)
	case EcosystemConda:
		return parseCondaSpec(spec)
	}
	if strings.HasPrefix(spec, "^") || (strings.HasPrefix(spec, "~") && !strings.HasPrefix(spec, "~=")) || spec == "*" {
		return parseNPMRange(spec)
	}
	if spec != "" && spec[0] >= '0' && spec[0] <= '9' {
		spec = "==" + spec
	}
	return parsePEP440(spec)
}

// MatchesNPMVersion checks a locked version against a manifest range without registry access.
func MatchesNPMVersion(spec, pinned string) bool {
	r, ok := parseNPMRange(spec)
	v, parsed := parseVersion(pinned)
	return ok && parsed && r.matches(v)
}
