package pkgpolicy

import (
	"encoding/json"
	"io"
	"strings"
)

// SchemaVersion is the version of the JSON shape of WriteJSON.
const SchemaVersion = 1

// Ruling is the stable verdict word for a package or a whole check, shared by the install guardrail of the chat, the
// agent hooks and the editor extension.
type Ruling string

const (
	// RulingAllow: the policy allows the package.
	RulingAllow Ruling = "allow"
	// RulingWarn: nothing to check against: the organisation has no package policy, or the policy does not cover the
	// ecosystem.
	RulingWarn Ruling = "warn"
	// RulingUnknown: the package could not be checked, or comes from a git host, URL or archive that the policy
	// cannot verify.
	RulingUnknown Ruling = "unknown"
	// RulingDeny: the policy blocks or hides the package.
	RulingDeny Ruling = "deny"
)

// Sources of a ruling.
const (
	SourcePolicy      = "policy"
	SourceNoPolicy    = "no-policy"
	SourceNotCovered  = "not-covered"
	SourceUnverified  = "unverified"
	SourceUnavailable = "unavailable"
)

// rank orders rulings from the least to the most strict.
var rank = map[Ruling]int{RulingAllow: 0, RulingWarn: 1, RulingUnknown: 2, RulingDeny: 3}

// Ruling returns the verdict word of the package.
func (v Verdict) Ruling() Ruling {
	switch v.Status {
	case StatusAllowed:
		return RulingAllow
	case StatusNoPolicy, StatusNotCovered:
		return RulingWarn
	case StatusBlocked:
		return RulingDeny
	}
	return RulingUnknown
}

// Source says where the ruling of the package comes from.
func (v Verdict) Source() string {
	switch v.Status {
	case StatusAllowed, StatusBlocked:
		return SourcePolicy
	case StatusNoPolicy:
		return SourceNoPolicy
	case StatusNotCovered:
		return SourceNotCovered
	case StatusUnverified:
		return SourceUnverified
	}
	return SourceUnavailable
}

// Ruling returns the strictest ruling of the report: deny, then unknown, then warn, then allow. An empty report is
// allow.
func (r Report) Ruling() Ruling {
	out := RulingAllow
	for _, v := range r.Verdicts {
		if rank[v.Ruling()] > rank[out] {
			out = v.Ruling()
		}
	}
	return out
}

// Unavailable is the value of the managed setting requiredGuardrails.packagePolicyUnavailable: what happens to a
// package whose ruling is unknown.
type Unavailable string

const (
	// UnavailableWarn lets an agent hook allow the package with a visible warning. The chat asks the user. It is the
	// default.
	UnavailableWarn Unavailable = "warn"
	// UnavailableAsk makes an agent hook ask the user. The chat asks the user.
	UnavailableAsk Unavailable = "ask"
	// UnavailableDeny refuses the package everywhere.
	UnavailableDeny Unavailable = "deny"
)

// Gate is what an agent hook does with a check.
type Gate string

const (
	// GateAllow lets the call run with no message.
	GateAllow Gate = "allow"
	// GateWarn lets the call run and shows a warning.
	GateWarn Gate = "warn"
	// GateAsk asks the user.
	GateAsk Gate = "ask"
	// GateDeny refuses the call.
	GateDeny Gate = "deny"
)

// HookGate returns what an agent hook does with the report under the managed setting unavailable. A deny ruling
// refuses. An unknown ruling refuses under UnavailableDeny; a package that the policy cannot verify asks, and a
// package that could not be checked asks under UnavailableAsk and warns otherwise. A warn ruling warns.
func (r Report) HookGate(unavailable Unavailable) Gate {
	gate := GateAllow
	raise := func(g Gate) {
		if gateRank[g] > gateRank[gate] {
			gate = g
		}
	}
	for _, v := range r.Verdicts {
		switch {
		case v.Ruling() == RulingDeny:
			raise(GateDeny)
		case v.Ruling() != RulingAllow && unavailable == UnavailableDeny:
			raise(GateDeny)
		case v.Ruling() != RulingAllow && (v.Status == StatusUnverified || unavailable == UnavailableAsk):
			raise(GateAsk)
		case v.Ruling() != RulingAllow, v.Reason != "":
			raise(GateWarn)
		}
	}
	return gate
}

var gateRank = map[Gate]int{GateAllow: 0, GateWarn: 1, GateAsk: 2, GateDeny: 3}

// PackageJSON is one package of the JSON shape of WriteJSON.
type PackageJSON struct {
	Ecosystem    string   `json:"ecosystem"`
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Verdict      Ruling   `json:"verdict"`
	Action       string   `json:"action"`
	Rule         string   `json:"rule"`
	Reasons      []string `json:"reasons"`
	ExceptionURL string   `json:"exceptionUrl"`
	Requestable  bool     `json:"requestable"`
	Source       string   `json:"source"`
}

// ReportJSON is the stable JSON shape of a check.
type ReportJSON struct {
	SchemaVersion int           `json:"schemaVersion"`
	Verdict       Ruling        `json:"verdict"`
	Packages      []PackageJSON `json:"packages"`
	Warnings      []string      `json:"warnings"`
}

// JSON returns the report in its stable JSON shape.
func (r Report) JSON() ReportJSON {
	doc := ReportJSON{SchemaVersion: SchemaVersion, Verdict: r.Ruling(), Packages: []PackageJSON{}, Warnings: []string{}}
	if r.DenyUnchecked && r.Outcome() == OutcomeBlocked {
		doc.Verdict = RulingDeny
	}
	if r.NoPolicyNote {
		doc.Warnings = append(doc.Warnings, noPolicyText)
	}
	for _, v := range r.Verdicts {
		p := PackageJSON{
			Ecosystem: string(v.Package.Ecosystem), Name: v.Package.Name, Version: v.Package.Version,
			Verdict: v.Ruling(), Action: v.Action, Rule: v.Rule, Reasons: []string{}, Requestable: v.Requestable,
			Source: v.Source(),
		}
		if p.Version == "" {
			p.Version = v.Package.Spec
		}
		for _, reason := range []string{v.Reason, v.Problem, v.Resolved} {
			if reason != "" {
				p.Reasons = append(p.Reasons, reason)
			}
		}
		if v.OpenRequest != nil {
			p.ExceptionURL = v.OpenRequest.URL
		}
		if v.Ruling() != RulingAllow {
			doc.Warnings = append(doc.Warnings, v.Line())
		}
		doc.Packages = append(doc.Packages, p)
	}
	return doc
}

// WriteJSON writes the report in its stable JSON shape.
func (r Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r.JSON())
}

// ParseUnavailable reads the managed setting requiredGuardrails.packagePolicyUnavailable. Empty is UnavailableWarn.
func ParseUnavailable(s string) (Unavailable, bool) {
	switch Unavailable(strings.TrimSpace(s)) {
	case "", UnavailableWarn:
		return UnavailableWarn, true
	case UnavailableAsk:
		return UnavailableAsk, true
	case UnavailableDeny:
		return UnavailableDeny, true
	}
	return "", false
}
