package settings

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Section is a group of settings that one API resource holds.
type Section struct {
	Name  string
	Short string

	readPath string
	settings func(document map[string]any) ([]Setting, error)
	requests func(document map[string]any, changes []Change) ([]Request, error)
}

// resource describes a settings resource that is one JSON object.
type resource struct {
	path      string
	writePath string
	method    string
	object    string
	wrapper   string
	fields    []Setting

	// carried names the stored fields that every write sends back, because the
	// API clears or requires them.
	carried []string

	// revision is the request field that takes the stored updatedAt, so a write
	// over a newer change is refused. unsaved is its value before the first save.
	revision string
	unsaved  any

	// expected maps a request field to the stored field whose value it repeats,
	// so a write over a newer change is refused.
	expected map[string]string

	// complete adds the request fields that follow from the stored fields and the
	// other request fields.
	complete func(stored, body map[string]any)

	// nested marks an API that holds each value and its lock under the field.
	nested bool
}

func (r resource) section(name, short string) Section {
	return Section{
		Name:     name,
		Short:    short,
		readPath: r.path,
		settings: r.settings,
		requests: r.requests,
	}
}

func (r resource) stored(document map[string]any) (map[string]any, error) {
	if r.object == "" {
		return document, nil
	}
	stored, ok := document[r.object].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: no %s", ErrUnreadable, r.object)
	}
	return stored, nil
}

func (r resource) settings(document map[string]any) ([]Setting, error) {
	stored, err := r.stored(document)
	if err != nil {
		return nil, err
	}

	settings := make([]Setting, len(r.fields))
	for i, field := range r.fields {
		field.Value = lookup(stored, cmp.Or(field.source, field.Key))
		if r.nested {
			view, ok := stored[field.Key].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%w: no %s", ErrUnreadable, field.Key)
			}
			field.Value = view["enabled"]
			field.Locked, _ = view["locked"].(bool)
			field.LockReason, _ = view["lockReason"].(string)
		}
		settings[i] = field
	}
	return settings, nil
}

// lookup returns the value at a path of field names with dots, or nil.
func lookup(object map[string]any, path string) any {
	name, rest, nested := strings.Cut(path, ".")
	if !nested {
		return object[name]
	}
	child, _ := object[name].(map[string]any)
	return lookup(child, rest)
}

func (r resource) requests(document map[string]any, changes []Change) ([]Request, error) {
	stored, err := r.stored(document)
	if err != nil {
		return nil, err
	}

	fields := map[string]any{}
	for _, name := range r.carried {
		if value, ok := stored[name]; ok && value != nil {
			fields[name] = value
		}
	}
	for _, change := range changes {
		fields[change.Key] = change.value
	}
	if r.complete != nil {
		r.complete(stored, fields)
	}

	body := fields
	if r.wrapper != "" {
		body = map[string]any{r.wrapper: fields}
	}
	for name, source := range r.expected {
		if value, ok := stored[source]; ok && value != nil {
			body[name] = value
		}
	}
	if r.revision != "" {
		body[r.revision] = r.unsaved
		if updatedAt, _ := stored["updatedAt"].(string); updatedAt != "" {
			body[r.revision] = updatedAt
		}
		if body[r.revision] == nil {
			delete(body, r.revision)
		}
	}

	path := r.path
	if r.writePath != "" {
		path = r.writePath
	}
	return []Request{{Method: r.method, Path: path, Body: body}}, nil
}

// capabilities is the list of product features that an organization turns on or
// off. Each one is saved by its own request.
func capabilities() Section {
	const path = "/admin/tenant-capabilities"
	return Section{
		Name:     "features",
		Short:    "Product features that you can turn on or off",
		readPath: path,
		settings: func(document map[string]any) ([]Setting, error) {
			rows, ok := document["capabilities"].([]any)
			if !ok {
				return nil, fmt.Errorf("%w: no capabilities", ErrUnreadable)
			}
			settings := make([]Setting, len(rows))
			for i, row := range rows {
				view, _ := row.(map[string]any)
				key, _ := view["capability"].(string)
				if key == "" {
					return nil, fmt.Errorf("%w: a capability has no name", ErrUnreadable)
				}
				title, _ := view["title"].(string)
				description, _ := view["description"].(string)
				settings[i] = Setting{
					Key:       key,
					Value:     view["enabled"],
					Kind:      Bool,
					Help:      strings.TrimSpace(title + ". " + description),
					clearable: true,
				}
				settings[i].Locked, _ = view["locked"].(bool)
				settings[i].LockReason, _ = view["lockReason"].(string)
			}
			return settings, nil
		},
		requests: func(document map[string]any, changes []Change) ([]Request, error) {
			revisions := map[string]any{}
			rows, _ := document["capabilities"].([]any)
			for _, row := range rows {
				view, _ := row.(map[string]any)
				key, _ := view["capability"].(string)
				revisions[key] = view["customerUpdatedAt"]
			}

			requests := make([]Request, len(changes))
			for i, change := range changes {
				requests[i] = Request{
					Method: http.MethodPut,
					Path:   path + "/" + url.PathEscape(change.Key),
					Body:   map[string]any{"enabled": change.value, "expectedUpdatedAt": revisions[change.Key]},
				}
			}
			return requests, nil
		},
	}
}

// notifications holds the alert rules and the channel of the security team.
func notifications() Section {
	const path = "/admin/integrations/notifications"
	return Section{
		Name:     "notifications",
		Short:    "Slack, email and webhook alerts, and the channel of your security team",
		readPath: path,
		settings: func(document map[string]any) ([]Setting, error) {
			rules, ok := document["notifications"].([]any)
			if !ok {
				return nil, fmt.Errorf("%w: no notifications", ErrUnreadable)
			}
			return []Setting{
				{Key: "securitySlackChannel", Value: lookup(document, "centralSecurityChannel.slack.id"), Kind: Text, Help: "Slack channel ID of your security team, see nullify integrations slack. Empty removes it"},
				{Key: "rules", Value: rules, Kind: JSON, Help: `Alert rules, for example [{"events":{"all":{"minimumSeverity":"HIGH"}},"targets":{"slack":{"channels":["C0123456789"]}}}]`},
			}, nil
		},
		requests: func(document map[string]any, changes []Change) ([]Request, error) {
			body := map[string]any{"notifications": document["notifications"]}
			if fingerprint, _ := document["rulesFingerprint"].(string); fingerprint != "" {
				body["expectedRulesFingerprint"] = fingerprint
			}
			for _, change := range changes {
				if change.Key == "rules" {
					body["notifications"] = change.value
					continue
				}
				body["centralSecurityChannel"] = map[string]any{"id": ""}
				if change.value != "" {
					body["centralSecurityChannel"] = map[string]any{"id": "Slack", "slack": map[string]any{"id": change.value, "thread_ts": ""}}
				}
			}
			if hidesPushTokens(body["notifications"]) {
				return nil, fmt.Errorf("%w: an alert rule has push tokens that you cannot read, so a change would remove them", ErrLocked)
			}
			return []Request{{Method: http.MethodPut, Path: path, Body: body}}, nil
		},
	}
}

// hidesPushTokens reports a rule with a push target but no tokens. The API
// leaves the tokens out for a person who must not read them.
func hidesPushTokens(rules any) bool {
	rows, _ := rules.([]any)
	return slices.ContainsFunc(rows, func(row any) bool {
		rule, _ := row.(map[string]any)
		push, ok := lookup(rule, "targets.push").(map[string]any)
		return ok && isEmpty(push["tokens"])
	})
}

// slaPriority is a finding priority with its own time to fix, and the severity
// that the API stores with it.
type slaPriority struct {
	name     string
	priority string
	severity string
}

var slaPriorities = []slaPriority{
	{name: "urgent", priority: "URGENT", severity: "CRITICAL"},
	{name: "important", priority: "IMPORTANT", severity: "HIGH"},
	{name: "negligible", priority: "NEGLIGIBLE", severity: "LOW"},
}

func sla() Section {
	return Section{
		Name:     "sla",
		Short:    "Days to fix a finding, for each priority",
		readPath: "/admin/sla",
		settings: func(document map[string]any) ([]Setting, error) {
			stored, err := storedSLAs(document)
			if err != nil {
				return nil, err
			}
			settings := make([]Setting, 0, 2*len(slaPriorities))
			for _, p := range slaPriorities {
				row := stored[p.priority]
				settings = append(settings,
					Setting{Key: p.name + "Days", Value: row["maxDaysToFix"], Kind: Int, Help: "Days to fix a finding with priority " + p.name},
					Setting{Key: p.name + "Extensions", Value: row["allowExtensions"], Kind: Bool, Help: "Allow more time for a finding with priority " + p.name},
				)
			}
			return settings, nil
		},
		requests: slaRequests,
	}
}

func storedSLAs(document map[string]any) (map[string]map[string]any, error) {
	rows, ok := document["slas"].([]any)
	if !ok && document["slas"] != nil {
		return nil, fmt.Errorf("%w: no slas", ErrUnreadable)
	}
	stored := map[string]map[string]any{}
	for _, row := range rows {
		view, _ := row.(map[string]any)
		priority, _ := view["priority"].(string)
		if priority == "" {
			return nil, fmt.Errorf("%w: an SLA has no priority", ErrUnreadable)
		}
		if stored[priority] != nil {
			return nil, fmt.Errorf("%w: priority %s has more than one SLA, use nullify api admin list-sla", ErrUnreadable, priority)
		}
		stored[priority] = view
	}
	return stored, nil
}

func slaRequests(document map[string]any, changes []Change) ([]Request, error) {
	stored, err := storedSLAs(document)
	if err != nil {
		return nil, err
	}
	changed := map[string]any{}
	for _, change := range changes {
		changed[change.Key] = change.value
	}

	rows := []any{}
	for _, p := range slaPriorities {
		days, hasDays := changed[p.name+"Days"]
		extensions, hasExtensions := changed[p.name+"Extensions"]
		if !hasDays && !hasExtensions {
			continue
		}

		row := map[string]any{"priority": p.priority, "severity": p.severity, "allowExtensions": false}
		for _, name := range []string{"id", "severity", "maxDaysToFix", "allowExtensions"} {
			if value, ok := stored[p.priority][name]; ok {
				row[name] = value
			}
		}
		if hasDays {
			row["maxDaysToFix"] = days
		}
		if hasExtensions {
			row["allowExtensions"] = extensions
		}
		if row["maxDaysToFix"] == nil {
			return nil, fmt.Errorf("%w: set %sDays too, because this priority has no SLA yet", ErrInvalidValue, p.name)
		}
		rows = append(rows, maps.Clone(row))
	}
	return []Request{{Method: http.MethodPut, Path: "/admin/sla/bulk", Body: map[string]any{"slas": rows}}}, nil
}
