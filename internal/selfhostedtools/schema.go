package selfhostedtools

import (
	"fmt"
	"strings"
)

// Property returns the JSON schema of the parameter.
func (p Param) Property() map[string]any {
	prop := map[string]any{"description": p.Description}
	switch p.Kind {
	case KindBool:
		prop["type"] = "boolean"
	case KindInt:
		prop["type"] = "integer"
		prop["minimum"], prop["maximum"] = p.Min, p.Max
	case KindStringList:
		prop["type"] = "array"
		prop["items"] = map[string]any{"type": "string"}
		prop["minItems"], prop["maxItems"] = p.Min, p.Max
	default:
		prop["type"] = "string"
	}
	return prop
}

// Names returns the names of the read actions, or of the write actions when
// write is set.
func Names(write bool) []string {
	var names []string
	for _, a := range actions {
		if a.Write == write {
			names = append(names, a.Name)
		}
	}
	return names
}

// ArgsHelp describes the arguments of each action of names, one line each,
// and the target arguments that every action takes.
func ArgsHelp(names []string) string {
	var b strings.Builder
	b.WriteString("Arguments by action. Every action also takes install, kube_context, namespace and release to select the installation.")
	for _, name := range names {
		a, ok := Lookup(name)
		if !ok || len(a.Params) == 0 {
			continue
		}
		var params []string
		for _, p := range a.Params {
			text := p.Name + " (" + kindName(p.Kind)
			if p.Required {
				text += ", required"
			}
			params = append(params, text+")")
		}
		fmt.Fprintf(&b, "\n%s: %s.", a.Name, strings.Join(params, ", "))
	}
	return b.String()
}

func kindName(k ParamKind) string {
	switch k {
	case KindBool:
		return "boolean"
	case KindInt:
		return "integer"
	case KindStringList:
		return "list of strings"
	default:
		return "string"
	}
}
