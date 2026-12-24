package agentbrowser

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// axNode is one node of the accessibility tree of a page.
type axNode struct {
	ID       string   `json:"nodeId"`
	Parent   string   `json:"parentId"`
	Children []string `json:"childIds"`
	Ignored  bool     `json:"ignored"`
	Role     axValue  `json:"role"`
	Name     axValue  `json:"name"`
	Value    axValue  `json:"value"`
	Element  int      `json:"backendDOMNodeId"`
	Props    []struct {
		Name  string  `json:"name"`
		Value axValue `json:"value"`
	} `json:"properties"`
}

type axValue struct {
	Value json.RawMessage `json:"value"`
}

func (v axValue) String() string {
	var s string
	if json.Unmarshal(v.Value, &s) == nil {
		return s
	}
	return string(v.Value)
}

// plainRoles add no meaning of their own to an outline.
var plainRoles = []string{"", "none", "generic", "InlineTextBox", "LineBreak", "RootWebArea", "paragraph"}

// stateProps are the properties that change what the agent can do.
var stateProps = []string{"checked", "disabled", "expanded", "selected", "required", "invalid", "focused"}

// outline returns the tree as one line for each element that has a meaning.
func outline(nodes []axNode) string {
	byID := make(map[string]axNode, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	var out strings.Builder
	var walk func(id string, depth int, parentName string)
	walk = func(id string, depth int, parentName string) {
		n, ok := byID[id]
		if !ok || out.Len() > maxSnapshotBytes {
			return
		}
		role, name := n.Role.String(), strings.TrimSpace(n.Name.String())
		switch {
		case n.Ignored, slices.Contains(plainRoles, role):
		case role == "StaticText":
			if name != "" && name != parentName {
				fmt.Fprintf(&out, "%s- text %q\n", strings.Repeat("  ", depth), cut(name, maxNameRunes))
			}
			return
		default:
			fmt.Fprintf(&out, "%s- %s", strings.Repeat("  ", depth), role)
			if name != "" {
				fmt.Fprintf(&out, " %q", cut(name, maxNameRunes))
			}
			if value := n.Value.String(); value != "" {
				fmt.Fprintf(&out, " value=%q", cut(value, maxNameRunes))
			}
			for _, p := range n.Props {
				if v := p.Value.String(); slices.Contains(stateProps, p.Name) && v != "false" {
					fmt.Fprintf(&out, " %s=%s", p.Name, v)
				}
			}
			if n.Element > 0 {
				fmt.Fprintf(&out, " [e%d]", n.Element)
			}
			out.WriteByte('\n')
			depth, parentName = depth+1, name
		}
		for _, child := range n.Children {
			walk(child, depth, parentName)
		}
	}
	for _, n := range nodes {
		if n.Parent == "" {
			walk(n.ID, 0, "")
		}
	}
	return out.String()
}

func (r *instance) snapshot(ctx context.Context) (Result, error) {
	if err := r.keepTab(ctx); err != nil {
		return Result{}, err
	}
	pages, err := r.conn.Pages(ctx)
	if err != nil {
		return Result{}, err
	}
	var tree struct {
		Nodes []axNode `json:"nodes"`
	}
	if err := r.call(ctx, "Accessibility.getFullAXTree", nil, &tree); err != nil {
		return Result{}, err
	}

	var out strings.Builder
	current, _ := r.current()
	for i, p := range pages {
		mark := ""
		if p.ID == current {
			mark = " (current)"
		}
		fmt.Fprintf(&out, "Tab %d%s: %s %q\n", i+1, mark, cut(p.URL, maxNameRunes), cut(p.Title, maxNameRunes))
	}
	for _, note := range r.takeNotes() {
		out.WriteString("Note: " + note + "\n")
	}
	out.WriteString("\n" + clip(outline(tree.Nodes), maxSnapshotBytes))
	return Result{Text: out.String()}, nil
}
