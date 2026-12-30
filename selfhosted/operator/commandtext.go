package operator

import (
	"encoding/json"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/selfhosted/profile"
)

// printedCommand matches a command in a text of the CLI that names no target.
// A command with a flag before its verb names its target already.
var printedCommand = regexp.MustCompile(`\b(nullify selfhosted|kubectl|helm) ([a-z][a-z-]*)`)

// clusterVerbs are the verbs that act on the cluster. Other words after the
// name of the tool are prose.
var clusterVerbs = map[string][]string{
	"kubectl": {"annotate", "apply", "create", "delete", "describe", "exec", "get", "label", "logs", "patch", "rollout", "scale"},
	"helm":    {"get", "history", "rollback", "test", "uninstall", "upgrade"},
}

// clusterFreeCommands act on no cluster.
var clusterFreeCommands = []string{"install list", "install use", "release download"}

// targetFlag is one flag that selects the target of a command.
type targetFlag struct{ name, value string }

// flagText is the text of the flags that have a value.
func flagText(flags []targetFlag) string {
	var text strings.Builder
	for _, flag := range flags {
		if flag.value != "" {
			text.WriteString(" " + flag.name + " " + shellWord(flag.value))
		}
	}
	return text.String()
}

// missingFrom returns the flags that the command rest does not have.
func missingFrom(rest string, flags []targetFlag) []targetFlag {
	return slices.DeleteFunc(slices.Clone(flags), func(flag targetFlag) bool {
		return slices.ContainsFunc(append([]string{flag.name}, otherNames[flag.name]...), func(name string) bool { return hasFlag(rest, name) })
	})
}

// otherNames are the flags of kubectl and helm that select what a flag of the
// target selects.
var otherNames = map[string][]string{"--namespace": {"-n", "-A", "--all-namespaces"}}

func hasFlag(command, name string) bool {
	return strings.Contains(command+" ", " "+name+" ") || strings.Contains(command, " "+name+"=")
}

// toolFlags are the flags that select the cluster and the namespace for
// kubectl or helm. These tools read no install profile, so they always get
// them.
func (s *settings) toolFlags(contextFlag string) []targetFlag {
	return []targetFlag{
		{contextFlag, settingFromEnv(s.kubeContext, "K8S_CONTEXT", "")},
		{"--kubeconfig", s.kubeconfig},
		{"--namespace", settingFromEnv(s.namespace, "K8S_NAMESPACE", "nullify")},
	}
}

// commandText adds the target of this command to the commands in text, so
// that a person or an AI tool that runs one does not change another install.
func (s *settings) commandText(text string) string {
	var out strings.Builder
	last := 0
	for _, m := range printedCommand.FindAllStringSubmatchIndex(text, -1) {
		tool, verb := text[m[2]:m[3]], text[m[4]:m[5]]
		rest := commandEnd.Split(text[m[3]:], 2)[0]
		argument, _, _ := strings.Cut(strings.TrimPrefix(rest, " "+verb+" "), " ")

		var flags string
		switch {
		case tool == "kubectl" && slices.Contains(clusterVerbs[tool], verb) && argument != "":
			toolFlags := s.toolFlags("--context")
			if argument == "namespace" || argument == "ns" {
				toolFlags = slices.DeleteFunc(toolFlags, func(f targetFlag) bool { return f.name == "--namespace" })
			}
			flags = flagText(missingFrom(rest, toolFlags))
		case tool == "helm" && slices.Contains(clusterVerbs[tool], verb) && s.helmArgument(verb, argument):
			flags = flagText(missingFrom(rest, s.toolFlags("--kube-context")))
		case tool == "nullify selfhosted" && !slices.ContainsFunc(clusterFreeCommands, func(c string) bool { return strings.HasPrefix(strings.TrimSpace(rest), c) }):
			flags = s.selectedFlags(rest)
		}
		out.WriteString(text[last:m[3]])
		out.WriteString(flags)
		last = m[3]
	}
	out.WriteString(text[last:])
	return out.String()
}

// helmArgument reports whether argument follows the verb in a helm command.
// Another word is prose, such as "helm upgrade starts".
func (s *settings) helmArgument(verb, argument string) bool {
	return verb == "get" && argument != "" || strings.HasPrefix(argument, "-") || strings.HasPrefix(argument, "<") ||
		argument == settingFromEnv(s.release, "K8S_RELEASE", "nullify")
}

// commandEnd is what ends a command in a sentence or in a JSON text.
var commandEnd = regexp.MustCompile("[\n;\"`]|, | && |\\. ")

// selectedFlags are the flags that select the target as the operator did, which
// the command rest does not have: the install profile, and the cluster, the
// namespace and the release that a flag or the environment gives, which win over
// the profile. A command that names its cluster or its namespace gets the other
// parts; --release alone can be the version of images mirror. It is empty for the
// current profile, which the next command uses too.
func (s *settings) selectedFlags(rest string) string {
	target := []targetFlag{
		{"--kube-context", settingFromEnv(s.kubeContext, "K8S_CONTEXT", "")},
		{"--kubeconfig", s.kubeconfig},
		{"--namespace", settingFromEnv(s.namespace, "K8S_NAMESPACE", "")},
		{"--release", settingFromEnv(s.release, "K8S_RELEASE", "")},
	}
	missing := missingFrom(rest, target)
	named := slices.ContainsFunc(target, func(flag targetFlag) bool { return flag.name != "--release" && hasFlag(rest, flag.name) })
	switch {
	case hasFlag(rest, "--install"):
		return ""
	case named:
		return flagText(missing)
	}

	flags := flagText([]targetFlag{{"--install", firstNonEmpty(s.g.install, os.Getenv(profile.EnvInstall))}})
	if s.targetGiven {
		flags += flagText(missing)
	}
	return flags
}

// targetWriter prints the text of the CLI with the target in each command.
type targetWriter struct {
	out  io.Writer
	s    *settings
	json bool
	// keepData leaves the data and the output of a JSON envelope as they are.
	keepData bool
}

func (w targetWriter) Write(p []byte) (int, error) {
	text := string(p)
	switch {
	case w.json && w.keepData:
		text = w.s.envelopeJSON(text)
	case w.json:
		text = w.s.commandJSON(text)
	default:
		text = w.s.commandText(text)
	}
	if _, err := io.WriteString(w.out, text); err != nil {
		return 0, err
	}
	return len(p), nil
}

// envelopeJSON is commandJSON for the members of one envelope that are not
// its data or its output.
func (s *settings) envelopeJSON(text string) string {
	var kept struct {
		Data   json.RawMessage `json:"data"`
		Output json.RawMessage `json:"output"`
	}
	if err := json.Unmarshal([]byte(text), &kept); err != nil {
		return text
	}
	var out strings.Builder
	for _, member := range []string{`"data":` + string(kept.Data), `"output":` + string(kept.Output)} {
		before, after, found := strings.Cut(text, member)
		if found {
			out.WriteString(s.commandJSON(before))
			out.WriteString(member)
			text = after
		}
	}
	out.WriteString(s.commandJSON(text))
	return out.String()
}

// commandJSON is commandText for each string of one JSON document. It returns
// text that is not JSON as it is.
func (s *settings) commandJSON(text string) string {
	return jsonStrings.ReplaceAllStringFunc(text, func(quoted string) string {
		var value string
		if err := json.Unmarshal([]byte(quoted), &value); err != nil {
			return quoted
		}
		changed := s.commandText(value)
		if changed == value {
			return quoted
		}
		var out strings.Builder
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(changed); err != nil {
			return quoted
		}
		return strings.TrimSuffix(out.String(), "\n")
	})
}

var jsonStrings = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// dataCommands print data on standard output, which the CLI does not change.
var dataCommands = []string{"selfhosted config render", "selfhosted config show", "selfhosted config diff", "selfhosted logs"}
