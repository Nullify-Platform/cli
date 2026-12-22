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

// commandText adds the target of this command to the commands in text, so
// that a person or an AI tool that runs one does not change another install.
// It returns the text as it is when nothing selects a target.
func (s *settings) commandText(text string) string {
	own := s.selectedFlags()
	context := s.kubeFlags("--context")
	if own == "" {
		return text
	}
	namespace := " --namespace " + shellWord(settingFromEnv(s.namespace, "K8S_NAMESPACE", "nullify"))

	var out strings.Builder
	last := 0
	for _, m := range printedCommand.FindAllStringSubmatchIndex(text, -1) {
		tool, verb := text[m[2]:m[3]], text[m[4]:m[5]]
		rest := commandEnd.Split(text[m[3]:], 2)[0]
		flags := own
		switch {
		case tool != "nullify selfhosted" && !slices.Contains(clusterVerbs[tool], verb):
			continue
		case tool == "kubectl":
			flags = context + namespace
		case tool == "helm":
			flags = s.kubeFlags("--kube-context") + namespace
		case slices.ContainsFunc(clusterFreeCommands, func(c string) bool { return strings.HasPrefix(strings.TrimSpace(rest), c) }):
			continue
		}
		for _, flag := range []string{" --context ", " --kube-context ", " --namespace ", " --release ", " --kubeconfig ", " --install "} {
			if strings.Contains(rest, flag) {
				flags = ""
			}
		}
		out.WriteString(text[last:m[3]])
		out.WriteString(flags)
		last = m[3]
	}
	out.WriteString(text[last:])
	return out.String()
}

// commandEnd is what ends a command in a sentence or in a JSON text.
var commandEnd = regexp.MustCompile("[\n;\"`]|, | && |\\. ")

// selectedFlags are the flags that select the target as the operator did: the
// install profile, or the cluster, the namespace and the release that a flag or
// the environment gives. It is empty for the current profile, which the next
// command uses too.
func (s *settings) selectedFlags() string {
	if install := firstNonEmpty(s.g.install, os.Getenv(profile.EnvInstall)); install != "" {
		return " --install " + shellWord(install)
	}
	if !s.targetGiven {
		return ""
	}
	return s.targetFlags()
}

// targetWriter prints the text of the CLI with the target in each command.
type targetWriter struct {
	out  io.Writer
	s    *settings
	json bool
}

func (w targetWriter) Write(p []byte) (int, error) {
	text := string(p)
	if w.json {
		text = w.s.commandJSON(text)
	} else {
		text = w.s.commandText(text)
	}
	if _, err := io.WriteString(w.out, text); err != nil {
		return 0, err
	}
	return len(p), nil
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
