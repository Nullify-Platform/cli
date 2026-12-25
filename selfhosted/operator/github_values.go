package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// githubValue is one setting of the values that names the GitHub App.
type githubValue struct {
	key   string
	value any
	// current is the setting of the release.
	current string
}

// githubValuesOf returns the settings for the App of summary, with the
// ones that the release has now.
func githubValuesOf(values *chartValues, summary GitHubCreateSummary) []githubValue {
	current := values.GitHub
	found := []githubValue{
		{key: "enabled", value: true, current: fmt.Sprint(current.Enabled)},
		{key: "appId", value: summary.AppID, current: string(current.AppID)},
		{key: "appSlug", value: summary.AppSlug, current: current.AppSlug},
		{key: "clientId", value: summary.ClientID, current: current.ClientID},
		{key: "existingSecret", value: summary.SecretName, current: current.ExistingSecret},
		{key: "ownerId", value: summary.OwnerID, current: string(current.OwnerID)},
		{key: "ownerType", value: summary.OwnerType, current: current.OwnerType},
	}
	if !strings.EqualFold(summary.GitHubBaseURL, githubCom) || current.BaseURL != "" {
		found = append(found, githubValue{key: "baseURL", value: summary.GitHubBaseURL, current: current.BaseURL})
	}
	if summary.InstallationID != "" {
		found = append(found, githubValue{key: "installationId", value: summary.InstallationID, current: string(current.InstallationID)})
	}
	return found
}

// githubAppPending is an error after the keys of an App are saved. The command
// to run next is next, or else the same command without --replace, which would
// make another App, and without the flags of without.
type githubAppPending struct {
	err     error
	next    string
	without []string
}

func (e *githubAppPending) Error() string { return e.err.Error() }

func (e *githubAppPending) Unwrap() []error { return []error{ErrGitHubAppPending, e.err} }

func appSaved(conv *githubManifestConversion, err error) error {
	return &githubAppPending{err: fmt.Errorf("GitHub App %s exists and its keys are saved, but the command did not finish: %w. Continue with this App: leave out --replace, which makes another one", conv.Slug, err)}
}

// adoptGitHubApp says how the installed release gets the App of summary. It
// returns nil when there is no release, or when its values name that App
// already: a release that names another one signs with the wrong App id.
func adoptGitHubApp(s *settings, values *chartValues, summary GitHubCreateSummary, unattended bool) *githubAppPending {
	if values == nil {
		return nil
	}
	var settings []string
	for _, v := range githubValuesOf(values, summary) {
		if v.current == fmt.Sprint(v.value) {
			continue
		}
		setting := fmt.Sprintf("github.%s=%v", v.key, v.value)
		if text, isText := v.value.(string); isText {
			setting = fmt.Sprintf("github.%s=%q", v.key, text)
		}
		settings = append(settings, shellWord(setting))
	}
	byHand := ""
	if connectors, changed := dexConnectorsOf(values, summary.ClientID); changed {
		raw, err := json.Marshal(connectors)
		if err != nil || holdsCredential("identity.dex.connectors", raw) {
			byHand = fmt.Sprintf(" First set clientID of the GitHub connector in identity.dex.connectors to %s in a values file, and upgrade with that file: the connectors hold a credential, so the CLI does not print them.", summary.ClientID)
		} else {
			settings = append(settings, shellWord("identity.dex.connectors="+string(raw)))
		}
	}
	if len(settings) == 0 && byHand == "" {
		return nil
	}

	uses := "uses no GitHub App"
	if values.GitHub.Enabled {
		uses = "does not name this App in all its settings, so GitHub refuses it or its sign-in now"
	}
	if summary.InstallationID == "" {
		return &githubAppPending{without: []string{"wait-install"}, err: fmt.Errorf("the installed release %s. Install the new App at %s, then run the same command again without --replace and without --wait-install=false: "+
			"it continues with this App and prints the command that gives it to the release", uses, summary.InstallURL)}
	}
	if len(settings) == 0 {
		return &githubAppPending{next: "nullify selfhosted github verify" + s.targetFlags(), err: fmt.Errorf("the installed release %s.%s", uses, byHand)}
	}
	next := "nullify selfhosted config set" + s.targetFlags() + " " + strings.Join(settings, " ") + " --apply"
	if unattended {
		next += " --yes"
	}
	return &githubAppPending{next: next, err: fmt.Errorf("the installed release %s.%s Give it the new App: %s", uses, byHand, next)}
}

// holdsCredential reports whether raw, the JSON of the setting at path, holds
// a value that the CLI does not print.
func holdsCredential(path string, raw []byte) bool {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return true
	}
	masked, err := json.Marshal(redactValue(value, path, ""))
	return err != nil || !bytes.Equal(masked, raw)
}

// dexConnectorsOf returns the Dex connectors of values with clientID in the one
// for GitHub, and whether that changes it.
func dexConnectorsOf(values *chartValues, clientID string) ([]any, bool) {
	if values.Identity.Mode != "dex" {
		return nil, false
	}
	connectors := slices.Clone(values.Identity.Dex.Connectors)
	for i, entry := range connectors {
		connector, _ := entry.(map[string]any)
		config, _ := connector["config"].(map[string]any)
		if connector["type"] != "github" || config == nil {
			continue
		}
		if config["clientID"] == clientID {
			return nil, false
		}
		connector, config = maps.Clone(connector), maps.Clone(config)
		config["clientID"] = clientID
		connector["config"] = config
		connectors[i] = connector
		return connectors, true
	}
	return nil, false
}

// updateValuesOutputGitHub writes the settings of the App of summary to the
// values file at path. It keeps the comments and the other settings.
func updateValuesOutputGitHub(path string, summary GitHubCreateSummary) error {
	data, err := githubValuesFile(path, summary)
	if err != nil {
		return err
	}
	return replaceFile(path, data)
}

// githubValuesFile returns the values file at path with the settings of the App
// of summary.
func githubValuesFile(path string, summary GitHubCreateSummary) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: %s is not YAML: %w", ErrInvalidOption, path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Tag == "!!null" {
		doc.Kind, doc.Content = yaml.DocumentNode, []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%w: %s is not a values file: its top level is not a mapping", ErrInvalidOption, path)
	}

	github := yamlChild(doc.Content[0], "github")
	switch {
	case github.Tag == "!!null":
		*github = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Anchor: github.Anchor, HeadComment: github.HeadComment, LineComment: github.LineComment, FootComment: github.FootComment}
	case github.Kind != yaml.MappingNode:
		return nil, fmt.Errorf("%w: github in %s is not a mapping, or it is a YAML alias. Write its settings there and run the same command again", ErrInvalidOption, path)
	}
	if app := findYAMLChild(github, "appId"); app == nil || app.Value != summary.AppID {
		removeYAMLChild(github, "installationId")
	}
	removeYAMLChild(github, "baseURL")
	for _, v := range githubValuesOf(&chartValues{}, summary) {
		if err := setYAMLScalar(yamlChild(github, v.key), v.value); err != nil {
			return nil, fmt.Errorf("encode %s: %w", path, err)
		}
	}
	if err := setDexClientID(doc.Content[0], summary); err != nil {
		return nil, fmt.Errorf("encode %s: %w", path, err)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(&doc), enc.Close()); err != nil {
		return nil, fmt.Errorf("encode %s: %w", path, err)
	}
	var check any
	if err := yaml.Unmarshal(buf.Bytes(), &check); err != nil {
		return nil, fmt.Errorf("%w: %s uses a part of its github settings in another place, through a YAML anchor. Write the value there and run the same command again: %w", ErrInvalidOption, path, err)
	}
	return buf.Bytes(), nil
}

// setDexClientID sets the client id of the Dex connector for GitHub in a values
// file that has one.
func setDexClientID(values *yaml.Node, summary GitHubCreateSummary) error {
	if summary.IdentityMode != "dex" {
		return nil
	}
	node := values
	for _, key := range []string{"identity", "dex", "connectors"} {
		if node = findYAMLChild(node, key); node == nil {
			return nil
		}
	}
	for _, connector := range node.Content {
		kind, config := findYAMLChild(connector, "type"), findYAMLChild(connector, "config")
		if kind == nil || kind.Value != "github" || config == nil || config.Kind != yaml.MappingNode {
			continue
		}
		return setYAMLScalar(yamlChild(config, "clientID"), summary.ClientID)
	}
	return nil
}

// findYAMLChild returns the value of key in a mapping, or nil.
func findYAMLChild(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

// yamlChild is findYAMLChild that adds an empty value when the mapping does not
// have key.
func yamlChild(mapping *yaml.Node, key string) *yaml.Node {
	if value := findYAMLChild(mapping, key); value != nil {
		return value
	}
	value := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null"}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
	return value
}

func removeYAMLChild(mapping *yaml.Node, key string) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content = append(mapping.Content[:i], mapping.Content[i+2:]...)
			return
		}
	}
}

// setYAMLScalar gives node a new value and keeps its anchor and comments.
func setYAMLScalar(node *yaml.Node, value any) error {
	comments := *node
	if err := node.Encode(value); err != nil {
		return err
	}
	node.Anchor = comments.Anchor
	node.HeadComment, node.LineComment, node.FootComment = comments.HeadComment, comments.LineComment, comments.FootComment
	return nil
}

// replaceFile writes data to path in one step: a run that stops leaves the
// earlier file. A new file is readable by its owner only.
func replaceFile(path string, data []byte) error {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create directory for %s: %w", path, err)
	}
	file, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	defer func() { _ = os.Remove(file.Name()) }()

	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Chmod(mode), file.Close()); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
