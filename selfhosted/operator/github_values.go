package operator

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// adoptGitHubApp says how the installed release gets the App of summary. It
// returns nil when the values of the release name that App already: a release
// that names another one signs with the wrong App id.
func adoptGitHubApp(s *settings, values *chartValues, summary GitHubCreateSummary) error {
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
	if len(settings) == 0 {
		return nil
	}

	uses := "uses no GitHub App"
	if values.GitHub.Enabled {
		uses = "still names GitHub App " + firstNonEmpty(string(values.GitHub.AppID), "(none)") + ", and cannot use GitHub after its next restart"
	}
	if summary.InstallationID == "" && values.GitHub.InstallationID != "" {
		return fmt.Errorf("the installed release %s. Install the new App at %s, then run nullify selfhosted github create%s --apply without --replace and without --wait-install=false: it continues with this App and prints the command that gives it to the release",
			uses, summary.InstallURL, s.targetFlags())
	}
	return fmt.Errorf("the installed release %s. Give it the new App: nullify selfhosted config set%s %s --apply", uses, s.targetFlags(), strings.Join(settings, " "))
}

// updateValuesOutputGitHub writes the settings of the App of summary to the
// values file at path. It keeps the comments and the other settings.
func updateValuesOutputGitHub(path string, summary GitHubCreateSummary) error {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Tag == "!!null" {
		doc.Kind, doc.Content = yaml.DocumentNode, []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%w: %s is not a values file: its top level is not a mapping", ErrInvalidOption, path)
	}

	github := yamlChild(doc.Content[0], "github")
	switch {
	case github.Tag == "!!null":
		*github = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", HeadComment: github.HeadComment, LineComment: github.LineComment, FootComment: github.FootComment}
	case github.Kind != yaml.MappingNode:
		return fmt.Errorf("%w: github in %s is not a mapping, or it is a YAML alias. Write its settings there and run the same command again", ErrInvalidOption, path)
	}
	if app := findYAMLChild(github, "appId"); app == nil || app.Value != summary.AppID {
		removeYAMLChild(github, "installationId")
	}
	removeYAMLChild(github, "baseURL")
	for _, v := range githubValuesOf(&chartValues{}, summary) {
		if err := setYAMLScalar(yamlChild(github, v.key), v.value); err != nil {
			return fmt.Errorf("encode %s: %w", path, err)
		}
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(&doc), enc.Close()); err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return replaceFile(path, buf.Bytes())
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

// setYAMLScalar gives node a new value and keeps its comments.
func setYAMLScalar(node *yaml.Node, value any) error {
	comments := *node
	if err := node.Encode(value); err != nil {
		return err
	}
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
