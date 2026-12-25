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

// appSaved says that the App of conv stays after err. replaced is true for a
// run with --replace, whose repeat would make another App.
func appSaved(conv *githubManifestConversion, err error, replaced bool) error {
	if !replaced {
		return fmt.Errorf("GitHub App %s exists and its keys are saved, but the command did not finish: %w. Run the same command again: it continues with this App", conv.Slug, err)
	}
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
// for GitHub, and whether that changes it. A client id that Dex reads from its
// environment, as $NAME, counts as the one of the release.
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
		key := foldedKey(sortedKeys(config), "clientID")
		current, _ := config[key].(string)
		if current == clientID || strings.HasPrefix(current, "$") && values.GitHub.ClientID == clientID {
			return nil, false
		}
		connector, config = maps.Clone(connector), maps.Clone(config)
		config[key] = clientID
		connector["config"] = config
		connectors[i] = connector
		return connectors, true
	}
	return nil, false
}

// foldedKey returns the one of keys that is key in any letter case, or key: Dex
// reads the settings of a connector so.
func foldedKey(keys []string, key string) string {
	if i := slices.IndexFunc(keys, func(k string) bool { return strings.EqualFold(k, key) }); i >= 0 {
		return keys[i]
	}
	return key
}

// checkReleaseSignIn refuses a run whose client secret would not reach the Dex
// connector for GitHub of the release: Dex would then have the client id of one
// App and the client secret of another.
func checkReleaseSignIn(values *chartValues, resolved resolvedGitHubCreate) error {
	secret, key, found := dexGitHubConnectorSecret(values, !strings.EqualFold(resolved.baseURL, githubCom))
	if !found {
		return nil
	}
	for _, entry := range values.Identity.Dex.Connectors {
		connector, _ := entry.(map[string]any)
		config, _ := connector["config"].(map[string]any)
		clientSecret, _ := config[foldedKey(sortedKeys(config), "clientSecret")].(string)
		if connector["type"] != "github" {
			continue
		}
		if clientSecret != "" && !strings.HasPrefix(clientSecret, "$") {
			return fmt.Errorf("%w: %s", ErrInvalidOption, literalClientSecret("the installed release", key))
		}
		break
	}
	if resolved.identityMode != "dex" || resolved.dexSecretName != secret || resolved.dexSecretKey() != key {
		return fmt.Errorf("%w: the installed release reads the client secret for the sign-in with GitHub from key %s of Secret %s, and this run would not write it there. "+
			"Add --identity-mode dex --dex-secret-name %s, and give no values file with another GitHub connector", ErrInvalidOption, key, secret, secret)
	}
	return nil
}

func literalClientSecret(where, key string) string {
	return fmt.Sprintf("the GitHub connector in identity.dex.connectors of %s holds its clientSecret as a value, so it cannot follow the App. Set it to $%s first", where, key)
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
		return nil, fmt.Errorf("change %s: %w", path, err)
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
	alias := func(node *yaml.Node) error {
		return fmt.Errorf("%w: line %d has a YAML alias in the sign-in settings. Write the value there and run the same command again", ErrInvalidOption, node.Line)
	}
	node := values
	for _, key := range []string{"identity", "dex", "connectors"} {
		if node = findYAMLChild(node, key); node == nil {
			return nil
		}
		if node.Kind == yaml.AliasNode {
			return alias(node)
		}
	}
	for _, connector := range node.Content {
		kind, config := findYAMLChild(connector, "type"), findYAMLChild(connector, "config")
		switch {
		case connector.Kind == yaml.AliasNode:
			return alias(connector)
		case config != nil && config.Kind == yaml.AliasNode:
			return alias(config)
		case kind == nil || kind.Value != "github" || config == nil || config.Kind != yaml.MappingNode:
			continue
		}
		var keys []string
		for i := 0; i < len(config.Content); i += 2 {
			keys = append(keys, config.Content[i].Value)
		}
		if secret := findYAMLChild(config, foldedKey(keys, "clientSecret")); secret != nil && secret.Value != "" && !strings.HasPrefix(secret.Value, "$") {
			return fmt.Errorf("%w: %s", ErrInvalidOption, literalClientSecret("the file", summary.DexSecretKey))
		}
		return setYAMLScalar(yamlChild(config, foldedKey(keys, "clientID")), summary.ClientID)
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
