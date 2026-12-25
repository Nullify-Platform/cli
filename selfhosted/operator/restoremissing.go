package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// missingObject is a Secret or ConfigMap that the values of a backup name, and
// that neither the backup nor the namespace has.
type missingObject struct {
	Option string `json:"option"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	// Fix is how to make it.
	Fix string `json:"fix"`
}

// neededObject is a Secret or ConfigMap that the release cannot start without.
type neededObject struct {
	option string
	// keys are the keys that the release reads by name, and whole is true when
	// it can read others too.
	keys  []string
	whole bool
}

// missingForRestore lists the objects that the person who restores must make
// first, because a Pod of the release does not start without them. A backup
// leaves out the Secrets that somebody else than the CLI made. An object that
// it cannot read ends the list: it returns the ones before it, and the error.
func missingForRestore(ctx context.Context, k *kube, o restoreOptions, values *chartValues, saved []savedSecret) ([]missingObject, error) {
	needed, err := neededForRestore(k, o, values, saved)
	if err != nil {
		return nil, err
	}

	var missing []missingObject
	for _, ref := range sortedKeys(needed) {
		kind, object, _ := strings.Cut(ref, "/")
		out, err := k.kubectlIn(ctx, "get", kind, object, "--ignore-not-found", "--output=name")
		if err != nil {
			return missing, fmt.Errorf("read %s %s of %s: %w", kind, object, needed[ref].option, err)
		}
		if strings.TrimSpace(string(out)) == "" {
			missing = append(missing, missingObject{Option: needed[ref].option, Kind: kind, Name: object, Fix: makeObject(k, kind, object, needed[ref])})
		}
	}
	return missing, nil
}

// neededForRestore returns, by kind/name, the objects that the values name and
// that the rendered Pods, or secrets init, cannot do without. It leaves out what
// the backup holds, and what the chart and the CLI make. A release starts
// without its licence Secret, but managed pull credentials need the licence.
func neededForRestore(k *kube, o restoreOptions, values *chartValues, saved []savedSecret) (map[string]*neededObject, error) {
	made := map[string]bool{}
	for _, secret := range saved {
		made["secret/"+secret.Metadata.Name] = true
	}
	needed := map[string]*neededObject{}
	licence := "secret/" + firstNonEmpty(values.License.ExistingSecret, name(k.release, "license"))
	if values.Advanced.Images.PullCredentials.Enabled {
		made["secret/"+managedPullSecret(k, values)] = true
	}
	if values.Advanced.Images.PullCredentials.Enabled && o.license == "" {
		needed[licence] = &neededObject{option: "license.existingSecret"}
	} else {
		made[licence] = true
	}
	for _, plan := range secretPlans(values, k.release, k.namespace) {
		if plan.owned {
			made["secret/"+plan.name] = true
			continue
		}
		object := &neededObject{option: plan.option}
		for _, group := range plan.groups {
			if !group.optional {
				object.keys = append(object.keys, group.keys...)
			}
		}
		needed["secret/"+plan.name] = object
	}

	named := map[string]string{}
	namedObjects("", values.merged, named)
	decoder := yaml.NewDecoder(strings.NewReader(values.manifest + "\n" + values.hooks))
	for {
		var object map[string]any
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode the rendered release: %w", err)
		}
		if namespace := stringAt(object, "metadata", "namespace"); namespace != "" && namespace != k.namespace {
			continue
		}
		made[strings.ToLower(stringAt(object, "kind"))+"/"+stringAt(object, "metadata", "name")] = true
		spec := startSpec(object)
		for _, ref := range podReferences(spec) {
			kind, objectName, _ := strings.Cut(ref, "/")
			if named[objectName] == "" || kind == "serviceaccount" {
				continue
			}
			if needed[ref] == nil {
				needed[ref] = &neededObject{option: named[objectName]}
			}
			keys, whole := podKeys(spec, kind, objectName)
			keys = append(keys, needed[ref].keys...)
			slices.Sort(keys)
			needed[ref].keys, needed[ref].whole = slices.Compact(keys), needed[ref].whole || whole
		}
	}
	if object := needed["secret/"+values.Identity.Dex.ConnectorSecret]; object != nil {
		keys, others := connectorKeys(values.Identity.Dex.Connectors)
		keys = append(keys, object.keys...)
		slices.Sort(keys)
		object.keys = slices.Compact(keys)
		object.whole = others || object.option != "identity.dex.connectorSecret"
	}
	for ref := range made {
		delete(needed, ref)
	}
	return needed, nil
}

// connectorKeys returns the keys of the connector Secret that the sign-in
// connectors name as $NAME. others is true when a value has a $ in another
// place: it can name a key too, or be a credential, so no part of it is shown.
func connectorKeys(connectors []any) (keys []string, others bool) {
	var collect func(value any)
	collect = func(value any) {
		switch value := value.(type) {
		case string:
			if dexVariable.MatchString(value) {
				keys = append(keys, strings.Trim(value, "${}"))
			} else if strings.Contains(value, "$") {
				others = true
			}
		case []any:
			for _, item := range value {
				collect(item)
			}
		case map[string]any:
			for _, item := range value {
				collect(item)
			}
		}
	}
	for _, item := range connectors {
		connector, _ := item.(map[string]any)
		collect(connector["config"])
	}
	return keys, others
}

// startSpec returns what the containers of a workload need to start, as one
// Pod spec. It is empty for a CronJob, which no restore waits for. The init containers are with the others, and a Secret that a
// container takes its whole environment from is an environment variable.
func startSpec(object map[string]any) map[string]any {
	if stringAt(object, "kind") == "CronJob" {
		return nil
	}
	pod := jobPodSpec(object)
	spec := map[string]any{"volumes": pod["volumes"], "imagePullSecrets": pod["imagePullSecrets"]}
	containers := slices.Concat(anyList(pod["initContainers"]), anyList(pod["containers"]))
	for _, item := range slices.Clone(containers) {
		container, _ := item.(map[string]any)
		var env []any
		for _, source := range anyList(container["envFrom"]) {
			from, _ := source.(map[string]any)
			env = append(env, map[string]any{"valueFrom": map[string]any{"secretKeyRef": from["secretRef"], "configMapKeyRef": from["configMapRef"]}})
		}
		containers = append(containers, map[string]any{"env": env})
	}
	spec["containers"] = containers
	return spec
}

// objectOption finds the options that name a Secret or a ConfigMap.
var objectOption = regexp.MustCompile(`(?i)(secret|configmap)[^.]*(\.name)?$`)

// namedObjects adds to found the names that value has in such options, with the
// first option of each. path is the option of value.
func namedObjects(path string, value any, found map[string]string) {
	switch value := value.(type) {
	case string:
		if value != "" && found[value] == "" && objectOption.MatchString(path) {
			found[value] = strings.TrimSuffix(path, ".name")
		}
	case []any:
		for i, item := range value {
			namedObjects(fmt.Sprintf("%s[%d]", path, i), item, found)
		}
	case map[string]any:
		for _, key := range sortedKeys(value) {
			namedObjects(strings.TrimPrefix(path+"."+key, "."), value[key], found)
		}
	}
}

// makeObject returns the command that makes an object with the keys that the
// release reads.
func makeObject(k *kube, kind, object string, needed *neededObject) string {
	others := ""
	if needed.whole {
		others = ". These are only the keys that the release names. It reads the whole Secret, so add each other key that the Secret of that installation has (README, Secrets)"
	}
	switch {
	case needed.option == "license.existingSecret":
		return "add --license <license.json> to this command"
	case kind == "secret" && strings.HasPrefix(needed.option, "advanced.images.pullSecrets"):
		return makePullSecret(k, object)
	case kind == "secret" && len(needed.keys) > 0:
		return secretCommand(k, object, needed.keys) + others
	case needed.option == "identity.dex.connectorSecret":
		return k.kubectlHint("create secret generic "+object+" --from-file=<key>=<file with the value>") + ". The keys are the variables that the sign-in connectors read, such as $NAME: give each key that the Secret of that installation has"
	case kind == "configmap" && len(needed.keys) > 0:
		return k.kubectlHint("create configmap " + object + " --from-file=" + strings.Join(needed.keys, "=<file> --from-file=") + "=<file>")
	case kind == "configmap" && strings.HasPrefix(needed.option, "advanced.params"):
		return k.kubectlHint("create configmap " + object + " --from-file=<key>=<file with the value>")
	}
	return missingObjectFix(k, needed.option, kind, object)
}

// describeMissing says what to make before a restore.
func describeMissing(k *kube, missing []missingObject) string {
	lines := []string{fmt.Sprintf("The values of the backup name objects that are not in namespace %s and not in the backup. Make them first, with the values of the installation of the backup and no newline at the end of a value, in bash or zsh:", k.namespace)}
	for _, object := range missing {
		lines = append(lines, fmt.Sprintf("  - %s %s (%s): %s", object.Kind, object.Name, object.Option, object.Fix))
	}
	return strings.Join(lines, "\n")
}

// refuseMissing fails when an object of missingForRestore does not exist.
func refuseMissing(ctx context.Context, k *kube, o restoreOptions, values *chartValues, saved []savedSecret) error {
	missing, err := missingForRestore(ctx, k, o, values, saved)
	if err != nil {
		return fmt.Errorf("%w. Nothing changed", err)
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("%w. %s\nNothing changed. Then run the same command again", ErrRestoreNeeds, describeMissing(k, missing))
}
