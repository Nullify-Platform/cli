package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	admissionCheck    = "admission policies"
	policyKind        = "ValidatingAdmissionPolicy"
	policyBindingKind = "ValidatingAdmissionPolicyBinding"
)

type admissionObject struct {
	Kind     string `json:"kind" yaml:"kind"`
	Metadata struct {
		Name string `json:"name" yaml:"name"`
	} `json:"metadata" yaml:"metadata"`
	Spec map[string]any `json:"spec" yaml:"spec"`
	// rendered is the whole object of the release.
	rendered map[string]any
}

func (o admissionObject) id() string { return o.Kind + " " + o.Metadata.Name }

// checkAdmissionPolicies compares the admission policies and bindings of the
// cluster with those of the installed release. They limit what the service
// accounts of the release can do, and a policy without its binding refuses
// nothing.
func checkAdmissionPolicies(ctx context.Context, k *kube, r *report) {
	wanted, live, err := admissionPolicies(ctx, k)
	switch {
	case err != nil && strings.Contains(err.Error(), "Forbidden"):
		r.add(checkResult{check: admissionCheck, status: statusSkip, detail: "not checked: you may not read validatingadmissionpolicies and validatingadmissionpolicybindings, which are objects of the cluster",
			fix: "run doctor with an account that can list them"})
		return
	case err != nil:
		r.fail(admissionCheck, err.Error())
		return
	case len(wanted) == 0:
		return
	}

	missing, changed := policyProblems(wanted, live)
	if len(missing)+len(changed) == 0 {
		r.pass(admissionCheck, fmt.Sprintf("%d policies and bindings of the release are in force", len(wanted)))
		return
	}
	var problems []string
	for _, object := range missing {
		problems = append(problems, object.id()+" is missing")
	}
	for _, object := range changed {
		problems = append(problems, object.id()+" differs from the release")
	}
	r.add(checkResult{check: admissionCheck, status: statusFail,
		detail: strings.Join(problems, "; ") + ". The limits on the service accounts of the release do not hold",
		fix:    policyFix})
}

const policyFix = "nullify selfhosted doctor --fix --apply, with an account that can write them"

// admissionPolicies returns the policies and bindings of the installed
// release and those of the cluster.
func admissionPolicies(ctx context.Context, k *kube) (wanted, live []admissionObject, err error) {
	manifest, err := k.helm(ctx, "get", "manifest", k.release)
	if err != nil {
		return nil, nil, fmt.Errorf("read the manifest of the release: %w", err)
	}
	wanted, err = renderedPolicies(manifest)
	if err != nil || len(wanted) == 0 {
		return nil, nil, err
	}
	var list struct {
		Items []admissionObject `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "validatingadmissionpolicies,validatingadmissionpolicybindings"); err != nil {
		return nil, nil, err
	}
	return wanted, list.Items, nil
}

// restorePolicies writes the missing and the changed admission policies of
// the installed release again, as helm wrote them.
func restorePolicies(ctx context.Context, k *kube) error {
	wanted, live, err := admissionPolicies(ctx, k)
	if err != nil {
		return err
	}
	missing, changed := policyProblems(wanted, live)
	write := func(objects []admissionObject, run func(context.Context, []byte) error) error {
		for _, object := range objects {
			manifest, err := ownedByHelm(k, object.rendered)
			if err != nil {
				return fmt.Errorf("encode %s: %w", object.id(), err)
			}
			if err := run(ctx, manifest); err != nil {
				return fmt.Errorf("write %s: %w", object.id(), err)
			}
		}
		return nil
	}
	return errors.Join(write(missing, k.create), write(changed, k.replace))
}

// ownedByHelm encodes a rendered object with the marks that helm adds to the
// objects of a release.
func ownedByHelm(k *kube, object map[string]any) ([]byte, error) {
	metadata, _ := object["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	if annotations == nil {
		annotations = map[string]any{}
	}
	annotations["meta.helm.sh/release-name"] = k.release
	annotations["meta.helm.sh/release-namespace"] = k.namespace
	metadata["annotations"] = annotations
	return json.Marshal(object)
}

// renderedPolicies returns the admission policies and bindings of a manifest.
func renderedPolicies(manifest []byte) ([]admissionObject, error) {
	var policies []admissionObject
	decoder := yaml.NewDecoder(bytes.NewReader(manifest))
	for {
		var rendered map[string]any
		err := decoder.Decode(&rendered)
		if errors.Is(err, io.EOF) {
			return policies, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode the manifest of the release: %w", err)
		}
		if rendered["kind"] != policyKind && rendered["kind"] != policyBindingKind {
			continue
		}

		// The cluster answers in JSON, where each number is a float64.
		encoded, err := json.Marshal(rendered)
		if err != nil {
			return nil, fmt.Errorf("encode the admission policies of the release: %w", err)
		}
		object := admissionObject{rendered: rendered}
		if err := json.Unmarshal(encoded, &object); err != nil {
			return nil, fmt.Errorf("decode the admission policies of the release: %w", err)
		}
		policies = append(policies, object)
	}
}

func policyProblems(wanted, live []admissionObject) (missing, changed []admissionObject) {
	for _, object := range wanted {
		i := slices.IndexFunc(live, func(o admissionObject) bool { return o.id() == object.id() })
		switch {
		case i < 0:
			missing = append(missing, object)
		case !sameSpec(live[i].Spec, object.Spec):
			changed = append(changed, object)
		}
	}
	return missing, changed
}

// policyDefaults are the values that the API server adds to a policy or a
// binding. It also adds empty selectors.
var policyDefaults = map[string]any{"failurePolicy": "Fail", "matchPolicy": "Equivalent", "scope": "*"}

// sameSpec reports whether live is wanted with the defaults of the API
// server. Another added field can weaken a policy, so it is a difference.
func sameSpec(live, wanted any) bool {
	switch want := wanted.(type) {
	case map[string]any:
		have, ok := live.(map[string]any)
		if !ok {
			return emptyValue(live) && emptyValue(wanted)
		}
		for key, value := range want {
			if !sameSpec(have[key], value) {
				return false
			}
		}
		for key, value := range have {
			if _, rendered := want[key]; !rendered && !emptyValue(value) && value != policyDefaults[key] {
				return false
			}
		}
		return true
	case []any:
		have, ok := live.([]any)
		if !ok {
			return emptyValue(live) && emptyValue(wanted)
		}
		return slices.EqualFunc(have, want, sameSpec)
	default:
		return live == wanted || emptyValue(live) && emptyValue(wanted)
	}
}

func emptyValue(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case map[string]any:
		return !slices.ContainsFunc(slices.Collect(maps.Values(v)), func(item any) bool { return !emptyValue(item) })
	case []any:
		return len(v) == 0
	}
	return false
}
