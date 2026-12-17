package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// setupStateSchema is the schema of state.json in the setup Secret.
const setupStateSchema = 1

// Keys of the setup Secret <release>-setup.
const (
	setupStateKey     = "state.json"
	setupValuesKey    = "values.yaml"
	setupPreviousKey  = "previous-values.yaml"
	setupRecipientKey = "backup-recipient.pem"
)

// Steps of nullify selfhosted setup --apply, in order.
const (
	setupStepState       = "state"
	setupStepNamespace   = "namespace"
	setupStepSecrets     = "secrets"
	setupStepLicense     = "license"
	setupStepPullSecret  = "pull-secret"
	setupStepSecretsInit = "secrets-init"
	setupStepPreflight   = "preflight"
	setupStepInstall     = "install"
	setupStepVerify      = "verify"
)

// setupSteps are the steps of setup --apply, in order.
var setupSteps = []string{setupStepState, setupStepNamespace, setupStepSecrets, setupStepLicense, setupStepPullSecret,
	setupStepSecretsInit, setupStepPreflight, setupStepInstall, setupStepVerify}

// setupState is what the CLI keeps about an install in the Secret
// <release>-setup of the release namespace: the cluster it belongs to, the
// answers of the setup questions (no secret value), the steps that finished
// and the values of the release. Later commands read the values from it, so
// they never need the values file of the operator.
type setupState struct {
	Schema       int               `json:"schema"`
	ClusterID    string            `json:"clusterId"`
	Context      string            `json:"context,omitempty"`
	Platform     string            `json:"platform,omitempty"`
	Cloud        string            `json:"cloud,omitempty"`
	LicenseID    string            `json:"licenseId,omitempty"`
	Connectivity string            `json:"connectivity,omitempty"`
	Region       string            `json:"region,omitempty"`
	Answers      map[string]string `json:"answers,omitempty"`
	// ObjectStoreCIDRs are the --object-store-cidr answers.
	ObjectStoreCIDRs []string `json:"objectStoreCIDRs,omitempty"`
	// OwnValues is true when the operator gave the values files (-f): setup
	// asked no questions.
	OwnValues bool `json:"ownValues,omitempty"`
	// Steps maps each setup step to done or failed.
	Steps        map[string]string `json:"steps,omitempty"`
	FailedStep   string            `json:"failedStep,omitempty"`
	Error        string            `json:"error,omitempty"`
	Complete     bool              `json:"complete"`
	ChartVersion string            `json:"chartVersion,omitempty"`
	UpdatedAt    time.Time         `json:"updatedAt"`

	// values is the values file of the release: the values that the
	// operator set, with the settings of the licence.
	values []byte
	// previous is the values file before the last config change.
	previous []byte
	// recipient is the certificate (PEM) that backups encrypt the key
	// Secrets to.
	recipient []byte
}

func setupSecretName(release string) string {
	return name(release, "setup")
}

// done reports whether the step finished in an earlier run.
func (s *setupState) done(step string) bool {
	return s.Steps[step] == stepDone
}

// installAgain forgets the steps of a release that was removed. uninstall
// keeps the Secrets that the operator gave, so that step stays done.
func (s *setupState) installAgain() {
	steps := map[string]string{}
	if s.done(setupStepSecrets) {
		steps[setupStepSecrets] = stepDone
	}
	s.Steps, s.FailedStep, s.Error, s.Complete = steps, "", "", false
}

// readSetupState reads the setup Secret of the release. It returns nil when
// the release has none.
func readSetupState(ctx context.Context, k *kube) (*setupState, error) {
	_, data, found, err := readSecret(ctx, k, setupSecretName(k.release))
	if err != nil || !found {
		return nil, err
	}
	var state setupState
	if err := json.Unmarshal(data[setupStateKey], &state); err != nil {
		return nil, fmt.Errorf("%w: decode %s of Secret %s: %w. Delete the Secret and run nullify selfhosted setup again", ErrCommand, setupStateKey, setupSecretName(k.release), err)
	}
	if state.Schema > setupStateSchema {
		return nil, fmt.Errorf("%w: Secret %s has setup schema %d; this CLI reads %d. Run nullify update", ErrInvalidOption, setupSecretName(k.release), state.Schema, setupStateSchema)
	}
	state.values, state.previous, state.recipient = data[setupValuesKey], data[setupPreviousKey], data[setupRecipientKey]
	return &state, nil
}

// save writes the setup Secret.
func (s *setupState) save(ctx context.Context, k *kube) error {
	s.Schema, s.UpdatedAt = setupStateSchema, time.Now().UTC()
	raw, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("encode the setup state: %w", err)
	}
	data := map[string][]byte{setupStateKey: raw}
	for key, value := range map[string][]byte{setupValuesKey: s.values, setupPreviousKey: s.previous, setupRecipientKey: s.recipient} {
		if len(value) > 0 {
			data[key] = value
		}
	}
	annotations := map[string]string{"nullify.ai/managed-by": "nullify-cli"}
	if err := writeSecret(ctx, k, k.namespace, setupSecretName(k.release), "Opaque", data, annotations); err != nil {
		return fmt.Errorf("save the setup state: %w", err)
	}
	return nil
}

// stateSaveRetry is how long saveRetry tries to save the setup state, and
// stateSaveInterval is the wait between the tries.
var (
	stateSaveRetry    = time.Minute
	stateSaveInterval = 5 * time.Second
)

// saveRetry saves the setup state, and tries again for up to
// stateSaveRetry when the cluster API does not answer. A context that ends
// does not stop it: the state of a step that ran must not be lost.
func (s *setupState) saveRetry(ctx context.Context, k *kube) error {
	ctx = context.WithoutCancel(ctx)
	deadline := time.Now().Add(stateSaveRetry)
	for {
		err := s.save(ctx, k)
		if err == nil || time.Now().Add(stateSaveInterval).After(deadline) {
			return err
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %v; trying again in %s\n", err, stateSaveInterval)
		time.Sleep(stateSaveInterval)
	}
}

// record sets the state of a step.
func (s *setupState) record(step, state, detail string) {
	if s.Steps == nil {
		s.Steps = map[string]string{}
	}
	s.Steps[step] = state
	s.FailedStep, s.Error = "", ""
	if state == stepFailed {
		s.FailedStep, s.Error = step, detail
	}
}

// saveAnswers keeps the answers of the questions that are no secret value. It
// leaves out the answers of the values files: the next run reads the files
// again, and they can have changed.
func (s *setupState) saveAnswers(a *answers) {
	s.Answers = map[string]string{}
	for _, q := range a.questions() {
		if q.secret || q.field == nil || *q.field == "" || slices.ContainsFunc(secretFlags, func(f struct{ flag, usage string }) bool { return f.flag == q.flag }) {
			continue
		}
		if given, ok := a.valuesGiven[q.flag]; ok && given == *q.field {
			continue
		}
		s.Answers[q.flag] = *q.field
	}
	s.ObjectStoreCIDRs = append([]string(nil), a.objectStoreCIDRs...)
}

// restoreAnswers gives each question that no flag answered the answer of
// the earlier run. The questions depend on earlier answers, so it repeats
// until no answer changes.
func (s *setupState) restoreAnswers(a *answers) {
	for changed := true; changed; {
		changed = false
		for _, q := range a.questions() {
			if value, ok := s.Answers[q.flag]; ok && q.field != nil && *q.field == "" && value != "" {
				*q.field, changed = value, true
			}
		}
	}
	if len(a.objectStoreCIDRs) == 0 {
		a.objectStoreCIDRs = append([]string(nil), s.ObjectStoreCIDRs...)
	}
}
