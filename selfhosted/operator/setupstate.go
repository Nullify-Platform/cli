package operator

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"gopkg.in/yaml.v3"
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
	// BackupKeyPath is the private backup key that setup made, on the machine
	// BackupKeyHost. The cluster never has the key itself.
	BackupKeyPath string `json:"backupKeyPath,omitempty"`
	BackupKeyHost string `json:"backupKeyHost,omitempty"`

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

// redo forgets the steps, so that they run again. It returns false when none
// of them was done.
func (s *setupState) redo(steps ...string) bool {
	redone := slices.ContainsFunc(steps, s.done)
	for _, step := range steps {
		delete(s.Steps, step)
	}
	return redone
}

// changedValues returns the paths of merged that differ from the values of the
// earlier run, or nothing when no run saved values.
func (s *setupState) changedValues(merged map[string]any) ([]string, error) {
	if len(s.values) == 0 {
		return nil, nil
	}
	var stored map[string]any
	if err := yaml.Unmarshal(s.values, &stored); err != nil {
		return nil, fmt.Errorf("decode the values of the earlier setup: %w", err)
	}
	return diffValues("", stored, merged), nil
}

// backupKeySteps is the next step for the private backup key that setup made.
func (s *setupState) backupKeySteps() []string {
	if s == nil || s.BackupKeyPath == "" {
		return nil
	}
	return []string{fmt.Sprintf("Copy the backup key %s on %s to safe storage, if you did not; a restore needs it.", s.BackupKeyPath, s.BackupKeyHost)}
}

// readBackupRecipient reads the certificate of --backup-recipient. It returns
// only the certificate: the file can also hold the private key.
func readBackupRecipient(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	rest, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: --backup-recipient: %w", ErrInvalidOption, err)
	}
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, fmt.Errorf("%w: --backup-recipient %s has no certificate (PEM)", ErrInvalidOption, path)
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("%w: --backup-recipient %s is not a readable certificate (PEM): %w", ErrInvalidOption, path, err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}), nil
	}
}

// savedAnswers is the file with the answers of a setup that has no Secret in
// the cluster yet. It holds no secret value.
type savedAnswers struct {
	SavedAt          time.Time         `json:"savedAt"`
	Answers          map[string]string `json:"answers"`
	ObjectStoreCIDRs []string          `json:"objectStoreCIDRs,omitempty"`
}

func (s *savedAnswers) state() *setupState {
	return &setupState{Answers: s.Answers, ObjectStoreCIDRs: s.ObjectStoreCIDRs}
}

func (r *setupRun) answersFile() (string, error) {
	dir, err := installDir(r.k, r.cluster.ClusterID)
	return filepath.Join(dir, "setup-answers.json"), err
}

// keepAnswers writes the answers to a private file of this machine, so that
// the run after a preview or a failed check does not ask again. A file that it
// cannot write costs only that, so it is a note.
func (r *setupRun) keepAnswers() {
	var state setupState
	state.saveAnswers(r.a)
	raw, err := json.Marshal(savedAnswers{SavedAt: r.s.now().UTC(), Answers: state.Answers, ObjectStoreCIDRs: state.ObjectStoreCIDRs})
	path, pathErr := r.answersFile()
	if err = errors.Join(err, pathErr); err == nil {
		err = os.MkdirAll(filepath.Dir(path), 0o700)
	}
	if err == nil {
		err = writePrivate(path, raw)
	}
	if err != nil {
		_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "NOTE: the answers are not saved, so the next run asks for them again: %v\n", err)
	}
}

// readAnswers returns the answers that keepAnswers wrote, or nil without them.
func (r *setupRun) readAnswers() (*savedAnswers, error) {
	path, err := r.answersFile()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the saved answers: %w", err)
	}
	var saved savedAnswers
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, fmt.Errorf("%w: decode %s: %w. Delete the file to start again", ErrInvalidOption, path, err)
	}
	r.say("Using the answers of %s from %s. A flag wins over an answer. Delete the file to start again.", saved.SavedAt.Format(time.RFC3339), path)
	return &saved, nil
}

// removeAnswers deletes the file of keepAnswers after the cluster has the
// answers.
func (r *setupRun) removeAnswers() {
	path, err := r.answersFile()
	if err == nil {
		err = os.Remove(path)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "NOTE: delete the saved answers of the finished setup: %v\n", err)
	}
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
