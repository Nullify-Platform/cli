package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// keyPurposes are the purposes of the key rings of a release. Those of one group have the same original key, so
// they rotate together.
var keyPurposes = [][]string{
	{"INTEGRATIONS_ENCRYPTION", "AZURE_ENCRYPTION", "JIRA_ENCRYPTION"},
	{"PACKAGE_REGISTRY_ENCRYPTION"},
	{"CLOUD_CONNECTIONS_ENCRYPTION"},
	{"THREAT_DESTINATIONS_ENCRYPTION"},
}

// The commands of a key rotation. All but keyRestart are values of advanced.keys.rotation.command.
const (
	keyStage   = "stage"
	keyPromote = "promote"
	keyRewrap  = "rewrap"
	keyRetire  = "retire"
	keyRestart = "restart"
)

// keyJobLimit is how long the CLI waits for one Job: a rewrap reads and writes every stored credential.
const keyJobLimit = 6 * time.Hour

// stagedRing is the line that a stage prints. The current version is the one that the rotation retires.
var stagedRing = regexp.MustCompile(`ring \S+ of (\S+): \d+ versions, current (\d+)\.`)

// keyStep is one step of a key rotation.
type keyStep struct {
	command string
	purpose string
}

func (s keyStep) String() string {
	switch s.command {
	case keyStage:
		return "add a new key version for " + s.purpose
	case keyPromote:
		return "encrypt new values of " + s.purpose + " with the new version"
	case keyRewrap:
		return "encrypt every stored value again with the current versions"
	case keyRetire:
		return "remove the old key version of " + s.purpose
	default:
		return "restart the workloads, so that all of them read the key versions"
	}
}

// keySteps returns the steps that rotate purposes. Every workload must know a version before one of them writes
// with it, so the workloads restart after each change of the rings.
func keySteps(purposes []string) []keyStep {
	var steps []keyStep
	each := func(command string) {
		for _, purpose := range purposes {
			steps = append(steps, keyStep{command: command, purpose: purpose})
		}
	}
	each(keyStage)
	steps = append(steps, keyStep{command: keyRestart})
	each(keyPromote)
	steps = append(steps, keyStep{command: keyRestart}, keyStep{command: keyRewrap})
	each(keyRetire)
	return append(steps, keyStep{command: keyRestart})
}

// keyRotation is one run of keys rotate.
type keyRotation struct {
	purpose string
	steps   []keyStep
	// from is the number of the first step to run, from 1.
	from int
	// retire is the version to remove of each purpose. The stage steps fill it.
	retire  map[string]string
	timeout string
}

// KeyRotation is the data of keys rotate.
type KeyRotation struct {
	Apply bool     `json:"apply"`
	From  int      `json:"from"`
	Steps []string `json:"steps"`
}

func keysCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "keys", Short: "Rotate the keys that encrypt the stored credentials"}
	cmd.AddCommand(keysRotateCommand(s))
	return cmd
}

func keysRotateCommand(s *settings) *cobra.Command {
	var purposes []string
	for _, group := range keyPurposes {
		purposes = append(purposes, group...)
	}
	r := keyRotation{}
	var apply bool
	cmd := &cobra.Command{
		Use:   "rotate <purpose>",
		Short: "Give the stored credentials of one purpose a new encryption key version",
		Long: "keys rotate adds a new version to the key ring of a purpose, encrypts every stored value again with it, and\n" +
			"removes the old version. Jobs of the installed chart do each step, and the workloads restart after each\n" +
			"change of the ring. It stops at the first step that fails and prints the command that continues there: the\n" +
			"stored values stay readable at every step. It does not start while a scan or a task runs.\n" +
			"The purposes are " + strings.Join(purposes, ", ") + ". " + strings.Join(keyPurposes[0], ", ") + "\n" +
			"have one original key and rotate together. Without --apply it prints the steps and changes nothing.",
		Example: "  nullify selfhosted keys rotate INTEGRATIONS_ENCRYPTION\n" +
			"  nullify selfhosted keys rotate INTEGRATIONS_ENCRYPTION --apply",
		Args:      cobra.ExactArgs(1),
		ValidArgs: purposes,
		RunE: func(cmd *cobra.Command, args []string) error {
			r.purpose, r.timeout = args[0], s.timeoutValue()
			if err := r.plan(); err != nil {
				return err
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			values, computed, err := installedValues(cmd.Context(), k)
			if err != nil {
				return err
			}
			if err := r.checkRings(computed); err != nil {
				return err
			}
			result := KeyRotation{Apply: apply, From: r.from}
			for _, step := range r.steps {
				result.Steps = append(result.Steps, step.String())
			}
			if apply {
				if err := r.apply(cmd, s, k, values, computed); err != nil {
					return err
				}
			}
			return emit(cmd, result, func(w io.Writer) error {
				if apply {
					_, err := fmt.Fprintf(w, "The key of %s has a new version, and the old one is removed. Make a new backup: nullify selfhosted backup\n", r.purpose)
					return err
				}
				for i, step := range result.Steps {
					_, _ = fmt.Fprintf(w, "%2d. %s\n", i+1, step)
				}
				_, err := fmt.Fprintf(w, "Preview only: nothing changed. Run the same command with --apply to start at step %d.\n", r.from)
				return err
			})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "rotate the key (default: print the steps)")
	f.IntVar(&r.from, "from-step", 1, "continue a rotation that stopped at this step; use the command that the stopped run printed")
	f.StringToStringVar(&r.retire, "retire-version", nil, "with --from-step, the old key version of each purpose, as <purpose>=<version>")
	return cmd
}

// plan fills the steps. It refuses a run that starts after the stage steps without the versions to retire.
func (r *keyRotation) plan() error {
	i := slices.IndexFunc(keyPurposes, func(group []string) bool { return slices.Contains(group, r.purpose) })
	if i < 0 {
		return fmt.Errorf("%w: %q is not a purpose of a key ring", ErrInvalidOption, r.purpose)
	}
	r.steps = keySteps(keyPurposes[i])
	if r.from < 1 || r.from > len(r.steps) {
		return fmt.Errorf("%w: --from-step takes 1 to %d", ErrInvalidOption, len(r.steps))
	}
	if r.retire == nil {
		r.retire = map[string]string{}
	}

	staged := map[string]bool{}
	for _, step := range r.steps[r.from-1:] {
		switch step.command {
		case keyStage:
			staged[step.purpose] = true
		case keyRetire:
			if _, err := strconv.ParseUint(r.retire[step.purpose], 10, 32); err != nil && !staged[step.purpose] {
				return fmt.Errorf("%w: --from-step %d needs --retire-version %s=<version>, which the run that stopped printed", ErrInvalidOption, r.from, step.purpose)
			}
		}
	}
	return nil
}

func (r *keyRotation) purposes() []string {
	i := slices.IndexFunc(keyPurposes, func(group []string) bool { return slices.Contains(group, r.purpose) })
	if i < 0 {
		return nil
	}
	return keyPurposes[i]
}

// checkRings verifies that every purpose in the rotation group is configured in
// advanced.keys.rings on the installed release.
func (r *keyRotation) checkRings(computed map[string]any) error {
	if computed == nil {
		return nil
	}
	raw, _ := valuesAt(computed, "advanced.keys.rings")
	configured := configuredKeyRings(raw)
	var missing []string
	for _, purpose := range r.purposes() {
		if !slices.Contains(configured, purpose) {
			missing = append(missing, purpose)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	want := slices.Clone(configured)
	for _, purpose := range missing {
		if !slices.Contains(want, purpose) {
			want = append(want, purpose)
		}
	}
	return fmt.Errorf("%w: %s is not configured in advanced.keys.rings on this release. Enable the key ring first with nullify selfhosted config set 'advanced.keys.rings=[%s]' --apply, then run keys rotate again",
		ErrInvalidOption, strings.Join(missing, ", "), strings.Join(want, ", "))
}

func configuredKeyRings(raw any) []string {
	var configured []string
	switch typed := raw.(type) {
	case []any:
		for _, item := range typed {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					configured = append(configured, trimmed)
				}
			}
		}
	case []string:
		for _, s := range typed {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				configured = append(configured, trimmed)
			}
		}
	default:
		for purpose, v := range asMap(raw) {
			if v != nil && strings.TrimSpace(fmt.Sprint(v)) != "" {
				configured = append(configured, purpose)
			}
		}
		slices.Sort(configured)
	}
	return configured
}

func (r *keyRotation) apply(cmd *cobra.Command, s *settings, k *kube, values *chartValues, computed map[string]any) error {
	ctx := cmd.Context()
	record, err := k.installRecord(ctx)
	if err != nil {
		return err
	}
	if record != recordHelm {
		return fmt.Errorf("%w: helm does not know release %s, so it cannot render the Jobs of the rotation. Set advanced.keys.rotation in the Git repository for each step and start its CronJob", ErrInvalidOption, k.release)
	}
	if err := refuseUnfinished(ctx, k); err != nil {
		return err
	}
	if values == nil || computed == nil {
		if values, computed, err = installedValues(ctx, k); err != nil {
			return err
		}
	}
	if err := r.checkRings(computed); err != nil {
		return err
	}
	running, err := runningWork(ctx, k, values, func(job) bool { return false })
	if err != nil {
		return fmt.Errorf("read the running scans and tasks, which know only the old key versions: %w. Nothing changed", err)
	}
	if running != "" {
		return fmt.Errorf("%w: %s. A Job that started before the rotation cannot read the new key version. Nothing changed. Wait until nullify selfhosted health shows no running work, and run the same command again", ErrWorkRuns, running)
	}

	chart, removeChart, err := s.installedChart(cmd, k)
	if err != nil {
		return err
	}
	defer removeChart()
	return holdFor(ctx, k, operationKeys, "", func(ctx, _ context.Context) error {
		for i := r.from; i <= len(r.steps); i++ {
			step := r.steps[i-1]
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: step %d of %d: %s\n", i, len(r.steps), step)
			if err := r.run(ctx, k, chart, values, step); err != nil {
				continueCmd := r.continueCommand(i)
				msg := fmt.Errorf("step %d (%s): %w. The stored values stay readable. When the cause is fixed, continue with %s", i, step, err, continueCmd)
				if cause := interruption(ctx); cause != nil || errors.Is(err, ErrInterrupted) {
					if !errors.Is(msg, ErrInterrupted) && cause != nil {
						msg = fmt.Errorf("%w: %w", cause, msg)
					}
					return &interruptedRun{err: msg, next: strings.TrimPrefix(continueCmd, "nullify selfhosted ")}
				}
				return msg
			}
		}
		return nil
	})
}

// continueCommand is the command that runs the rotation from step.
func (r *keyRotation) continueCommand(step int) string {
	command := fmt.Sprintf("nullify selfhosted keys rotate %s --from-step %d", r.purpose, step)
	var versions []string
	for _, purpose := range slices.Sorted(maps.Keys(r.retire)) {
		versions = append(versions, purpose+"="+r.retire[purpose])
	}
	if len(versions) > 0 {
		command += " --retire-version " + strings.Join(versions, ",")
	}
	return command + " --apply"
}

func (r *keyRotation) run(ctx context.Context, k *kube, chart chartSource, values *chartValues, step keyStep) error {
	if step.command == keyRestart {
		workloads, err := matchingWorkloads(ctx, k, func(template map[string]any) bool {
			if stringAt(template, "metadata", "labels", "nullify.io/workload") == "true" {
				return true
			}
			comp := stringAt(template, "metadata", "labels", componentLabel)
			return slices.Contains(relayComponents, comp) || slices.Contains(writerStatefulSetComponents, comp)
		})
		if err != nil {
			return err
		}
		return restartReaders(ctx, k, workloads, r.timeout)
	}
	if step.command == keyRetire {
		running, err := runningWork(ctx, k, values, func(job) bool { return false })
		if err != nil {
			return fmt.Errorf("read the running scans and tasks before retiring the old key version: %w", err)
		}
		if running != "" {
			return fmt.Errorf("%w: %s. A Job that started during the rotation may still need the old key version. Wait until nullify selfhosted health shows no running work, and continue the rotation", ErrWorkRuns, running)
		}
	}

	j, err := r.job(ctx, k, chart, step)
	if err != nil {
		return err
	}
	remove, err := j.createObjects(ctx, k)
	defer remove()
	if err != nil {
		return err
	}
	if err := k.create(ctx, j.manifest); err != nil {
		return fmt.Errorf("start Job %s: %w", j.name, err)
	}
	var out strings.Builder
	if err := j.wait(ctx, k, io.MultiWriter(k.stderr, &out), keyJobLimit); err != nil {
		return err
	}
	if step.command != keyStage {
		return nil
	}
	match := stagedRing.FindStringSubmatch(out.String())
	if match == nil || match[1] != step.purpose {
		return fmt.Errorf("%w: Job %s did not print the key versions of %s", ErrCommand, j.name, step.purpose)
	}
	r.retire[step.purpose] = match[2]
	return nil
}

// job returns the Job of one step: the Job template of the CronJob that the installed chart renders for it.
func (r *keyRotation) job(ctx context.Context, k *kube, chart chartSource, step keyStep) (*chartJob, error) {
	args := append(releaseOptions{chart: chart, timeout: r.timeout}.upgradeArgs(k.release), "--set", "advanced.keys.rotation.command="+step.command)
	if step.purpose != "" {
		args = append(args, "--set", "advanced.keys.rotation.purpose="+step.purpose)
	}
	if step.command == keyRetire {
		args = append(args, "--set", "advanced.keys.rotation.version="+r.retire[step.purpose])
	}
	plan, err := dryRun(ctx, k, args...)
	if err != nil {
		return nil, err
	}
	rendered, err := renderedObjects(plan.objects())
	if err != nil {
		return nil, err
	}

	component := name(k.release, "keys")
	cronJob := rendered["cronjob/"+component]
	spec, _ := cronJob["spec"].(map[string]any)
	template, _ := spec["jobTemplate"].(map[string]any)
	jobSpec, ok := template["spec"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: the chart renders no CronJob %s", ErrReleaseMissing, component)
	}
	suffix, err := randomSuffix()
	if err != nil {
		return nil, fmt.Errorf("name the Job: %w", err)
	}
	metadata, _ := cronJob["metadata"].(map[string]any)
	jobSpec["ttlSecondsAfterFinished"] = int((7 * 24 * time.Hour).Seconds())
	j, err := newChartJob(ctx, k, plan, "", map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata":   map[string]any{"name": name(k.release, "keys-"+step.command+"-"+suffix), "labels": metadata["labels"]},
		"spec":       jobSpec,
	})
	if err != nil {
		return nil, err
	}
	if policy := rendered["networkpolicy/"+component]; policy != nil {
		j.add(policy, name(component, j.run))
	}
	return j, nil
}
