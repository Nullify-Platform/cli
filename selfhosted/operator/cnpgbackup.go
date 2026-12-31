package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	cnpgBackupCompleted = "completed"
	cnpgBackupFailed    = "failed"
	cnpgPlugin          = "barman-cloud.cloudnative-pg.io"

	// cnpgBackupLate is how long after its scheduled time a base backup may
	// end before the checks call it missing.
	cnpgBackupLate = 24 * time.Hour
)

// cnpgBackup is the part of a CloudNativePG Backup that the checks read. The
// Cluster itself records no backup time when a plugin takes the backups.
type cnpgBackup struct {
	Metadata struct {
		Name              string    `json:"name"`
		CreationTimestamp time.Time `json:"creationTimestamp"`
	} `json:"metadata"`
	Spec struct {
		Cluster struct {
			Name string `json:"name"`
		} `json:"cluster"`
	} `json:"spec"`
	Status struct {
		Phase        string     `json:"phase"`
		StoppedAt    *time.Time `json:"stoppedAt"`
		Error        string     `json:"error"`
		CommandError string     `json:"commandError"`
	} `json:"status"`
}

func (b cnpgBackup) endedAt() time.Time {
	if b.Status.StoppedAt != nil {
		return *b.Status.StoppedAt
	}
	return b.Metadata.CreationTimestamp
}

type cnpgBackupList struct {
	Items []cnpgBackup `json:"items"`
}

type cnpgScheduledBackup struct {
	Metadata struct {
		CreationTimestamp time.Time `json:"creationTimestamp"`
	} `json:"metadata"`
	Spec struct {
		Suspend bool `json:"suspend"`
	} `json:"spec"`
	Status struct {
		LastScheduleTime *time.Time `json:"lastScheduleTime"`
	} `json:"status"`
}

// cnpgBackupFix is the step that makes a new base backup.
const cnpgBackupFix = "check postgresql.cloudnativepg.backup (destination, credentials) and the Barman Cloud plugin, then run nullify selfhosted backup --in-cluster --apply, which takes a base backup and waits for it"

// cnpgBackupResult judges the base backups of a CloudNativePG cluster: a
// cluster without a completed backup, a newer backup that failed, and a
// scheduled backup that did not complete cannot be recovered to a recent time.
func cnpgBackupResult(clusterName string, backups []cnpgBackup, schedule cnpgScheduledBackup, now time.Time) checkResult {
	result := checkResult{check: "postgres cluster " + clusterName + " base backup", status: statusWarn, fix: cnpgBackupFix}
	var completed, failed, open *cnpgBackup
	for i, b := range backups {
		if b.Spec.Cluster.Name != clusterName {
			continue
		}
		switch b.Status.Phase {
		case cnpgBackupCompleted:
			if completed == nil || b.endedAt().After(completed.endedAt()) {
				completed = &backups[i]
			}
		case cnpgBackupFailed:
			if failed == nil || b.Metadata.CreationTimestamp.After(failed.Metadata.CreationTimestamp) {
				failed = &backups[i]
			}
		default:
			if open == nil || b.Metadata.CreationTimestamp.After(open.Metadata.CreationTimestamp) {
				open = &backups[i]
			}
		}
	}

	last := "no base backup completed"
	if completed != nil {
		last = "the last completed base backup is from " + completed.endedAt().UTC().Format(time.RFC3339)
	}
	switch {
	case failed != nil && (completed == nil || failed.Metadata.CreationTimestamp.After(completed.endedAt())):
		reason := strings.TrimSpace(firstNonEmpty(failed.Status.CommandError, failed.Status.Error, "no error recorded"))
		result.detail = fmt.Sprintf("base backup %s failed: %s; %s", failed.Metadata.Name, reason, last)
	case schedule.Spec.Suspend:
		result.detail = "the ScheduledBackup is suspended; " + last
		result.fix = "kubectl patch scheduledbackup " + clusterName + " --type=merge --patch '{\"spec\":{\"suspend\":false}}'"
	case completed == nil && schedule.Status.LastScheduleTime == nil && now.Sub(schedule.Metadata.CreationTimestamp) < cnpgBackupLate:
		result.detail = "no base backup completed yet; the cluster is new and waits for its first scheduled backup"
		result.fix = "run nullify selfhosted backup --in-cluster --apply to take the first base backup now"
	case completed == nil:
		result.detail = last
		if open != nil {
			result.detail += "; base backup " + open.Metadata.Name + " is " + firstNonEmpty(open.Status.Phase, "pending") + " since " + open.Metadata.CreationTimestamp.UTC().Format(time.RFC3339)
		}
	case schedule.Status.LastScheduleTime != nil && completed.endedAt().Before(*schedule.Status.LastScheduleTime) && now.Sub(*schedule.Status.LastScheduleTime) > cnpgBackupLate:
		result.detail = "the base backup scheduled at " + schedule.Status.LastScheduleTime.UTC().Format(time.RFC3339) + " did not complete; " + last
	default:
		return checkResult{check: result.check, status: statusPass, detail: last}
	}
	return result
}

// nameBlockedArchive adds to the fix of a backup problem that the network
// policies of the chart let the instances reach a private archive only when
// the values declare its addresses.
func nameBlockedArchive(result checkResult, values *chartValues) checkResult {
	archive := values.PostgreSQL.CloudNativePG.Backup
	endpoint, err := url.Parse(archive.EndpointURL)
	if result.status == statusPass || err != nil || endpoint.Hostname() == "" || len(archive.EndpointCIDRs) > 0 {
		return result
	}
	host := endpoint.Hostname()
	labels := strings.Split(host, ".")
	if net.ParseIP(host) != nil || len(labels) > 2 && labels[2] == "svc" {
		return result
	}
	result.fix += "; when " + host + " has a private address, set postgresql.cloudnativepg.backup.endpointCIDRs to it, because the network policies block it otherwise"
	return result
}

// readCNPGBackupResult reads the base backups of the CloudNativePG cluster of
// the release and judges them.
func readCNPGBackupResult(ctx context.Context, k *kube, clusterName string, now time.Time) checkResult {
	var backups cnpgBackupList
	var schedule cnpgScheduledBackup
	err := k.getJSON(ctx, &backups, "backups.postgresql.cnpg.io")
	if err == nil {
		err = k.getJSON(ctx, &schedule, "scheduledbackups.postgresql.cnpg.io", clusterName)
	}
	if err != nil {
		return checkResult{check: "postgres cluster " + clusterName + " base backup", status: statusWarn, detail: "the base backups cannot be read: " + err.Error(),
			fix: "give your kubeconfig user read access to the backups and scheduledbackups of postgresql.cnpg.io in namespace " + k.namespace}
	}
	return cnpgBackupResult(clusterName, backups.Items, schedule, now)
}

// checkBackups judges the backups that the cluster takes by itself: the runs
// of the chart's backup CronJob, and the WAL archive and base backups of
// CloudNativePG. onlyRecovery makes a CloudNativePG problem a failure, for an
// upgrade whose own backup has no database dumps.
func checkBackups(ctx context.Context, k *kube, values *chartValues, onlyRecovery bool, now time.Time, r *report) {
	switch {
	case values.Advanced.Backup.Enabled:
		checkBackupCronJob(ctx, k, values, now, r)
	case values.UsesInClusterPostgres() && values.postgresArchive() == "":
		r.add(checkResult{check: scheduledBackupCheck, status: statusWarn, detail: "the release makes no backups of its databases, which are in the cluster",
			fix: "nullify selfhosted config set advanced.backup.enabled=true with advanced.backup.target, a store apart from the one of the release"})
	}
	if !values.UsesCNPG() {
		return
	}

	clusterName := name(k.release, "pg")
	var cluster cnpgCluster
	var results []checkResult
	if err := k.getJSON(ctx, &cluster, "clusters.postgresql.cnpg.io", clusterName); err != nil {
		results = []checkResult{{check: "postgres cluster " + clusterName, status: statusWarn, detail: "the Cluster cannot be read: " + err.Error(),
			fix: "give your kubeconfig user read access to clusters.postgresql.cnpg.io in namespace " + k.namespace}}
	} else {
		results = append(cnpgArchiveResults(cluster), readCNPGBackupResult(ctx, k, clusterName, now))
		for i := range results {
			results[i] = nameBlockedArchive(results[i], values)
		}
	}
	for _, result := range results {
		if onlyRecovery && result.status == statusWarn {
			result.status = statusFail
			result.detail += "; this upgrade saves no database dumps, so it has no way back"
			result.fix += ", or run the upgrade without --backup-skip-databases"
		}
		r.add(result)
	}
}

const (
	scheduledBackupCheck      = "scheduled backup"
	backupKeySecretsSupported = "nullify.io/backup-key-secrets"
)

func checkBackupCronJob(ctx context.Context, k *kube, values *chartValues, now time.Time, r *report) {
	const check = scheduledBackupCheck
	if values.Advanced.Backup.Target.Endpoint == "" {
		r.add(checkResult{check: "backup store", status: statusWarn, detail: "the backups are in the object store of the release, so they are lost with it",
			fix: "nullify selfhosted config set advanced.backup.target.endpoint=<another store> advanced.backup.target.existingSecret=<its Secret>"})
	}
	var list cronJobList
	if err := k.getJSON(ctx, &list, "cronjob", "--selector", releaseSelector(k.release)+",app.kubernetes.io/component=backup"); err != nil {
		r.warn(check, "the backup CronJob cannot be read: "+err.Error())
		return
	}
	if len(list.Items) == 0 {
		r.add(checkResult{check: check, status: statusWarn, detail: "the release has no backup CronJob",
			fix: "nullify selfhosted upgrade with the same values makes it again"})
		return
	}
	supportsKeySecrets := list.Items[0].Metadata.Annotations[backupKeySecretsSupported] == "true"
	keys := checkBackupRecipient(ctx, k, values, supportsKeySecrets, r)
	if problems := cronJobProblems(list, now); len(problems) > 0 {
		r.add(checkResult{check: check, status: statusWarn, detail: strings.Join(problems, "; "),
			fix: "nullify selfhosted logs backup shows the cause; then run nullify selfhosted backup --in-cluster --apply"})
		return
	}
	if last := list.Items[0].Status.LastSuccessfulTime; last != nil {
		r.pass(check, "the last backup completed at "+last.UTC().Format(time.RFC3339)+keys)
		return
	}
	r.add(checkResult{check: check, status: statusWarn, detail: "no backup completed yet",
		fix: "run nullify selfhosted backup --in-cluster --apply to take the first backup now"})
}

// checkBackupRecipient reports whether scheduled CronJob backups export
// encrypted key Secrets. When the chart's backup CronJob does not export key
// Secrets, it warns operators to take a separate key-Secret backup via the CLI
// instead of falsely claiming scheduled backups hold them.
func checkBackupRecipient(ctx context.Context, k *kube, values *chartValues, cronExportsKeys bool, r *report) string {
	const check = "backup key Secrets"
	const held = " and holds the key Secrets"
	const separateBackupFix = "run nullify selfhosted backup --skip-databases --apply after install and after any key rotation, and keep the encrypted backup and its private key outside the cluster"
	if values.Advanced.Backup.Recipient != "" {
		return held
	}
	if !cronExportsKeys {
		r.add(checkResult{
			check:  check,
			status: statusWarn,
			detail: "the scheduled backup CronJob dumps databases and blobs only; it does not export the key Secrets needed to restore a lost cluster",
			fix:    separateBackupFix,
		})
		return ""
	}
	_, data, _, err := readSecret(ctx, k, setupSecretName(k.release))
	switch {
	case err != nil:
		r.warn(check, "the CLI cannot read whether a certificate encrypts the key Secrets of the backups: "+err.Error())
	case len(data[setupRecipientKey]) == 0:
		r.add(checkResult{
			check:  check,
			status: statusWarn,
			detail: "a backup cannot restore a lost cluster: no certificate encrypts the key Secrets, so the backups leave them out",
			fix:    separateBackupFix,
		})
	default:
		return held
	}
	return ""
}

// runCNPGBackup takes a base backup of the CloudNativePG cluster of the
// release and waits for it.
func runCNPGBackup(ctx context.Context, k *kube, limit time.Duration) error {
	clusterName := name(k.release, "pg")
	backupName := clusterName + "-manual-" + strconv.FormatInt(time.Now().Unix(), 10)
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "postgresql.cnpg.io/v1",
		"kind":       "Backup",
		"metadata":   map[string]any{"name": backupName},
		"spec": map[string]any{
			"cluster":             map[string]any{"name": clusterName},
			"method":              "plugin",
			"pluginConfiguration": map[string]any{"name": cnpgPlugin},
		},
	})
	if err != nil {
		return fmt.Errorf("encode Backup %s: %w", backupName, err)
	}
	if err := k.create(ctx, manifest); err != nil {
		return fmt.Errorf("start base backup: %w", err)
	}

	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: waiting for base backup %s of CloudNativePG\n", backupName)
	deadline := time.Now().Add(limit)
	for {
		var b cnpgBackup
		if err := k.getJSON(ctx, &b, "backups.postgresql.cnpg.io", backupName); err != nil {
			return fmt.Errorf("read base backup %s: %w", backupName, err)
		}
		switch b.Status.Phase {
		case cnpgBackupCompleted:
			_, _ = fmt.Fprintf(k.stdout, "base backup %s complete; it is in postgresql.cloudnativepg.backup.destinationPath\n", backupName)
			return nil
		case cnpgBackupFailed:
			return fmt.Errorf("%w: base backup %s failed: %s. Check postgresql.cloudnativepg.backup (destination, credentials) and the Barman Cloud plugin, then run the same command again",
				ErrCommand, backupName, strings.TrimSpace(firstNonEmpty(b.Status.CommandError, b.Status.Error, "no error recorded")))
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w: base backup %s did not end in %s (phase %q). It can still complete: %s shows its state",
				ErrTimeout, backupName, limit, b.Status.Phase, k.kubectlHint("get backups.postgresql.cnpg.io "+backupName))
		}
		if err := sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
}
