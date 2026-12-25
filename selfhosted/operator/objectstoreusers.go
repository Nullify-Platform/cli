package operator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	bucketsComponent = "buckets"
	// bucketJobLimit bounds the wait for the bucket Job, which waits 3 minutes for the object store itself.
	bucketJobLimit = 10 * time.Minute

	objectStoreUsersCheck = "object store users"
	objectStoreUsersFix   = "nullify selfhosted doctor --fix --apply runs the bucket Job again; when it fails again, nullify selfhosted logs " + bucketsComponent + " shows why"
)

// bucketJob returns the name and the manifest of the bucket Job in the manifest of the installed release.
// That Job makes the buckets and the users of the in-cluster object store and fills the Secret of the users.
func bucketJob(ctx context.Context, k *kube) (string, []byte, error) {
	manifest, err := k.helm(ctx, "get", "manifest", k.release)
	if err != nil {
		return "", nil, fmt.Errorf("read the manifest of release %s: %w", k.release, unreachable(err))
	}
	objects, err := manifestObjects(manifest, k.namespace)
	if err != nil {
		return "", nil, err
	}
	for _, key := range sortedKeys(objects) {
		var object labeledObject
		if err := yaml.Unmarshal([]byte(objects[key]), &object); err != nil {
			return "", nil, fmt.Errorf("decode the manifest of release %s: %w", k.release, err)
		}
		if object.Kind == "Job" && object.Metadata.Labels["app.kubernetes.io/component"] == bucketsComponent {
			return object.Metadata.Name, []byte(objects[key]), nil
		}
	}
	return "", nil, fmt.Errorf("%w: release %s has no bucket Job", ErrReleaseMissing, k.release)
}

// rerunBucketJob runs the bucket Job of the installed release again and waits for it. It does nothing for a
// release whose chart makes no object store users.
func rerunBucketJob(ctx context.Context, k *kube, values *chartValues) error {
	if values.facts.Blob.UsersSecret == "" {
		return nil
	}
	jobName, manifest, err := bucketJob(ctx, k)
	if err != nil {
		return err
	}
	if _, err := k.kubectlIn(ctx, "delete", "job", jobName, "--ignore-not-found", "--cascade=foreground", "--timeout=5m"); err != nil {
		return fmt.Errorf("delete the bucket Job of an earlier run: %w", err)
	}
	if err := k.apply(ctx, manifest); err != nil {
		return fmt.Errorf("start bucket Job %s: %w", jobName, err)
	}

	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: waiting for bucket Job %s, which makes the object store users\n", jobName)
	if err := waitJob(ctx, k, jobName, bucketJobLimit); err != nil {
		if errors.Is(err, ErrPodBlocked) {
			return fmt.Errorf("make the object store users: %w", deleteBlockedJob(ctx, k, jobName, err))
		}
		return fmt.Errorf("make the object store users: %w. nullify selfhosted logs %s shows why", err, bucketsComponent)
	}
	return nil
}

// restoreObjectStoreUsers makes the object store users match the restored Secrets. With restartStore the
// object store restarts first, because it reads its root keys only when it starts.
func restoreObjectStoreUsers(ctx context.Context, k *kube, values *chartValues, restartStore bool, timeout string) error {
	if values.facts.Blob.UsersSecret == "" {
		return nil
	}
	if restartStore {
		store := "statefulset/" + name(k.release, "minio")
		if _, err := k.kubectlIn(ctx, "rollout", "restart", store); err != nil {
			return fmt.Errorf("restart the object store with the restored keys: %w", err)
		}
		if _, err := k.kubectlIn(ctx, "rollout", "status", store, "--timeout="+timeout); err != nil {
			return fmt.Errorf("wait for the object store to start with the restored keys: %w", err)
		}
	}
	return rerunBucketJob(ctx, k, values)
}

// checkObjectStoreUsers fails when the Secret of the object store users is empty and no bucket Job fills it.
// Each Pod that mounts the Secret waits until then, without a reason in its status.
func checkObjectStoreUsers(ctx context.Context, k *kube, values *chartValues, r *report) {
	secret := values.facts.Blob.UsersSecret
	if secret == "" {
		return
	}
	_, data, _, err := readSecret(ctx, k, secret)
	if err != nil {
		r.fail(objectStoreUsersCheck, err.Error())
		return
	}
	if len(data) > 0 {
		r.pass(objectStoreUsersCheck, "Secret "+secret+" has the keys")
		return
	}

	jobName, _, err := bucketJob(ctx, k)
	if err != nil {
		r.fail(objectStoreUsersCheck, err.Error())
		return
	}
	waiting := "Pods that use the object store wait for Secret " + secret
	var list jobList
	if err := k.getJSON(ctx, &list, "job", "--field-selector", "metadata.name="+jobName); err != nil {
		r.fail(objectStoreUsersCheck, err.Error())
		return
	}
	if len(list.Items) > 0 && !jobFinished(list.Items[0]) {
		r.add(checkResult{check: objectStoreUsersCheck, status: statusWarn, detail: waiting + ", which bucket Job " + jobName + " fills; the Job runs",
			fix: "wait; nullify selfhosted logs " + bucketsComponent + " shows the Job"})
		return
	}
	r.add(checkResult{check: objectStoreUsersCheck, status: statusFail, detail: waiting + ", and bucket Job " + jobName + " ended without filling it", fix: objectStoreUsersFix, remedy: remedyObjectStoreUsers})
}

func jobFinished(j job) bool {
	for _, condition := range j.Status.Conditions {
		if condition.Status == "True" && (condition.Type == "Complete" || condition.Type == "Failed") {
			return true
		}
	}
	return false
}
