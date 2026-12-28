package operator

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"time"
)

// pullSecretCopyInterval is how often a command looks for a new namespace of
// the release while helm runs.
var pullSecretCopyInterval = 5 * time.Second

// pullSecret is the type and the data of an image pull Secret.
type pullSecret struct {
	secretType string
	data       map[string][]byte
}

// pullSecretCopy is what a namespace has under the name of a pullSecret.
type pullSecretCopy struct {
	exists bool
	// same is true when the copy has the login of the pullSecret.
	same bool
	// ours is true when the CLI made the copy.
	ours bool
}

// namedPullSecrets returns the image pull Secrets of the customer that
// advanced.images.pullSecrets names.
func namedPullSecrets(k *kube, values *chartValues) []string {
	if values == nil {
		return nil
	}
	images := values.Advanced.Images
	var names []string
	for _, secret := range images.PullSecrets {
		managed := images.PullCredentials.Enabled && secret.Name == managedPullSecret(k, values)
		if secret.Name != "" && !managed && !slices.Contains(names, secret.Name) {
			names = append(names, secret.Name)
		}
	}
	return names
}

// readPullSecret reads the image pull Secret of the release namespace.
func readPullSecret(ctx context.Context, k *kube, secretName string) (pullSecret, error) {
	secret, data, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		return pullSecret{}, err
	}
	if !found {
		return pullSecret{}, fmt.Errorf("%w: advanced.images.pullSecrets names Secret %s, which does not exist in namespace %s", ErrInvalidOption, secretName, k.namespace)
	}
	return pullSecret{secretType: secret.Type, data: data}, nil
}

// copyIn reads the Secret of the same name in namespace.
func (s pullSecret) copyIn(ctx context.Context, k *kube, namespace, secretName string) (pullSecretCopy, error) {
	secret, data, found, err := readSecret(ctx, k.in(namespace), secretName)
	if err != nil {
		return pullSecretCopy{}, fmt.Errorf("namespace %s: %w", namespace, err)
	}
	labels := secret.Metadata.Labels
	return pullSecretCopy{
		exists: found,
		same:   found && secret.Type == s.secretType && maps.EqualFunc(data, s.data, bytes.Equal),
		ours:   labels["app.kubernetes.io/managed-by"] == cliManager && labels["app.kubernetes.io/instance"] == k.release,
	}, nil
}

// pullSecretCopies copies the Secrets of namedPullSecrets from the release
// namespace to the other namespaces of the release.
type pullSecretCopies struct {
	k          *kube
	names      []string
	namespaces []string
	// current are the copies that have the login, as namespace/name.
	current []string
	// others are the Secrets with another login that the CLI did not make. They
	// stay as they are.
	others []string
	// complete is true when every namespace exists and was looked at.
	complete bool
}

// newPullSecretCopies takes the namespaces of pullSecretNamespaces.
func newPullSecretCopies(k *kube, values *chartValues, namespaces []string) *pullSecretCopies {
	return &pullSecretCopies{k: k, names: namedPullSecrets(k, values),
		namespaces: slices.DeleteFunc(slices.Clone(namespaces), func(namespace string) bool { return namespace == k.namespace })}
}

// pullSecretCopiesOf returns the copies of the namespaces that values name.
func pullSecretCopiesOf(k *kube, values *chartValues) *pullSecretCopies {
	return newPullSecretCopies(k, values, pullSecretNamespaces(k.namespace, values.jobsNamespace(k.namespace), values))
}

// copyPullSecrets writes the image pull Secrets of the customer from the
// release namespace to each other namespace of the release that exists.
func copyPullSecrets(ctx context.Context, k *kube, values *chartValues) error {
	c := pullSecretCopiesOf(k, values)
	err := c.copy(ctx)
	c.sayOthers()
	return err
}

// targets are all copies, as namespace/name.
func (c *pullSecretCopies) targets() []string {
	var targets []string
	for _, secretName := range c.names {
		for _, namespace := range c.namespaces {
			targets = append(targets, namespace+"/"+secretName)
		}
	}
	return targets
}

// copy writes each copy that is missing or old, in the namespaces that exist.
func (c *pullSecretCopies) copy(ctx context.Context) error {
	c.current, c.others, c.complete = nil, nil, false
	if len(c.names) == 0 || len(c.namespaces) == 0 {
		c.complete = true
		return nil
	}
	secrets := make([]pullSecret, len(c.names))
	for i, secretName := range c.names {
		var err error
		if secrets[i], err = readPullSecret(ctx, c.k, secretName); err != nil {
			return err
		}
	}

	absent := false
	for _, namespace := range c.namespaces {
		exists, err := namespaceExists(ctx, c.k, namespace)
		if err != nil {
			return err
		}
		if !exists {
			absent = true
			continue
		}
		for i, secretName := range c.names {
			if err := c.copyTo(ctx, namespace, secretName, secrets[i]); err != nil {
				return fmt.Errorf("copy the image pull Secret %s to namespace %s: %w", secretName, namespace, err)
			}
		}
	}
	c.complete = !absent
	return nil
}

func (c *pullSecretCopies) copyTo(ctx context.Context, namespace, secretName string, secret pullSecret) error {
	found, err := secret.copyIn(ctx, c.k, namespace, secretName)
	if err != nil {
		return err
	}
	if found.exists && !found.same && !found.ours {
		c.others = append(c.others, namespace+"/"+secretName)
		return nil
	}
	if !found.same {
		if err := writeSecret(ctx, c.k, namespace, secretName, secret.secretType, secret.data, nil); err != nil {
			return err
		}
	}
	c.current = append(c.current, namespace+"/"+secretName)
	return nil
}

func (c *pullSecretCopies) sayOthers() {
	for _, secret := range c.others {
		_, _ = fmt.Fprintf(c.k.stderr, "nullify selfhosted: Secret %s stays as it is: the CLI did not make it, and its login is not the one of namespace %s. When its login is old, delete it and run %s\n", secret, c.k.namespace, pullSecretFix)
	}
}

// followPullSecretCopies copies the image pull Secrets of the customer now, and
// again while helm makes the namespaces of the release: helm waits for the
// workloads of the Job namespace, which need the Secrets. The returned function
// ends it and returns the error of the last copy.
func followPullSecretCopies(ctx context.Context, k *kube, values *chartValues) func() error {
	c := pullSecretCopiesOf(k, values)
	follow, cancel := context.WithCancel(context.WithValue(ctx, reconnectKey{}, nil))
	done := make(chan struct{})
	_ = c.copy(ctx)
	go func() {
		defer close(done)
		ticker := time.NewTicker(pullSecretCopyInterval)
		defer ticker.Stop()
		for !c.complete {
			select {
			case <-follow.Done():
				return
			case <-ticker.C:
				_ = c.copy(follow)
			}
		}
	}()
	return func() error {
		cancel()
		<-done
		var err error
		if !c.complete {
			err = c.copy(ctx)
		}
		c.sayOthers()
		return err
	}
}

// checkPullSecretCopies checks that each namespace of the release has the image
// pull Secrets of the customer, with the same login.
func checkPullSecretCopies(ctx context.Context, k *kube, values *chartValues, r *report) {
	copies := pullSecretCopiesOf(k, values)
	for _, secretName := range copies.names {
		secret, err := readPullSecret(ctx, k, secretName)
		if err != nil {
			r.fail("image pull Secret "+k.namespace+"/"+secretName, err.Error())
			continue
		}
		for _, namespace := range copies.namespaces {
			check := "image pull Secret " + namespace + "/" + secretName
			found, err := secret.copyIn(ctx, k, namespace, secretName)
			switch {
			case err != nil:
				r.fail(check, err.Error())
			case !found.exists:
				r.add(checkResult{check: check, status: statusFail, detail: "missing: no Pod of namespace " + namespace + " can pull an image from your registry", fix: pullSecretFix})
			case found.same:
				r.pass(check, "has the login of namespace "+k.namespace)
			case found.ours:
				r.add(checkResult{check: check, status: statusFail, detail: "has another login than the Secret of namespace " + k.namespace, fix: pullSecretFix})
			default:
				r.add(checkResult{check: check, status: statusWarn, detail: "has another login than the Secret of namespace " + k.namespace + ", and the CLI did not make it",
					fix: "when its login is old, delete it and run " + pullSecretFix})
			}
		}
	}
}
