package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// lockedWriter lets a wait and its watch print to one writer.
type lockedWriter struct {
	mu  sync.Mutex
	out io.Writer
}

// sharedWriter returns out itself when the system takes writes from many
// goroutines.
func sharedWriter(out io.Writer) io.Writer {
	if _, ok := out.(*os.File); ok {
		return out
	}
	return &lockedWriter{out: out}
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(p)
}

// ErrPodBlocked is the reason that Kubernetes gives for a Pod that does not
// start.
var ErrPodBlocked = errors.New("the Pod cannot start")

// ErrPodRefused is the ErrPodBlocked of a Pod that the cluster does not make.
// The same command gets the same answer until somebody changes the cause.
var ErrPodRefused = fmt.Errorf("%w", ErrPodBlocked)

// podBlock is why a Pod does not start yet.
type podBlock struct {
	reason string
	// lasting is true when only a person can end the block. A registry can
	// answer again, and a node autoscaler can add a node.
	lasting bool
	// refused is true when the cluster does not make the Pod and another attempt
	// gives the same answer: the wait ends at once.
	refused bool
	// unschedulable is true when no node accepts the Pod yet.
	unschedulable bool
	// pull is what waits and the full pull error, when a node could not pull an
	// image of the Pod.
	pull *pullError
	// pulling is true when a node pulls an image now.
	pulling bool
}

type pullError struct {
	what    string
	message string
	refusal *pullRefusal
}

// ErrImagePull is returned when the nodes cannot pull the image of a check.
var ErrImagePull = errors.New("the nodes cannot pull the image")

// errPullLogin is the ErrImagePull of a login that the registry refuses.
// Another namespace can have a login that works.
var errPullLogin = fmt.Errorf("%w with the login of this namespace", ErrImagePull)

// A clear refusal of an image pull ends the wait for a Pod after this time, so
// that the kubelet tried more than once. The network of a new node can need
// longer.
var (
	pullRefusedLimit = 45 * time.Second
	pullNetworkLimit = 2 * time.Minute
	// pullRetryLimit is how long a wait whose time is over goes on after a failed
	// pull, so that the kubelet can try again.
	pullRetryLimit = 2 * time.Minute
)

// pullRefusal is a text of a pull error that another attempt does not change,
// and what to check. A timeout, a 429 or a 5xx can end by itself.
type pullRefusal struct {
	text    string
	check   string
	network bool
	login   bool
}

func (r pullRefusal) limit() time.Duration {
	if r.network {
		return pullNetworkLimit
	}
	return pullRefusedLimit
}

const (
	checkPullRoute = "that the network and the firewall let the nodes open HTTPS (443) to the registry"
	checkPullLogin = "the login in the image pull Secrets of the namespace, and its right to read this image"
	checkPullImage = "that the registry has this image and digest"
)

var pullRefusals = []pullRefusal{
	{text: "no such host", check: "the host in advanced.images.registry, and that the DNS of the nodes resolves it", network: true},
	{text: "no route to host", check: checkPullRoute, network: true},
	{text: "network is unreachable", check: checkPullRoute, network: true},
	{text: "x509:", check: "that the container runtime of the nodes trusts the certificate of the registry"},
	{text: "unauthorized", check: checkPullLogin, login: true},
	{text: "403 forbidden", check: checkPullLogin, login: true},
	{text: "denied", check: checkPullLogin, login: true},
	{text: "manifest unknown", check: checkPullImage},
	{text: "name unknown", check: checkPullImage},
	{text: "not found", check: checkPullImage},
}

// refusalOf returns the refusal in the full text of a pull error, or nil.
func refusalOf(message string) *pullRefusal {
	message = strings.ToLower(message)
	for i := range pullRefusals {
		if strings.Contains(message, pullRefusals[i].text) {
			return &pullRefusals[i]
		}
	}
	return nil
}

// ending returns the end of text, which has the cause of a pull error.
func ending(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	start := len(text) - limit
	for start < len(text) && !utf8.RuneStart(text[start]) {
		start++
	}
	return "..." + text[start:]
}

// lastPull returns the newest pull error in the events of the Pod, and whether a
// node pulls an image again since then. The status of the container has only
// "Back-off pulling image" between attempts, and keeps the old error while the
// next attempt runs. The time of an event has whole seconds: an attempt that
// started in the second of the error is the one that failed.
func lastPull(ctx context.Context, k *kube, pod string) (failure string, pulling bool) {
	var events struct {
		Items []struct {
			Reason        string `json:"reason"`
			Message       string `json:"message"`
			LastTimestamp string `json:"lastTimestamp"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &events, "events", "--field-selector", "involvedObject.name="+pod); err != nil {
		return "", false
	}
	var started, ended, failed string
	for _, event := range events.Items {
		at := event.LastTimestamp
		switch {
		case event.Reason == "Pulling":
			started = max(started, at)
		case event.Reason == "Pulled":
			ended = max(ended, at)
		case event.Reason == "Failed" && strings.HasPrefix(event.Message, "Failed to pull image"):
			ended = max(ended, at)
			if at >= failed {
				failure, failed = event.Message, at
			}
		case event.Reason == "BackOff", event.Reason == "Failed":
			ended = max(ended, at)
		}
	}
	return failure, started > ended
}

// blockOf returns why the Pod does not start. The reason is empty when it
// starts, or when Kubernetes gives none.
func blockOf(ctx context.Context, k *kube, p pod) podBlock {
	stuck := findStuckPods(podList{Items: []pod{p}}, time.Now(), "")
	stuck = slices.DeleteFunc(stuck, func(s stuckPod) bool { return s.reason == "OOMKilled" })
	if len(stuck) > 0 {
		first := stuck[0]
		block := podBlock{
			reason:        fmt.Sprintf("%s %s: %s (%s)", first.what, first.reason, truncate(cell(first.message), 240), first.fix),
			lasting:       !slices.Contains([]string{"Unschedulable", "ErrImagePull", "ImagePullBackOff"}, first.reason),
			unschedulable: first.reason == "Unschedulable",
		}
		if slices.Contains([]string{"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull"}, first.reason) {
			block.pull = &pullError{what: first.what + " " + first.reason, message: cell(first.message)}
		}
		return block
	}
	if p.Status.Phase != "Pending" {
		return podBlock{}
	}
	return mountBlock(ctx, k, p.Metadata.Name)
}

// mountBlock returns the Secret or ConfigMap that the Pod cannot mount because
// it does not exist. The event stays after a later mount worked, so an event
// of the image pull, which follows the mounts, cancels it.
func mountBlock(ctx context.Context, k *kube, pod string) podBlock {
	var events struct {
		Items []struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &events, "events", "--field-selector", "involvedObject.name="+pod); err != nil {
		return podBlock{}
	}

	var block podBlock
	pulling := false
	for _, event := range events.Items {
		switch event.Reason {
		case "Pulling":
			pulling = true
		case "Pulled", "Created", "Started":
			return podBlock{}
		case "FailedMount":
			if strings.Contains(event.Message, "not found") || strings.Contains(event.Message, "references non-existent") {
				block = podBlock{reason: truncate(cell(event.Message), 240) + " (nullify selfhosted doctor lists every Secret and ConfigMap that the values name)", lasting: true}
			}
		}
	}
	if pulling {
		return podBlock{pulling: true}
	}
	return block
}

const (
	// blockLook is the time between two looks at why Pods do not start.
	blockLook = 15 * time.Second
	// firstLook is the time to the first look at the Pod of a Job, so that the
	// wait ends soon when the cluster refuses the Pod.
	firstLook = 3 * time.Second
	// progressInterval is the time between two lines of a wait that goes on.
	progressInterval = time.Minute
	// lastingLimit is how long a Job that the CLI makes waits for a block that
	// does not end by itself.
	lastingLimit = 45 * time.Second
	// blockLimit is how long a wait goes on with any other block, so that a
	// node autoscaler or a registry can end it.
	blockLimit = 10 * time.Minute
)

// startWatch prints why Pods do not start and says when to stop the wait for
// them.
type startWatch struct {
	out io.Writer
	// lasting is the limit of a block that only a person ends.
	lasting time.Duration
	// passing is the limit of a block that can end by itself.
	passing time.Duration
	since   map[string]time.Time
	said    map[string]string
}

func newStartWatch(k *kube, out io.Writer, lasting time.Duration) *startWatch {
	return &startWatch{out: out, lasting: lasting, passing: max(blockLimit, k.blockLimit), since: map[string]time.Time{}, said: map[string]string{}}
}

// look prints each new block, by the name of its Pod or Job. It returns
// ErrPodBlocked when one has lasted for longer than its limit.
func (w *startWatch) look(blocks map[string]podBlock, now time.Time) error {
	for name := range w.since {
		if blocks[name].reason == "" {
			delete(w.since, name)
			delete(w.said, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(blocks)) {
		block := blocks[name]
		if block.reason == "" {
			continue
		}
		if w.since[name].IsZero() {
			w.since[name] = now
		}
		limit := w.passing
		if block.lasting {
			limit = w.lasting
		}
		if block.refused {
			limit = 0
		}
		if now.Sub(w.since[name]) >= limit {
			cause := ErrPodBlocked
			if block.refused {
				cause = ErrPodRefused
			}
			return fmt.Errorf("%w: Pod %s: %s", cause, name, block.reason)
		}
		if w.said[name] != block.reason {
			w.said[name] = block.reason
			_, _ = fmt.Fprintf(w.out, "nullify selfhosted: Pod %s does not start yet: %s. The wait ends in %s if this stays\n", name, block.reason, (limit - now.Sub(w.since[name])).Round(time.Second))
		}
	}
	return nil
}

// rolloutBlocks returns the blocks of the Pods of the workloads.
func rolloutBlocks(ctx context.Context, k *kube, workloads []waitTarget) map[string]podBlock {
	pods, err := releasePods(ctx, k)
	if err != nil {
		return nil
	}
	blocks := map[string]podBlock{}
	for _, p := range pods.Items {
		waited := slices.ContainsFunc(workloads, func(w waitTarget) bool { return strings.HasPrefix(p.Metadata.Name, w.name()+"-") })
		if waited && p.Metadata.DeletionTimestamp == nil && !p.background() {
			blocks[p.Metadata.Name] = blockOf(ctx, k, p)
		}
	}
	return blocks
}

// hookBlocks returns the blocks of the Pods of Jobs that the workloads wait
// for, such as the preflight and the migrations.
func hookBlocks(ctx context.Context, k *kube) map[string]podBlock {
	pods, err := releasePods(ctx, k)
	if err != nil {
		return nil
	}
	blocks := map[string]podBlock{}
	for _, p := range pods.Items {
		if p.ofJob() && p.Metadata.Labels["app.kubernetes.io/component"] != vulnDataImportComponent {
			blocks[p.Metadata.Name] = blockOf(ctx, k, p)
		}
	}
	return blocks
}

// watchWorkloads returns a context that ends with the cause when Pods of the
// workloads cannot start. It prints the causes, and a line at each
// progressInterval. The caller calls stop when the wait is over.
func watchWorkloads(ctx context.Context, k *kube, workloads []waitTarget, deadline time.Time) (watched context.Context, stop func()) {
	watched, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watch, started, said := newStartWatch(k, k.stderr, blockLimit), time.Now(), time.Now()
		for sleep(watched, blockLook) == nil {
			if err := watch.look(rolloutBlocks(watched, k, workloads), time.Now()); err != nil {
				cancel(err)
				return
			}
			if now := time.Now(); now.Sub(said) >= progressInterval {
				said = now
				_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: still waiting for the workloads after %s, up to %s more\n", now.Sub(started).Round(time.Second), time.Until(deadline).Round(time.Second))
			}
		}
	}()
	return watched, func() {
		cancel(nil)
		<-done
	}
}
