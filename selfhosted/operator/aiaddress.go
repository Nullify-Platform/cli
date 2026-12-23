package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/internal/redact"
)

// aiAddressTimeout bounds the whole test of the new AI addresses, with the
// start of its Pod.
const aiAddressTimeout = 4 * time.Minute

// newAIAddresses are the addresses of the AI providers of next that current
// does not use.
func newAIAddresses(current, next *chartValues, catalog *Catalog) []clusterEgressTarget {
	if !next.AI.Enabled {
		return nil
	}
	var known []string
	if current.AI.Enabled {
		for _, provider := range current.AI.Providers {
			known = append(known, providerEndpoint(provider, catalog))
		}
	}

	var targets []clusterEgressTarget
	for i, provider := range next.AI.Providers {
		address := providerEndpoint(provider, catalog)
		if address == "" || slices.Contains(known, address) {
			continue
		}
		known = append(known, address)
		source := fmt.Sprintf("ai.providers[%d]", i)
		if provider.BaseURL != "" {
			source += ".baseURL"
		}
		targets = append(targets, clusterEgressTarget{name: "ai provider", url: address, source: source})
	}
	return targets
}

// changesEgress reports a change of the proxy or of a network policy, which the
// chart can also make from the AI providers. The cluster has it only after the
// change, so an address that does not answer before it can answer then.
func changesEgress(current, next *chartValues, diff ConfigDiff) bool {
	return current.Advanced.Proxy != next.Advanced.Proxy ||
		slices.ContainsFunc(slices.Concat(diff.Added, diff.Removed, diff.Changed), func(object string) bool { return strings.Contains(object, "NetworkPolicy") })
}

// checkNewAIAddresses opens a connection from a short-lived Pod of the release
// to each new AI address, and refuses the change when one does not answer. It
// sends no key and no request. A test that cannot run is a warning, and so is
// an address that does not answer when the change also changes the egress.
func checkNewAIAddresses(ctx context.Context, k *kube, plan *helmPlan, diff ConfigDiff, out io.Writer) error {
	ctx, stop := interruptible(ctx)
	defer stop()

	current, _, err := installedValues(ctx, k)
	if err != nil {
		return err
	}
	next, err := plan.values(k.release)
	if err != nil {
		return fmt.Errorf("read the planned values: %w", err)
	}
	targets := newAIAddresses(current, next, k.catalog())
	if len(targets) == 0 {
		return nil
	}

	names := make([]string, len(targets))
	for i, target := range targets {
		names[i] = hostOf(target.url)
	}
	_, _ = fmt.Fprintf(out, "nullify selfhosted: testing from a Pod of the release that it reaches %s (up to %s)\n", strings.Join(names, ", "), aiAddressTimeout)

	limited, cancel := context.WithTimeout(ctx, aiAddressTimeout)
	defer cancel()
	results := dialFromRelease(limited, k, next, targets)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	later := changesEgress(current, next, diff)
	var failures []string
	for _, result := range results {
		detail := redact.Text(result.detail)
		switch {
		case result.status == statusPass:
			_, _ = fmt.Fprintf(out, "nullify selfhosted: %s\n", detail)
		case result.status != statusFail:
			_, _ = fmt.Fprintf(out, "Warning: the new AI address is not tested: %s\n", detail)
		case later:
			_, _ = fmt.Fprintf(out, "Warning: %s. This change also changes the network policies or the proxy, so it goes on\n", detail)
		default:
			failures = append(failures, detail+". Fix: "+redact.Text(result.fix))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%w: %s. Nothing changed", ErrChecksFailed, strings.Join(failures, ". "))
	}
	return nil
}

// dialFromRelease opens a connection to each target from a Pod with the labels
// and the scheduling of the release. Only an address that does not answer is a
// FAIL.
func dialFromRelease(ctx context.Context, k *kube, values *chartValues, targets []clusterEgressTarget) []checkResult {
	untested := func(detail string) []checkResult {
		return []checkResult{{check: "ai provider", status: statusWarn, detail: detail}}
	}
	template, err := plannedPodTemplate(values, name(k.release, "api"))
	if err != nil {
		return untested(err.Error())
	}
	manifest, err := egressProbeManifest(k.release, template, values)
	if err != nil {
		return untested(err.Error())
	}
	box, blocked := startEgressProbe(ctx, k, manifest)
	if box == nil {
		return untested(blocked.detail)
	}
	defer box.stop(ctx)
	waitPolicies(ctx, k, values, true)

	var results []checkResult
	for _, target := range targets {
		dest, proxy, err := probeDestination(target.url, values)
		if err != nil {
			results = append(results, checkResult{check: target.name, status: statusFail, detail: err.Error(), fix: "correct " + target.source})
			continue
		}
		host, port, _ := net.SplitHostPort(dest)
		answer, err := box.dial(ctx, host, port)
		if errors.Is(err, ErrConnectionLost) {
			results = append(results, dialNotTested(target.name, dest, err))
			continue
		}
		results = append(results, egressProbeResult(target, dest, proxy, answer, err, values, true))
	}
	return results
}
