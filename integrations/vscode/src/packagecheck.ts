import { CliError, describeError, type Cli } from './cli';
import type { Dependency } from './manifests';
import {
  BATCH_ARGS,
  batchRequest,
  policyCheckArgs,
  policyLeftOut,
  policyUnchecked,
  POLICY_OK_EXITS,
  verdicts,
  withPolicyDenials,
  type PackageVerdict,
} from './packages';

// One package check for a set of dependencies: Nullify's package
// intelligence and the organisation's package policy, asked at the same time.
// A part that failed is named in problems and never reads as clean.

const PACKAGES_TIMEOUT_MS = 60_000;

export interface PackageCheck {
  readonly results: readonly PackageVerdict[];
  readonly problems: readonly string[];
}

function countPackages(n: number): string {
  return `${n} ${n === 1 ? 'package was' : 'packages were'}`;
}

export async function checkDependencies(
  cli: Pick<Cli, 'json'>,
  deps: readonly Dependency[],
  cwd: string,
  signal: AbortSignal,
): Promise<PackageCheck> {
  const opts = { cwd, signal, timeoutMs: PACKAGES_TIMEOUT_MS };
  const { body, asked } = batchRequest(deps);
  const policyArgs = policyCheckArgs(deps);
  const [intelligence, policy] = await Promise.allSettled([
    asked.length > 0
      ? cli.json([...BATCH_ARGS], { ...opts, stdin: body })
      : undefined,
    policyArgs.length > 0
      ? cli.json(policyArgs, { ...opts, okExits: POLICY_OK_EXITS })
      : undefined,
  ]);
  if (signal.aborted) {
    throw new CliError('cancelled', '');
  }

  const problems: string[] = [];
  const leftOut =
    deps.filter((d) => d.version !== undefined).length - asked.length;
  if (leftOut > 0) {
    problems.push(
      `${countPackages(leftOut)} not checked for malware and known vulnerabilities.`,
    );
  }
  let results = verdicts(deps, {});
  try {
    if (intelligence.status === 'rejected') {
      throw intelligence.reason;
    }
    results = verdicts(deps, intelligence.value ?? {});
  } catch (err) {
    problems.push(
      `Packages were not checked for malware and known vulnerabilities: ${describeError(err)}`,
    );
  }

  if (policy.status === 'rejected') {
    problems.push(
      `Packages were not checked against your package policy: ${describeError(policy.reason)}`,
    );
    return { results, problems };
  }
  const unchecked = policyUnchecked(policy.value) + policyLeftOut(deps);
  if (unchecked > 0) {
    problems.push(
      `${countPackages(unchecked)} not checked against your package policy.`,
    );
  }
  return { results: withPolicyDenials(results, policy.value), problems };
}
