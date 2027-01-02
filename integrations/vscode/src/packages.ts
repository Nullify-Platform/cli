import { z } from 'zod';

import { isHttpsUrl } from './account';
import { depKey, describeDependency, type Dependency } from './manifests';
import type { Level } from './presentation';
import { safeLine, truncate } from './text';

// Package checks go through `nullify api scpm create-batch`, the read-only
// batch lookup of Nullify's package intelligence (malware verdict, known
// vulnerabilities and the organisation's package allowlist) that
// `nullify review` also uses. A package Nullify has not analysed is reported
// as not analysed, never as clean.

export const MAX_BATCH = 200;
export const POLICY_OK_EXITS = [1, 3] as const;
const MAX_POLICY_PACKAGES = 50;

function policySpecs(deps: readonly Dependency[]): string[] {
  return deps.flatMap((d) => {
    if (!d.exact || !d.version || !['npm', 'pypi'].includes(d.ecosystem)) {
      return [];
    }
    const spec = `${d.ecosystem}:${d.name}@${d.version}`;
    return spec.length <= 500 ? [spec] : [];
  });
}

// policyLeftOut counts the packages past the limit of one policy check.
export function policyLeftOut(deps: readonly Dependency[]): number {
  return Math.max(0, policySpecs(deps).length - MAX_POLICY_PACKAGES);
}

export function policyCheckArgs(deps: readonly Dependency[]): string[] {
  const specs = policySpecs(deps).slice(0, MAX_POLICY_PACKAGES);
  return specs.length > 0 ? ['packages', 'check', '--json', ...specs] : [];
}

const PolicyRowSchema = z.object({
  ecosystem: z.string(),
  name: z.string(),
  version: z.string(),
  verdict: z.literal('deny'),
  source: z.literal('policy'),
  reasons: z.array(z.string()).optional().catch(undefined),
  requestable: z.boolean().optional().catch(undefined),
  exceptionUrl: z.string().optional().catch(undefined),
});

const UncheckedRowSchema = z.object({
  verdict: z.literal('unknown'),
  source: z.literal('unavailable'),
});

const PolicyReportSchema = z.object({
  schemaVersion: z.literal(1),
  packages: z.array(z.unknown()),
});

// PolicyBlock is why the organisation's policy refuses a package, and what
// the developer can do about it.
export interface PolicyBlock {
  readonly spec: string;
  readonly reason: string;
  readonly requestable: boolean;
  // requestUrl is the page of an exception request that is already open.
  readonly requestUrl: string;
}

// policyUnchecked counts the packages that the CLI could not check against
// the policy.
export function policyUnchecked(data: unknown): number {
  const report = PolicyReportSchema.safeParse(data);
  return report.success
    ? report.data.packages.filter(
        (row) => UncheckedRowSchema.safeParse(row).success,
      ).length
    : 0;
}

function sentence(reasons: readonly string[]): string {
  return reasons
    .map((r) => truncate(safeLine(r), 300))
    .filter((r) => r !== '')
    .map((r) => (/[.!?…]$/.test(r) ? r : `${r}.`))
    .join(' ');
}

export function withPolicyDenials(
  results: readonly PackageVerdict[],
  data: unknown,
): PackageVerdict[] {
  const report = PolicyReportSchema.safeParse(data);
  const blocked = new Map<string, z.infer<typeof PolicyRowSchema>>();
  for (const row of report.success
    ? report.data.packages.slice(0, MAX_POLICY_PACKAGES + 1)
    : []) {
    const parsed = PolicyRowSchema.safeParse(row);
    if (parsed.success) {
      blocked.set(`${depKey(parsed.data)}@${parsed.data.version}`, parsed.data);
    }
  }
  return results.map((result) => {
    const d = result.dependency;
    const row = d.exact ? blocked.get(`${depKey(d)}@${d.version}`) : undefined;
    if (!row) {
      return result;
    }
    const reason = sentence(row.reasons ?? []);
    const intelligence = [
      'malicious',
      'vulnerable',
      'suspicious',
      'identity',
    ].includes(result.kind)
      ? ` ${result.message}`
      : '';
    return {
      ...result,
      kind: 'policy-denied',
      level: 0,
      message: `Your organisation's package firewall blocks ${describeDependency(d)}.${reason ? ` ${reason}` : ''}${intelligence}`,
      policy: {
        spec: `${d.ecosystem}:${d.name}@${d.version}`,
        reason,
        requestable: row.requestable !== false,
        requestUrl: isHttpsUrl(row.exceptionUrl ?? '')
          ? (row.exceptionUrl as string)
          : '',
      },
    };
  });
}

export const BATCH_ARGS = [
  'api',
  'scpm',
  'create-batch',
  '--data-file=-',
  '-o',
  'json',
] as const;

export function batchRequest(deps: readonly Dependency[]): {
  body: string;
  asked: Dependency[];
} {
  const asked = deps.filter((d) => d.version !== undefined).slice(0, MAX_BATCH);
  const packages = asked.map((d) => ({
    ecosystem: d.ecosystem,
    name: d.name,
    version: d.version as string,
  }));
  return { body: JSON.stringify({ packages }), asked };
}

const VulnSchema = z.object({
  advisoryId: z.string().catch(''),
  severity: z.string().optional().catch(undefined),
  isKev: z.boolean().optional().catch(undefined),
  fixedVersion: z.string().optional().catch(undefined),
});

const ResultSchema = z.object({
  ecosystem: z.string().catch(''),
  name: z.string().catch(''),
  version: z.string().catch(''),
  found: z.boolean().optional().catch(undefined),
  analysisStatus: z.string().optional().catch(undefined),
  isMalicious: z.boolean().optional().catch(undefined),
  malwareVerdict: z.string().optional().catch(undefined),
  allowlisted: z.boolean().optional().catch(undefined),
  allowlistReason: z.string().optional().catch(undefined),
  advisoriesUnavailable: z.boolean().optional().catch(undefined),
  identityMismatch: z.boolean().optional().catch(undefined),
  vulnerabilities: z.array(z.unknown()).nullable().optional().catch(undefined),
});

const BatchSchema = z.object({
  results: z.array(z.unknown()).nullable().optional(),
});

export type VerdictKind =
  | 'policy-denied'
  | 'malicious'
  | 'vulnerable'
  | 'suspicious'
  | 'identity'
  | 'allowlisted'
  | 'pending'
  | 'unknown'
  | 'clean'
  | 'unchecked';

export interface PackageVerdict {
  readonly dependency: Dependency;
  readonly kind: VerdictKind;
  readonly message: string;
  readonly level: Level | undefined;
  readonly advisories: readonly string[];
  readonly policy?: PolicyBlock;
}

const MAX_ADVISORIES = 10;

// verdicts joins the batch output to the asked dependencies. A dependency
// with no version, or one the output does not mention, gets "unchecked".
export function verdicts(
  deps: readonly Dependency[],
  data: unknown,
): PackageVerdict[] {
  const rows = BatchSchema.parse(data).results ?? [];
  const byKey = new Map<string, z.infer<typeof ResultSchema>>();
  for (const row of rows.slice(0, MAX_BATCH)) {
    const r = ResultSchema.safeParse(row);
    if (r.success) {
      byKey.set(`${depKey(r.data)}@${r.data.version}`, r.data);
    }
  }
  return deps.map((d) => {
    const r = d.version ? byKey.get(`${depKey(d)}@${d.version}`) : undefined;
    return r ? verdictOf(d, r) : unchecked(d);
  });
}

function unchecked(d: Dependency): PackageVerdict {
  const why = d.version
    ? 'Nullify did not return a result for it'
    : 'its version spec names no version to check';
  return {
    dependency: d,
    kind: 'unchecked',
    message: `Nullify could not check ${describeDependency(d)}: ${why}.`,
    level: 3,
    advisories: [],
  };
}

function verdictOf(
  d: Dependency,
  r: z.infer<typeof ResultSchema>,
): PackageVerdict {
  const label = describeDependency(d);
  const range = d.exact ? '' : ' (the lowest version the range allows)';
  const vulns = (r.vulnerabilities ?? [])
    .map((v) => VulnSchema.safeParse(v))
    .flatMap((v) => (v.success ? [v.data] : []));
  const advisories = vulns.slice(0, MAX_ADVISORIES).map((v) => {
    const sev = v.severity ? ` ${safeLine(v.severity).toUpperCase()}` : '';
    const kev = v.isKev ? ', known exploited' : '';
    const fix = v.fixedVersion ? `, fixed in ${safeLine(v.fixedVersion)}` : '';
    return truncate(`${safeLine(v.advisoryId)}${sev}${kev}${fix}`, 160);
  });
  const base = { dependency: d, advisories };

  if (r.isMalicious) {
    return {
      ...base,
      kind: 'malicious',
      level: 0,
      message: `Nullify flags ${label}${range} as malicious. Do not install it.`,
    };
  }
  if (r.identityMismatch) {
    return {
      ...base,
      kind: 'identity',
      level: 1,
      message: `The artifact of ${label} does not match what its registry publishes. Check where it comes from.`,
    };
  }
  // An allowlist entry is the organisation's decision to use the package. It
  // never hides a vulnerability or a suspicious verdict, which keep their own
  // level and name the allowlist.
  const reason = r.allowlistReason
    ? `: ${truncate(safeLine(r.allowlistReason), 200)}`
    : '';
  const allowlist = r.allowlisted
    ? ` Your organisation allowlists it${reason}.`
    : '';
  if (vulns.length > 0) {
    const severe = vulns.some(
      (v) => v.isKev || /^(critical|high)$/i.test(v.severity ?? ''),
    );
    return {
      ...base,
      kind: 'vulnerable',
      level: severe ? 0 : 1,
      message: `${label}${range} has ${vulns.length} known ${vulns.length === 1 ? 'vulnerability' : 'vulnerabilities'}.${allowlist}`,
    };
  }
  if (r.malwareVerdict === 'suspicious') {
    return {
      ...base,
      kind: 'suspicious',
      level: 1,
      message: `Nullify flags ${label}${range} as suspicious. Check it before you install it.${allowlist}`,
    };
  }
  if (r.allowlisted) {
    return {
      ...base,
      kind: 'allowlisted',
      level: 2,
      message: `Your organisation allowlists ${label}${reason}.`,
    };
  }
  // Only a found package whose analysis is complete can read clean. The
  // endpoint treats every other status as unverified.
  const status = r.analysisStatus ?? 'unknown';
  if (r.found !== true || status === 'unknown' || status === 'none') {
    return {
      ...base,
      kind: 'unknown',
      level: 2,
      message: `Nullify has not analysed ${label}${range} yet, so it is not known to be safe.`,
    };
  }
  if (status !== 'complete') {
    return {
      ...base,
      kind: 'pending',
      level: 2,
      message: `Nullify is still analysing ${label}${range}.`,
    };
  }
  if (r.malwareVerdict === 'inconclusive') {
    return {
      ...base,
      kind: 'unknown',
      level: 2,
      message: `Nullify found signals in ${label}${range} that nobody has reviewed yet, so it is not known to be safe.`,
    };
  }
  if (r.advisoriesUnavailable) {
    return {
      ...base,
      kind: 'unknown',
      level: 2,
      message: `Nullify found no malware in ${label}${range}, but vulnerability data was not available.`,
    };
  }
  return {
    ...base,
    kind: 'clean',
    level: undefined,
    message: `Nullify found no known issues in ${label}${range}.`,
  };
}
