import * as path from 'path';
import { z } from 'zod';

import { isSafeId } from './cli';
import { safeLine, safeText, truncate } from './text';

// Findings come from `nullify findings list -o json`. The extension keeps only
// normalized Nullify fields: never a scanner rule id, rule URL or engine name.

export const MAX_FINDINGS = 2000;
const MAX_TITLE = 200;
const MAX_SUMMARY = 2000;

// FINDING_TYPES maps the API finding type to the CLI's --type slug and a
// label. A type that is not here cannot be acted on, so it is skipped.
const FINDING_TYPES: Readonly<Record<string, { slug: string; label: string }>> =
  {
    Code: { slug: 'sast', label: 'Code' },
    Dependencies: { slug: 'sca_dependencies', label: 'Dependency' },
    Containers: { slug: 'sca_containers', label: 'Container' },
    SecretsCredentials: { slug: 'secrets', label: 'Secret' },
    SecretsSensitiveData: {
      slug: 'secrets_sensitive_data',
      label: 'Sensitive data',
    },
    Pentest: { slug: 'pentest', label: 'Pentest' },
    BugHunt: { slug: 'bughunt', label: 'Bug hunt' },
    Cloud: { slug: 'cspm', label: 'Cloud' },
    SupplyChain: { slug: 'scpm', label: 'Supply chain' },
  };

export const PRIORITIES = [
  'URGENT',
  'IMPORTANT',
  'MEDIUM',
  'INFORMATIONAL',
  'LOW',
  'NEGLIGIBLE',
  'FALSE_POSITIVE',
  'UNKNOWN',
] as const;
export type Priority = (typeof PRIORITIES)[number];

export const SEVERITIES = [
  'critical',
  'high',
  'medium',
  'low',
  'unknown',
] as const;
export type Severity = (typeof SEVERITIES)[number];

export interface NullifyFinding {
  readonly id: string;
  readonly type: string;
  readonly typeLabel: string;
  readonly title: string;
  readonly severity: Severity;
  readonly priority: Priority;
  readonly path: string;
  readonly startLine?: number;
  readonly endLine?: number;
  readonly cwe: string;
  readonly summary: string;
  readonly packageName: string;
  readonly autofixable: boolean;
  readonly triaged: boolean;
}

const optStr = z.string().optional().catch(undefined);
const optNum = z.number().int().optional().catch(undefined);
const optBool = z.boolean().nullable().optional().catch(undefined);

const PreviewSchema = z.object({
  id: z.string(),
  type: optStr,
  title: optStr,
  aiTitle: optStr,
  severity: optStr,
  priorityLabel: optStr,
  effectivePriority: optStr,
  filePath: optStr,
  path: optStr,
  packageFilePath: optStr,
  startLine: optNum,
  endLine: optNum,
  line: optNum,
  cwe: optStr,
  summary: optStr,
  package: optStr,
  isAllowlisted: optBool,
  isFalsePositive: optBool,
  isResolved: optBool,
  isArchived: optBool,
  isAutoFixable: optBool,
  failedTriage: optBool,
  triageEnd: optStr,
});

const ListSchema = z.object({
  findings: z.array(z.unknown()).nullable(),
  total: z.number().optional(),
  truncated: z.boolean().optional(),
});

export interface FindingsPage {
  readonly findings: readonly NullifyFinding[];
  readonly total: number;
  readonly truncated: boolean;
}

// parseFindingsList reads the CLI's findings list output. Rows that do not
// parse, closed rows and rows of unknown type are skipped.
export function parseFindingsList(data: unknown): FindingsPage {
  const list = ListSchema.parse(data);
  const rows = (list.findings ?? []).slice(0, MAX_FINDINGS);
  const findings: NullifyFinding[] = [];
  for (const row of rows) {
    const f = normalizeFinding(row);
    if (f) {
      findings.push(f);
    }
  }
  return {
    findings,
    total: list.total ?? findings.length,
    truncated:
      list.truncated === true || (list.findings?.length ?? 0) > MAX_FINDINGS,
  };
}

export function normalizeFinding(row: unknown): NullifyFinding | undefined {
  const parsed = PreviewSchema.safeParse(row);
  if (!parsed.success) {
    return undefined;
  }
  const p = parsed.data;
  const kind = FINDING_TYPES[p.type ?? ''];
  if (!kind || !isSafeId(p.id)) {
    return undefined;
  }
  if (p.isAllowlisted || p.isFalsePositive || p.isResolved || p.isArchived) {
    return undefined;
  }
  const startLine = positive(p.startLine) ?? positive(p.line);
  const endLine = positive(p.endLine);
  return {
    id: p.id,
    type: kind.slug,
    typeLabel: kind.label,
    title: truncate(
      safeLine(p.aiTitle || p.title || 'Untitled finding'),
      MAX_TITLE,
    ),
    severity: toSeverity(p.severity),
    priority: toPriority(p.effectivePriority || p.priorityLabel),
    path: normalizeRepoPath(p.filePath || p.packageFilePath || p.path || ''),
    startLine,
    endLine:
      endLine !== undefined && startLine !== undefined && endLine >= startLine
        ? endLine
        : startLine,
    cwe: /^CWE-\d{1,5}$/.test(p.cwe ?? '') ? (p.cwe as string) : '',
    summary: truncate(safeText(p.summary ?? '').trim(), MAX_SUMMARY),
    packageName: truncate(safeLine(p.package ?? ''), MAX_TITLE),
    autofixable: p.isAutoFixable === true,
    triaged: p.failedTriage !== true && (p.triageEnd ?? '') !== '',
  };
}

function positive(n: number | undefined): number | undefined {
  return n !== undefined && n > 0 ? n : undefined;
}

export function toSeverity(s: string | undefined): Severity {
  const v = (s ?? '').toLowerCase();
  return (SEVERITIES as readonly string[]).includes(v)
    ? (v as Severity)
    : 'unknown';
}

export function toPriority(s: string | undefined): Priority {
  const v = (s ?? '').toUpperCase();
  return (PRIORITIES as readonly string[]).includes(v)
    ? (v as Priority)
    : 'UNKNOWN';
}

export function priorityLabel(p: Priority): string {
  const words = p.toLowerCase().replace(/_/g, ' ');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function priorityRank(p: Priority): number {
  return PRIORITIES.indexOf(p);
}

const SEVERITY_ORDER: readonly Severity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'unknown',
];

// compareFindings orders by priority, then severity, then path and line.
export function compareFindings(a: NullifyFinding, b: NullifyFinding): number {
  return (
    priorityRank(a.priority) - priorityRank(b.priority) ||
    SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
    a.path.localeCompare(b.path) ||
    (a.startLine ?? 0) - (b.startLine ?? 0)
  );
}

// normalizeRepoPath makes a stored path repo-relative with "/" separators. A
// path that would leave the repository becomes "" (not file-mapped).
export function normalizeRepoPath(p: string): string {
  const s = safeLine(p)
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/^\/+/, '');
  if (s === '') {
    return '';
  }
  const norm = path.posix.normalize(s);
  if (norm === '.' || norm.startsWith('../') || norm === '..') {
    return '';
  }
  return norm;
}

// indexByPath groups file-mapped findings by repo-relative path.
export function indexByPath(
  findings: readonly NullifyFinding[],
): ReadonlyMap<string, readonly NullifyFinding[]> {
  const out = new Map<string, NullifyFinding[]>();
  for (const f of findings) {
    if (f.path === '') {
      continue;
    }
    const list = out.get(f.path) ?? [];
    list.push(f);
    out.set(f.path, list);
  }
  return out;
}

export interface FindingFilter {
  readonly priorities: readonly Priority[];
  readonly types: readonly string[];
}

export const DEFAULT_FILTER: FindingFilter = {
  priorities: PRIORITIES.filter(
    (p) => p !== 'FALSE_POSITIVE' && p !== 'NEGLIGIBLE',
  ),
  types: [],
};

// applyFilter keeps findings whose priority is selected and, when types are
// selected, whose type is one of them.
export function applyFilter(
  findings: readonly NullifyFinding[],
  filter: FindingFilter,
): NullifyFinding[] {
  return findings
    .filter((f) => filter.priorities.includes(f.priority))
    .filter((f) => filter.types.length === 0 || filter.types.includes(f.type))
    .sort(compareFindings);
}

export function typeLabels(): readonly { slug: string; label: string }[] {
  return Object.values(FINDING_TYPES);
}
