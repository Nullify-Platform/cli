import { z } from 'zod';

import {
  priorityLabel,
  type NullifyFinding,
  type Priority,
  type Severity,
} from './findings';
import { escapeMarkdown, safeLine, truncate } from './text';

// Pure presentation of findings for diagnostics and hovers. Levels match
// vscode.DiagnosticSeverity: 0 error, 1 warning, 2 information, 3 hint.

export type Level = 0 | 1 | 2 | 3;

export const DIAGNOSTIC_SOURCE = 'Nullify';

export function severityLevel(severity: Severity): Level {
  switch (severity) {
    case 'critical':
    case 'high':
      return 0;
    case 'medium':
      return 1;
    case 'low':
      return 2;
    case 'unknown':
      return 1;
  }
}

export function priorityLevel(priority: Priority, severity: Severity): Level {
  switch (priority) {
    case 'URGENT':
    case 'IMPORTANT':
      return 0;
    case 'MEDIUM':
      return 1;
    case 'INFORMATIONAL':
    case 'LOW':
      return 2;
    case 'NEGLIGIBLE':
    case 'FALSE_POSITIVE':
      return 3;
    case 'UNKNOWN':
      return severityLevel(severity);
  }
}

export function severityWord(s: Severity): string {
  return s === 'unknown'
    ? 'Unknown severity'
    : `${s.charAt(0).toUpperCase()}${s.slice(1)} severity`;
}

// findingMessage is the one-line diagnostic text of a platform finding.
export function findingMessage(f: NullifyFinding): string {
  const prio =
    f.priority === 'UNKNOWN' ? 'Not triaged' : priorityLabel(f.priority);
  const cwe = f.cwe ? ` (${f.cwe})` : '';
  return `${prio}, ${severityWord(f.severity).toLowerCase()}: ${f.title}${cwe}`;
}

// findingHover is the Markdown hover of a platform finding. All server text
// is escaped, and the caller renders it untrusted with no command links.
export function findingHover(f: NullifyFinding): string {
  const lines = [
    `**Nullify: ${escapeMarkdown(f.title)}**`,
    '',
    `Priority: ${escapeMarkdown(f.priority === 'UNKNOWN' ? 'Not triaged' : priorityLabel(f.priority))}  `,
    `Severity: ${escapeMarkdown(severityWord(f.severity))}  `,
    `Type: ${escapeMarkdown(f.typeLabel)}${f.cwe ? `, ${escapeMarkdown(f.cwe)}` : ''}${f.packageName ? `, package ${escapeMarkdown(f.packageName)}` : ''}`,
  ];
  if (f.summary) {
    lines.push('', escapeMarkdown(truncate(f.summary, 1200)));
  } else if (!f.triaged) {
    lines.push('', 'Nullify has not finished triaging this finding.');
  }
  lines.push(
    '',
    'Use the quick fix menu to explain, fix, allowlist or ticket it.',
  );
  return lines.join('\n');
}

// Local secrets from `nullify secrets scan-file` (no secret values).

const SecretSchema = z.object({
  severity: z.string().catch('high'),
  startLine: z.number().int().min(1),
  endLine: z.number().int().min(1),
  startColumn: z.number().int().min(0).catch(0),
  endColumn: z.number().int().min(0).catch(0),
  cwe: z.string().catch(''),
  message: z.string().catch('Hardcoded secret detected'),
});

export interface SecretHit {
  readonly startLine: number;
  readonly endLine: number;
  readonly startColumn: number;
  readonly endColumn: number;
  readonly message: string;
  readonly level: Level;
}

export const MAX_SECRET_HITS = 200;

export function parseSecretHits(data: unknown): SecretHit[] {
  if (!Array.isArray(data)) {
    return [];
  }
  const out: SecretHit[] = [];
  for (const row of data.slice(0, MAX_SECRET_HITS)) {
    const p = SecretSchema.safeParse(row);
    if (!p.success) {
      continue;
    }
    const cwe = /^CWE-\d{1,5}$/.test(p.data.cwe) ? ` (${p.data.cwe})` : '';
    out.push({
      startLine: p.data.startLine,
      endLine: Math.max(p.data.endLine, p.data.startLine),
      startColumn: p.data.startColumn,
      endColumn: p.data.endColumn,
      message: `${truncate(safeLine(p.data.message), 200)}${cwe}`,
      level: severityLevel(toSev(p.data.severity)),
    });
  }
  return out;
}

function toSev(s: string): Severity {
  const v = s.toLowerCase();
  return v === 'critical' || v === 'high' || v === 'medium' || v === 'low'
    ? v
    : 'unknown';
}
