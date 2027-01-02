import { priorityLabel, type NullifyFinding } from './findings';
import { severityWord } from './presentation';
import { escapeHtml, safeLine, safeText, truncate } from './text';

// The triage report webview. The page runs no script: the CSP allows only a
// style element with a per-render nonce. Every value from Nullify is escaped
// as text. Only fields written for a reader are shown; internal fields
// (agent thoughts, versions, model names, rule ids) are never read.

const MAX_TEXT = 8000;
const MAX_ITEMS = 20;

export interface ReportSection {
  readonly heading: string;
  readonly paragraphs: readonly string[];
  readonly items: readonly string[];
}

export interface Report {
  readonly title: string;
  readonly facts: readonly string[];
  readonly sections: readonly ReportSection[];
  readonly status: string;
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function str(v: unknown): string {
  return typeof v === 'string' ? truncate(safeText(v).trim(), MAX_TEXT) : '';
}

function strs(v: unknown): string[] {
  return Array.isArray(v)
    ? v
        .slice(0, MAX_ITEMS)
        .map((x) => truncate(safeLine(typeof x === 'string' ? x : ''), 400))
        .filter((x) => x !== '')
    : [];
}

// findTriage returns the triage object of a triage response: the finding's
// "triage" for most types, or the top-level "triage" or "assessment".
export function findTriage(data: unknown): Obj | undefined {
  if (!isObj(data)) {
    return undefined;
  }
  const finding = data['finding'];
  if (isObj(finding) && isObj(finding['triage'])) {
    return finding['triage'];
  }
  for (const key of ['triage', 'assessment']) {
    const v = data[key];
    if (isObj(v)) {
      return v;
    }
  }
  return undefined;
}

function labelled(heading: string, v: unknown): ReportSection | undefined {
  if (!isObj(v)) {
    return undefined;
  }
  const label = safeLine(str(v['label']).replace(/_/g, ' ').toLowerCase());
  const title = str(v['title']);
  const description = str(v['description']);
  const confidence = safeLine(str(v['confidence']).toLowerCase());
  const head = [
    label && `${label.charAt(0).toUpperCase()}${label.slice(1)}`,
    title,
  ]
    .filter((s) => s !== '')
    .join(': ');
  const paragraphs = [
    head,
    description,
    confidence && `Confidence: ${confidence}.`,
  ].filter((s) => s !== '');
  const unknowns = strs(v['unknowns']).map((u) => `Not known: ${u}`);
  if (paragraphs.length === 0 && unknowns.length === 0) {
    return undefined;
  }
  return { heading, paragraphs, items: unknowns };
}

// buildReport picks the reader-facing parts of a triage response.
export function buildReport(finding: NullifyFinding, data: unknown): Report {
  const t = findTriage(data);
  const facts = [
    `Priority: ${finding.priority === 'UNKNOWN' ? 'Not triaged' : priorityLabel(finding.priority)}`,
    severityWord(finding.severity),
    finding.typeLabel,
    finding.cwe,
    finding.path
      ? `${finding.path}${finding.startLine ? `:${finding.startLine}` : ''}`
      : '',
  ].filter((s) => s !== '');

  const status = isObj(data) ? safeLine(str(data['triageStatus'])) : '';
  if (!t) {
    return {
      title: finding.title,
      facts,
      status,
      sections: finding.summary
        ? [{ heading: 'Summary', paragraphs: [finding.summary], items: [] }]
        : [],
    };
  }

  const sections: ReportSection[] = [];
  const summary = str(t['descriptionSummary']);
  const description = str(t['description']);
  if (summary || description) {
    sections.push({
      heading: 'What Nullify found',
      paragraphs: [summary, description].filter((s) => s !== ''),
      items: [],
    });
  }
  for (const [heading, key] of [
    ['Exploitability', 'exploitability'],
    ['Impact', 'impact'],
    ['Severity', 'severity'],
    ['Fix effort', 'fixEffort'],
  ] as const) {
    const s = labelled(heading, t[key]);
    if (s) {
      sections.push(s);
    }
  }
  const confidence = safeLine(str(t['investigationConfidence']).toLowerCase());
  const unknowns = strs(t['investigationUnknowns']);
  if (confidence || unknowns.length > 0) {
    sections.push({
      heading: 'How sure Nullify is',
      paragraphs: confidence
        ? [`Investigation confidence: ${confidence}.`]
        : [],
      items: unknowns.map((u) => `Not checked: ${u}`),
    });
  }
  const dismissal = str(t['dismissalEvidence']);
  if (dismissal) {
    sections.push({
      heading: 'Why it may not apply',
      paragraphs: [dismissal],
      items: [],
    });
  }

  return { title: str(t['title']) || finding.title, facts, sections, status };
}

// renderReport returns the full HTML document for the webview.
export function renderReport(
  report: Report,
  nonce: string,
  cspSource: string,
): string {
  const csp = [
    "default-src 'none'",
    `style-src 'nonce-${nonce}'`,
    `font-src ${cspSource}`,
    "img-src 'none'",
    "script-src 'none'",
    "form-action 'none'",
    "frame-src 'none'",
    "base-uri 'none'",
  ].join('; ');
  const facts = report.facts.map((f) => `<li>${escapeHtml(f)}</li>`).join('');
  const sections = report.sections
    .map((s) => {
      const paras = s.paragraphs.map((p) => `<p>${escapeHtml(p)}</p>`).join('');
      const items = s.items.length
        ? `<ul>${s.items.map((i) => `<li>${escapeHtml(i)}</li>`).join('')}</ul>`
        : '';
      return `<section><h2>${escapeHtml(s.heading)}</h2>${paras}${items}</section>`;
    })
    .join('');
  const empty = report.sections.length
    ? ''
    : '<p>Nullify has no triage report for this finding yet.</p>';
  const status = report.status
    ? `<p class="status">Triage status: ${escapeHtml(report.status)}</p>`
    : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(report.title)}</title>
<style nonce="${escapeHtml(nonce)}">
body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); padding: 0 16px 24px; line-height: 1.5; }
h1 { font-size: 1.4em; font-weight: 600; }
h2 { font-size: 1.05em; font-weight: 600; margin-top: 1.5em; }
p { white-space: pre-wrap; overflow-wrap: anywhere; }
ul.facts { list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 8px; }
ul.facts li { border: 1px solid var(--vscode-panel-border); border-radius: 4px; padding: 2px 8px; }
.status { color: var(--vscode-descriptionForeground); }
</style>
</head>
<body>
<h1>${escapeHtml(report.title)}</h1>
<ul class="facts">${facts}</ul>
${status}
${sections}${empty}
</body>
</html>`;
}
