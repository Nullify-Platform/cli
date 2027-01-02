import * as path from 'path';

import { safeLine, truncate } from './text';

// Dependency manifest parsing for the package policy check. Pure line-based
// parsers: they find each direct dependency, its line and the version the
// check can ask about. They never run a package manager.

export type Ecosystem = 'npm' | 'pypi' | 'go' | 'crates.io';

export interface Dependency {
  readonly ecosystem: Ecosystem;
  readonly name: string;
  readonly spec: string;
  // version is the exact version, or the version a range starts at. It is
  // undefined when the spec names no version (a tag, a URL or a path).
  readonly version?: string;
  readonly exact: boolean;
  // line is 1-based.
  readonly line: number;
}

export const MAX_DEPENDENCIES = 500;
const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_LINE_CHARS = 4096;

// stripComment removes a " # comment" tail and trims the line.
function stripComment(raw: string): string {
  const hash = raw.search(/\s#/);
  return (hash < 0 ? raw : raw.slice(0, hash)).trim();
}

export type ManifestKind =
  'package.json' | 'requirements' | 'pyproject' | 'go.mod' | 'cargo';

export function manifestKind(filePath: string): ManifestKind | undefined {
  const base = path.basename(filePath).toLowerCase();
  if (base === 'package.json') {
    return 'package.json';
  }
  if (/^requirements.*\.txt$/.test(base) || /\.requirements\.txt$/.test(base)) {
    return 'requirements';
  }
  if (base === 'pyproject.toml') {
    return 'pyproject';
  }
  if (base === 'go.mod') {
    return 'go.mod';
  }
  if (base === 'cargo.toml') {
    return 'cargo';
  }
  return undefined;
}

export function parseManifest(kind: ManifestKind, text: string): Dependency[] {
  if (Buffer.byteLength(text, 'utf8') > MAX_MANIFEST_BYTES) {
    return [];
  }
  const lines = text
    .split(/\r?\n/)
    .map((l) => (l.length > MAX_LINE_CHARS ? '' : l));
  let deps: Dependency[];
  switch (kind) {
    case 'package.json':
      deps = parsePackageJson(lines);
      break;
    case 'requirements':
      deps = parseRequirements(lines);
      break;
    case 'pyproject':
      deps = parsePyproject(lines);
      break;
    case 'go.mod':
      deps = parseGoMod(lines);
      break;
    case 'cargo':
      deps = parseCargo(lines);
      break;
  }
  return deps.slice(0, MAX_DEPENDENCIES);
}

// changedDependencies returns the dependencies of current that are new or
// whose spec differs from base. With no base (a new or untracked file) every
// dependency counts as changed.
export function changedDependencies(
  current: readonly Dependency[],
  base: readonly Dependency[] | undefined,
): Dependency[] {
  if (!base) {
    return [...current];
  }
  const before = new Map(base.map((d) => [depKey(d), d.spec]));
  return current.filter((d) => before.get(depKey(d)) !== d.spec);
}

export function depKey(d: { ecosystem: string; name: string }): string {
  const name = d.ecosystem === 'pypi' ? normalizePypiName(d.name) : d.name;
  return `${d.ecosystem}:${name}`;
}

export function normalizePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

const PACKAGE_JSON_SECTIONS = new Set([
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
]);

// parsePackageJson reads "name": "spec" lines inside the dependency objects.
// It follows nesting by braces, so a key with the same name elsewhere does
// not count.
function parsePackageJson(lines: readonly string[]): Dependency[] {
  const out: Dependency[] = [];
  let section: string | undefined;
  let depth = 0;
  let sectionDepth = -1;
  lines.forEach((raw, i) => {
    const line = raw.trim();
    const open = line.match(/^"([^"]+)"\s*:\s*\{(\s*\})?\s*,?$/);
    if (open && depth === 1 && PACKAGE_JSON_SECTIONS.has(open[1] ?? '')) {
      if (open[2] === undefined) {
        section = open[1];
        sectionDepth = depth + 1;
        depth += 1;
      }
      return;
    }
    const entry = line.match(/^"([^"]+)"\s*:\s*"([^"]*)"\s*,?$/);
    if (entry && section && depth === sectionDepth) {
      const name = entry[1] ?? '';
      const spec = entry[2] ?? '';
      if (isNpmName(name)) {
        out.push({
          ecosystem: 'npm',
          name,
          spec,
          ...npmVersion(spec),
          line: i + 1,
        });
      }
    }
    for (const ch of jsonStructure(line)) {
      if (ch === '{' || ch === '[') {
        depth += 1;
      } else if (ch === '}' || ch === ']') {
        depth -= 1;
        if (section && depth < sectionDepth) {
          section = undefined;
          sectionDepth = -1;
        }
      }
    }
  });
  return out;
}

// jsonStructure returns the characters of line that are outside JSON
// strings, in one pass.
function jsonStructure(line: string): string {
  let out = '';
  let inString = false;
  let escaped = false;
  for (const ch of line) {
    if (escaped) {
      escaped = false;
    } else if (inString) {
      if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
    } else if (ch === '"') {
      inString = true;
    } else {
      out += ch;
    }
  }
  return out;
}

function isNpmName(name: string): boolean {
  return (
    /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/i.test(name) &&
    name.length <= 214
  );
}

const SEMVER = /^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;

// npmVersion reads an npm spec: an exact version, or the start of a ^, ~,
// >= or x-range. Tags, URLs, paths, workspace and alias specs name no version.
function npmVersion(spec: string): { version?: string; exact: boolean } {
  const s = spec.trim();
  const exact = s.match(SEMVER) ?? s.match(/^=\s*v?(\d+\.\d+\.\d+\S*)$/);
  if (exact?.[1]) {
    return { version: exact[1], exact: true };
  }
  const range = s.match(
    /^(?:\^|~|>=)\s*v?(\d+(?:\.\d+){0,2})(?:\.[xX*])?(?:-[0-9A-Za-z.-]+)?$/,
  );
  if (range?.[1]) {
    return { version: padSemver(range[1]), exact: false };
  }
  return { exact: false };
}

function padSemver(v: string): string {
  const parts = v.split('.');
  while (parts.length < 3) {
    parts.push('0');
  }
  return parts.join('.');
}

// PEP 508 requirement: name, optional extras, then a specifier. It is parsed
// with string operations, not one regex, so a hostile line cannot make the
// parse take more than linear time.
const PEP508_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*/;
const PEP508_OPERATOR = /^\(?\s*(?:===|==|~=|>=|<=|!=|>|<)/;

function parsePep508(req: string): { name: string; spec: string } | undefined {
  const name = PEP508_NAME.exec(req)?.[0];
  if (!name) {
    return undefined;
  }
  let rest = req.slice(name.length).trimStart();
  if (rest.startsWith('[')) {
    const end = rest.indexOf(']');
    if (end < 0) {
      return undefined;
    }
    rest = rest.slice(end + 1).trimStart();
  }
  const marker = rest.indexOf(';');
  const spec = (marker < 0 ? rest : rest.slice(0, marker)).trim();
  if (spec === '') {
    return { name, spec };
  }
  if (spec.includes('#') || !PEP508_OPERATOR.test(spec)) {
    return undefined;
  }
  return { name, spec };
}

const MAX_TABLE_NAME_CHARS = 256;
const POETRY_DEPS = /^tool\.poetry(?:\.group\.[^.]+)?\.(?:dev-)?dependencies$/;
const CARGO_DEPS = /^(?:target\..+\.)?(?:dev-|build-)?dependencies$/;

// tableHeader returns the name of a TOML table header line such as
// "[project]" or "[[bin]]", with no regex backtracking.
function tableHeader(line: string): string | undefined {
  if (!line.startsWith('[') || !line.endsWith(']')) {
    return undefined;
  }
  const isArray = line.startsWith('[[') && line.endsWith(']]');
  const name = (isArray ? line.slice(2, -2) : line.slice(1, -1)).trim();
  if (name === '' || name.includes(']')) {
    return undefined;
  }
  return name.length > MAX_TABLE_NAME_CHARS ? '' : name;
}

function pythonVersion(spec: string): { version?: string; exact: boolean } {
  const s = spec.replace(/[()\s]/g, '');
  const exact = s.match(/^===?([0-9][0-9A-Za-z.+!-]*)$/);
  if (exact?.[1] && !exact[1].includes('*')) {
    return { version: exact[1], exact: true };
  }
  const lower = s.match(/(?:^|,)(?:~=|>=)([0-9][0-9A-Za-z.+!-]*)/);
  if (lower?.[1]) {
    return { version: lower[1], exact: false };
  }
  return { exact: false };
}

function parseRequirements(lines: readonly string[]): Dependency[] {
  const out: Dependency[] = [];
  lines.forEach((raw, i) => {
    const line = stripComment(raw);
    if (
      line === '' ||
      line.startsWith('#') ||
      line.startsWith('-') ||
      line.includes('://') ||
      line.includes('@')
    ) {
      return;
    }
    const m = parsePep508(line);
    if (!m) {
      return;
    }
    const spec = m.spec;
    out.push({
      ecosystem: 'pypi',
      name: m.name,
      spec,
      ...pythonVersion(spec),
      line: i + 1,
    });
  });
  return out;
}

// parsePyproject reads PEP 621 [project] dependencies and optional
// dependency arrays, and Poetry dependency tables.
function parsePyproject(lines: readonly string[]): Dependency[] {
  const out: Dependency[] = [];
  let table = '';
  let poetryDeps = false;
  let inArray = false;
  lines.forEach((raw, i) => {
    const line = stripComment(raw);
    const header = tableHeader(line);
    if (header !== undefined) {
      table = header;
      poetryDeps = POETRY_DEPS.test(header);
      inArray = false;
      return;
    }
    const pep621 =
      table === 'project' ||
      table === 'project.optional-dependencies' ||
      table === 'dependency-groups';
    if (pep621) {
      const start = line.match(/^([A-Za-z0-9_-]+)\s*=\s*\[(.*)$/);
      if (start && (table !== 'project' || start[1] === 'dependencies')) {
        inArray = true;
        pushPep508Strings(out, start[2] ?? '', i + 1);
        if ((start[2] ?? '').includes(']')) {
          inArray = false;
        }
        return;
      }
      if (inArray) {
        pushPep508Strings(out, line, i + 1);
        if (line.includes(']')) {
          inArray = false;
        }
      }
      return;
    }
    if (poetryDeps) {
      const entry = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.+)$/);
      if (!entry?.[1] || entry[1].toLowerCase() === 'python') {
        return;
      }
      const spec = poetrySpec(entry[2] ?? '');
      out.push({
        ecosystem: 'pypi',
        name: entry[1],
        spec,
        ...poetryVersion(spec),
        line: i + 1,
      });
    }
  });
  return out;
}

function pushPep508Strings(
  out: Dependency[],
  text: string,
  line: number,
): void {
  for (const m of text.matchAll(/["']([^"']+)["']/g)) {
    const req = (m[1] ?? '').trim();
    const p = parsePep508(req);
    if (p && !req.includes('@')) {
      const spec = p.spec;
      out.push({
        ecosystem: 'pypi',
        name: p.name,
        spec,
        ...pythonVersion(spec),
        line,
      });
    }
  }
}

function poetrySpec(value: string): string {
  const str = value.match(/^["']([^"']*)["']/);
  if (str) {
    return str[1] ?? '';
  }
  const ver = value.match(/version\s*=\s*["']([^"']*)["']/);
  return ver?.[1] ?? value.trim();
}

function poetryVersion(spec: string): { version?: string; exact: boolean } {
  const s = spec.trim();
  if (/^\d+(?:\.\d+)*$/.test(s)) {
    return { version: s, exact: true };
  }
  const range = s.match(/^(?:\^|~|>=|==|~=)\s*(\d+(?:\.\d+)*)/);
  if (range?.[1]) {
    return { version: range[1], exact: s.startsWith('==') };
  }
  return { exact: false };
}

function parseGoMod(lines: readonly string[]): Dependency[] {
  const out: Dependency[] = [];
  let inRequire = false;
  lines.forEach((raw, i) => {
    const line = raw.replace(/\/\/.*$/, '').trim();
    if (/^require\s*\($/.test(line)) {
      inRequire = true;
      return;
    }
    if (inRequire && line === ')') {
      inRequire = false;
      return;
    }
    const body = inRequire ? line : line.match(/^require\s+(.+)$/)?.[1];
    const m = body?.match(/^([^\s]+)\s+(v\d+\.\d+\.\d+\S*)$/);
    if (m?.[1] && m[2]) {
      out.push({
        ecosystem: 'go',
        name: m[1],
        spec: m[2],
        version: m[2],
        exact: true,
        line: i + 1,
      });
    }
  });
  return out;
}

function parseCargo(lines: readonly string[]): Dependency[] {
  const out: Dependency[] = [];
  let cargoDeps = false;
  lines.forEach((raw, i) => {
    const line = stripComment(raw);
    const header = tableHeader(line);
    if (header !== undefined) {
      cargoDeps = CARGO_DEPS.test(header);
      return;
    }
    if (!cargoDeps) {
      return;
    }
    const entry = line.match(/^([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
    if (!entry?.[1]) {
      return;
    }
    const value = entry[2] ?? '';
    if (/\b(?:path|git)\s*=/.test(value)) {
      return;
    }
    const spec = poetrySpec(value);
    out.push({
      ecosystem: 'crates.io',
      name: entry[1],
      spec,
      ...cargoVersion(spec),
      line: i + 1,
    });
  });
  return out;
}

function cargoVersion(spec: string): { version?: string; exact: boolean } {
  const s = spec.trim();
  const exact = s.match(/^=\s*(\d+\.\d+\.\d+\S*)$/);
  if (exact?.[1]) {
    return { version: exact[1], exact: true };
  }
  const range = s.match(/^(?:\^|~|>=)?\s*(\d+(?:\.\d+){0,2})$/);
  if (range?.[1]) {
    return { version: padSemver(range[1]), exact: false };
  }
  return { exact: false };
}

// describeDependency is a short, safe label such as "lodash 4.17.21".
export function describeDependency(d: Dependency): string {
  const version = d.version ? ` ${d.version}` : '';
  return truncate(safeLine(`${d.name}${version}`), 200);
}
