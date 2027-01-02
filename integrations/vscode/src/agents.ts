import * as path from 'path';

import { flag } from './cli';
import { safeText } from './text';

// The coding agents that "Set Up Coding Agents" can connect, how it finds
// them, and the `nullify integrate` runs. Detection only looks for a program
// or a settings folder; it reads no agent's settings.

interface AgentDef {
  readonly id: string;
  readonly label: string;
  readonly programs: readonly string[];
  // traces are files or folders in the home folder that only this agent
  // creates. VS Code itself creates .copilot, so that one says nothing.
  readonly traces: readonly string[];
}

const AGENTS: readonly AgentDef[] = [
  {
    id: 'claude-code',
    label: 'Claude Code',
    programs: ['claude'],
    traces: ['.claude'],
  },
  { id: 'codex', label: 'Codex', programs: ['codex'], traces: ['.codex'] },
  { id: 'cursor', label: 'Cursor', programs: ['cursor'], traces: ['.cursor'] },
  {
    id: 'copilot',
    label: 'Copilot CLI',
    programs: ['copilot'],
    traces: [],
  },
  {
    id: 'gemini',
    label: 'Gemini CLI',
    programs: ['gemini'],
    traces: ['.gemini/settings.json'],
  },
  {
    id: 'antigravity',
    label: 'Antigravity',
    programs: ['agy'],
    traces: ['.gemini/antigravity'],
  },
  {
    id: 'opencode',
    label: 'OpenCode',
    programs: ['opencode'],
    traces: ['.config/opencode'],
  },
  {
    id: 'kiro',
    label: 'Kiro',
    programs: ['kiro', 'kiro-cli'],
    traces: ['.kiro'],
  },
  {
    id: 'devin',
    label: 'Devin',
    programs: ['devin'],
    traces: ['.config/devin'],
  },
  { id: 'junie', label: 'Junie', programs: ['junie'], traces: ['.junie'] },
];

export interface Agent {
  readonly id: string;
  readonly label: string;
}

export interface Machine {
  readonly home: string;
  hasProgram(name: string): boolean;
  exists(file: string): boolean;
}

// supportedTargets reads the targets from `nullify integrate --help`, so the
// extension offers only what the installed CLI can set up.
export function supportedTargets(help: string): string[] {
  const m = /\bintegrate <([a-z0-9|-]+)>/.exec(help);
  return m ? (m[1] ?? '').split('|') : [];
}

export function presentAgents(
  machine: Machine,
  targets: readonly string[],
): Agent[] {
  return AGENTS.filter(
    (a) =>
      targets.includes(a.id) &&
      (a.programs.some((p) => machine.hasProgram(p)) ||
        a.traces.some((t) => machine.exists(path.join(machine.home, t)))),
  ).map(({ id, label }) => ({ id, label }));
}

export type Scope = 'project' | 'user';

export function integrateArgs(
  id: string,
  scope: Scope,
  mode: 'dry-run' | 'yes',
): string[] {
  return ['integrate', flag('scope', scope), `--${mode}`, '--', id];
}

export interface Plan {
  readonly agent: Agent;
  readonly text: string;
  // changes is true when the CLI would change something.
  readonly changes: boolean;
  readonly error: string;
}

export function readPlan(agent: Agent, output: string): Plan {
  return {
    agent,
    text: safeText(output).trim(),
    changes: /^Dry run: nothing changed\.$/m.test(output),
    error: '',
  };
}

// renderPlans is the document that a person reads before they agree.
export function renderPlans(plans: readonly Plan[]): string {
  const head =
    'Nullify has changed nothing yet. This is what it would change for each agent.\n';
  const parts = plans.map((p) =>
    [
      `===== ${p.agent.label} =====`,
      '',
      p.error
        ? `Nullify cannot set up ${p.agent.label}: ${p.error}`
        : p.text.replace(/\n*^Dry run: nothing changed\.$/m, ''),
      '',
    ].join('\n'),
  );
  return [head, ...parts].join('\n');
}

// listNames joins names for a sentence: "A", "A and B", "A, B and C".
export function listNames(names: readonly string[]): string {
  return names.length < 2
    ? (names[0] ?? '')
    : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}
