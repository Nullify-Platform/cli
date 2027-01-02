import { z } from 'zod';

import { isHttpsUrl } from './account';
import { flag } from './cli';
import type { PackageVerdict } from './packages';
import { safeLine, truncate } from './text';

// Exception requests for a package that the organisation's policy refuses:
// `nullify packages request`. The security team decides in Nullify.

// PACKAGE_CODE_PREFIX starts the diagnostic code of a refused package.
export const PACKAGE_CODE_PREFIX = 'package:';

const MIN_REASON = 8;
const MAX_REASON = 512;

export function reasonProblem(input: string): string | undefined {
  const n = safeLine(input).length;
  if (n < MIN_REASON) {
    return `Write at least ${MIN_REASON} characters, so your security team can decide.`;
  }
  return n > MAX_REASON ? `Use at most ${MAX_REASON} characters.` : undefined;
}

export function requestArgs(spec: string, reason: string): string[] {
  return [
    'packages',
    'request',
    flag('reason', safeLine(reason)),
    '--json',
    '--',
    spec,
  ];
}

const RequestSchema = z.object({
  request: z.object({
    id: z.string().min(1),
    state: z.string().catch(''),
    url: z.string().catch(''),
  }),
});

export interface ExceptionRequest {
  readonly approved: boolean;
  readonly url: string;
}

export function parseRequest(data: unknown): ExceptionRequest | undefined {
  const r = RequestSchema.safeParse(data);
  if (!r.success) {
    return undefined;
  }
  const { state, url } = r.data.request;
  return {
    approved: state.toLowerCase() === 'approved',
    url: isHttpsUrl(url) ? url : '',
  };
}

export type PackageAction = 'why' | 'request' | 'open';

// packageActions are what a developer can do about a refused package. An
// open request replaces the offer to make a new one.
export function packageActions(v: PackageVerdict): PackageAction[] {
  if (!v.policy) {
    return [];
  }
  if (v.policy.requestUrl) {
    return ['open', 'why'];
  }
  return v.policy.requestable ? ['request', 'why'] : ['why'];
}

// whyBlocked is the full explanation of a refusal and the next step.
export function whyBlocked(v: PackageVerdict): string {
  const next = {
    open: 'An exception request for it is open. Your security team decides.',
    request:
      'If you need this package, request an exception. Your security team decides.',
    why: 'Your organisation does not take exception requests for this. Use another version or another package.',
  }[packageActions(v)[0] ?? 'why'];
  return [
    v.policy?.reason ||
      'Your organisation did not give a reason with this rule.',
    ...v.advisories.map((a) => truncate(a, 200)),
    next,
  ].join('\n\n');
}
