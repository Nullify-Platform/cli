import { z } from 'zod';

import { safeLine, truncate } from './text';

// Account state comes only from `nullify whoami -o json`. The extension never
// reads ~/.nullify/credentials.json and never holds a Nullify token: the CLI
// owns the login, and every product call goes through the CLI.

const WhoamiSchema = z.object({
  host: z.string().optional(),
  authenticated: z.boolean().optional(),
  auth: z.string().optional(),
  org: z.string().optional(),
  error: z.string().optional(),
});

export interface Account {
  readonly signedIn: boolean;
  readonly host: string;
  readonly org: string;
  readonly reason: string;
}

export const SIGNED_OUT: Account = {
  signedIn: false,
  host: '',
  org: '',
  reason: '',
};

// parseWhoami turns whoami output into an Account. Anything that is not a
// clear signed-in answer is signed out.
export function parseWhoami(data: unknown): Account {
  const parsed = WhoamiSchema.safeParse(data);
  if (!parsed.success) {
    return { ...SIGNED_OUT, reason: 'unreadable whoami output' };
  }
  const w = parsed.data;
  const host = truncate(safeLine(w.host ?? ''), 200);
  if (w.authenticated !== true || host === '') {
    return {
      signedIn: false,
      host,
      org: '',
      reason: truncate(safeLine(w.error ?? ''), 200),
    };
  }
  return {
    signedIn: true,
    host,
    org: truncate(safeLine(w.org ?? ''), 200),
    reason: '',
  };
}

// HOST_PATTERN accepts a Nullify host as the CLI does: a name such as acme,
// acme.nullify.ai or nullify.ai, or the https address of a self-hosted API.
// It refuses whitespace, a leading "-" and anything with a query or fragment.
const HOST_PATTERN =
  /^(?:https:\/\/)?[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})(?::\d{1,5})?(?:\/[A-Za-z0-9._~\/-]{0,200})?$/;

export function isValidHost(input: string): boolean {
  return HOST_PATTERN.test(input.trim());
}

// dashboardUrl mirrors the CLI's instance.DashboardURL for the common cases:
// the router, a Nullify-hosted instance and a self-hosted install. An
// explicit nullify.dashboardUrl setting wins.
export function dashboardUrl(
  host: string,
  override: string,
): string | undefined {
  const fromSetting = override.trim();
  if (fromSetting !== '') {
    return isHttpsUrl(fromSetting)
      ? fromSetting.replace(/\/+$/, '')
      : undefined;
  }
  let h = host
    .trim()
    .toLowerCase()
    .replace(/^https:\/\//, '')
    .replace(/\/+$/, '');
  if (!/^[a-z0-9.-]+(?::\d+)?(?:\/[a-z0-9._~\/-]*)?$/.test(h)) {
    return undefined;
  }
  const hostname = (h.split('/')[0] ?? '').split(':')[0] ?? '';
  const selfHosted =
    hostname.includes('.') &&
    hostname !== 'nullify.ai' &&
    !hostname.endsWith('.nullify.ai');
  if (selfHosted) {
    const [authority = '', ...rest] = h.split('/');
    const path = rest.length > 0 ? `/${rest.join('/')}` : '';
    if (path === '') {
      return `https://${authority.replace(/^api\./, '')}`;
    }
    return `https://${authority}${path.replace(/\/api$/, '')}`;
  }
  if (h === 'nullify.ai' || h === 'api.nullify.ai') {
    return 'https://app.nullify.ai';
  }
  h = h.replace(/^api\./, '');
  if (!h.includes('.')) {
    h = `${h}.nullify.ai`;
  }
  return `https://app.${h}`;
}

// findingUrl is the dashboard page of one finding.
export function findingUrl(dashboard: string, findingId: string): string {
  return `${dashboard}/findings?id=${encodeURIComponent(findingId)}`;
}

export function isHttpsUrl(s: string): boolean {
  try {
    const u = new URL(s);
    return u.protocol === 'https:' && u.username === '' && u.password === '';
  } catch {
    return false;
  }
}
