// Text helpers for server-, repo- and URI-derived strings. Pure, no vscode
// import, so they are unit-testable.

// UNSAFE_CHARS matches C0 and C1 control characters (except tab and newline),
// DEL, bidi controls, zero-width and other invisible characters, line and
// paragraph separators and the Unicode tag block. These can hide or reorder
// text that a user reads before they act on it.
const UNSAFE_CHARS =
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF]|[\u{E0000}-\u{E007F}]/gu;

// safeText removes unsafe characters and keeps tab and newline.
export function safeText(s: string): string {
  return s.replace(UNSAFE_CHARS, '');
}

// safeLine removes unsafe characters and folds every line break and tab into
// one space, for a single-line label.
export function safeLine(s: string): string {
  return safeText(s).replace(/\s+/g, ' ').trim();
}

// truncate cuts s to at most max UTF-16 code units without splitting a
// surrogate pair, and adds an ellipsis when it cut.
export function truncate(s: string, max: number): string {
  if (s.length <= max) {
    return s;
  }
  let end = Math.max(0, max - 1);
  const code = s.charCodeAt(end - 1);
  if (code >= 0xd800 && code <= 0xdbff) {
    end -= 1;
  }
  return `${s.slice(0, end)}…`;
}

// truncateUtf8 cuts s to at most maxBytes of UTF-8 on a character boundary.
export function truncateUtf8(
  s: string,
  maxBytes: number,
): { text: string; truncated: boolean } {
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) {
    return { text: s, truncated: false };
  }
  let bytes = 0;
  let out = '';
  for (const ch of s) {
    const n = Buffer.byteLength(ch, 'utf8');
    if (bytes + n > maxBytes) {
      break;
    }
    bytes += n;
    out += ch;
  }
  return { text: out, truncated: true };
}

// escapeHtml escapes text for an HTML text node or a quoted attribute.
export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// escapeMarkdown escapes text for a VS Code MarkdownString so that server
// text cannot add links, images, HTML or command URIs.
export function escapeMarkdown(s: string): string {
  return safeText(s).replace(/[\\`*_{}[\]()#+\-.!|<>~&:]/g, '\\$&');
}
