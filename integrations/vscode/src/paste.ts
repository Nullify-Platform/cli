import { safeLine, safeText, truncateUtf8 } from './text';

// The text the chat terminal receives for "Add Selection to Nullify Chat".

const MAX_SELECTION_BYTES = 16 * 1024;
const PASTE_START = '\u001b[200~';
const PASTE_END = '\u001b[201~';

// selectionPaste is the text the chat receives for a selection, wrapped as a
// bracketed paste. Control characters, escape characters included, are
// removed, so the text can never end the paste early.
export function selectionPaste(
  rel: string,
  startLine: number,
  endLine: number,
  text: string,
): string {
  const cut = truncateUtf8(safeText(text), MAX_SELECTION_BYTES);
  const lines =
    startLine === endLine
      ? `line ${startLine}`
      : `lines ${startLine}-${endLine}`;
  const note = cut.truncated ? ' (cut to 16 KiB)' : '';
  const body = `${safeLine(rel)} ${lines}${note}:\n\`\`\`\n${cut.text}\n\`\`\`\n`;
  return `${PASTE_START}${body}${PASTE_END}`;
}
