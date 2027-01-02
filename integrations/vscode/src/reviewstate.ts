import type { ReviewOutcome } from './review';
import { truncate } from './text';

// What the editor shows for the last review of the local change. A review
// that failed or did not finish never reads as clean.

export type ReviewScope = 'changes' | 'staged';

export type ReviewState =
  | { readonly kind: 'none' }
  | { readonly kind: 'running'; readonly scope: ReviewScope }
  | {
      readonly kind: 'done';
      readonly scope: ReviewScope;
      readonly outcome: ReviewOutcome;
      // edited means that a file was saved after the review.
      readonly edited: boolean;
    }
  | {
      readonly kind: 'failed';
      readonly scope: ReviewScope;
      readonly reason: string;
    };

export type ReviewTone = 'quiet' | 'warning' | 'error';

export interface ReviewView {
  readonly text: string;
  readonly tooltip: string;
  readonly tone: ReviewTone;
  // message is the notification when the review ends.
  readonly message: string;
}

const SUBJECT: Record<ReviewScope, string> = {
  changes: 'your changes',
  staged: 'your staged changes',
};

export function afterEdit(state: ReviewState): ReviewState {
  return state.kind === 'done' ? { ...state, edited: true } : state;
}

export function reviewView(state: ReviewState): ReviewView | undefined {
  switch (state.kind) {
    case 'none':
      return undefined;
    case 'running':
      return {
        text: '$(loading~spin) Nullify review',
        tooltip: `Nullify is reviewing ${SUBJECT[state.scope]}. Select to stop.`,
        tone: 'quiet',
        message: '',
      };
    case 'failed':
      return {
        text: '$(error) Nullify review failed',
        tooltip: `${state.reason}\nSelect to review again.`,
        tone: 'error',
        message: `Nullify: the review failed. ${state.reason}`,
      };
    case 'done':
      return doneView(state);
  }
}

function doneView(state: Extract<ReviewState, { kind: 'done' }>): ReviewView {
  const { outcome, scope, edited } = state;
  const n = outcome.issues.length;
  const issues = `${n} ${n === 1 ? 'issue' : 'issues'}`;
  const partial = !outcome.finished || outcome.notChecked !== '';
  const detail = [
    truncate(outcome.summary, 600),
    outcome.notChecked && `Not checked: ${truncate(outcome.notChecked, 400)}`,
  ].filter((s) => s !== '');

  if (edited) {
    return {
      text: `$(history) Nullify review: ${n === 0 ? 'files changed' : `${issues}, files changed`}`,
      tooltip: 'You saved a file after this review. Select to review again.',
      tone: 'quiet',
      message: '',
    };
  }
  if (!outcome.finished) {
    const found =
      n === 0
        ? 'It cannot say that your change is safe.'
        : `Found so far: ${issues}.`;
    return {
      text: `$(warning) Nullify review: not finished${n === 0 ? '' : `, ${issues}`}`,
      tooltip: ['The review did not finish.', ...detail].join('\n'),
      tone: 'warning',
      message: `Nullify: the review of ${SUBJECT[scope]} did not finish. ${found}`,
    };
  }
  if (n > 0) {
    return {
      text: `$(warning) Nullify review: ${issues}`,
      tooltip: [`${issues} in ${SUBJECT[scope]}.`, ...detail].join('\n'),
      tone: 'warning',
      message: `Nullify: ${issues} in ${SUBJECT[scope]}.${partial ? ' Some parts were not checked.' : ''}`,
    };
  }
  return {
    text: partial
      ? '$(info) Nullify review: partly checked'
      : '$(pass) Nullify review: clean',
    tooltip: [`No security issues found in ${SUBJECT[scope]}.`, ...detail].join(
      '\n',
    ),
    tone: 'quiet',
    message: `Nullify: no security issues found in ${SUBJECT[scope]}.${partial ? ' Some parts were not checked.' : ''}`,
  };
}
