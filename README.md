# Inbox and campaign walkthrough

These initial captures precede the final error message adjustment. The real CLI ran in a macOS pseudo-terminal with xterm.js and Playwright. A local HTTPS and WebSocket fixture supplied the synthetic accounts, action items, campaigns and progress. Compare [9971d3f](https://github.com/Nullify-Platform/cli/commit/9971d3f667e6443147b373e80bbb5599105a64fc) with [the candidate](https://github.com/Nullify-Platform/cli/commit/4a4493ba605dd566f0e8082924f2b714a671c888).

## Read an action item

| Task | Before | After |
| --- | --- | --- |
| List the visible queue | ![Flat transcript](before-queue.png) | ![Priority and permission](after-queue.png) |
| Read A-106 | ![Question cuts off at 60 characters](before-question.png) | ![Question and linked finding and PR](after-question.png) |
| Read the second page for Payments at 42×10 | ![Blocked wraps away from the item](before-team.png) | ![Blocked, severity and title together](after-team.png) |
| Read campaign C-7 | ![Campaign description](before-campaign.png) | ![Mapped findings by status](after-campaign.png) |

On the baseline I entered each ID. On the candidate I used a click or arrow keys and Enter. The list and detail views above use 82×18 unless labeled otherwise.

## Check state and permissions

| Empty team queue | Failed detail request |
| --- | --- |
| ![Snoozed state keeps team scope](empty.png) | ![The list remains available after denial](denied.png) |

The [repository replay](https://github.com/Nullify-Platform/cli/blob/4a4493ba605dd566f0e8082924f2b714a671c888/.claude/skills/test-cli-tui/SKILL.md) checked the Manager request sequence. Navigation performed only GET requests and sent no chat prompt. Tab kept the team and page size, reset the page number and cycled active → snoozed → waiting → active. Enter on an empty page performed no read. Esc returned to the selected row. Closing the list restored transcript selection.

A separate replay delayed A-102, cancelled the read and opened A-106. The old result never covered A-106. The fixture denied a later A-102 request with HTTP 403. The next A-106 read succeeded.

## Ideas for the next pass

- Open a linked finding from an action item and return to the same question. Use its finding type and ID and keep the organization scope.
- Let engineers select the backlog or in-progress count in a campaign to inspect the mapped findings. Distinguish a finding with a ticket from one with an open fix PR.
- Add a team chooser using the caller’s visible teams. Keep “visible to me” distinct from “assigned to me”.
