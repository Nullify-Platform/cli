# Editing, navigation and next steps

The baseline was [7eac785](https://github.com/Nullify-Platform/cli/commit/7eac785ba1372d68df4d8d2faf0a57cd65880256). [Run the candidate’s terminal skill](https://github.com/Nullify-Platform/cli/blob/197d1ae68a4efe6ee9ae4b4160ccbc2149aa4e40/.claude/skills/test-cli-tui/SKILL.md) to exercise the main interactions. These screenshots come from the real executable in a macOS pseudo-terminal driven by Playwright and xterm.js. The project, models, queue and WebSocket are synthetic. Prompts and timestamps can vary.

## Editing a draft at 96 columns

| Interaction | Before | After |
| --- | --- | --- |
| Press Down ten times with twelve file matches | ![Stops at eight](before-files.png) | ![Highlights the eleventh](after-files.png) |
| Type @gui in the middle of the prompt | ![No menu](before-middle.png) | ![Guide suggested](after-middle.png) |
| Press Tab, then type carefully | ![Partial path](before-suffix.png) | ![Completed path and intact suffix](after-suffix.png) |
| Click earlier in the prompt | ![Stale menu](before-moved.png) | ![Menu dismissed](after-moved.png) |
| Press Enter with a file highlighted in /find | ![Search already ran](before-slashfile.png) | ![Still editing](after-slashfile.png) |
| Click after /inb and press Tab | ![Unchanged](before-withargs.png) | ![Command completed, argument retained](after-withargs.png) |

## Choosing an item at 42 × 10

| View | Before | After |
| --- | --- | --- |
| Three files in one long directory | ![Identical prefixes](before-paths.png) | ![Distinct filenames](after-paths.png) |
| Saved chats | ![Identical titles](before-resume.png) | ![Available width used for titles](after-resume.png) |
| Command help | ![Clipped footer](before-help.png) | ![Wrapped descriptions and controls](after-help.png) |

## Ideas to test next

These are proposed interactions. The observations below are from the baseline at 110 × 30.

1. **Open a queue item without copying an ID.** Clicking [A-102](queue-click.png) left the transcript in place. Typing `/inbox A-102` showed [the question and permission](queue-detail.png). Offer a keyboard list with Enter for detail and Escape back to the same team, page and row. Let a click on the ID open the same read-only view. Preserve drag selection. Verify that opening an item sends one detail request and never records a decision.
2. **Filter saved chats in place.** Clicking [Demo chat 03](chat-click.png) left chat 01 highlighted. [Typing 03](chat-type.png) left the same list. Offer a visible filter inside `/resume` with a label showing which pages were searched. Test a match on page two, no matches, duplicate titles across folders, and returning to an unsent draft with Escape.
3. **Separate focus from confirmation in pickers.** A [click on Haiku](model-click.png) left Auto highlighted. Let a click move the highlight, keep the active model visibly marked and require Enter to confirm. Test that Escape preserves the previous model and no message is sent by browsing. Keep approval prompts outside this change.
