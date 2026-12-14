# Choosing a model and returning to a chat

The candidate [cfc31bb](https://github.com/Nullify-Platform/cli/commit/cfc31bb2c7c121953370659648ec7327529275e6) and merge [9971d3f](https://github.com/Nullify-Platform/cli/commit/9971d3f667e6443147b373e80bbb5599105a64fc) have identical Git trees. Playwright drove the real CLI in a macOS pseudo-terminal with xterm.js. The local HTTPS and WebSocket fixture supplied synthetic models, saved chats and action items. No provider or organization was contacted. The [replay](https://github.com/Nullify-Platform/cli/blob/cfc31bb2c7c121953370659648ec7327529275e6/.claude/skills/test-cli-tui/SKILL.md) checks requests as well as the visible selection.

## Compare with 459357f

The first three interactions use 82×18. The last two use 42×10. Each pair uses the same input.

| Interaction | Before | After |
| --- | --- | --- |
| Click Haiku. Auto stays selected until Enter. | ![Auto highlighted](before-model.png) | ![Haiku highlighted](after-model.png) |
| Click the third saved chat. | ![First chat](before-chat.png) | ![Third chat](after-chat.png) |
| Type 03 with the list open. | ![No change](before-filter.png) | ![One match](after-filter.png) |
| Run `/resume 29` on a page with no match. | ![Missing query](before-none.png) | ![Visible filter and page](after-none.png) |
| Press Right to see older chats. | ![Older result](before-older.png) | ![Retained filter](after-older.png) |

## Lookalike rows

In a synthetic catalog with long names, press End and click the middle of the last three rows. The first build of this change hid all three model IDs. The final build keeps them visible. A separate check used 20 identical chat titles. Clicking the middle row highlighted chat19. Enter fetched exactly that history.

| First build | Final build | Duplicate chat titles |
| --- | --- | --- |
| ![Three clipped models](iteration.png) | ![IDs distinguish models](catalog.png) | ![ID disambiguates the highlighted row](twins-click.png) |

## Next experiments

1. **Browse the inbox without copying IDs.** At 42×10 a blocked label appears above the next item. Page Up reveals which item it belongs to. Try a selectable list with a short title, team and state on the same row. Enter could read the question, and Esc could restore the filters, page and row. Keep the existing transcript available for drag selection.
2. **Show the last message for identical chat titles.** The ID helps when a teammate shared it. A short preview from the session listing would help people who remember the discussion. Test whether people can find a chat without opening several histories. Avoid fetching history on hover.
3. **Separate permission from status.** The detail view says “View only” while the list only says “blocked”. Show both when the server supplies both. Keep an unknown decision permission explicit.

| First view at 42×10 | After Page Up |
| --- | --- |
| ![Blocked label without the corresponding title](long-inbox.png) | ![Title and team](long-inbox-up.png) |

The same two items at 88×22, then the result of entering the first ID by hand.

![Queue](queue.png)

![Question with view-only permission](detail.png)
