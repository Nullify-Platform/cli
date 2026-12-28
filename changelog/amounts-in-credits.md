### Changed

- `nullify usage`, `nullify agent` and the chat show AI budgets and use in credits. The API fields end in `Microcredits`: 1,000,000 is 1 credit.
- `nullify agent start --budget-credits` replaces `--budget-usd`.
- The `start_agent_session` tool accepts `budget_credits` in place of `budget_usd`.

### Fixed

- On an installation that does not measure AI use per person, `nullify usage` says so and shows no amounts.
- The chat shows `AI budget unavailable` when it cannot read the budget.
