### Added

- `nullify settings list`, `get` and `set` read and change every settings section of your organisation: ways of working, ground rules, the security program, pull request and default branch reviews, daily and weekly updates, Slack and threat notifications, external writes, features, SLAs, scan scope, bug hunts and more. A change keeps the settings that you do not name, shows each value before and after, and is refused when a newer change was saved in the meantime, where the server can check this.
- `nullify campaigns create`, `edit`, `pause`, `resume`, `close`, `delete`, `findings`, `runs` and `retry` manage remediation campaigns.
- `nullify proposals` and `nullify strategy` read, accept and reject what Nullify proposes. `nullify strategy edit` changes the goals of one quarter.
- `nullify actions answer`, `dismiss`, `snooze`, `reopen`, `assign` and `assign-repository` act on action items.
- `nullify ways-of-working` shows and sets how your organisation works, adds and removes the rules of a team, and turns workflows on and off.
- `nullify threat catalog`, `investigate`, `remediate`, `reinvestigate`, `refresh-research`, `refresh-impact`, `notify`, `retry` and `progress` manage threat investigations.
- `nullify pr-reviews` lists and starts reviews, and exempts a pull request. `nullify scan repository` scans the default branch of a repository.
- `nullify bughunt status`, `enable`, `disable`, `run`, `scans` and `stop` control bug hunts. `status` says why a scheduled hunt did not start.
- `nullify pentest applications`, `scans`, `stop` and `schedule` control pentests.
- `nullify autofix list`, `status`, `retry` and `stop` control batches of fixes.
- `--dry-run` on each command that makes a change shows the request and does not send it.
