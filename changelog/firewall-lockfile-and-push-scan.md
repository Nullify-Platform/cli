### Fixed

- The Developer firewall checks the exact versions that a lockfile pins, for example for `pnpm install --frozen-lockfile`, `npm ci`, `yarn install --immutable` and `bun install --frozen-lockfile`. Before, it checked the ranges of `package.json`, which stopped the install with `version must be one exact version`, and at most 50 packages.
- The pre-push check of an existing branch scans only the commits that the push destination does not have. Before, a merge of the main branch made the check count the merged commits again. The check now asks the destination for its branches instead of relying on remote-tracking branches, and it scans the content that a merge commit adds itself.
