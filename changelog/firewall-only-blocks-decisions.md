### Changed

- Package launchers stop an install only when a policy rule blocks a package. A package that Nullify cannot check no longer stops the install: one line names what was not checked and why. Managed devices that require a complete check keep that setting.
- Git checks block a credential only when its format identifies it, such as a cloud access key or a private key. A value that only looks like a secret, such as a test password, is a warning.
- On a personal computer, a Git check that cannot finish is a warning. Managed computers still stop.
- `git commit --no-verify` and `git push --no-verify` work on a personal computer. They skip the hooks of the repository, and the Nullify check still runs.
- Commits and pushes without a Nullify sign-in are checked for secrets on this computer and continue.

### Fixed

- `pnpm install`, `yarn install` and `bun install` check the versions in the lockfile, not the `^` and `~` ranges in `package.json`.
- A large install checks its packages together, when the server supports it, so the check is faster.
- A version is resolved on the public registry only when the project uses the public registry, so the names of private packages stay private.
- Git aliases, `-c` settings and `--git-dir` work in the launcher, and the commit or push still gets the check.
- Agent hooks no longer refuse a command because its shell syntax cannot be read.
- A commit that adds a large binary file is checked faster.
- `pip install -r` also checks the packages of the requirements files that the file includes.
- The commit of a large merge is fast: the check leaves out files that come unchanged from a merged commit.
- A change in a large generated file is checked near the changed lines first, so the check no longer runs out of time on one file.
- A commit or push that changes a submodule gets the full check. Before, the check could not read it.
