# Changelog entries

Each pull request that customers notice adds one new file here, so two pull requests never change the same lines. The entries from before this folder are in [CHANGELOG.md](../CHANGELOG.md), which pull requests no longer edit.

Name the file after the change, for example `changelog/selfhosted-setup-retry.md`. Use the headings that apply, in this order: `### Breaking`, `### Added`, `### Changed`, `### Deprecated`, `### Fixed`. Write one list item for each change, for the person who runs the command:

```md
### Fixed

- `nullify example` keeps its output when the connection ends. Before, it printed nothing.
```

Say what the command does now and, for a fix, what it did before. A breaking entry also says what to change. Do not edit the file of another pull request. An entry describes the version that it came with: when a later change makes it wrong, the entry stays, and the new file says what is different now. The [releases](https://github.com/Nullify-Platform/cli/releases) name the version of each pull request.
