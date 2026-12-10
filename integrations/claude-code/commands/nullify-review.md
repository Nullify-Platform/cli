---
description: Review the security of the local change with Nullify and summarise what to fix
argument-hint: "[--staged | --base <ref>] [--paths <glob>]"
allowed-tools: Bash(nullify review:*), Read, Grep, Glob
---

Run a Nullify security review of the change in this repository and report the result.

1. Run `nullify review -o json $ARGUMENTS` with the Bash tool. With no arguments it reviews the working tree
   against the merge base with the default branch. Exit code 0 means nothing blocks, 1 means a finding blocks,
   2 means sign-in or access failed, 3 means the review did not finish, and 4 means a usage error.
2. If the exit code is 2, 3 or 4, show the error output and stop. Say that the review did not run; do not report
   the change as safe.
3. Otherwise summarise the findings for the user, most severe first. For each finding give the file and line, the
   severity and confidence, what an attacker could do, and the smallest fix. Read the code at each location before
   you describe the fix. Never repeat a secret value.
4. End with one line: how many findings block the change, and what the user should do next. Do not change any
   file unless the user asks you to fix a finding.
