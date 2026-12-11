---
name: nullify-review
description: Review the security of local code changes and summarize Nullify findings.
---

1. Run `nullify review -o json` from the repository. Use a different base, staged changes, or path filters only when requested.
2. If sign-in fails, the review is incomplete, or the invocation is invalid, report the error and stop.
3. Summarize confirmed findings in severity order with the file, line, impact, and smallest fix. Read the affected code before explaining the finding. Keep secret values out of the summary.
4. Report how many findings block the change. Ask before changing any files.
