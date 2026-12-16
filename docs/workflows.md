# Subagents and workflows

Use a subagent for a separate task while you continue the main chat. Give it
the details it needs in the command. For example, try these commands in
interactive chat.

```text
/agent tester Suggest edge cases for retrying a file upload after a timeout.
/workflow plan Design a retry policy for uploads with a 60-second deadline.
/agents
```

In `/agents`, select a job and press Enter to inspect its results. Press
`x` on a running job to stop it. Use `/agent` or `/workflow` without arguments
to see available roles or workflows.

A workflow runs its roles in order. Each step gets the original task and
the earlier results in a fresh conversation. Each step can incur provider
charges. The [active backend](agent-backends.md) determines which tools are
available. A role gives instructions and cannot grant permissions.

Press `i` on a completed job to put its final report in the draft. Review
the text before sending. The main chat receives no reports automatically.
You can run three jobs at a time. The list keeps up to 20 jobs in this
terminal, including across chat changes. Exiting stops active jobs.

A failed step ends the workflow. Open the job to see any earlier reports.
Each step accepts up to 64 KiB including the task, role, earlier reports
and hook context. Each report can be up to 64 KiB. A step waits up to
16 minutes. An external provider may time out earlier.

Hosted steps require a server that can create chats and use the selected
model without local tools. An action or question can require opening the
separate chat. External steps keep the current provider, login and defensive
read restrictions. A custom adapter still runs with your OS permissions.

| Workflow | Steps |
| --- | --- |
| `plan` | `explorer` gathers evidence, then `planner` proposes a plan. |
| `review` | `explorer` gathers evidence, `reviewer` identifies issues, then `tester` proposes tests. |

## Add your own roles and workflows

Save this example as `~/.nullify/workflows.json`. The CLI reads personal
definitions from this file only. A repository cannot add roles through its
own `.nullify/workflows.json`.

```json
{
  "agents": {
    "editor": "Rewrite the recommendation for a release note. Include any user action."
  },
  "workflows": {
    "release-note": ["reviewer", "editor"]
  }
}
```

Try `/workflow release-note Uploads now retry twice before reporting a timeout.`
You can also use the role directly with `/agent editor <task>`.

Both sections are optional. Use unique names up to 32 characters long, starting
with a lowercase ASCII letter and containing only lowercase ASCII letters,
digits, hyphens or underscores. Built-in names are reserved in their sections.
Each workflow lists one to six roles. Nested workflows are unsupported.

Use a regular UTF-8 JSON file up to 64 KiB. You can add up to 64 roles and
64 workflows. Each role needs nonempty instructions up to 4 KiB. A duplicate
key, unknown field or invalid definition causes the CLI to reject the whole file.
