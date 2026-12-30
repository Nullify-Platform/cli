// Nullify checks for OpenCode 2. 'nullify integrate opencode --scope user' writes this file; a second run updates it.
import { spawn } from "node:child_process"

const cli = "nullify" /* CLI */
const limit = 25_000

const shell = new Set(["shell"])
const writes = new Set(["write", "edit", "patch"])

// ask runs one check and returns its answer. A check that cannot run returns the reason, so that it is never silent.
function ask(args, call) {
  return new Promise((resolve) => {
    const child = spawn(cli, [...args, "--hook", "opencode"], { cwd: call.cwd, windowsHide: true })
    const late = setTimeout(() => {
      child.kill("SIGKILL")
      resolve({ systemMessage: "Nullify could not check this: the check took too long" })
    }, limit)
    let out = ""
    let err = ""
    child.stdout.on("data", (data) => (out += data))
    child.stderr.on("data", (data) => (err += data))
    child.stdin.on("error", () => {})
    child.on("error", (error) => {
      clearTimeout(late)
      resolve({ systemMessage: `Nullify could not run: ${error.message}` })
    })
    child.on("close", (code, signal) => {
      clearTimeout(late)
      const text = out.trim()
      if (code !== 0) {
        const why = signal ? `the check was stopped (${signal})` : err.trim() || `exit code ${code}`
        return resolve({ systemMessage: `Nullify could not check this: ${why}` })
      }
      if (!text) return resolve({})
      if (args[1] === "session-start") return resolve({ context: text })
      try {
        resolve(JSON.parse(text))
      } catch {
        resolve({ systemMessage: "Nullify could not check this: the answer of the CLI is not JSON" })
      }
    })
    child.stdin.end(JSON.stringify(call))
  })
}

function refusal(answers) {
  const refused = answers.find((answer) => answer.decision === "deny" || answer.decision === "ask")
  if (!refused) return undefined
  if (refused.decision === "deny") return refused.reason
  return `${refused.reason} Nullify needs the user to approve this. Ask the user to run it.`
}

// optional registers a hook that OpenCode marks as experimental. An OpenCode without it keeps the other checks.
async function optional(name, register) {
  try {
    await register()
  } catch (error) {
    console.error(`Nullify: this OpenCode has no ${name} hook: ${error.message}`)
  }
}

export default {
  id: "nullify",
  async setup(ctx) {
    const cwd = ctx.location.directory
    const started = new Set()
    const call = (event) => ({ session_id: event.sessionID, cwd, tool_name: event.tool, tool_input: event.input })
    const warn = (answer) => {
      const text = answer.systemMessage ?? (answer.decision === "allow" ? answer.reason : undefined)
      if (text) console.error(text)
    }

    await ctx.tool.hook("execute.before", async (event) => {
      if (!shell.has(event.tool) && !writes.has(event.tool)) return
      const checks = [ask(["packages", "check"], call(event))]
      if (shell.has(event.tool)) checks.push(ask(["git", "check-hook"], call(event)))
      const answers = await Promise.all(checks)
      answers.forEach(warn)
      const reason = refusal(answers)
      if (reason) throw new Error(reason)
    })

    await ctx.tool.hook("execute.after", async (event) => {
      if (!writes.has(event.tool) || event.status !== "completed") return
      const answer = await ask(["secrets", "scan-file"], call(event))
      warn(answer)
      if (answer.decision === "deny") event.result = { ...event.result, content: `The file was written.\n${answer.reason}` }
    })

    await optional("step", () =>
      ctx.session.hook("experimental.step", async (event) => {
        if (started.has(event.sessionID)) return
        started.add(event.sessionID)
        const answer = await ask(["hooks", "session-start"], { session_id: event.sessionID, cwd })
        warn(answer)
        if (answer.context) event.messages.push({ text: answer.context })
      }),
    )

    await optional("idle", () =>
      ctx.session.hook("experimental.idle", async (event) => {
        const answer = await ask(["hooks", "stop"], { session_id: event.sessionID, cwd })
        warn(answer)
        if (answer.decision === "block") await ctx.session.synthetic({ sessionID: event.sessionID, text: answer.reason })
      }),
    )
  },
}
