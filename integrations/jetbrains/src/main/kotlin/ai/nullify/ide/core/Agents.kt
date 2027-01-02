package ai.nullify.ide.core

/**
 * A coding agent that `nullify integrate` sets up. A program of [programs] or a folder of [folders] in the home folder
 * shows that it is on this computer. The list is the same as the one of `nullify integrate all`.
 */
enum class CodingAgent(
    val id: String,
    val label: String,
    val programs: List<String> = emptyList(),
    val folders: List<String> = emptyList(),
) {
    JUNIE("junie", "Junie", listOf("junie"), listOf(".junie")),
    CLAUDE_CODE("claude-code", "Claude Code", listOf("claude"), listOf(".claude")),
    CODEX("codex", "Codex", listOf("codex"), listOf(".codex")),
    CURSOR("cursor", "Cursor", listOf("cursor", "cursor-agent"), listOf(".cursor")),
    COPILOT("copilot", "GitHub Copilot CLI", listOf("copilot")),
    GEMINI("gemini", "Gemini CLI", listOf("gemini")),
    ANTIGRAVITY("antigravity", "Antigravity", listOf("agy"), listOf(".gemini/antigravity", ".gemini/config")),
    OPENCODE("opencode", "OpenCode", listOf("opencode"), listOf(".config/opencode")),
    KIRO("kiro", "Kiro", listOf("kiro", "kiro-cli"), listOf(".kiro")),
    DEVIN("devin", "Devin", listOf("devin"), listOf(".config/devin")),
}

/** Returns the agents that are on this computer. */
fun findAgents(hasProgram: (String) -> Boolean, hasFolder: (String) -> Boolean): Set<CodingAgent> =
    CodingAgent.entries.filterTo(linkedSetOf()) { it.programs.any(hasProgram) || it.folders.any(hasFolder) }

/** Where `nullify integrate` sets up an agent. */
enum class IntegrationScope(val value: String) {
    /** The account of the developer. Only this scope can add the checks. */
    USER("user"),

    /** This project, for everyone who opens it. */
    PROJECT("project"),
}

private val TARGETS = Regex("nullify integrate <([a-z|-]+)>")

/**
 * What an installed CLI can set up: the [agents], the agents [withChecks] in the user scope, and the agents whose checks
 * come [withPlugin], which the developer adds.
 */
data class Integrations(val agents: Set<CodingAgent>, val withChecks: Set<CodingAgent>, val withPlugin: Set<CodingAgent>)

/** Reads `nullify integrate --help`. */
fun parseIntegrations(help: String): Integrations {
    val targets = TARGETS.find(help)?.groupValues?.get(1)?.split('|').orEmpty()
    val agents = CodingAgent.entries.filterTo(linkedSetOf()) { it.id in targets }
    val about = agents.associateWith { agent ->
        help.lines().firstOrNull { it.trim().startsWith("${agent.id}  ") }.orEmpty()
    }
    return Integrations(
        agents,
        withChecks = about.filterValues { "hooks (user)" in it }.keys,
        withPlugin = about.filterValues { "Nullify plugin" in it }.keys,
    )
}

/** Tells the developer which agents are set up, and which of them got no checks and why. */
fun integrationResult(done: Set<CodingAgent>, scope: IntegrationScope, offered: Integrations): String {
    val withChecks = done.filter { scope == IntegrationScope.USER && it in offered.withChecks }
    val withoutChecks = done - withChecks.toSet()
    val plugin = withoutChecks.filter { it in offered.withPlugin }
    val project = withoutChecks.filter { it in offered.withChecks }
    val old = withoutChecks - plugin.toSet() - project.toSet()
    return listOfNotNull(
        "Nullify is set up for ${names(done)}. Start each agent again to use it.",
        names(plugin).ifEmpty { null }
            ?.let { "No checks were added for $it. They come with the Nullify plugin: run the commands that the changes showed." },
        names(project).ifEmpty { null }
            ?.let { "No checks were added for $it. To add them, set up the coding agents again for your user account." },
        names(old).ifEmpty { null }
            ?.let { "No checks were added for $it. Run \"nullify update\" and set up the coding agents again to add them." },
    ).joinToString("\n")
}

private fun names(agents: Collection<CodingAgent>): String = agents.joinToString { it.label }
