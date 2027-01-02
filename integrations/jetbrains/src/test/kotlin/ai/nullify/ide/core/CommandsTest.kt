package ai.nullify.ide.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class CommandsTest {
    private val finding = Finding("abc-1", FindingType.DEPENDENCY, "t")

    @Test
    fun `binds each value to one argument`() {
        listOf(
            Commands.findings("acme/api", 500) to "findings|list|--status=open|--repo=acme/api|--limit=500|-o|json",
            Commands.triage(finding) to "findings|triage|--type=sca_dependencies|-o|json|--|abc-1",
            Commands.fixDiff(finding) to "findings|fix-diff|--type=sca_dependencies|-o|json|--|abc-1",
            Commands.fix(finding) to "fix|--type=sca_dependencies|-o|json|--|abc-1",
            Commands.createTicket(finding) to "findings|create-ticket|--type=sca_dependencies|-o|json|--|abc-1",
            Commands.allowlist(finding, AllowlistKind.ACCEPT_RISK, " --yes\n; rm -rf ") to
                "findings|allowlist|--type=sca_dependencies|--allowlist-type=UserAssumeRisk|--reason=--yes ; rm -rf|-o|json|--|abc-1",
            Commands.signIn("") to "auth|login",
            Commands.signIn(" acme.nullify.ai ") to "auth|login|--host=acme.nullify.ai",
            Commands.signOut("acme.nullify.ai") to "auth|logout|--host=acme.nullify.ai",
            Commands.changeHost("acme") to "auth|switch|--host=acme",
            Commands.checkPush("git@github.com:acme/api.git") to "git|check-push|git@github.com:acme/api.git",
            Commands.checkPush("https://token@github.com/acme/api") to "git|check-push|https://github.com/acme/api",
            Commands.previewIntegration("junie", IntegrationScope.USER) to "integrate|junie|--scope=user|--dry-run",
            Commands.integrate("junie", IntegrationScope.PROJECT) to "integrate|junie|--scope=project|--yes",
        ).forEach { (command, want) -> assertEquals(want, command.joinToString("|")) }
    }

    @Test
    fun `refuses an id that can read as a flag`() {
        listOf("--type", "-x", "", "a b", "a;b", "a".repeat(200)).forEach { id ->
            assertThrows(id, IllegalArgumentException::class.java) { Commands.triage(finding.copy(id = id)) }
        }
    }

    @Test
    fun `finds the agents of this computer`() {
        data class Case(val programs: Set<String>, val folders: Set<String>, val want: Set<CodingAgent>)
        listOf(
            Case(setOf("claude"), setOf(".codex", ".config/opencode"), setOf(CodingAgent.CLAUDE_CODE, CodingAgent.CODEX, CodingAgent.OPENCODE)),
            Case(setOf("agy"), emptySet(), setOf(CodingAgent.ANTIGRAVITY)),
            Case(emptySet(), setOf(".gemini", ".gemini/antigravity"), setOf(CodingAgent.ANTIGRAVITY)),
            Case(emptySet(), setOf(".gemini", ".gemini/config"), setOf(CodingAgent.ANTIGRAVITY)),
            Case(setOf("gemini", "copilot"), emptySet(), setOf(CodingAgent.COPILOT, CodingAgent.GEMINI)),
            Case(emptySet(), setOf(".gemini", ".copilot", ".antigravity", ".devin"), emptySet()),
            Case(emptySet(), setOf(".config/devin"), setOf(CodingAgent.DEVIN)),
        ).forEach { assertEquals(it.toString(), it.want, findAgents(it.programs::contains, it.folders::contains)) }
    }

    @Test
    fun `reads what the CLI can set up and says which agents got no checks`() {
        val offered = parseIntegrations(
            "  claude-code    MCP server, and the commands to add the Nullify plugin, which has the hooks\n" +
                "  cursor         MCP server; hooks (user)\n  kiro           MCP server\n" +
                "Usage:\n  nullify integrate <claude-code|cursor|kiro|vscode|all> [flags]\n",
        )
        val all = setOf(CodingAgent.CLAUDE_CODE, CodingAgent.CURSOR, CodingAgent.KIRO)
        assertEquals(Integrations(all, setOf(CodingAgent.CURSOR), setOf(CodingAgent.CLAUDE_CODE)), offered)
        assertEquals(Integrations(emptySet(), emptySet(), emptySet()), parseIntegrations("unknown command"))

        val plugin = "No checks were added for Claude Code. They come with the Nullify plugin: run the commands that the changes showed."
        val old = "No checks were added for Kiro. Run \"nullify update\" and set up the coding agents again to add them."
        val again = "No checks were added for Cursor. To add them, set up the coding agents again for your user account."
        listOf(
            IntegrationScope.USER to listOf(plugin, old),
            IntegrationScope.PROJECT to listOf(plugin, again, old),
        ).forEach { (scope, want) ->
            val lines = listOf("Nullify is set up for Claude Code, Cursor, Kiro. Start each agent again to use it.") + want
            assertEquals(lines.joinToString("\n"), integrationResult(all, scope, offered))
        }
    }

    @Test
    fun `hides the credentials of a push address and nothing else`() {
        listOf(
            "https://ci:token@github.com/acme/api.git" to "https://hidden:hidden@github.com/acme/api.git",
            "https://ci:to@ken@github.com/acme/api.git" to "https://hidden:hidden@github.com/acme/api.git",
            "https://token@github.com/acme/api.git" to "https://github.com/acme/api.git",
            "ssh://git:token@github.com/acme/api.git" to "ssh://git:hidden@github.com/acme/api.git",
            "ssh://git@github.com:22/acme/api.git" to "ssh://git@github.com:22/acme/api.git",
            "git@github.com:acme/api.git" to "git@github.com:acme/api.git",
            "https://github.com/acme/@scope.git" to "https://github.com/acme/@scope.git",
            "/srv/git/a@b.git" to "/srv/git/a@b.git",
        ).forEach { (address, want) -> assertEquals(address, want, hideCredentials(address)) }
    }
}
