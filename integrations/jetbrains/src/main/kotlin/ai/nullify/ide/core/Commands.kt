package ai.nullify.ide.core

private val ID_PATTERN = Regex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

/** Reports whether [id] has the shape of a finding id. Such an id never reads as a flag. */
fun isSafeId(id: String): Boolean = ID_PATTERN.matches(id)

/** The reasons to allowlist a finding, with the value that the CLI takes. */
enum class AllowlistKind(val label: String, val value: String) {
    FALSE_POSITIVE("False positive", "UserFalsePositive"),
    ACCEPT_RISK("Accept the risk", "UserAssumeRisk"),
    ALREADY_FIXED("Already fixed", "UserFixed"),
    OTHER("Other", "UserOther"),
}

/**
 * The arguments of each CLI command that the plugin runs. A value that comes from a user or a server is one argument,
 * bound to its flag or after `--`, so it can never become another flag.
 */
object Commands {
    val whoami = listOf("whoami", "-o", "json")
    val review = listOf("review", "-o", "json")
    val chat = listOf("chat")
    val languageServer = listOf("lsp")
    val languageServerHelp = listOf("lsp", "--help")
    val integrateHelp = listOf("integrate", "--help")
    val scanStaged = listOf("secrets", "scan-staged")
    val checkCommit = listOf("git", "check-commit")

    fun signIn(host: String): List<String> =
        listOf("auth", "login") + if (host.isBlank()) emptyList() else listOf(flag("host", host.trim()))

    fun signOut(host: String): List<String> = listOf("auth", "logout", flag("host", host))

    fun changeHost(host: String): List<String> = listOf("auth", "switch", flag("host", host.trim()))

    fun findings(repository: String, limit: Int): List<String> = listOf(
        "findings", "list", flag("status", "open"), flag("repo", repository), flag("limit", limit.toString()), "-o", "json",
    )

    fun triage(finding: FindingRef): List<String> = onFinding(listOf("findings", "triage"), finding)

    fun fixDiff(finding: FindingRef): List<String> = onFinding(listOf("findings", "fix-diff"), finding)

    fun fix(finding: FindingRef): List<String> = onFinding(listOf("fix"), finding)

    fun createTicket(finding: FindingRef): List<String> = onFinding(listOf("findings", "create-ticket"), finding)

    fun allowlist(finding: FindingRef, kind: AllowlistKind, reason: String): List<String> = onFinding(
        listOf("findings", "allowlist"),
        finding,
        flag("allowlist-type", kind.value),
        flag("reason", safeLine(reason)),
    )

    fun checkPush(destination: String): List<String> = listOf("git", "check-push", hideCredentials(destination))

    fun previewIntegration(agent: String, scope: IntegrationScope): List<String> =
        listOf("integrate", agent, flag("scope", scope.value), "--dry-run")

    fun integrate(agent: String, scope: IntegrationScope): List<String> =
        listOf("integrate", agent, flag("scope", scope.value), "--yes")

    private fun onFinding(command: List<String>, finding: FindingRef, vararg flags: String): List<String> {
        require(isSafeId(finding.id)) { "unsafe finding id" }
        return command + flag("type", finding.type) + flags + listOf("-o", "json", "--", finding.id)
    }

    private fun flag(name: String, value: String): String = "--$name=$value"
}
