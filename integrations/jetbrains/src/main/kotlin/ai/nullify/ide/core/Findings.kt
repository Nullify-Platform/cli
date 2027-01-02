package ai.nullify.ide.core

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import java.nio.file.Path

/** The types of finding, with the value of the CLI `--type` flag. */
enum class FindingType(val apiName: String, val slug: String, val label: String) {
    CODE("Code", "sast", "Code"),
    DEPENDENCY("Dependencies", "sca_dependencies", "Dependency"),
    CONTAINER("Containers", "sca_containers", "Container"),
    SECRET("SecretsCredentials", "secrets", "Secret"),
    SENSITIVE_DATA("SecretsSensitiveData", "secrets_sensitive_data", "Sensitive data"),
    PENTEST("Pentest", "pentest", "Pentest"),
    BUG_HUNT("BugHunt", "bughunt", "Bug hunt"),
    CLOUD("Cloud", "cspm", "Cloud"),
    SUPPLY_CHAIN("SupplyChain", "scpm", "Supply chain"),
}

/** Priorities, most urgent first. */
enum class Priority(val label: String) {
    URGENT("Urgent"),
    IMPORTANT("Important"),
    MEDIUM("Medium"),
    INFORMATIONAL("Informational"),
    LOW("Low"),
    NEGLIGIBLE("Negligible"),
    FALSE_POSITIVE("False positive"),
    UNKNOWN("Not triaged"),
}

/** Severities, highest first. */
enum class Severity(val label: String) {
    CRITICAL("Critical severity"),
    HIGH("High severity"),
    MEDIUM("Medium severity"),
    LOW("Low severity"),
    UNKNOWN("Unknown severity"),
}

/** Names one finding for a CLI command. */
interface FindingRef {
    val id: String
    val type: String
}

/**
 * One open finding. It holds normalized Nullify fields only, never a scanner name or a rule id. [root] is the folder of
 * the repository that it is in, or null when that is not known.
 */
data class Finding(
    override val id: String,
    val kind: FindingType,
    val title: String,
    val severity: Severity = Severity.UNKNOWN,
    val priority: Priority = Priority.UNKNOWN,
    val path: String = "",
    val startLine: Int? = null,
    val endLine: Int? = null,
    val cwe: String = "",
    val summary: String = "",
    val packageName: String = "",
    val triaged: Boolean = false,
    val root: Path? = null,
) : FindingRef {
    override val type: String get() = kind.slug

    val location: String get() = if (startLine == null || path.isEmpty()) path else "$path:$startLine"
}

/** The findings of one repository. */
data class FindingsPage(val findings: List<Finding>, val total: Int, val truncated: Boolean) {
    fun find(id: String): Finding? = findings.firstOrNull { it.id == id }
}

const val MAX_FINDINGS = 2000
private const val MAX_TITLE = 200
private const val MAX_SUMMARY = 2000
private val CWE_PATTERN = Regex("^CWE-\\d{1,5}$")

/** Reads the output of `nullify findings list -o json` for the repository at [root]. It skips closed rows and rows that it cannot read. */
fun parseFindings(data: JsonElement?, root: Path): FindingsPage {
    val list = data.asObject()
    if (list == null || !list.has("findings")) {
        throw CliException(CliErrorKind.BAD_OUTPUT, "The findings list is missing.")
    }
    val rows = list.array("findings")?.toList().orEmpty()
    val findings = rows.take(MAX_FINDINGS).mapNotNull { row -> row.asObject()?.let { normalizeFinding(it, root) } }
    return FindingsPage(
        findings = findings,
        total = list.int("total") ?: findings.size,
        truncated = list.bool("truncated") || rows.size > MAX_FINDINGS,
    )
}

private fun normalizeFinding(row: JsonObject, root: Path): Finding? {
    val id = row.string("id")
    val kind = FindingType.entries.firstOrNull { it.apiName == row.string("type") }
    val closed = listOf("isAllowlisted", "isFalsePositive", "isResolved", "isArchived").any(row::bool)
    if (kind == null || closed || !isSafeId(id)) return null

    val startLine = row.positive("startLine") ?: row.positive("line")
    val endLine = row.positive("endLine")
    return Finding(
        id = id,
        kind = kind,
        title = truncate(safeLine(row.firstOf("aiTitle", "title").ifEmpty { "Untitled finding" }), MAX_TITLE),
        severity = Severity.entries.firstOrNull { it.name.equals(row.string("severity"), true) } ?: Severity.UNKNOWN,
        priority = row.firstOf("effectivePriority", "priorityLabel").let { value ->
            Priority.entries.firstOrNull { it.name.equals(value, true) } ?: Priority.UNKNOWN
        },
        path = normalizeRepoPath(row.firstOf("filePath", "packageFilePath", "path")),
        startLine = startLine,
        endLine = if (startLine != null && endLine != null && endLine >= startLine) endLine else startLine,
        cwe = row.string("cwe").takeIf(CWE_PATTERN::matches).orEmpty(),
        summary = truncate(safeText(row.string("summary")).trim(), MAX_SUMMARY),
        packageName = truncate(safeLine(row.string("package")), MAX_TITLE),
        triaged = !row.bool("failedTriage") && row.string("triageEnd").isNotEmpty(),
        root = root,
    )
}

private fun JsonObject.positive(name: String): Int? = int(name)?.takeIf { it > 0 }

private fun JsonObject.firstOf(vararg names: String): String = names.map(::string).firstOrNull(String::isNotEmpty).orEmpty()

/** Makes a path relative to the repository, with `/` separators. A path that leaves the repository becomes empty. */
fun normalizeRepoPath(path: String): String {
    val parts = ArrayDeque<String>()
    for (part in safeLine(path).replace('\\', '/').split('/')) {
        when (part) {
            "", "." -> Unit
            ".." -> if (parts.isEmpty()) return "" else parts.removeLast()
            else -> parts.addLast(part)
        }
    }
    return parts.joinToString("/")
}

/** The findings that the tool window shows. An empty [types] shows every type. */
data class FindingFilter(
    val priorities: Set<Priority> = Priority.entries.toSet() - Priority.FALSE_POSITIVE - Priority.NEGLIGIBLE,
    val types: Set<FindingType> = emptySet(),
) {
    /** Returns the selected findings by priority, most urgent first. */
    fun group(findings: List<Finding>): Map<Priority, List<Finding>> = findings
        .filter { it.priority in priorities && (types.isEmpty() || it.kind in types) }
        .sortedWith(compareBy(Finding::priority, Finding::severity, Finding::path, { it.startLine ?: 0 }))
        .groupBy(Finding::priority)
}
