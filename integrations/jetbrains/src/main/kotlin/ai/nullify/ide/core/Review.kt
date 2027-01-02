package ai.nullify.ide.core

import com.google.gson.JsonElement
import com.google.gson.JsonObject

private const val MAX_REVIEW_FINDINGS = 200
private const val EXIT_BLOCKS = 1
private const val EXIT_NOT_FINISHED = 3

/** One issue in the changes of the developer. */
data class ReviewIssue(
    val path: String,
    val startLine: Int,
    val severity: Severity,
    val title: String,
    val detail: String,
)

/** The result of `nullify review`. */
data class ReviewOutcome(val finished: Boolean, val summary: String, val notChecked: String, val issues: List<ReviewIssue>)

/**
 * Reads the result of `nullify review -o json`. Exit code 1 means that a finding blocks. Exit code 3 with a result means
 * that the review stopped early, and its findings are still valid. Any other failure is a [CliException].
 */
fun reviewOutcome(result: ProcessResult): ReviewOutcome = when (result.exitCode) {
    0, EXIT_BLOCKS -> parseReview(parseJson(result.stdout))
    EXIT_NOT_FINISHED -> try {
        parseReview(parseJson(result.stdout)).copy(finished = false)
    } catch (_: CliException) {
        throw failure(result)
    }
    else -> throw failure(result)
}

/** Reads the output of `nullify review -o json`. */
fun parseReview(data: JsonElement?): ReviewOutcome {
    val result = data.asObject() ?: throw CliException(CliErrorKind.BAD_OUTPUT, "The review result is missing.")
    val findings = result.rows("findings").map { row ->
        val severity = Severity.entries.firstOrNull { it.name.equals(row.string("severity"), true) } ?: Severity.UNKNOWN
        ReviewIssue(
            path = normalizeRepoPath(row.string("file")),
            startLine = maxOf(1, row.int("line") ?: 1),
            severity = severity,
            title = truncate(safeLine(row.string("title")).ifEmpty { "Security issue" }, 200),
            detail = truncate(
                listOf(row.string("explanation"), row.string("exploit"))
                    .map { safeText(it).trim() }.filter(String::isNotEmpty).joinToString("\n\n"),
                4000,
            ),
        )
    }
    val secrets = result.rows("localSecrets").map { row ->
        ReviewIssue(
            path = normalizeRepoPath(row.string("file")),
            startLine = maxOf(1, row.int("line") ?: 1),
            severity = Severity.HIGH,
            title = "A secret is on an added line",
            detail = "Remove it and rotate it before you push.",
        )
    }
    return ReviewOutcome(
        finished = result.bool("finished"),
        summary = truncate(safeText(result.string("summary")).trim(), 4000),
        notChecked = truncate(safeText(result.string("notChecked")).trim(), 2000),
        issues = (findings + secrets).filter { it.path.isNotEmpty() },
    )
}

private fun JsonObject.rows(name: String): List<JsonObject> =
    array(name)?.take(MAX_REVIEW_FINDINGS).orEmpty().mapNotNull { it.asObject() }
