package ai.nullify.ide.core

import com.google.gson.JsonElement
import com.google.gson.JsonObject

private const val MAX_TEXT = 8000
private const val MAX_ITEMS = 20

/** One part of a triage report. */
data class ReportSection(val heading: String, val paragraphs: List<String>, val items: List<String> = emptyList())

/** The reader-facing parts of a triage report. */
data class Report(val title: String, val facts: List<String>, val sections: List<ReportSection>, val status: String = "")

/** A report as HTML. [link] is the address of the finding in the dashboard, or empty. */
data class ReportPage(val title: String, val html: String, val link: String = "")

/** The report that the plugin can show before it reads the triage: the facts and the summary of the finding. */
fun summaryReport(finding: Finding): Report = Report(
    title = finding.title,
    facts = facts(finding),
    sections = when {
        finding.summary.isNotEmpty() -> listOf(ReportSection("Summary", listOf(finding.summary)))
        finding.triaged -> emptyList()
        else -> listOf(ReportSection("Summary", listOf("Nullify has not finished triaging this finding.")))
    },
)

/** Reads the output of `nullify findings triage -o json`. It never reads internal fields. */
fun triageReport(finding: Finding, data: JsonElement?): Report {
    val answer = data.asObject()
    val status = answer?.string("triageStatus").orEmpty().let(::safeLine)
    val triage = answer?.obj("finding")?.obj("triage") ?: answer?.obj("triage") ?: answer?.obj("assessment")
        ?: return summaryReport(finding).copy(status = status)

    val sections = buildList {
        val found = listOf(triage.text("descriptionSummary"), triage.text("description")).filter(String::isNotEmpty)
        if (found.isNotEmpty()) add(ReportSection("What Nullify found", found))

        labelled("Exploitability", triage.obj("exploitability"))?.let(::add)
        labelled("Impact", triage.obj("impact"))?.let(::add)
        labelled("Severity", triage.obj("severity"))?.let(::add)
        labelled("Fix effort", triage.obj("fixEffort"))?.let(::add)

        val confidence = safeLine(triage.text("investigationConfidence")).lowercase()
        val unknowns = triage.texts("investigationUnknowns").map { "Not checked: $it" }
        if (confidence.isNotEmpty() || unknowns.isNotEmpty()) {
            val sure = if (confidence.isEmpty()) emptyList() else listOf("Investigation confidence: $confidence.")
            add(ReportSection("How sure Nullify is", sure, unknowns))
        }

        val dismissal = triage.text("dismissalEvidence")
        if (dismissal.isNotEmpty()) add(ReportSection("Why it may not apply", listOf(dismissal)))
    }
    return Report(triage.text("title").ifEmpty { finding.title }, facts(finding), sections, status)
}

/** Returns the report as HTML for a Swing text pane. Every value is escaped text. */
fun Report.toHtml(): String = buildString {
    append("<html><body><h2>").append(escapeHtml(title)).append("</h2>")
    append("<p>").append(facts.joinToString(" · ", transform = ::escapeHtml)).append("</p>")
    if (status.isNotEmpty()) append("<p>Triage status: ").append(escapeHtml(status)).append("</p>")
    for (section in sections) {
        append("<h3>").append(escapeHtml(section.heading)).append("</h3>")
        section.paragraphs.forEach { append("<p>").append(escapeHtml(it).replace("\n", "<br>")).append("</p>") }
        if (section.items.isNotEmpty()) {
            append(section.items.joinToString("", "<ul>", "</ul>") { "<li>${escapeHtml(it)}</li>" })
        }
    }
    if (sections.isEmpty()) append("<p>Nullify has no triage report for this finding yet.</p>")
    append("</body></html>")
}

private fun facts(finding: Finding): List<String> = listOf(
    "Priority: ${finding.priority.label}",
    finding.severity.label,
    finding.kind.label,
    finding.cwe,
    finding.packageName,
    finding.location,
).filter(String::isNotEmpty)

private fun labelled(heading: String, value: JsonObject?): ReportSection? {
    if (value == null) return null
    val label = safeLine(value.text("label").replace('_', ' ')).lowercase().replaceFirstChar(Char::uppercase)
    val confidence = safeLine(value.text("confidence")).lowercase()
    val paragraphs = listOf(
        listOf(label, value.text("title")).filter(String::isNotEmpty).joinToString(": "),
        value.text("description"),
        if (confidence.isEmpty()) "" else "Confidence: $confidence.",
    ).filter(String::isNotEmpty)
    val unknowns = value.texts("unknowns").map { "Not known: $it" }
    return if (paragraphs.isEmpty() && unknowns.isEmpty()) null else ReportSection(heading, paragraphs, unknowns)
}

private fun JsonObject.text(name: String): String = truncate(safeText(string(name)).trim(), MAX_TEXT)

private fun JsonObject.texts(name: String): List<String> = array(name)?.take(MAX_ITEMS).orEmpty()
    .filter { it.isJsonPrimitive }
    .map { truncate(safeLine(it.asString), 400) }
    .filter(String::isNotEmpty)
