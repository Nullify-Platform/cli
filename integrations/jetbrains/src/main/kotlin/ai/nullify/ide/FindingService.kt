package ai.nullify.ide

import ai.nullify.ide.core.AllowlistKind
import ai.nullify.ide.core.CliErrorKind
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.Commands
import ai.nullify.ide.core.Finding
import ai.nullify.ide.core.FindingType
import ai.nullify.ide.core.FixProposal
import ai.nullify.ide.core.ReportPage
import ai.nullify.ide.core.describeError
import ai.nullify.ide.core.fixFromRun
import ai.nullify.ide.core.parseFixDiff
import ai.nullify.ide.core.toHtml
import ai.nullify.ide.core.triageReport
import ai.nullify.ide.core.truncate
import com.intellij.notification.NotificationType
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.editor.Document
import com.intellij.openapi.project.Project
import java.nio.file.Path
import kotlin.time.Duration.Companion.minutes

/** What Nullify answers when the developer asks for a fix. */
sealed interface FixAnswer {
    /** There is no finished fix. [question] asks the developer to start one. */
    data class NeedsStart(val question: String) : FixAnswer

    /** A fix for the repository at [root]. [versionOf] returns the version of a document that the fix can name. */
    data class Ready(val root: Path, val proposal: FixProposal, val versionOf: (Document) -> Int? = { null }) : FixAnswer

    /** There is nothing to show, and the developer knows why. */
    data object Done : FixAnswer
}

/** Runs the actions on a finding, and tells the developer the result of an action that changes data. */
interface FindingService {
    /** Returns the triage report, or null when the developer already knows why there is none. */
    suspend fun report(finding: Finding): ReportPage?

    /** Returns the finished fix. It starts a fix only when [start] is true. */
    suspend fun fix(finding: Finding, start: Boolean): FixAnswer

    suspend fun allowlist(finding: Finding, kind: AllowlistKind, reason: String)

    suspend fun createTicket(finding: Finding)
}

/** Runs the actions with one CLI command each. The tool window uses it, so it works without the language server. */
class CliFindingService(private val project: Project) : FindingService {
    private val nullify = NullifyProject.getInstance(project)

    override suspend fun report(finding: Finding): ReportPage {
        val report = triageReport(finding, nullify.json(Commands.triage(finding), nullify.folder()))
        return ReportPage(report.title, report.toHtml())
    }

    override suspend fun fix(finding: Finding, start: Boolean): FixAnswer {
        val root = finding.root
        if (root == null) {
            notify(project, "Open the repository of this finding to fix it here.", NotificationType.WARNING)
            return FixAnswer.Done
        }
        if (!start) return finishedFix(finding, root)?.let { FixAnswer.Ready(root, it) } ?: FixAnswer.NeedsStart(QUESTION)

        val proposal = fixFromRun(nullify.json(Commands.fix(finding), root, 20.minutes))
        if (proposal != null) return FixAnswer.Ready(root, proposal)
        notify(
            project,
            "The fix has no change to show here. It may have opened a pull request; open the finding in Nullify.",
        )
        return FixAnswer.Done
    }

    private suspend fun finishedFix(finding: Finding, root: Path): FixProposal? {
        if (finding.kind != FindingType.CODE && finding.kind != FindingType.DEPENDENCY) return null
        return try {
            parseFixDiff(nullify.json(Commands.fixDiff(finding), root))
        } catch (e: CliException) {
            if (e.kind != CliErrorKind.NOT_FOUND) throw e
            LOG.info("no finished fix: ${describeError(e)}")
            null
        }
    }

    override suspend fun allowlist(finding: Finding, kind: AllowlistKind, reason: String) {
        nullify.output(Commands.allowlist(finding, kind, reason))
        notify(project, "Allowlisted \"${truncate(finding.title, 60)}\" as ${kind.label.lowercase()}.")
        nullifyChanged(project)
    }

    override suspend fun createTicket(finding: Finding) {
        nullify.output(Commands.createTicket(finding))
        notify(project, "Created the ticket.")
    }

    private companion object {
        const val QUESTION = "Nullify has no finished fix for this finding. Start a fix now?\n\n" +
            "The fix runs on Nullify and can take several minutes. Depending on your organisation settings, " +
            "it can open a pull request."
        val LOG = logger<CliFindingService>()
    }
}
