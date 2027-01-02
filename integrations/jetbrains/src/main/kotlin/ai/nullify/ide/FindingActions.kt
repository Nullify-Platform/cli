package ai.nullify.ide

import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.Finding
import ai.nullify.ide.core.dashboardUrl
import ai.nullify.ide.core.findingUrl
import ai.nullify.ide.core.truncate
import ai.nullify.ide.ui.AllowlistDialog
import ai.nullify.ide.ui.FixReview
import ai.nullify.ide.ui.showReport
import com.intellij.ide.BrowserUtil
import com.intellij.notification.NotificationType
import com.intellij.openapi.application.EDT
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.MessageDialogBuilder
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.platform.ide.progress.withBackgroundProgress
import java.nio.file.Path
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The actions on one finding. The [service] runs each action with the login of the developer, so the role of the
 * developer decides what is allowed. An action that changes data asks first.
 */
class FindingActions(private val project: Project, private val service: FindingService = CliFindingService(project)) {
    private val nullify = NullifyProject.getInstance(project)

    fun explain(finding: Finding) = launch("Could not read the triage report") {
        val page = withBackgroundProgress(project, "Nullify: reading the triage report") { service.report(finding) }
            ?: return@launch
        withContext(Dispatchers.EDT) { showReport(project, page) }
    }

    /** Shows a finished fix, or offers to start one. Nothing changes until the developer accepts a file. */
    fun fix(finding: Finding) = launch("The fix did not finish") {
        val first = withBackgroundProgress(project, "Nullify: reading the fix") { service.fix(finding, start = false) }
        val answer = if (first is FixAnswer.NeedsStart) startFix(finding, first.question) else first
        if (answer is FixAnswer.Ready) FixReview(project, answer.root, answer.versionOf).review(answer.proposal)
    }

    private suspend fun startFix(finding: Finding, question: String): FixAnswer {
        if (!confirm("Start a Fix", question, "Start Fix")) return FixAnswer.Done
        return try {
            withBackgroundProgress(project, "Nullify is fixing the finding") { service.fix(finding, start = true) }
        } catch (e: CancellationException) {
            if (!project.isDisposed) notify(project, "Stopped waiting. The fix keeps running on Nullify.")
            throw e
        }
    }

    fun allowlist(finding: Finding) = launch("Could not allowlist the finding") {
        val choice = withContext(Dispatchers.EDT) {
            AllowlistDialog(project, truncate(finding.title, 80)).takeIf { it.showAndGet() }?.choice
        } ?: return@launch
        withBackgroundProgress(project, "Nullify: allowlisting the finding") {
            service.allowlist(finding, choice.kind, choice.reason)
        }
    }

    fun createTicket(finding: Finding) = launch("Could not create the ticket") {
        val create = confirm(
            "Create Ticket",
            "Create a ticket for \"${truncate(finding.title, 80)}\"?\n\n" +
                "Nullify creates it in the ticketing integration your organisation set up.",
            "Create Ticket",
        )
        if (!create) return@launch
        withBackgroundProgress(project, "Nullify: creating the ticket") {
            service.createTicket(finding)
        }
    }

    fun openInNullify(finding: Finding) {
        val host = NullifyApplication.getInstance().account.value.host
        val dashboard = dashboardUrl(host, NullifySettings.getInstance().state.dashboardUrl.orEmpty())
        if (dashboard == null) {
            notify(
                project,
                "Set the address of your Nullify dashboard in Settings | Tools | Nullify.",
                NotificationType.WARNING,
            )
            return
        }
        BrowserUtil.browse(findingUrl(dashboard, finding.id))
    }

    /** Opens the line of a finding, or its report when it has no file. */
    fun goTo(finding: Finding) {
        val root = finding.root
        if (finding.path.isEmpty() || root == null) {
            explain(finding)
            return
        }
        openLine(root, finding.path, finding.startLine ?: 1)
    }

    /** Opens a line of a file in the repository at [root]. */
    fun openLine(root: Path, path: String, line: Int) = launch("Could not open the file") {
        val file = withContext(Dispatchers.IO) {
            LocalFileSystem.getInstance().refreshAndFindFileByNioFile(root.resolve(path))
        }
        if (file == null) {
            notify(project, "$path is not in your local copy.", NotificationType.WARNING)
            return@launch
        }
        withContext(Dispatchers.EDT) { OpenFileDescriptor(project, file, line - 1, 0).navigate(true) }
    }

    private suspend fun confirm(title: String, text: String, yes: String): Boolean = withContext(Dispatchers.EDT) {
        MessageDialogBuilder.okCancel(title, text).yesText(yes).ask(project)
    }

    private fun launch(failure: String, action: suspend kotlinx.coroutines.CoroutineScope.() -> Unit) {
        nullify.scope.launch {
            try {
                action()
            } catch (e: CliException) {
                notifyError(project, failure, e)
            }
        }
    }
}
