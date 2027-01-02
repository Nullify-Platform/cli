package ai.nullify.ide.git

import ai.nullify.ide.NullifyProject
import ai.nullify.ide.NullifySettings
import ai.nullify.ide.core.CheckOutcome
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.describeError
import ai.nullify.ide.core.strongest
import ai.nullify.ide.notify
import com.intellij.diff.util.Side
import com.intellij.notification.NotificationType
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.util.text.StringUtil
import com.intellij.openapi.vcs.CheckinProjectPanel
import com.intellij.openapi.vcs.FilePath
import com.intellij.openapi.vcs.changes.Change
import com.intellij.openapi.vcs.changes.ChangeListChange
import com.intellij.openapi.vcs.changes.CommitContext
import com.intellij.openapi.vcs.checkin.CheckinHandler
import com.intellij.openapi.vcs.checkin.CheckinHandlerFactory
import com.intellij.openapi.vcs.checkin.CommitCheck
import com.intellij.openapi.vcs.checkin.CommitInfo
import com.intellij.openapi.vcs.checkin.CommitProblemWithDetails
import com.intellij.openapi.vcs.impl.PartialChangesUtil
import com.intellij.vcs.commit.CommitModeManager
import com.intellij.vcsUtil.VcsFileUtil
import git4idea.config.GitVcsApplicationSettings
import git4idea.repo.GitRepositoryManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Adds the Nullify check to every commit from the IDE. */
class NullifyCheckinHandlerFactory : CheckinHandlerFactory() {
    override fun createHandler(panel: CheckinProjectPanel, commitContext: CommitContext): CheckinHandler =
        NullifyCommitCheck(panel.project)
}

/** Checks the change for secrets and against the policy of the organisation, after every other check changed it. */
internal class NullifyCommitCheck(private val project: Project) : CheckinHandler(), CommitCheck, DumbAware {
    override fun getExecutionOrder(): CommitCheck.ExecutionOrder = CommitCheck.ExecutionOrder.LATE

    override fun isEnabled(): Boolean = NullifySettings.getInstance().state.checkCommits

    override suspend fun runCheck(commitInfo: CommitInfo): BlockedCommit? {
        if (!commitInfo.isVcsCommit) return null
        val changes = commitInfo.committedChanges
        val partialFiles = partialContents(changes)
        val outcome = withContext(Dispatchers.Default) { check(changes, partialFiles) }
        return when (outcome) {
            is CheckOutcome.Allowed -> null
            is CheckOutcome.Denied -> BlockedCommit("Your organisation policy blocks this commit", outcome.reasons, false)
            is CheckOutcome.SecretsFound -> BlockedCommit("This commit adds a secret", outcome.reasons, true)
            is CheckOutcome.Warned -> {
                val text = "Your organisation policy has a warning for this commit.\n${outcome.reasons.joinToString("\n")}"
                notify(project, text, NotificationType.WARNING)
                null
            }
            is CheckOutcome.NotChecked -> {
                notify(project, "Nullify did not check this commit fully. ${outcome.reason}", NotificationType.WARNING)
                null
            }
        }
    }

    private suspend fun check(changes: List<Change>, partialFiles: Map<FilePath, String>): CheckOutcome {
        val paths = changes.flatMap { listOfNotNull(it.beforeRevision?.file, it.afterRevision?.file) }.distinct()
        val repositories = GitRepositoryManager.getInstance(project)
        val byRoot = paths.groupBy { repositories.getRepositoryForFile(it)?.root }
        val outcomes = byRoot.map { (root, files) ->
            if (root == null) return@map CheckOutcome.NotChecked("Not in a Git repository:\n${names(files)}")
            try {
                val checks = NullifyProject.getInstance(project).gitChecks()
                if (usesStagingArea()) {
                    checks.checkStaged(root.toNioPath())
                } else {
                    checks.checkPaths(
                        root.toNioPath(),
                        files.associate { VcsFileUtil.relativePath(root, it) to partialFiles[it] },
                    )
                }
            } catch (e: CliException) {
                CheckOutcome.NotChecked(describeError(e))
            }
        }
        return strongest(outcomes)
    }

    private fun names(files: List<FilePath>): String {
        val more = if (files.size > MAX_NAMES) "\nand ${files.size - MAX_NAMES} more." else ""
        return files.take(MAX_NAMES).joinToString("\n") { it.name } + more
    }

    private fun usesStagingArea(): Boolean =
        GitVcsApplicationSettings.getInstance().isStagingAreaEnabled && CommitModeManager.isCommitToolWindowEnabled(project)

    /** Returns the text to commit of each file that the developer commits in part. */
    private fun partialContents(changes: List<Change>): Map<FilePath, String> = buildMap {
        for ((file, fileChanges) in changes.groupBy { it.afterRevision?.file }) {
            val tracker = PartialChangesUtil.getPartialTracker(project, fileChanges.first())
            if (file == null || tracker == null || !tracker.hasPartialChangesToCommit()) continue
            val lists = fileChanges.filterIsInstance<ChangeListChange>().map { it.changeListId }
                .ifEmpty { tracker.getAffectedChangeListsIds() }
            val text = tracker.getChangesToBeCommitted(Side.LEFT, lists, true) ?: continue
            val separator = FileDocumentManager.getInstance().getLineSeparator(tracker.virtualFile, project)
            put(file, if (separator == "\n") text else text.replace("\n", separator))
        }
    }

    private companion object {
        const val MAX_NAMES = 10
    }
}

/** A commit that the check stopped. The developer can only commit anyway when no policy denies it. */
internal class BlockedCommit(
    private val summary: String,
    private val reasons: List<String>,
    private val canCommitAnyway: Boolean,
) : CommitProblemWithDetails {
    override val text: String get() = StringUtil.shortenTextWithEllipsis("Nullify: $summary. ${reasons.first()}", 300, 0)

    override val showDetailsAction: String get() = "Show details"

    override val showDetailsLink: String get() = "Show details"

    override fun showDetails(project: Project) = Messages.showErrorDialog(project, message(), TITLE)

    override fun showModalSolution(project: Project, commitInfo: CommitInfo): CheckinHandler.ReturnResult {
        if (!canCommitAnyway) {
            showDetails(project)
            return CheckinHandler.ReturnResult.CANCEL
        }
        val choice = Messages.showDialog(
            project,
            "${message()}\n\nRemove each secret, and rotate it if it was ever shared.",
            TITLE,
            arrayOf("Cancel Commit", "Commit Anyway"),
            0,
            Messages.getWarningIcon(),
        )
        return if (choice == 1) CheckinHandler.ReturnResult.COMMIT else CheckinHandler.ReturnResult.CANCEL
    }

    private fun message(): String = "$summary.\n\n${reasons.joinToString("\n")}"

    private companion object {
        const val TITLE = "Nullify Stopped This Commit"
    }
}
