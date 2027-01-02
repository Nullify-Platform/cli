package ai.nullify.ide.git

import ai.nullify.ide.NullifyProject
import ai.nullify.ide.NullifySettings
import ai.nullify.ide.core.CheckOutcome
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.PushRecord
import ai.nullify.ide.core.describeError
import ai.nullify.ide.core.strongest
import ai.nullify.ide.notify
import com.intellij.dvcs.push.PrePushHandler
import com.intellij.dvcs.push.PushInfo
import com.intellij.notification.NotificationType
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.Messages
import git4idea.push.GitPushSource
import git4idea.push.GitPushTarget
import git4idea.repo.GitRepository
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlinx.coroutines.async
import kotlinx.coroutines.future.asCompletableFuture

/** Checks the outgoing commits against the policy of the organisation before the IDE pushes them. */
class NullifyPrePushHandler : PrePushHandler {
    override fun getPresentableName(): String = "Nullify Policy Check"

    override fun handle(project: Project, pushDetails: List<PushInfo>, indicator: ProgressIndicator): PrePushHandler.Result {
        if (!NullifySettings.getInstance().state.checkPushes) return PrePushHandler.Result.OK
        val scope = NullifyProject.getInstance(project).scope
        val check = scope.async { strongest(pushDetails.map { checkPush(project, it) }) }
        val outcome = try {
            check.asCompletableFuture().waitWhile { indicator.checkCanceled() }
        } finally {
            check.cancel()
        }
        return decide(project, outcome, indicator)
    }

    private fun decide(project: Project, outcome: CheckOutcome, indicator: ProgressIndicator): PrePushHandler.Result {
        val reasons = when (outcome) {
            is CheckOutcome.Allowed -> return PrePushHandler.Result.OK
            is CheckOutcome.Warned -> {
                val text = "Your organisation policy has a warning for this push.\n${outcome.reasons.joinToString("\n")}"
                notify(project, text, NotificationType.WARNING)
                return PrePushHandler.Result.OK
            }
            is CheckOutcome.NotChecked -> {
                notify(project, "Nullify did not check this push fully. ${outcome.reason}", NotificationType.WARNING)
                return PrePushHandler.Result.OK
            }
            is CheckOutcome.Denied -> outcome.reasons
            is CheckOutcome.SecretsFound -> outcome.reasons
        }
        ApplicationManager.getApplication().invokeAndWait(
            {
                val text = "Your organisation policy blocks this push.\n\n${reasons.joinToString("\n")}"
                Messages.showErrorDialog(project, text, "Nullify Stopped This Push")
            },
            indicator.modalityState,
        )
        return PrePushHandler.Result.ABORT
    }

    private suspend fun checkPush(project: Project, push: PushInfo): CheckOutcome {
        val repository = push.repository as? GitRepository ?: return CheckOutcome.Allowed
        val source = push.pushSpec.source as? GitPushSource
        val target = push.pushSpec.target as? GitPushTarget
        if (source == null || target == null) return CheckOutcome.NotChecked("Nullify cannot read what this push sends.")
        val nullify = NullifyProject.getInstance(project)
        val root = repository.root.toNioPath()
        return try {
            val record = pushRecord(nullify, root, source, target)
            val remote = target.branch.remote
            val destination = nullify.gitText(root, "remote", "get-url", "--push", remote.name)
                .ifEmpty { remote.pushUrls.firstOrNull() ?: remote.firstUrl.orEmpty() }
            if (record == null || destination.isEmpty()) {
                CheckOutcome.NotChecked("Nullify cannot read what this push sends.")
            } else {
                nullify.gitChecks().checkPush(root, destination, listOf(record))
            }
        } catch (e: CliException) {
            CheckOutcome.NotChecked(describeError(e))
        }
    }

    private suspend fun pushRecord(
        nullify: NullifyProject,
        root: Path,
        source: GitPushSource,
        target: GitPushTarget,
    ): PushRecord? {
        val localId = nullify.gitText(root, "rev-parse", "--verify", "--quiet", "--end-of-options", source.revision)
        if (localId.isEmpty()) return null
        val branch = target.branch
        val remoteId = nullify.gitText(root, "rev-parse", "--verify", "--quiet", "--end-of-options", branch.fullName)
        val name = branch.nameForRemoteOperations
        return PushRecord(
            localRef = source.branch?.takeIf { source.isBranchRef }?.fullName ?: localId,
            localId = localId,
            remoteRef = if (name.startsWith("refs/")) name else "refs/heads/$name",
            remoteId = remoteId.ifEmpty { "0".repeat(localId.length) },
        )
    }
}

private fun <T> java.util.concurrent.CompletableFuture<T>.waitWhile(checkCancelled: () -> Unit): T {
    while (true) {
        checkCancelled()
        try {
            return get(100, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            continue
        }
    }
}
