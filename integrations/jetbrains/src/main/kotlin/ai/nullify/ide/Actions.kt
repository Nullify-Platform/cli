package ai.nullify.ide

import ai.nullify.ide.core.CliErrorKind
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.Commands
import ai.nullify.ide.core.isValidHost
import ai.nullify.ide.ui.NullifyConfigurable
import ai.nullify.ide.ui.SetUpAgents
import ai.nullify.ide.ui.showReview
import com.intellij.notification.NotificationType
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.application.EDT
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.options.ShowSettingsUtil
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.InputValidator
import com.intellij.openapi.ui.Messages
import com.intellij.platform.ide.progress.withBackgroundProgress
import java.nio.file.Path
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Opens a CLI program in the IDE terminal. It is registered only when the Terminal plugin is on. */
interface NullifyTerminal {
    fun open(title: String, command: List<String>, folder: Path)
}

/** Runs an interactive CLI command in the IDE terminal, or tells the developer which command to run. */
suspend fun runInTerminal(project: Project, title: String, args: List<String>, folder: Path) {
    val cli = NullifyApplication.getInstance().findCli()
    if (cli == null) {
        notifyError(project, "Could not start the CLI", CliException(CliErrorKind.MISSING))
        return
    }
    val terminal = project.getService(NullifyTerminal::class.java)
    if (terminal == null) {
        notify(project, "Turn on the Terminal plugin, or run \"nullify ${args.joinToString(" ")}\" in a terminal.")
        return
    }
    withContext(Dispatchers.EDT) { terminal.open(title, listOf(cli.toString()) + args, folder) }
}

/** An action of a project that is available while the IDE indexes. */
abstract class NullifyAction : DumbAwareAction() {
    override fun getActionUpdateThread(): ActionUpdateThread = ActionUpdateThread.BGT

    override fun update(event: AnActionEvent) {
        event.presentation.isEnabledAndVisible = event.project?.let(::isAvailable) == true
    }

    override fun actionPerformed(event: AnActionEvent) {
        event.project?.let(::perform)
    }

    protected open fun isAvailable(project: Project): Boolean = true

    abstract fun perform(project: Project)

    protected fun launch(project: Project, failure: String, action: suspend () -> Unit) {
        NullifyProject.getInstance(project).scope.launch {
            try {
                action()
            } catch (e: CliException) {
                notifyError(project, failure, e)
            }
        }
    }
}

class RefreshFindingsAction : NullifyAction() {
    override fun perform(project: Project) {
        NullifyApplication.getInstance().refreshAccountLater()
        NullifyProject.getInstance(project).refreshFindings()
        restartEditorServices(project)
    }
}

class ReviewChangesAction : NullifyAction() {
    override fun perform(project: Project) {
        FileDocumentManager.getInstance().saveAllDocuments()
        launch(project, "The review failed") {
            val nullify = NullifyProject.getInstance(project)
            val repository = nullify.activeRepository() ?: nullify.repositories().firstOrNull()
            if (repository == null) {
                notify(project, "Open a git repository to review your changes.", NotificationType.WARNING)
                return@launch
            }
            val outcome = withBackgroundProgress(project, "Nullify is reviewing your changes") {
                nullify.reviewChanges(repository)
            }
            withContext(Dispatchers.EDT) { showReview(project) }
            val found = if (outcome.issues.size == 1) "1 issue" else "${outcome.issues.size} issues"
            notify(
                project,
                "${if (outcome.finished) "Review finished" else "The review did not finish"}: $found.",
                if (outcome.finished) NotificationType.INFORMATION else NotificationType.WARNING,
            )
        }
    }
}

class OpenChatAction : NullifyAction() {
    override fun perform(project: Project) = launch(project, "Could not start the chat") {
        runInTerminal(project, "Nullify", Commands.chat, NullifyProject.getInstance(project).folder())
    }
}

class SignInAction : NullifyAction() {
    override fun isAvailable(project: Project) = !NullifyApplication.getInstance().account.value.signedIn

    override fun perform(project: Project) = signIn(project)
}

class SignOutAction : NullifyAction() {
    override fun isAvailable(project: Project) = NullifyApplication.getInstance().account.value.signedIn

    override fun perform(project: Project) = launch(project, "Sign-out failed") {
        val application = NullifyApplication.getInstance()
        try {
            application.cli.output(Commands.signOut(application.account.value.host), NullifyApplication.HOME)
        } finally {
            application.refreshAccountLater()
        }
    }
}

class ChangeHostAction : NullifyAction() {
    override fun isAvailable(project: Project) = NullifyApplication.getInstance().account.value.signedIn

    override fun perform(project: Project) {
        val host = askHost(project, "Switch to this Nullify instance (you sign in if needed):", "", required = true) ?: return
        launch(project, "Could not switch the host") {
            val application = NullifyApplication.getInstance()
            try {
                application.cli.output(Commands.changeHost(host), NullifyApplication.HOME)
                application.refreshAccount()
                if (!application.account.value.signedIn) {
                    runInTerminal(project, "Nullify sign-in", Commands.signIn(host), NullifyApplication.HOME)
                }
            } catch (e: CliException) {
                if (e.kind != CliErrorKind.AUTH && e.kind != CliErrorKind.FAILED) throw e
                runInTerminal(project, "Nullify sign-in", Commands.signIn(host), NullifyApplication.HOME)
            }
        }
    }
}

class SetUpAgentsAction : NullifyAction() {
    override fun perform(project: Project) = launch(project, "Could not set up the coding agents") {
        SetUpAgents(project).run()
    }
}

class OpenSettingsAction : NullifyAction() {
    override fun perform(project: Project) =
        ShowSettingsUtil.getInstance().showSettingsDialog(project, NullifyConfigurable::class.java)
}

/** Starts the sign-in of the CLI in a terminal, where the CLI shows its browser link and its questions. */
fun signIn(project: Project) {
    val host = askHost(
        project,
        "Your Nullify instance, for example acme.nullify.ai (leave empty to use the CLI default):",
        NullifyApplication.getInstance().account.value.host,
        required = false,
    ) ?: return
    NullifyProject.getInstance(project).scope.launch {
        runInTerminal(project, "Nullify sign-in", Commands.signIn(host), NullifyApplication.HOME)
    }
}

private fun askHost(project: Project, question: String, current: String, required: Boolean): String? =
    Messages.showInputDialog(project, question, "Nullify", null, current, object : InputValidator {
        override fun checkInput(input: String): Boolean = if (input.isBlank()) !required else isValidHost(input)

        override fun canClose(input: String): Boolean = checkInput(input)
    })
