package ai.nullify.ide

import ai.nullify.ide.core.CliException
import com.intellij.ide.trustedProjects.TrustedProjectsListener
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.startup.ProjectActivity
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.dropWhile
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/** Follows the sign-in state and tells the project when its trust or the sign-in changes. */
class NullifyStartup : ProjectActivity {
    override suspend fun execute(project: Project) {
        val application = NullifyApplication.getInstance()
        val nullify = NullifyProject.getInstance(project)
        val account = application.account.value
        application.start()

        ApplicationManager.getApplication().messageBus.connect(nullify.scope).subscribe(
            TrustedProjectsListener.TOPIC,
            object : TrustedProjectsListener {
                override fun onProjectTrusted(project: Project) {
                    if (project == nullify.project) nullifyChanged(project)
                }
            },
        )
        nullify.scope.launch {
            application.account.dropWhile { it == account }.map { listOf(it.signedIn, it.host, it.organisation) }
                .distinctUntilChanged()
                .collect { nullifyChanged(project) }
        }
        nullify.scope.launch {
            application.installedCli.filterNotNull().collect { startEditorServices(project, it) }
        }
    }
}

/** Reads the findings again when a view shows them, and starts the editor services again. */
fun nullifyChanged(project: Project) {
    NullifyProject.getInstance(project).refreshShownFindings()
    restartEditorServices(project)
}

/** Starts the language client when [installed] has the language server. For an older CLI it asks one time for an update. */
suspend fun startEditorServices(project: Project, installed: InstalledCli) {
    if (project.getService(EditorServices::class.java) == null) return
    val application = NullifyApplication.getInstance()
    val offered = try {
        application.offersLanguageServer(installed)
    } catch (e: CliException) {
        notifyError(project, "Nullify cannot show problems in the editor", e)
        return
    }
    if (offered) {
        restartEditorServices(project)
    } else if (application.asksForUpdate(installed)) {
        notify(project, "Update the nullify CLI to see Nullify problems in the editor: run \"nullify update\" in a terminal.")
    }
}

/** Starts the language client of the project again, when this IDE has one. */
fun restartEditorServices(project: Project) {
    project.getService(EditorServices::class.java)?.restart()
}

/** The language client. It is registered only in an IDE that has the platform client. */
interface EditorServices {
    fun restart()
}
