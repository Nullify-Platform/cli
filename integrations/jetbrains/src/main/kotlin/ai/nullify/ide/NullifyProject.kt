package ai.nullify.ide

import ai.nullify.ide.core.CliErrorKind
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.Commands
import ai.nullify.ide.core.Finding
import ai.nullify.ide.core.FindingsPage
import ai.nullify.ide.core.GitChecks
import ai.nullify.ide.core.Repository
import ai.nullify.ide.core.ReviewOutcome
import ai.nullify.ide.core.describeError
import ai.nullify.ide.core.parseFindings
import ai.nullify.ide.core.parseJson
import ai.nullify.ide.core.repositoryName
import ai.nullify.ide.core.reviewOutcome
import com.google.gson.JsonElement
import com.intellij.ide.trustedProjects.TrustedProjects
import com.intellij.openapi.application.readAction
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.roots.ProjectRootManager
import java.nio.file.Path
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** What the findings view shows. */
sealed interface FindingsState {
    data object NotLoaded : FindingsState
    data object Loading : FindingsState
    data object Untrusted : FindingsState
    data object SignedOut : FindingsState
    data object NoRepository : FindingsState
    data class Failed(val message: String) : FindingsState
    data class Loaded(val repository: Repository, val page: FindingsPage) : FindingsState
}

/** The last review of the local changes of a repository. */
data class ReviewedChanges(val repository: Repository, val outcome: ReviewOutcome)

/**
 * Nullify in one project. Its [scope] ends when the project closes, which stops every process that it started. Every
 * CLI and git run in the project folder goes through this class, and none starts before the project is trusted.
 */
@Service(Service.Level.PROJECT)
class NullifyProject(val project: Project, val scope: CoroutineScope) {
    private val application = NullifyApplication.getInstance()
    private val findingsState = MutableStateFlow<FindingsState>(FindingsState.NotLoaded)
    private val reviewState = MutableStateFlow<ReviewedChanges?>(null)
    private var loading: Job? = null

    val findings: StateFlow<FindingsState> = findingsState.asStateFlow()
    val review: StateFlow<ReviewedChanges?> = reviewState.asStateFlow()

    val isTrusted: Boolean get() = TrustedProjects.isProjectTrusted(project)

    /** Returns the loaded finding with this id. */
    fun finding(id: String): Finding? = (findingsState.value as? FindingsState.Loaded)?.page?.find(id)

    /** Reads the open findings of the repository again. */
    @Synchronized
    fun refreshFindings() {
        loading?.cancel()
        loading = scope.launch {
            findingsState.value = FindingsState.Loading
            findingsState.value = loadFindings()
        }
    }

    /** Reads the open findings again when a view shows them. */
    fun refreshShownFindings() {
        if (findingsState.value != FindingsState.NotLoaded) refreshFindings()
    }

    private suspend fun loadFindings(): FindingsState {
        if (!isTrusted) return FindingsState.Untrusted
        try {
            if (application.findCli() == null) throw CliException(CliErrorKind.MISSING)
            if (!application.account.value.signedIn) application.refreshAccount()
            if (!application.account.value.signedIn) return FindingsState.SignedOut
            val repository = activeRepository() ?: return FindingsState.NoRepository
            val command = Commands.findings(repository.name, NullifySettings.getInstance().findingsLimit)
            return FindingsState.Loaded(repository, parseFindings(json(command, repository.root, 90.seconds), repository.root))
        } catch (e: CliException) {
            LOG.info("findings: ${describeError(e)}")
            return FindingsState.Failed(describeError(e))
        }
    }

    /** Reviews the local changes with `nullify review`. A review that did not finish keeps the issues that it found. */
    suspend fun reviewChanges(repository: Repository): ReviewOutcome {
        requireTrust()
        val result = application.cli.result(Commands.review, repository.root, timeout = 15.minutes)
        return reviewOutcome(result).also { reviewState.value = ReviewedChanges(repository, it) }
    }

    /** Runs the CLI in a folder of this project and parses its output. */
    suspend fun json(command: List<String>, directory: Path, timeout: Duration = 1.minutes): JsonElement? {
        requireTrust()
        return parseJson(application.cli.output(command, directory, timeout))
    }

    /** Runs the CLI in the project folder and returns its output. */
    suspend fun output(command: List<String>, timeout: Duration = 1.minutes): String {
        requireTrust()
        return application.cli.output(command, folder(), timeout)
    }

    /** Returns the commit and push checks. It fails in a project that is not trusted. */
    fun gitChecks(): GitChecks {
        requireTrust()
        return GitChecks(application.cli, application.git)
    }

    /** Runs git in a folder of this project. The answer is empty when git refuses the command. */
    suspend fun gitText(directory: Path, vararg args: String): String {
        requireTrust()
        return application.git.text(directory, args.toList())
    }

    /** Returns the repository of the open file, or the first repository with a remote. */
    suspend fun activeRepository(): Repository? {
        val repositories = repositories().filter { it.name.isNotEmpty() }
        val file = readAction { FileEditorManager.getInstance(project).selectedFiles.firstOrNull() }
        val path = file?.takeIf { it.isInLocalFileSystem }?.toNioPath()
        return repositories.filter { path?.startsWith(it.root) == true }.maxByOrNull { it.root.nameCount }
            ?: repositories.firstOrNull()
    }

    /** Returns the git repositories of the project folder and its content roots. */
    suspend fun repositories(): List<Repository> {
        val folders = readAction {
            ProjectRootManager.getInstance(project).contentRoots.filter { it.isInLocalFileSystem }.map { it.toNioPath() }
        }
        return (listOfNotNull(project.basePath?.let(Path::of)) + folders).distinct()
            .mapNotNull { folder -> gitText(folder, "rev-parse", "--show-toplevel").takeIf(String::isNotEmpty) }
            .map(Path::of)
            .distinct()
            .map { root -> Repository(root, repositoryName(gitText(root, "config", "--get", "remote.origin.url"))) }
    }

    /** The folder for a terminal: the project folder when the project is trusted, else the home folder. */
    fun folder(): Path = project.basePath?.takeIf { isTrusted }?.let(Path::of) ?: NullifyApplication.HOME

    private fun requireTrust() {
        if (!isTrusted) throw CliException(CliErrorKind.UNTRUSTED)
    }

    companion object {
        private val LOG = logger<NullifyProject>()

        fun getInstance(project: Project): NullifyProject = project.service()
    }
}
