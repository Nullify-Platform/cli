package ai.nullify.ide

import ai.nullify.ide.core.Account
import ai.nullify.ide.core.Cli
import ai.nullify.ide.core.CliErrorKind
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.CodingAgent
import ai.nullify.ide.core.Commands
import ai.nullify.ide.core.Git
import ai.nullify.ide.core.Integrations
import ai.nullify.ide.core.describeError
import ai.nullify.ide.core.findAgents
import ai.nullify.ide.core.findExecutable
import ai.nullify.ide.core.parseIntegrations
import ai.nullify.ide.core.parseJson
import ai.nullify.ide.core.parseWhoami
import ai.nullify.ide.core.resolveExecutable
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.util.SystemInfo
import com.intellij.util.EnvironmentUtil
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** The CLI file that the plugin uses. An update in place gives the file another time, so it is another value. */
data class InstalledCli(val path: Path, val modified: Long)

/** What the plugin knows about this computer: where the CLI is and who is signed in. */
@Service(Service.Level.APP)
class NullifyApplication(private val scope: CoroutineScope) {
    private val started = AtomicBoolean()
    private val refreshing = Mutex()
    private val accountState = MutableStateFlow(Account.SIGNED_OUT)
    private val cliState = MutableStateFlow<InstalledCli?>(null)
    private val probing = Mutex()

    /** The last CLI that [offersLanguageServer] asked, with its answer. */
    @Volatile
    private var languageServer: Pair<InstalledCli, Boolean>? = null
    private val toldToUpdate = AtomicReference<InstalledCli>()

    val cli = Cli(::findCli, PlatformProcessRunner)
    val git = Git({ find("git", "") }, PlatformProcessRunner)

    val account: StateFlow<Account> = accountState.asStateFlow()

    /** The CLI that [findCli] found last. It is null before the first search and when the CLI is missing. */
    val installedCli: StateFlow<InstalledCli?> = cliState.asStateFlow()

    /** The CLI for the editor. It is null until [offersLanguageServer] finds the language server in the current CLI. */
    val languageServerCli: Path? get() = cliState.value?.takeIf { languageServer == it to true }?.path

    /** Starts to follow the sign-in state. Later calls do nothing. */
    fun start() {
        if (ApplicationManager.getApplication().isUnitTestMode || !started.compareAndSet(false, true)) return
        scope.launch {
            var seen = emptyList<Long>()
            while (true) {
                val current = withContext(Dispatchers.IO) { signInTimes() }
                if (current != seen) {
                    seen = current
                    refreshAccount()
                }
                delay(5.seconds)
            }
        }
    }

    /** Reads the sign-in state again, from the home folder. */
    suspend fun refreshAccount() = refreshing.withLock {
        accountState.value = try {
            parseWhoami(parseJson(cli.output(Commands.whoami, HOME, timeout = 20.seconds)))
        } catch (e: CliException) {
            if (e.kind != CliErrorKind.AUTH) LOG.info("whoami: ${describeError(e)}")
            Account(false, reason = if (e.kind == CliErrorKind.MISSING) describeError(e) else "")
        }
    }

    fun refreshAccountLater() {
        scope.launch { refreshAccount() }
    }

    /** Looks for the CLI: the setting, then the PATH of the login shell, then the standard install folders. */
    suspend fun findCli(): Path? = withContext(Dispatchers.IO) {
        resolveExecutable(
            NullifySettings.getInstance().state.cliPath.orEmpty(),
            shellPath(),
            installFolders(),
            SystemInfo.isWindows,
            ::isExecutable,
        ).also { path -> cliState.value = path?.let { InstalledCli(it, it.toFile().lastModified()) } }
    }

    /** Asks [installed] one time whether it has the language server. A release before it does not know the command. */
    suspend fun offersLanguageServer(installed: InstalledCli): Boolean = probing.withLock {
        languageServer?.takeIf { it.first == installed }?.let { return@withLock it.second }
        val offered = cli.result(Commands.languageServerHelp, HOME, timeout = 20.seconds).exitCode == 0
        languageServer = installed to offered
        offered
    }

    /** Reports whether to ask for an update of [installed]. It is true one time for each CLI. */
    fun asksForUpdate(installed: InstalledCli): Boolean = toldToUpdate.getAndSet(installed) != installed

    /** Returns what the CLI on this computer can set up. */
    suspend fun integrations(): Integrations = parseIntegrations(cli.output(Commands.integrateHelp, HOME, 20.seconds))
        .also { if (it.agents.isEmpty()) throw CliException(CliErrorKind.USAGE) }

    /** Returns the coding agents that are on this computer. */
    suspend fun installedAgents(): Set<CodingAgent> = withContext(Dispatchers.IO) {
        findAgents({ find(it, "") != null }, { Files.isDirectory(HOME.resolve(it)) })
    }

    private fun find(name: String, setting: String): Path? =
        findExecutable(name, setting, shellPath(), installFolders(), SystemInfo.isWindows, ::isExecutable)

    private fun shellPath(): String = EnvironmentUtil.getValue("PATH").orEmpty()

    private fun signInTimes(): List<Long> =
        listOf("config.json", "credentials.json").map { HOME.resolve(".nullify").resolve(it).toFile().lastModified() }

    companion object {
        private val LOG = logger<NullifyApplication>()

        val HOME: Path = Path.of(System.getProperty("user.home"))

        fun getInstance(): NullifyApplication = service()

        private fun isExecutable(file: Path): Boolean = Files.isRegularFile(file) && Files.isExecutable(file)

        private fun installFolders(): List<Path> =
            if (SystemInfo.isWindows) {
                listOf(Path.of("C:\\Program Files\\Nullify\\bin"), Path.of("C:\\Program Files\\Git\\cmd"))
            } else {
                listOf("/opt/homebrew/bin", "/usr/local/bin", "/opt/nullify/bin", "/usr/bin").map(Path::of) +
                    HOME.resolve(".local/bin")
            }
    }
}
