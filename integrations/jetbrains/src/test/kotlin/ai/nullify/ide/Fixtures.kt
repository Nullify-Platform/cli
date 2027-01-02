package ai.nullify.ide

import com.intellij.ide.trustedProjects.TrustedProjects
import com.intellij.notification.Notification
import com.intellij.notification.Notifications
import com.intellij.openapi.vcs.ProjectLevelVcsManager
import com.intellij.openapi.vcs.VcsDirectoryMapping
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.testFramework.HeavyPlatformTestCase
import com.intellij.testFramework.PlatformTestUtil
import git4idea.GitVcs
import git4idea.repo.GitRepository
import git4idea.repo.GitRepositoryManager
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.runBlocking

/** A copy of the test CLI in its own folder, with a log of its runs. */
class FakeCli(private val folder: Path) {
    val path: Path = folder.resolve("nullify")

    /** The folder and the arguments of each run, without the [probes]. */
    val runs: List<Pair<String, String>> get() = log().filter { it.second != PROBE }

    /** How many times the plugin asked for the language server. It asks when the project opens. */
    val probes: Int get() = log().count { it.second == PROBE }

    private fun log(): List<Pair<String, String>> =
        folder.resolve("nullify-fake.log").toFile().takeIf { it.exists() }?.readLines().orEmpty()
            .map { it.substringBefore('\t') to it.substringAfter('\t') }

    private companion object {
        const val PROBE = "lsp --help"
    }

    init {
        FakeCli::class.java.getResourceAsStream("/fake-cli/nullify").use { Files.copy(it!!, path) }
        check(path.toFile().setExecutable(true))
    }

    /** Makes the test CLI behave as release 2.1, which has no language server and fewer coding agents. */
    fun downgrade() {
        Files.createFile(folder.resolve("release-2.1"))
        path.toFile().setLastModified(1_700_000_000_000)
    }

    fun signOut() {
        Files.createFile(folder.resolve("signed-out"))
    }
}

/** A git repository for a test. */
class TestRepository(folder: Path, remote: String = "git@github.com:acme/api.git") {
    val root: Path = folder.toRealPath()

    init {
        git("init", "--quiet", "--initial-branch=main")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.com")
        git("config", "remote.origin.url", remote)
    }

    fun write(path: String, text: String) {
        val file = root.resolve(path)
        Files.createDirectories(file.parent)
        Files.writeString(file, text)
    }

    fun commit(message: String): String {
        git("add", "--all")
        git("commit", "--quiet", "-m", message)
        return git("rev-parse", "HEAD").trim()
    }

    fun git(vararg args: String): String {
        val process = ProcessBuilder(GIT.toString(), *args).directory(root.toFile()).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        check(process.waitFor() == 0) { output }
        return output
    }

    companion object {
        val GIT: Path = System.getenv("PATH").split(':').map { Path.of(it, "git") }.first(Files::isExecutable)
    }
}

/** A project that is a git repository, with the test CLI as the CLI of the plugin. */
abstract class NullifyTestCase : HeavyPlatformTestCase() {
    private lateinit var cliFolder: Path
    protected lateinit var fake: FakeCli
    protected lateinit var repository: TestRepository
    protected val balloons = CopyOnWriteArrayList<String>()
    protected val nullify: NullifyProject get() = NullifyProject.getInstance(project)

    override fun setUp() {
        super.setUp()
        cliFolder = Files.createTempDirectory("nullify-cli")
        fake = FakeCli(cliFolder)
        repository = TestRepository(Files.createDirectories(Path.of(project.basePath!!)))
        NullifySettings.getInstance().loadState(NullifySettings.Values().apply { cliPath = fake.path.toString() })
        TrustedProjects.setProjectTrusted(project, true)
        project.messageBus.connect(testRootDisposable).subscribe(
            Notifications.TOPIC,
            object : Notifications {
                override fun notify(notification: Notification) {
                    balloons.add(notification.content)
                }
            },
        )
    }

    override fun tearDown() {
        try {
            NullifySettings.getInstance().loadState(NullifySettings.Values())
            cliFolder.toFile().deleteRecursively()
        } finally {
            super.tearDown()
        }
    }

    protected fun openRepository(): GitRepository {
        val root = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(repository.root)
        ProjectLevelVcsManager.getInstance(project)
            .setDirectoryMappings(listOf(VcsDirectoryMapping(repository.root.toString(), GitVcs.NAME)))
        return await("git repository") {
            background { GitRepositoryManager.getInstance(project).getRepositoryForRoot(root) }
        }
    }

    /** Finds the test CLI and what it can do, as the start of a project does. */
    protected fun findCli() = background {
        val application = NullifyApplication.getInstance()
        application.findCli()
        startEditorServices(project, application.installedCli.value!!)
    }

    /** Runs [action] away from the UI thread while the UI thread handles its events. */
    protected fun <T> background(action: suspend () -> T): T {
        val result = CompletableFuture.supplyAsync { runBlocking { action() } }
        PlatformTestUtil.waitForFuture(result, 60_000)
        return result.get()
    }

    protected fun <T : Any> await(what: String, read: () -> T?): T {
        PlatformTestUtil.waitWithEventsDispatching("no $what", { read() != null }, 60)
        return read()!!
    }
}
