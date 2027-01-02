package ai.nullify.ide.git

import ai.nullify.ide.NullifySettings
import ai.nullify.ide.NullifyTestCase
import com.intellij.dvcs.push.PrePushHandler
import com.intellij.dvcs.push.PushInfo
import com.intellij.dvcs.push.PushSource
import com.intellij.dvcs.push.PushSpec
import com.intellij.dvcs.push.PushTarget
import com.intellij.dvcs.repo.Repository
import com.intellij.ide.trustedProjects.TrustedProjects
import com.intellij.openapi.progress.EmptyProgressIndicator
import com.intellij.openapi.ui.TestDialog
import com.intellij.openapi.ui.TestDialogManager
import com.intellij.openapi.vcs.AbstractVcs
import com.intellij.openapi.vcs.LocalFilePath
import com.intellij.openapi.vcs.changes.Change
import com.intellij.openapi.vcs.changes.CommitContext
import com.intellij.openapi.vcs.changes.CommitExecutor
import com.intellij.openapi.vcs.changes.CurrentContentRevision
import com.intellij.openapi.vcs.checkin.CheckinHandler.ReturnResult
import com.intellij.openapi.vcs.checkin.CommitInfo
import com.intellij.vcs.log.VcsFullCommitDetails
import git4idea.GitLocalBranch
import git4idea.GitStandardRemoteBranch
import git4idea.push.GitPushSource
import git4idea.push.GitPushTarget
import git4idea.repo.GitRepository
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

private const val KEY = "key=AKIAIOSFODNN7EXAMPLE\n"
private const val DENIED = "{\"evil-package\": \"1.0.0\"}\n"

class CommitAndPushTest : NullifyTestCase() {
    private val dialogs = CopyOnWriteArrayList<String>()
    private var answer = 0

    override fun setUp() {
        super.setUp()
        TestDialogManager.setTestDialog(
            object : TestDialog {
                override fun show(message: String): Int {
                    dialogs.add(message)
                    return answer
                }
            },
            testRootDisposable,
        )
        repository.write("a.txt", "one\n")
        repository.commit("first")
    }

    private fun commitOf(vararg paths: String, vcsCommit: Boolean = true) = object : CommitInfo {
        override val commitContext = CommitContext()
        override val isVcsCommit = vcsCommit
        override val executor: CommitExecutor? = null
        override val commitActionText = "Commit"
        override val affectedVcses: List<AbstractVcs> = emptyList()
        override val commitMessage = "message"
        override val committedChanges = paths.map {
            Change(null, CurrentContentRevision(LocalFilePath(repository.root.resolve(it), false)))
        }
    }

    fun `test a commit follows the decision of the CLI`() {
        openRepository()
        repository.write("ok.txt", "fine\n")
        repository.write("secret.env", KEY)
        repository.write("package.json", DENIED)
        data class Case(val path: String, val answer: Int, val summary: String?, val result: ReturnResult?)
        listOf(
            Case("ok.txt", 0, null, null),
            Case("secret.env", 0, "Nullify: This commit adds a secret. secret.env, line 1: a secret is on an added line.", ReturnResult.CANCEL),
            Case("secret.env", 1, "Nullify: This commit adds a secret. secret.env, line 1: a secret is on an added line.", ReturnResult.COMMIT),
            Case(
                "package.json", 1,
                "Nullify: Your organisation policy blocks this commit. evil-package@1.0.0 in package.json has a malware warning",
                ReturnResult.CANCEL,
            ),
        ).forEach { case ->
            answer = case.answer
            val commit = commitOf(case.path)
            val problem = background { NullifyCommitCheck(project).runCheck(commit) }
            assertEquals(case.toString(), case.summary, problem?.text)
            assertEquals(case.toString(), case.result, problem?.showModalSolution(project, commit))
        }
        assertEquals(emptyList<String>(), balloons)
    }

    fun `test a check that cannot run warns and does not block`() {
        openRepository()
        repository.write("ok.txt", "fine\n")
        fake.signOut()
        assertNull(background { NullifyCommitCheck(project).runCheck(commitOf("ok.txt")) })
        TrustedProjects.setProjectTrusted(project, false)
        assertNull(background { NullifyCommitCheck(project).runCheck(commitOf("ok.txt")) })
        assertEquals(2, balloons.size)
        assertTrue(balloons.toString(), balloons.all { it.startsWith("Nullify did not check this commit fully.") })
    }

    fun `test a commit shows what the checks did not cover and the policy warnings`() {
        openRepository()
        val outside = Files.createTempFile("nullify-outside", ".txt")
        repository.write("image.bin", "a\u0000b")
        repository.write("notes.large", "a\n")
        repository.write("old.json", "old-package\n")
        repository.write("unknown.json", "unknown-package\n")
        listOf(
            "image.bin" to null,
            "notes.large" to "Nullify did not check this commit fully. Not scanned for secrets:<br>notes.large (larger than 5242880 bytes)",
            "old.json" to "Your organisation policy has a warning for this commit.<br>old-package@1.0.0 in old.json has no maintainer",
            "unknown.json" to "Nullify did not check this commit fully. Dependency or package checks did not complete.",
            outside.toString() to "Nullify did not check this commit fully. Not in a Git repository:<br>${outside.fileName}",
        ).forEach { (path, want) ->
            balloons.clear()
            assertNull(background { NullifyCommitCheck(project).runCheck(commitOf(path)) })
            assertEquals(listOfNotNull(want), balloons)
        }
        Files.delete(outside)
    }

    fun `test a push shows the policy warnings and keeps the password of the address out of the arguments`() {
        repository.git("config", "remote.origin.url", "https://ci:s3cret-token@github.com/acme/api.git")
        val git = openRepository()
        repository.write("old.json", "old-package\n")
        repository.commit("second")
        assertEquals(PrePushHandler.Result.OK, push(git))
        assertEquals(
            listOf("Your organisation policy has a warning for this push.<br>old-package@1.0.0 in old.json has no maintainer"),
            balloons,
        )
        assertEquals("git check-push https://hidden:hidden@github.com/acme/api.git", fake.runs.last().second)
    }

    fun `test other uses of the commit window and the setting skip the check`() {
        openRepository()
        repository.write("package.json", DENIED)
        assertNull(background { NullifyCommitCheck(project).runCheck(commitOf("package.json", vcsCommit = false)) })
        NullifySettings.getInstance().state.checkCommits = false
        assertFalse(NullifyCommitCheck(project).isEnabled())
        assertEquals(emptyList<Pair<String, String>>(), fake.runs)
    }

    fun `test a push follows the decision of the CLI`() {
        val git = openRepository()
        assertEquals(PrePushHandler.Result.OK, push(git))
        repository.write("package.json", DENIED)
        repository.commit("second")
        assertEquals(PrePushHandler.Result.ABORT, push(git))
        assertEquals(
            listOf("Your organisation policy blocks this push.\n\nevil-package@1.0.0 in package.json has a malware warning"),
            dialogs,
        )
        assertEquals("git check-push git@github.com:acme/api.git", fake.runs.last().second)
        assertEquals(emptyList<String>(), balloons)

        fake.signOut()
        assertEquals(PrePushHandler.Result.OK, push(git))
        assertEquals(1, balloons.size)
        NullifySettings.getInstance().state.checkPushes = false
        val runs = fake.runs.size
        assertEquals(PrePushHandler.Result.OK, push(git))
        assertEquals(runs, fake.runs.size)
    }

    private fun push(git: GitRepository): PrePushHandler.Result {
        val source: PushSource = GitPushSource.create(GitLocalBranch("main"))
        val target: PushTarget = GitPushTarget(GitStandardRemoteBranch(git.remotes.first(), "main"), true)
        val info = object : PushInfo {
            override fun getRepository(): Repository = git
            override fun getPushSpec() = PushSpec(source, target)
            override fun getCommits(): List<VcsFullCommitDetails> = emptyList()
        }
        return background { NullifyPrePushHandler().handle(project, listOf(info), EmptyProgressIndicator()) }
    }
}
