package ai.nullify.ide.core

import ai.nullify.ide.FakeCli
import ai.nullify.ide.PlatformProcessRunner
import ai.nullify.ide.TestRepository
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

private const val KEY = "fake-cli-test-secret"

class GitChecksTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val fake by lazy { FakeCli(folder.newFolder("cli").toPath()) }
    private val repository by lazy { TestRepository(folder.newFolder("repo").toPath()) }
    private val checks by lazy {
        GitChecks(Cli({ fake.path }, PlatformProcessRunner), Git({ TestRepository.GIT }, PlatformProcessRunner))
    }

    @Test
    fun `follows the decision of the CLI`() {
        data class Case(val result: ProcessResult, val want: CheckOutcome)
        fun failed(code: Int, stderr: String) = ProcessResult(code, "", stderr)
        val offline = "Nullify checked this commit for secrets only: offline."
        val skipped = "Nullify did not check this commit: failed to read the index."
        val denial = "Developer firewall [secrets] possible aws credential in commit STAGED, a.env, line 3\n"
        listOf(
            Case(failed(0, ""), CheckOutcome.Allowed),
            Case(failed(0, offline), CheckOutcome.NotChecked(offline)),
            Case(failed(0, skipped), CheckOutcome.NotChecked(skipped)),
            Case(
                failed(0, "$offline\nDeveloper firewall [dependencies] a warning\n"),
                CheckOutcome.NotChecked("$offline\na warning"),
            ),
            Case(failed(0, "Developer firewall [dependencies] a warning\n"), CheckOutcome.Warned(listOf("a warning"))),
            Case(
                failed(0, "Developer firewall [author] a warning\nDeveloper firewall found 7 additional issues.\n"),
                CheckOutcome.Warned(listOf("a warning", "7 more issues.")),
            ),
            Case(
                failed(0, "Developer firewall [incomplete] Secret detection did not complete.\n"),
                CheckOutcome.NotChecked("Secret detection did not complete."),
            ),
            Case(
                failed(0, "Developer firewall [author] a warning\nDeveloper firewall [incomplete] It did not complete.\n"),
                CheckOutcome.NotChecked("It did not complete.\na warning"),
            ),
            Case(
                failed(1, denial + "Error: the Developer firewall blocked this commit"),
                CheckOutcome.Denied(listOf("possible aws credential in commit STAGED, a.env, line 3")),
            ),
            Case(
                failed(
                    1,
                    denial + "Developer firewall: to override (recorded in audit log), run: nullify git --override-reason \"<reason>\" commit ...\n" +
                        "Error: the Developer firewall blocked this commit",
                ),
                CheckOutcome.Denied(
                    listOf(
                        "possible aws credential in commit STAGED, a.env, line 3",
                        "To override (recorded in audit log), run: nullify git --override-reason \"<reason>\" commit ...",
                    ),
                ),
            ),
            Case(
                failed(1, "Error: the Developer firewall blocked this push"),
                CheckOutcome.Denied(listOf("The policy of your organisation does not allow this change.")),
            ),
            Case(
                failed(1, "Error: install native Git to use nullify git"),
                CheckOutcome.NotChecked("The policy check did not run. The nullify CLI failed. install native Git to use nullify git"),
            ),
            Case(
                failed(2, "Error: cannot authenticate"),
                CheckOutcome.NotChecked(
                    "The policy check did not run. You are not signed in to Nullify. Use Tools | Nullify | Sign In. cannot authenticate",
                ),
            ),
            Case(failed(3, "Error: this server does not offer Developer firewall checks for Git."), CheckOutcome.Allowed),
            Case(
                failed(3, "Error: dial tcp"),
                CheckOutcome.NotChecked("The policy check did not run. Nullify could not be reached or refused the request. dial tcp"),
            ),
        ).forEach { assertEquals(it.result.stderr, it.want, policyOutcome(it.result)) }
    }

    @Test
    fun `names the line of a secret and never the rule`() {
        val found = ProcessResult(1, "", "src/a.env:3: AWS key\n1 secret found in staged changes. Remove each secret.\n")
        assertEquals(
            CheckOutcome.SecretsFound(listOf("src/a.env, line 3: a secret is on an added line.")),
            secretsOutcome(found),
        )
        assertEquals(CheckOutcome.Allowed, secretsOutcome(ProcessResult(0, "", "No secrets found in staged changes (2 files).\n")))
        assertEquals(
            CheckOutcome.NotChecked("The secrets check did not finish."),
            secretsOutcome(ProcessResult(0, "", "Not scanned: b.png (binary file)\n")),
        )
        val binary = "Not scanned: b.png (binary file)\nNo secrets found in staged changes (0 files).\n"
        assertEquals(CheckOutcome.Allowed, secretsOutcome(ProcessResult(0, "", binary)))
        val skipped = "Not scanned: a:3: b.txt (larger than 5242880 bytes)\n"
        assertEquals(
            CheckOutcome.NotChecked("Not scanned for secrets:\na:3: b.txt (larger than 5242880 bytes)"),
            secretsOutcome(ProcessResult(0, "", skipped + "No secrets found in staged changes (0 files).\n")),
        )
        assertEquals(
            CheckOutcome.SecretsFound(
                listOf("src/a.env, line 3: a secret is on an added line.", "Not scanned for secrets:\na:3: b.txt (larger than 5242880 bytes)"),
            ),
            secretsOutcome(found.copy(stderr = skipped + found.stderr)),
        )
        assertTrue(secretsOutcome(ProcessResult(3, "", "Error: git failed")) is CheckOutcome.NotChecked)
        assertTrue(secretsOutcome(ProcessResult(1, "", "panic")) is CheckOutcome.NotChecked)
    }

    @Test
    fun `a denial decides before a secret and a check that did not run`() {
        val denied = CheckOutcome.Denied(listOf("d"))
        val secret = CheckOutcome.SecretsFound(listOf("s"))
        val notChecked = CheckOutcome.NotChecked("n")
        val warned = CheckOutcome.Warned(listOf("w"))
        listOf(
            listOf(notChecked, secret, denied) to denied,
            listOf(CheckOutcome.Allowed, notChecked, secret) to CheckOutcome.SecretsFound(listOf("s", "n")),
            listOf(secret, CheckOutcome.Allowed) to secret,
            listOf(CheckOutcome.Allowed, notChecked) to notChecked,
            listOf(warned, notChecked) to CheckOutcome.NotChecked("n\nw"),
            listOf(warned, secret) to CheckOutcome.SecretsFound(listOf("s", "w")),
            listOf(CheckOutcome.Allowed, warned) to warned,
            listOf(CheckOutcome.Allowed) to CheckOutcome.Allowed,
            emptyList<CheckOutcome>() to CheckOutcome.Allowed,
        ).forEach { (outcomes, want) -> assertEquals(want, strongest(outcomes)) }
    }

    @Test
    fun `checks only the files of the commit and keeps the index`() = runBlocking {
        repository.write("a.txt", "one\n")
        repository.commit("first")
        repository.write("a.txt", "one\ntwo\n")
        repository.write("secret.env", "key=$KEY\n")
        repository.write("[a].env", "key=$KEY\n")
        repository.write("package.json", "{\"evil-package\": \"1.0.0\"}\n")
        Files.delete(repository.root.resolve("a.txt"))
        val before = repository.git("status", "--porcelain")

        val secret = CheckOutcome.SecretsFound(listOf("secret.env, line 1: a secret is on an added line."))
        val denied = CheckOutcome.Denied(listOf("evil-package@1.0.0 in package.json has a malware warning"))
        val cases: List<Pair<Map<String, String?>, CheckOutcome>> = listOf(
            mapOf("a.txt" to null) to CheckOutcome.Allowed,
            mapOf("secret.env" to null) to secret,
            mapOf("secret.env" to "key=from-the-environment\n") to CheckOutcome.Allowed,
            mapOf("[a].env" to "clean\n") to CheckOutcome.Allowed,
            mapOf("a.txt" to null, "package.json" to null) to denied,
            mapOf("secret.env" to null, "package.json" to null) to denied,
        )
        for ((files, want) in cases) assertEquals(files.toString(), want, checks.checkPaths(repository.root, files))
        assertEquals(before, repository.git("status", "--porcelain"))
    }

    @Test
    fun `checks the first commit and the staged changes`() = runBlocking {
        repository.write("secret.env", "key=$KEY\n")
        val secret = CheckOutcome.SecretsFound(listOf("secret.env, line 1: a secret is on an added line."))
        assertEquals(secret, checks.checkPaths(repository.root, mapOf("secret.env" to null)))
        assertEquals(CheckOutcome.Allowed, checks.checkStaged(repository.root))
        repository.git("add", "secret.env")
        assertEquals(secret, checks.checkStaged(repository.root))
    }

    @Test
    fun `a signed-out developer still gets the secrets check`() = runBlocking {
        fake.signOut()
        repository.write("a.txt", "one\n")
        repository.write("secret.env", "key=$KEY\n")
        assertEquals(
            CheckOutcome.NotChecked("Nullify checked this commit for secrets only: signed out."),
            checks.checkPaths(repository.root, mapOf("a.txt" to null)),
        )
        assertTrue(checks.checkPaths(repository.root, mapOf("secret.env" to null)) is CheckOutcome.SecretsFound)
    }

    @Test
    fun `sends the push records of git to the CLI`() = runBlocking {
        repository.write("a.txt", "one\n")
        val old = repository.commit("first")
        repository.write("package.json", "{\"evil-package\": \"1.0.0\"}\n")
        val new = repository.commit("second")
        val zero = "0".repeat(40)
        listOf(
            PushRecord("refs/heads/main", old, "refs/heads/main", zero) to CheckOutcome.Allowed,
            PushRecord("refs/heads/main", new, "refs/heads/main", old) to
                CheckOutcome.Denied(listOf("evil-package@1.0.0 in package.json has a malware warning")),
        ).forEach { (record, want) ->
            assertEquals(want, checks.checkPush(repository.root, "git@github.com:acme/api.git", listOf(record)))
        }
    }

    @Test
    fun `reports a missing CLI`() = runBlocking {
        val missing = GitChecks(Cli({ null }, PlatformProcessRunner), Git({ TestRepository.GIT }, PlatformProcessRunner))
        repository.write("a.txt", "one\n")
        val outcome = missing.checkPaths(repository.root, mapOf("a.txt" to null))
        assertEquals(CheckOutcome.NotChecked(describeError(CliException(CliErrorKind.MISSING))), outcome)
    }
}
