package ai.nullify.ide.core

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** The decision of the CLI on a commit or a push. */
sealed interface CheckOutcome {
    /** Nothing stops the change. */
    data object Allowed : CheckOutcome

    /** The policy of the organisation has a warning for the change and does not stop it. */
    data class Warned(val reasons: List<String>) : CheckOutcome

    /** The local scan found a secret on an added line. */
    data class SecretsFound(val reasons: List<String>) : CheckOutcome

    /** The policy of the organisation denies the change. */
    data class Denied(val reasons: List<String>) : CheckOutcome

    /** The check did not run, or it did not read all of the change. */
    data class NotChecked(val reason: String) : CheckOutcome
}

/** One ref that a push updates, as git gives it to a pre-push hook. */
data class PushRecord(val localRef: String, val localId: String, val remoteRef: String, val remoteId: String) {
    override fun toString(): String = "$localRef $localId $remoteRef $remoteId\n"
}

private val CHECK_TIMEOUT = 150.seconds
private val POLICY_LINE = Regex("^Developer firewall \\[([^\\]]*)] (.+)$")
private val MORE_LINE = Regex("^Developer firewall found (\\d+) additional issues\\.$")
private val OVERRIDE_LINE = Regex("^Developer firewall: (to override .+)$")
private val SECRET_LINE = Regex("^(.+):(\\d+): .*$")
private val SCAN_RESULT_LINE = Regex("^(?:No secrets|\\d+ secrets?) found in staged changes\\b")
private const val SKIPPED_LINE = "Not scanned: "
private const val BINARY_FILE = "(binary file)"
private const val INCOMPLETE = "incomplete"
private const val NOT_OFFERED = "does not offer Developer firewall checks"
private const val MAX_REASONS = 10

/**
 * Reads the result of `nullify secrets scan-staged`. The reasons never name a rule. A binary file has no text to scan,
 * so it is not a gap in the check. Output without the result line of the CLI is cut or not from the scan, so it is one.
 */
fun secretsOutcome(result: ProcessResult): CheckOutcome {
    val (skippedLines, lines) = safeText(result.stderr).lines().map(String::trim).partition { it.startsWith(SKIPPED_LINE) }
    val skipped = skippedLines.filterNot { it.endsWith(BINARY_FILE) }.map { it.removePrefix(SKIPPED_LINE) }
        .takeIf { it.isNotEmpty() }
        ?.let { CheckOutcome.NotChecked("Not scanned for secrets:\n${shorten(it).joinToString("\n")}") }
    val unfinished = CheckOutcome.NotChecked("The secrets check did not finish.")
        .takeUnless { lines.any(SCAN_RESULT_LINE::containsMatchIn) }
    if (result.exitCode == 0) return strongest(listOfNotNull(skipped, unfinished))

    val reasons = lines
        .mapNotNull(SECRET_LINE::find)
        .map { "${it.groupValues[1]}, line ${it.groupValues[2]}: a secret is on an added line." }
        .distinct()
    if (result.exitCode == 1 && reasons.isNotEmpty()) {
        return strongest(listOfNotNull(CheckOutcome.SecretsFound(shorten(reasons)), skipped, unfinished))
    }
    return notChecked("The secrets check did not run.", result)
}

/**
 * Reads the result of `nullify git check-commit` or `check-push`. Exit code 1 also covers a CLI that could not start
 * the check, so a denial needs the policy output as well. Exit code 0 can carry the warnings of the policy, and the
 * parts of the check that did not run.
 */
fun policyOutcome(result: ProcessResult): CheckOutcome {
    val lines = safeText(result.stderr).lines().map(String::trim)
    val findings = lines.mapNotNull(POLICY_LINE::find).map { it.groupValues[1] to it.groupValues[2] }.distinct()
    val more = lines.mapNotNull(MORE_LINE::find).map { "${it.groupValues[1]} more issues." }
    if (result.exitCode == 0) {
        val (incomplete, warnings) = findings.partition { it.first == INCOMPLETE }
        val skipped = lines.filter {
            it.startsWith("Nullify checked this commit for secrets only:") || it.startsWith("Nullify did not check this commit:")
        }
        val warned = shorten(warnings.map { it.second }) + more
        return strongest(
            (incomplete.map { it.second } + skipped).map(CheckOutcome::NotChecked) +
                listOfNotNull(warned.takeIf { it.isNotEmpty() }?.let(CheckOutcome::Warned)),
        )
    }

    val reasons = findings.map { it.second }
    if (result.exitCode == 1 && (reasons.isNotEmpty() || lines.any { it.contains("Developer firewall blocked this") })) {
        val override = lines.mapNotNull { OVERRIDE_LINE.find(it)?.groupValues?.get(1)?.replaceFirstChar(Char::uppercase) }
        return CheckOutcome.Denied(
            shorten(reasons).ifEmpty { listOf("The policy of your organisation does not allow this change.") } + more + override,
        )
    }
    if (result.stderr.contains(NOT_OFFERED)) return CheckOutcome.Allowed
    return notChecked("The policy check did not run.", result)
}

private fun shorten(reasons: List<String>): List<String> =
    if (reasons.size <= MAX_REASONS) reasons else reasons.take(MAX_REASONS) + "and ${reasons.size - MAX_REASONS} more."

private fun notChecked(what: String, result: ProcessResult): CheckOutcome.NotChecked =
    CheckOutcome.NotChecked("$what ${describeError(failure(result))}")

/**
 * Returns the outcome that decides: a denial, then a secret, then a check that did not run, then a warning. The
 * developer can go on after each of the last three, so such an outcome also carries the reasons of the weaker ones.
 */
fun strongest(outcomes: List<CheckOutcome>): CheckOutcome {
    val secrets = outcomes.filterIsInstance<CheckOutcome.SecretsFound>().flatMap { it.reasons }
    val notChecked = outcomes.filterIsInstance<CheckOutcome.NotChecked>().map { it.reason }.distinct()
    val warnings = outcomes.filterIsInstance<CheckOutcome.Warned>().flatMap { it.reasons }.distinct()
    return outcomes.firstOrNull { it is CheckOutcome.Denied }
        ?: secrets.takeIf { it.isNotEmpty() }?.let { CheckOutcome.SecretsFound(it + notChecked + warnings) }
        ?: notChecked.takeIf { it.isNotEmpty() }?.let { CheckOutcome.NotChecked((it + warnings).joinToString("\n")) }
        ?: warnings.takeIf { it.isNotEmpty() }?.let(CheckOutcome::Warned)
        ?: CheckOutcome.Allowed
}

/** Checks a commit or a push of one repository with the CLI. */
class GitChecks(private val cli: Cli, private val git: Git) {
    /** Checks the staged changes of the repository at [root]. */
    suspend fun checkStaged(root: Path): CheckOutcome = check(root, emptyMap())

    /**
     * Checks a commit of [files] from the working tree, by path. A value is the text to commit of a file that the
     * developer commits in part. The IDE stages files only when it commits, so this builds the same content in a
     * temporary index and leaves the index of the developer as it is.
     */
    suspend fun checkPaths(root: Path, files: Map<String, String?>): CheckOutcome {
        val folder = Files.createTempDirectory("nullify-commit")
        val index = folder.resolve("index")
        return try {
            val environment = mapOf("GIT_INDEX_FILE" to index.toString())
            stage(root, files, environment)
            check(root, environment)
        } catch (e: CliException) {
            CheckOutcome.NotChecked("Nullify could not read the change. ${describeError(e)}")
        } finally {
            deleteQuietly(index, folder.resolve("index.lock"), folder)
        }
    }

    private suspend fun stage(root: Path, files: Map<String, String?>, environment: Map<String, String>) {
        val hasCommit = git.run(root, listOf("rev-parse", "--verify", "--quiet", "HEAD")).exitCode == 0
        git.require(root, listOf("read-tree", if (hasCommit) "HEAD" else "--empty"), environment)
        val paths = files.keys.joinToString("") { "$it\u0000" }
        git.require(root, listOf("update-index", "--add", "--remove", "-z", "--stdin"), environment, paths)

        for ((path, text) in files) {
            if (text == null) continue
            val mode = git.require(root, listOf("ls-files", "--stage", "--", path), environment).substringBefore(' ')
            val blob = git.require(root, listOf("hash-object", "-w", "--stdin", "--path=$path"), environment, text)
            git.require(root, listOf("update-index", "--cacheinfo", "$mode,$blob,$path"), environment)
        }
    }

    /** Checks the outgoing commits of [records] against the policy for [destination]. */
    suspend fun checkPush(root: Path, destination: String, records: List<PushRecord>): CheckOutcome = guarded {
        policyOutcome(
            cli.result(Commands.checkPush(destination), root, records.joinToString(""), timeout = CHECK_TIMEOUT),
        )
    }

    private suspend fun check(root: Path, environment: Map<String, String>): CheckOutcome {
        val secrets = guarded {
            secretsOutcome(cli.result(Commands.scanStaged, root, environment = environment, timeout = 1.minutes))
        }
        val policy = guarded {
            policyOutcome(cli.result(Commands.checkCommit, root, environment = environment, timeout = CHECK_TIMEOUT))
        }
        return strongest(listOf(secrets, policy))
    }

    private suspend fun guarded(check: suspend () -> CheckOutcome): CheckOutcome = try {
        check()
    } catch (e: CliException) {
        CheckOutcome.NotChecked(describeError(e))
    }

    private fun deleteQuietly(vararg files: Path) {
        for (file in files) {
            try {
                Files.deleteIfExists(file)
            } catch (_: IOException) {
                file.toFile().deleteOnExit()
            }
        }
    }
}

/** Runs git in a repository. The hooks and the prompts of git are off. */
class Git(private val binary: suspend () -> Path?, private val runner: ProcessRunner) {
    suspend fun run(
        directory: Path,
        args: List<String>,
        environment: Map<String, String> = emptyMap(),
        stdin: String = "",
    ): ProcessResult {
        val executable = binary() ?: throw CliException(CliErrorKind.GIT, "It was not found.")
        val options = listOf("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false")
        val variables = environment + mapOf("GIT_TERMINAL_PROMPT" to "0", "GIT_PAGER" to "cat", "GIT_LITERAL_PATHSPECS" to "1")
        return runner.run(ProcessSpec(executable, options + args, directory, stdin, variables, 30.seconds))
    }

    /** Returns the output of a git command. A refusal of git is a [CliException]. */
    suspend fun require(
        directory: Path,
        args: List<String>,
        environment: Map<String, String> = emptyMap(),
        stdin: String = "",
    ): String {
        val result = run(directory, args, environment, stdin)
        if (result.exitCode != 0) throw CliException(CliErrorKind.GIT, errorDetail(result.stderr))
        return result.stdout.trim()
    }

    /** Returns the output of a git command, or an empty string when git refuses it. */
    suspend fun text(directory: Path, args: List<String>): String {
        val result = run(directory, args)
        return if (result.exitCode == 0) result.stdout.trim() else ""
    }
}
