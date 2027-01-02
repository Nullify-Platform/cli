package ai.nullify.ide.core

import java.nio.file.Path
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/** Why a CLI run failed. */
enum class CliErrorKind {
    MISSING, UNTRUSTED, NOT_FOUND, AUTH, ACCESS, NETWORK, USAGE, FAILED, TIMEOUT, TOO_LARGE, BAD_OUTPUT, GIT,
}

/** A failed CLI run. [detail] is the cleaned end of the error output. */
class CliException(val kind: CliErrorKind, val detail: String = "") : Exception("$kind: $detail")

/** One process to run. [args] reach the process as they are, without a shell. */
data class ProcessSpec(
    val executable: Path,
    val args: List<String>,
    val directory: Path,
    val stdin: String = "",
    val environment: Map<String, String> = emptyMap(),
    val timeout: Duration = 1.minutes,
)

/** The end of a process. */
data class ProcessResult(val exitCode: Int, val stdout: String, val stderr: String)

/** Runs a process and stops it when the calling coroutine is cancelled. */
fun interface ProcessRunner {
    suspend fun run(spec: ProcessSpec): ProcessResult
}

private const val EXIT_AUTH = 2
private const val EXIT_NETWORK = 3
private const val EXIT_USAGE = 4
private const val MAX_DETAIL = 600

private val ACCESS_PATTERN = Regex(
    "\\b403\\b|forbidden|permission|not authori[sz]ed to|access denied|requires? (?:the |an? )?[\\w-]* ?role\\b",
    RegexOption.IGNORE_CASE,
)
private val NOT_FOUND_PATTERN = Regex("\\bAPI error 404\\b")
private val ERROR_PREFIX = Regex("^Error:\\s*")

/** Maps an exit code and the error output of the CLI to an error kind. */
fun classifyExit(code: Int, stderr: String): CliErrorKind = when (code) {
    EXIT_AUTH -> CliErrorKind.AUTH
    EXIT_NETWORK -> when {
        ACCESS_PATTERN.containsMatchIn(stderr) -> CliErrorKind.ACCESS
        NOT_FOUND_PATTERN.containsMatchIn(stderr) -> CliErrorKind.NOT_FOUND
        else -> CliErrorKind.NETWORK
    }
    EXIT_USAGE -> CliErrorKind.USAGE
    else -> if (ACCESS_PATTERN.containsMatchIn(stderr)) CliErrorKind.ACCESS else CliErrorKind.FAILED
}

/** Returns the error of a run that failed. */
fun failure(result: ProcessResult): CliException =
    CliException(classifyExit(result.exitCode, result.stderr), errorDetail(result.stderr))

/** Returns the last lines of the error output, cleaned for display. */
fun errorDetail(stderr: String): String {
    val tail = safeText(stderr).lines().map(String::trim).filter(String::isNotEmpty).takeLast(4).joinToString(" ")
    val cut = if (tail.length > MAX_DETAIL) "…" + tail.takeLast(MAX_DETAIL) else tail
    return cut.replace(ERROR_PREFIX, "")
}

/** Returns the message that a user sees for a failed run. */
fun describeError(error: Throwable): String {
    if (error !is CliException) return truncate(safeLine(error.message ?: error.javaClass.simpleName), MAX_DETAIL)
    val detail = if (error.detail.isEmpty()) "" else " ${error.detail}"
    return when (error.kind) {
        CliErrorKind.MISSING ->
            "The nullify CLI was not found. Install it from https://github.com/Nullify-Platform/cli, or set its path in Settings | Tools | Nullify."
        CliErrorKind.UNTRUSTED -> "Trust this project to use Nullify in it."
        CliErrorKind.AUTH -> "You are not signed in to Nullify. Use Tools | Nullify | Sign In.$detail"
        CliErrorKind.ACCESS -> "Your Nullify role does not allow this. Ask a Nullify admin for a role that does.$detail"
        CliErrorKind.NOT_FOUND -> "Nullify could not find it. It may have been resolved or removed.$detail"
        CliErrorKind.NETWORK -> "Nullify could not be reached or refused the request.$detail"
        CliErrorKind.USAGE ->
            "This version of the nullify CLI does not support this request. Run \"nullify update\".$detail"
        CliErrorKind.TIMEOUT -> "The nullify CLI did not finish in time."
        CliErrorKind.TOO_LARGE -> "The nullify CLI returned more output than Nullify reads."
        CliErrorKind.BAD_OUTPUT -> "The nullify CLI returned output that Nullify cannot read.$detail"
        CliErrorKind.FAILED -> "The nullify CLI failed.$detail"
        CliErrorKind.GIT -> "Git could not run.$detail"
    }
}

/** Runs the public nullify CLI. [binary] returns its absolute path, or null when it is not installed. */
class Cli(private val binary: suspend () -> Path?, private val runner: ProcessRunner) {
    /** Runs the CLI and returns its result, whatever the exit code. */
    suspend fun result(
        args: List<String>,
        directory: Path,
        stdin: String = "",
        environment: Map<String, String> = emptyMap(),
        timeout: Duration = 1.minutes,
    ): ProcessResult {
        val executable = binary() ?: throw CliException(CliErrorKind.MISSING)
        return runner.run(ProcessSpec(executable, args, directory, stdin, environment, timeout))
    }

    /** Runs the CLI and returns its output. An exit code other than 0 is a [CliException]. */
    suspend fun output(args: List<String>, directory: Path, timeout: Duration = 1.minutes): String {
        val result = result(args, directory, timeout = timeout)
        if (result.exitCode != 0) throw failure(result)
        return result.stdout
    }
}

/**
 * Returns the absolute path of the CLI. An absolute [setting] is used as it is and nothing replaces it when it is
 * wrong. An empty setting looks in the absolute folders of [pathVariable] and then in [standardFolders]. Any other
 * relative path is refused, so a project can never put its own `nullify` in front of the real one.
 */
fun resolveExecutable(
    setting: String,
    pathVariable: String,
    standardFolders: List<Path>,
    windows: Boolean,
    isExecutable: (Path) -> Boolean,
): Path? = findExecutable("nullify", setting, pathVariable, standardFolders, windows, isExecutable)

internal fun findExecutable(
    name: String,
    setting: String,
    pathVariable: String,
    standardFolders: List<Path>,
    windows: Boolean,
    isExecutable: (Path) -> Boolean,
): Path? {
    val configured = setting.trim()
    if (configured.isNotEmpty()) {
        return pathOrNull(configured)?.takeIf { it.isAbsolute && isExecutable(it) }
    }
    val names = if (windows) listOf("$name.exe", "$name.com") else listOf(name)
    val folders = pathVariable.split(if (windows) ';' else ':').mapNotNull(::pathOrNull) + standardFolders
    return folders.asSequence()
        .filter(Path::isAbsolute)
        .flatMap { folder -> names.asSequence().map(folder::resolve) }
        .firstOrNull(isExecutable)
}

private fun pathOrNull(text: String): Path? = try {
    Path.of(text)
} catch (_: java.nio.file.InvalidPathException) {
    null
}
