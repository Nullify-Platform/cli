package ai.nullify.ide

import ai.nullify.ide.core.CliErrorKind
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.ProcessResult
import ai.nullify.ide.core.ProcessRunner
import ai.nullify.ide.core.ProcessSpec
import com.intellij.execution.ExecutionException
import com.intellij.execution.configurations.GeneralCommandLine
import com.intellij.execution.process.OSProcessHandler
import com.intellij.execution.process.OSProcessUtil
import com.intellij.execution.process.ProcessEvent
import com.intellij.execution.process.ProcessListener
import com.intellij.execution.process.ProcessOutputType
import com.intellij.openapi.util.Key
import com.intellij.util.io.BaseOutputReader
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

private const val MAX_OUTPUT = 16 * 1024 * 1024
private const val MAX_ERROR_OUTPUT = 1024 * 1024

/**
 * Runs a process with the environment of the login shell, so git and the CLI find their programs when macOS starts
 * the IDE from the Dock. A cancelled coroutine or a timeout stops the process and its children.
 */
object PlatformProcessRunner : ProcessRunner {
    override suspend fun run(spec: ProcessSpec): ProcessResult =
        withTimeoutOrNull(spec.timeout) { withContext(Dispatchers.IO) { execute(spec) } }
            ?: throw CliException(CliErrorKind.TIMEOUT)

    private suspend fun execute(spec: ProcessSpec): ProcessResult {
        val command = GeneralCommandLine(listOf(spec.executable.toString()) + spec.args)
            .withWorkingDirectory(spec.directory)
            .withCharset(Charsets.UTF_8)
            .withEnvironment(spec.environment + ("NO_COLOR" to "1"))
        val handler = try {
            SilentProcessHandler(command)
        } catch (e: ExecutionException) {
            throw CliException(CliErrorKind.FAILED, e.message.orEmpty())
        }

        return suspendCancellableCoroutine { continuation ->
            val stdout = StringBuffer()
            val stderr = StringBuffer()
            val tooLarge = AtomicBoolean()
            handler.addProcessListener(object : ProcessListener {
                override fun onTextAvailable(event: ProcessEvent, outputType: Key<*>) {
                    when {
                        ProcessOutputType.isStderr(outputType) ->
                            if (stderr.length < MAX_ERROR_OUTPUT) stderr.append(event.text)
                        !ProcessOutputType.isStdout(outputType) -> Unit
                        stdout.length + event.text.length > MAX_OUTPUT ->
                            if (tooLarge.compareAndSet(false, true)) handler.stop()
                        else -> stdout.append(event.text)
                    }
                }

                override fun processTerminated(event: ProcessEvent) {
                    if (tooLarge.get()) {
                        continuation.resumeWithException(CliException(CliErrorKind.TOO_LARGE))
                    } else {
                        continuation.resume(ProcessResult(event.exitCode, stdout.toString(), stderr.toString()))
                    }
                }
            })
            continuation.invokeOnCancellation { handler.stop() }
            handler.startNotify()
            handler.send(spec.stdin)
        }
    }
}

private class SilentProcessHandler(command: GeneralCommandLine) : OSProcessHandler(command) {
    override fun readerOptions(): BaseOutputReader.Options = BaseOutputReader.Options.forMostlySilentProcess()

    fun send(text: String) {
        try {
            process.outputStream.use { it.write(text.toByteArray()) }
        } catch (e: IOException) {
            LOG.debug("the process closed its input", e)
        }
    }

    fun stop() {
        OSProcessUtil.killProcessTree(process)
        destroyProcess()
    }

    private companion object {
        val LOG = com.intellij.openapi.diagnostic.logger<SilentProcessHandler>()
    }
}
