package ai.nullify.ide.lsp

import ai.nullify.ide.FindingService
import ai.nullify.ide.FixAnswer
import ai.nullify.ide.NullifyProject
import ai.nullify.ide.core.AllowlistKind
import ai.nullify.ide.core.CliErrorKind
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.Finding
import ai.nullify.ide.core.FixException
import ai.nullify.ide.core.FixProposal
import ai.nullify.ide.core.ReportPage
import ai.nullify.ide.core.isHttpsUrl
import ai.nullify.ide.core.parseWorkspaceEdit
import ai.nullify.ide.core.safeText
import ai.nullify.ide.notify
import com.google.gson.Gson
import com.google.gson.JsonObject
import com.intellij.markdown.utils.doc.DocMarkdownToHtmlConverter
import com.intellij.notification.NotificationType
import com.intellij.openapi.application.readAction
import com.intellij.openapi.project.Project
import com.intellij.platform.lsp.api.LspClient
import com.intellij.platform.lsp.api.LspServerState
import java.io.IOException
import java.net.URI
import java.net.URISyntaxException
import java.nio.file.Path
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import org.eclipse.lsp4j.ExecuteCommandParams
import org.eclipse.lsp4j.jsonrpc.JsonRpcException
import org.eclipse.lsp4j.jsonrpc.ResponseErrorException

private val IMAGE = Regex("<img\\b[^>]*>", RegexOption.IGNORE_CASE)

/**
 * Runs the actions of a quick fix through the language server, which knows the open text and moves a fix to the lines
 * where the code is now. The server itself shows the result of a change and the reason of a failure. A server that stops
 * or does not answer in time cannot do that, so both are a [CliException].
 */
internal class ServerFindingService(
    private val client: LspClient,
    private val answerTime: Duration = 2.minutes,
    private val fixTime: Duration = 21.minutes,
) : FindingService {
    private val project: Project = client.project
    private val nullify = NullifyProject.getInstance(project)

    override suspend fun report(finding: Finding): ReportPage? {
        val answer = execute("nullify.explainFinding", finding)
        if (answer.text("status") != "ok") return null
        val markdown = safeText(answer.text("markdown"))
        val html = readAction { DocMarkdownToHtmlConverter.convert(project, markdown) }.replace(IMAGE, "")
        val link = answer.text("url").takeIf(::isHttpsUrl).orEmpty()
        return ReportPage(answer.text("title").ifEmpty { finding.title }, "<html><body>$html</body></html>", link)
    }

    override suspend fun fix(finding: Finding, start: Boolean): FixAnswer {
        val answer = if (start) {
            execute("nullify.fixFinding", finding, mapOf("start" to true), fixTime)
        } else {
            execute("nullify.fixFinding", finding)
        }
        return when (answer.text("status")) {
            "needsStart" -> FixAnswer.NeedsStart(safeText(answer.text("message")))
            "ready" -> try {
                readyFix(answer)
            } catch (e: FixException) {
                notify(project, "Cannot show the fix: ${e.message}.", NotificationType.WARNING)
                FixAnswer.Done
            }
            else -> FixAnswer.Done
        }
    }

    private suspend fun readyFix(answer: JsonObject): FixAnswer {
        val edit = answer.get("edit")
        val uris = mutableListOf<String>()
        parseWorkspaceEdit(edit) { uri -> uri.also(uris::add) }
        val root = nullify.repositories().map { it.root }.sortedByDescending { it.nameCount }
            .firstOrNull { root -> uris.all { relativePath(root, it).isNotEmpty() } }
            ?: throw FixException("the fix is for a repository that is not open here")

        val files = parseWorkspaceEdit(edit) { relativePath(root, it) }
        val proposal = FixProposal(safeText(answer.text("explanation")), files)
        return FixAnswer.Ready(root, proposal, client::getDocumentVersion)
    }

    override suspend fun allowlist(finding: Finding, kind: AllowlistKind, reason: String) {
        val answer = execute("nullify.allowlistFinding", finding, mapOf("kind" to kind.value, "reason" to reason))
        if (answer.text("status") == "ok") nullify.refreshShownFindings()
    }

    override suspend fun createTicket(finding: Finding) {
        execute("nullify.createTicket", finding)
    }

    private suspend fun execute(
        command: String,
        finding: Finding,
        extra: Map<String, Any> = emptyMap(),
        limit: Duration = answerTime,
    ): JsonObject {
        val target = mapOf("type" to finding.type, "id" to finding.id) + extra
        val answer = try {
            request(ExecuteCommandParams(command, listOf(target)), limit)
        } catch (e: ResponseErrorException) {
            throw CliException(CliErrorKind.FAILED, e.responseError.message.orEmpty())
        } catch (_: TimeoutCancellationException) {
            currentCoroutineContext().ensureActive()
            throw CliException(CliErrorKind.TIMEOUT)
        } catch (_: CancellationException) {
            currentCoroutineContext().ensureActive()
            throw stopped()
        } catch (_: JsonRpcException) {
            throw stopped()
        } catch (_: IOException) {
            throw stopped()
        }
        return answer as? JsonObject ?: Gson().toJsonTree(answer) as? JsonObject ?: throw stopped()
    }

    /** Sends a command. The platform leaves a request open when the server stops, so this cancels it. */
    private suspend fun request(command: ExecuteCommandParams, limit: Duration): Any? = withTimeout(limit) {
        val answer = async { client.sendRequest { it.workspaceService.executeCommand(command) } }
        val watch = launch {
            while (client.state == LspServerState.Running) delay(500.milliseconds)
            answer.cancel()
        }
        answer.await().also { watch.cancel() }
    }

    private fun stopped() = CliException(CliErrorKind.FAILED, "The language server stopped before it answered.")
}

private fun JsonObject.text(name: String): String = get(name)?.takeIf { it.isJsonPrimitive }?.asString.orEmpty()

/** Returns the path of a file URI in [root] with `/` separators, or an empty string for any other URI. */
internal fun relativePath(root: Path, uri: String): String {
    val file = try {
        Path.of(URI(uri)).normalize()
    } catch (_: URISyntaxException) {
        return ""
    } catch (_: IllegalArgumentException) {
        return ""
    }
    return if (file != root && file.startsWith(root)) root.relativize(file).joinToString("/") else ""
}
