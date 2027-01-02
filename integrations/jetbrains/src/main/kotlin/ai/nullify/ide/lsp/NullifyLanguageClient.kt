package ai.nullify.ide.lsp

import ai.nullify.ide.EditorServices
import ai.nullify.ide.FindingActions
import ai.nullify.ide.NullifyApplication
import ai.nullify.ide.NullifyProject
import ai.nullify.ide.NullifySettings
import ai.nullify.ide.core.Commands
import ai.nullify.ide.core.Finding
import ai.nullify.ide.core.FindingType
import ai.nullify.ide.core.isSafeId
import com.google.gson.Gson
import com.google.gson.JsonObject
import com.intellij.execution.ExecutionException
import com.intellij.execution.configurations.GeneralCommandLine
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.platform.lsp.api.LspClient
import com.intellij.platform.lsp.api.LspClientManager
import com.intellij.platform.lsp.api.LspIntegrationProvider
import com.intellij.platform.lsp.api.ProjectWideLspClientDescriptor
import com.intellij.platform.lsp.api.customization.LspCommandsCustomizer
import com.intellij.platform.lsp.api.customization.LspCommandsSupport
import com.intellij.platform.lsp.api.customization.LspCustomization
import org.eclipse.lsp4j.ClientCapabilities
import org.eclipse.lsp4j.Command
import org.eclipse.lsp4j.ResourceOperationKind
import org.eclipse.lsp4j.WorkspaceClientCapabilities
import org.eclipse.lsp4j.WorkspaceEditCapabilities

private const val MAX_FILE_SIZE = 2L * 1024 * 1024

/** Starts `nullify lsp` for a trusted project. */
class NullifyLspIntegrationProvider : LspIntegrationProvider {
    override fun fileOpened(project: Project, file: VirtualFile, clientStarter: LspIntegrationProvider.LspClientStarter) {
        if (!NullifySettings.getInstance().state.showInEditor) return
        if (!NullifyProject.getInstance(project).isTrusted) return
        if (NullifyApplication.getInstance().languageServerCli == null) return
        val descriptor = NullifyLspClientDescriptor(project)
        if (descriptor.isSupportedFile(file)) clientStarter.ensureClientStarted(descriptor)
    }
}

/** Starts the client again after the sign-in, the trust or the settings change. */
class LspEditorServices(private val project: Project) : EditorServices {
    override fun restart() =
        LspClientManager.getInstance(project).stopAndRestartClientsIfNeeded(NullifyLspIntegrationProvider::class.java)
}

internal class NullifyLspClientDescriptor(project: Project) : ProjectWideLspClientDescriptor(project, "Nullify") {
    override fun isSupportedFile(file: VirtualFile): Boolean =
        file.isInLocalFileSystem && !file.isDirectory && !file.fileType.isBinary && file.length <= MAX_FILE_SIZE &&
            roots.any { VfsUtilCore.isAncestor(it, file, true) }

    override fun createCommandLine(): GeneralCommandLine {
        val nullify = NullifyProject.getInstance(project)
        val cli = NullifyApplication.getInstance().languageServerCli
        if (!nullify.isTrusted || cli == null) throw ExecutionException("Nullify cannot run in this project yet.")
        return GeneralCommandLine(listOf(cli.toString()) + Commands.languageServer)
            .withWorkingDirectory(nullify.folder())
            .withCharset(Charsets.UTF_8)
            .withEnvironment("NO_COLOR", "1")
    }

    override fun createInitializationOptions(): Any = NullifySettings.getInstance().let { settings ->
        mapOf(
            "findings" to true,
            "secrets" to settings.state.scanSecrets,
            "packages" to settings.state.checkPackages,
            "findingsLimit" to settings.findingsLimit,
            "trusted" to NullifyProject.getInstance(project).isTrusted,
        )
    }

    /** Tells the server that this plugin asks the questions, shows the reports and applies the fixes. */
    override val clientCapabilities: ClientCapabilities
        get() = super.clientCapabilities.apply {
            experimental = mapOf("nullify" to mapOf("dialogs" to true))
            workspace = (workspace ?: WorkspaceClientCapabilities()).apply {
                workspaceEdit = (workspaceEdit ?: WorkspaceEditCapabilities()).apply {
                    documentChanges = true
                    resourceOperations = (resourceOperations.orEmpty() + ResourceOperationKind.Create).distinct()
                }
            }
        }

    override val lspCustomization: LspCustomization = object : LspCustomization() {
        override val commandsCustomizer: LspCommandsCustomizer = FindingCommands()
    }
}

/**
 * Puts the dialogs of the IDE around the finding commands of the server: a fix opens in the diff viewer, and an action
 * that changes data asks first. Every other command goes straight to the server.
 */
internal class FindingCommands : LspCommandsSupport() {
    override fun executeCommand(lspClient: LspClient, contextFile: VirtualFile, command: Command) {
        val actions = FindingActions(lspClient.project, ServerFindingService(lspClient))
        val run: (Finding) -> Unit = when (command.command) {
            "nullify.explainFinding" -> actions::explain
            "nullify.fixFinding" -> actions::fix
            "nullify.allowlistFinding" -> actions::allowlist
            "nullify.createTicket" -> actions::createTicket
            "nullify.openInNullify" -> actions::openInNullify
            else -> return super.executeCommand(lspClient, contextFile, command)
        }
        val target = findingOf(command) ?: return
        run(NullifyProject.getInstance(lspClient.project).finding(target.id) ?: target)
    }
}

/** Reads the `{"type","id"}` argument of a finding command. It returns null for an argument that is not a finding. */
internal fun findingOf(command: Command): Finding? {
    val argument = command.arguments?.firstOrNull() ?: return null
    val data = argument as? JsonObject ?: Gson().toJsonTree(argument) as? JsonObject ?: return null
    val id = data.get("id")?.takeIf { it.isJsonPrimitive }?.asString.orEmpty()
    val type = data.get("type")?.takeIf { it.isJsonPrimitive }?.asString.orEmpty()
    val kind = FindingType.entries.firstOrNull { it.slug == type } ?: return null
    return if (isSafeId(id)) Finding(id, kind, "${kind.label} finding") else null
}
