package ai.nullify.ide.ui

import ai.nullify.ide.NullifyApplication
import ai.nullify.ide.NullifyProject
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.CodingAgent
import ai.nullify.ide.core.Commands
import ai.nullify.ide.core.IntegrationScope
import ai.nullify.ide.core.Integrations
import ai.nullify.ide.core.describeError
import ai.nullify.ide.core.integrationResult
import ai.nullify.ide.core.safeText
import ai.nullify.ide.notify
import com.intellij.notification.NotificationType
import com.intellij.openapi.application.EDT
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.platform.ide.progress.withBackgroundProgress
import com.intellij.ui.ScrollPaneFactory
import com.intellij.ui.components.JBCheckBox
import com.intellij.ui.components.JBRadioButton
import com.intellij.ui.components.JBTextArea
import com.intellij.ui.dsl.builder.panel
import com.intellij.util.ui.JBFont
import com.intellij.util.ui.JBUI
import javax.swing.JComponent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** The agents that the developer selected, and where to set them up. */
data class AgentChoice(val agents: List<CodingAgent>, val scope: IntegrationScope)

/**
 * Runs `nullify integrate` for the agents that the developer selects, after it shows every change. [choose] asks for the
 * agents and [agree] shows the changes, both on the UI thread.
 */
class SetUpAgents(
    private val project: Project,
    private val choose: (Integrations, Set<CodingAgent>) -> AgentChoice? = { offered, found ->
        AgentsDialog(project, offered.agents, found).takeIf { it.showAndGet() }?.choice
    },
    private val agree: (String) -> Boolean = { PreviewDialog(project, it).showAndGet() },
) {
    private val nullify = NullifyProject.getInstance(project)

    suspend fun run() {
        val application = NullifyApplication.getInstance()
        val offered = application.integrations()
        val found = application.installedAgents()
        val choice = withContext(Dispatchers.EDT) { choose(offered, found) }
        if (choice == null || choice.agents.isEmpty()) return

        val previews = withBackgroundProgress(project, "Nullify: reading the agent settings") {
            choice.agents.associateWith { attempt { nullify.output(Commands.previewIntegration(it.id, choice.scope)) } }
        }
        val ready = previews.filterValues { it.isSuccess }.keys
        reportFailures(previews)
        if (ready.isEmpty()) return

        val text = ready.joinToString("\n\n") { "${it.label}\n\n${safeText(previews.getValue(it).getOrThrow()).trim()}" }
        val agreed = withContext(Dispatchers.EDT) { agree(text) }
        if (!agreed) return

        val results = withBackgroundProgress(project, "Nullify: setting up the coding agents") {
            ready.associateWith { attempt { nullify.output(Commands.integrate(it.id, choice.scope)) } }
        }
        reportFailures(results)
        val done = results.filterValues { it.isSuccess }.keys
        if (done.isNotEmpty()) notify(project, integrationResult(done, choice.scope, offered))
    }

    private suspend fun attempt(command: suspend () -> String): Result<String> = try {
        Result.success(command())
    } catch (e: CliException) {
        Result.failure(e)
    }

    private fun reportFailures(results: Map<CodingAgent, Result<String>>) {
        for ((agent, result) in results) {
            val error = result.exceptionOrNull() ?: continue
            notify(project, "Could not set up ${agent.label}. ${describeError(error)}", NotificationType.ERROR)
        }
    }
}

private class AgentsDialog(project: Project, offered: Set<CodingAgent>, private val found: Set<CodingAgent>) :
    DialogWrapper(project) {
    private val boxes = offered.associateWith { agent -> JBCheckBox(agent.label, agent == CodingAgent.JUNIE || agent in found) }
    private val missing = CodingAgent.entries - offered
    private val user = JBRadioButton("For your user account, in every project", true)
    private val shared = JBRadioButton("For this project, in files that your team can share")

    val choice: AgentChoice
        get() = AgentChoice(
            boxes.filterValues { it.isSelected }.keys.toList(),
            if (user.isSelected) IntegrationScope.USER else IntegrationScope.PROJECT,
        )

    init {
        title = "Set Up Coding Agents"
        setOKButtonText("Show Changes")
        init()
    }

    override fun createCenterPanel(): JComponent = panel {
        row { text("Connect these coding agents to Nullify. You see every change before Nullify makes it.") }
        for ((agent, box) in boxes) {
            row {
                cell(box)
                if (agent in found) comment("found on this computer")
            }
        }
        if (missing.isNotEmpty()) {
            row { comment("To set up ${missing.joinToString { it.label }}, first run \"nullify update\" in a terminal.") }
        }
        buttonsGroup("Set up:") {
            row { cell(user).comment("Adds the checks before an install, a commit and a push, for the agents that have them.") }
            row { cell(shared).comment("Connects the agents to Nullify and adds no checks.") }
        }
    }
}

private class PreviewDialog(project: Project, private val text: String) : DialogWrapper(project) {
    init {
        title = "Set Up Coding Agents"
        setOKButtonText("Make Changes")
        init()
    }

    override fun createCenterPanel(): JComponent {
        val area = JBTextArea(text)
        area.isEditable = false
        area.font = JBFont.create(com.intellij.util.ui.UIUtil.getFontWithFallback("Monospaced", 0, JBFont.label().size))
        area.caretPosition = 0
        return ScrollPaneFactory.createScrollPane(area).apply { preferredSize = JBUI.size(760, 480) }
    }
}
