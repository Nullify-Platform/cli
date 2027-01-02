package ai.nullify.ide.ui

import ai.nullify.ide.NullifyProject
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.wm.ToolWindow
import com.intellij.openapi.wm.ToolWindowFactory
import com.intellij.openapi.wm.ToolWindowManager
import com.intellij.ui.content.ContentFactory

private const val REVIEW_TAB = "My Changes"

/** The Nullify tool window: the findings of the repository and the review of the local changes. */
class NullifyToolWindowFactory : ToolWindowFactory, DumbAware {
    override fun createToolWindowContent(project: Project, toolWindow: ToolWindow) {
        val contents = ContentFactory.getInstance()
        val findings = FindingsPanel(project)
        val review = ReviewPanel(project)
        for ((panel, title) in listOf(findings to "Findings", review to REVIEW_TAB)) {
            val content = contents.createContent(panel, title, false)
            content.isCloseable = false
            content.setDisposer(panel)
            toolWindow.contentManager.addContent(content)
        }
        NullifyProject.getInstance(project).refreshFindings()
    }
}

/** Opens the review tab. */
fun showReview(project: Project) {
    val toolWindow = ToolWindowManager.getInstance(project).getToolWindow(TOOL_WINDOW_ID) ?: return
    val contents = toolWindow.contentManager
    contents.contents.firstOrNull { it.displayName == REVIEW_TAB }?.let(contents::setSelectedContent)
    toolWindow.activate(null)
}
