package ai.nullify.ide.ui

import ai.nullify.ide.core.Report
import ai.nullify.ide.core.ReportPage
import ai.nullify.ide.core.isHttpsUrl
import ai.nullify.ide.core.toHtml
import ai.nullify.ide.core.truncate
import com.intellij.ide.BrowserUtil
import com.intellij.openapi.project.Project
import com.intellij.openapi.wm.ToolWindowManager
import com.intellij.ui.ScrollPaneFactory
import com.intellij.ui.content.ContentFactory
import com.intellij.util.ui.HTMLEditorKitBuilder
import com.intellij.util.ui.JBUI
import javax.swing.JComponent
import javax.swing.JEditorPane
import javax.swing.event.HyperlinkEvent

const val TOOL_WINDOW_ID = "Nullify"

/** A read-only page. It loads nothing, and opens only the dashboard link of the page. */
class ReportPane : JEditorPane() {
    private var link = ""

    init {
        editorKit = HTMLEditorKitBuilder.simple()
        isEditable = false
        border = JBUI.Borders.empty(4, 12)
        addHyperlinkListener { event ->
            if (event.eventType == HyperlinkEvent.EventType.ACTIVATED && event.description == link && isHttpsUrl(link)) {
                BrowserUtil.browse(link)
            }
        }
    }

    fun show(report: Report) = show(ReportPage(report.title, report.toHtml()))

    fun show(page: ReportPage) {
        link = page.link
        text = page.html
        caretPosition = 0
    }

    fun inScrollPane(): JComponent = ScrollPaneFactory.createScrollPane(this, true)
}

/** Shows a report in its own tab of the Nullify tool window. A later report of the same title replaces it. */
fun showReport(project: Project, page: ReportPage) {
    val toolWindow = ToolWindowManager.getInstance(project).getToolWindow(TOOL_WINDOW_ID) ?: return
    val contents = toolWindow.contentManager
    val name = truncate(page.title, 40)
    val pane = ReportPane()
    pane.show(page)
    contents.contents.firstOrNull { it.isCloseable && it.displayName == name }?.let { contents.removeContent(it, true) }

    val content = ContentFactory.getInstance().createContent(pane.inScrollPane(), name, false)
    content.isCloseable = true
    contents.addContent(content)
    contents.setSelectedContent(content)
    toolWindow.activate(null)
}
