package ai.nullify.ide.ui

import ai.nullify.ide.FindingActions
import ai.nullify.ide.NullifyProject
import ai.nullify.ide.core.Report
import ai.nullify.ide.core.ReportSection
import ai.nullify.ide.core.ReviewIssue
import ai.nullify.ide.core.ReviewOutcome
import ai.nullify.ide.core.Severity
import com.intellij.icons.AllIcons
import com.intellij.openapi.Disposable
import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.DefaultActionGroup
import com.intellij.openapi.application.EDT
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.SimpleToolWindowPanel
import com.intellij.openapi.util.Disposer
import com.intellij.ui.CollectionListModel
import com.intellij.ui.ColoredListCellRenderer
import com.intellij.ui.JBSplitter
import com.intellij.ui.ScrollPaneFactory
import com.intellij.ui.SimpleTextAttributes
import com.intellij.ui.components.JBList
import java.awt.event.MouseEvent
import javax.swing.JList
import javax.swing.ListSelectionModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/** The result of "Review My Changes". A double click opens the line. */
class ReviewPanel(private val project: Project) : SimpleToolWindowPanel(false, true), Disposable {
    private val nullify = NullifyProject.getInstance(project)
    private val issues = CollectionListModel<ReviewIssue>()
    private val list = JBList(issues)
    private val details = ReportPane()

    init {
        list.selectionMode = ListSelectionModel.SINGLE_SELECTION
        list.cellRenderer = IssueRenderer()
        list.addListSelectionListener { showDetails(nullify.review.value?.outcome) }
        object : com.intellij.ui.DoubleClickListener() {
            override fun onDoubleClick(event: MouseEvent): Boolean {
                open()
                return true
            }
        }.installOn(list)

        val group = DefaultActionGroup(ActionManager.getInstance().getAction("Nullify.ReviewChanges"))
        val bar = ActionManager.getInstance().createActionToolbar("NullifyReview", group, false)
        bar.targetComponent = list
        toolbar = bar.component
        setContent(
            JBSplitter(false, "ai.nullify.ide.review.splitter", 0.45f).apply {
                firstComponent = ScrollPaneFactory.createScrollPane(list, true)
                secondComponent = details.inScrollPane()
            },
        )

        val updates = nullify.scope.launch(Dispatchers.EDT) { nullify.review.collect { render(it?.outcome) } }
        Disposer.register(this) { updates.cancel() }
    }

    override fun dispose() = Unit

    private fun render(outcome: ReviewOutcome?) {
        issues.replaceAll(outcome?.issues.orEmpty())
        list.emptyText.text = when {
            outcome == null -> "Review your local changes before you push them."
            outcome.finished -> "The review found no issue in your changes."
            else -> "The review did not finish, so your changes are not fully checked."
        }
        showDetails(outcome)
    }

    private fun showDetails(outcome: ReviewOutcome?) {
        val issue = list.selectedValue
        when {
            issue != null -> details.show(
                Report(
                    issue.title,
                    listOf(issue.severity.label, "${issue.path}:${issue.startLine}"),
                    listOf(ReportSection("Details", listOf(issue.detail))),
                ),
            )
            outcome != null -> details.show(
                Report(
                    if (outcome.finished) "Review finished" else "The review did not finish",
                    emptyList(),
                    listOf("Summary" to outcome.summary, "Not checked" to outcome.notChecked)
                        .filter { it.second.isNotEmpty() }
                        .map { ReportSection(it.first, listOf(it.second)) }
                        .ifEmpty { listOf(ReportSection("Summary", listOf("${outcome.issues.size} issues."))) },
                ),
            )
            else -> details.text = ""
        }
    }

    private fun open() {
        val issue = list.selectedValue ?: return
        val root = nullify.review.value?.repository?.root ?: return
        FindingActions(project).openLine(root, issue.path, issue.startLine)
    }
}

private class IssueRenderer : ColoredListCellRenderer<ReviewIssue>() {
    override fun customizeCellRenderer(
        list: JList<out ReviewIssue>, value: ReviewIssue, index: Int, selected: Boolean, hasFocus: Boolean,
    ) {
        icon = when (value.severity) {
            Severity.CRITICAL, Severity.HIGH -> AllIcons.General.Error
            Severity.MEDIUM, Severity.UNKNOWN -> AllIcons.General.Warning
            Severity.LOW -> AllIcons.General.Information
        }
        append(value.title)
        append("  ${value.path}:${value.startLine}", SimpleTextAttributes.GRAYED_ATTRIBUTES)
    }
}
