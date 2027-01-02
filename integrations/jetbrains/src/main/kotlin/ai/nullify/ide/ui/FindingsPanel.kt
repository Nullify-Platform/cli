package ai.nullify.ide.ui

import ai.nullify.ide.FindingActions
import ai.nullify.ide.FindingsState
import ai.nullify.ide.NullifyApplication
import ai.nullify.ide.NullifyProject
import ai.nullify.ide.core.Finding
import ai.nullify.ide.core.FindingFilter
import ai.nullify.ide.core.FindingType
import ai.nullify.ide.core.Priority
import ai.nullify.ide.core.summaryReport
import ai.nullify.ide.signIn
import com.intellij.icons.AllIcons
import com.intellij.openapi.Disposable
import com.intellij.openapi.actionSystem.ActionGroup
import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.DefaultActionGroup
import com.intellij.openapi.application.EDT
import com.intellij.openapi.options.ShowSettingsUtil
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.DumbAwareToggleAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.SimpleToolWindowPanel
import com.intellij.openapi.util.Disposer
import com.intellij.ui.ColoredTreeCellRenderer
import com.intellij.ui.JBSplitter
import com.intellij.ui.PopupHandler
import com.intellij.ui.ScrollPaneFactory
import com.intellij.ui.SimpleTextAttributes
import com.intellij.ui.treeStructure.Tree
import com.intellij.util.EditSourceOnDoubleClickHandler
import com.intellij.util.ui.StatusText
import com.intellij.util.ui.tree.TreeUtil
import java.awt.event.KeyEvent
import javax.swing.Icon
import javax.swing.JTree
import javax.swing.KeyStroke
import javax.swing.tree.DefaultMutableTreeNode
import javax.swing.tree.DefaultTreeModel
import javax.swing.tree.TreeSelectionModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

private const val MAX_PER_PRIORITY = 200

/** The findings of the repository by priority, with the selected finding beside them. */
class FindingsPanel(private val project: Project) : SimpleToolWindowPanel(false, true), Disposable {
    private val nullify = NullifyProject.getInstance(project)
    private val application = NullifyApplication.getInstance()
    private val actions = FindingActions(project)
    private val root = DefaultMutableTreeNode()
    private val model = DefaultTreeModel(root)
    private val tree = Tree(model)
    private val details = ReportPane()
    private var filter = FindingFilter()

    private val selected: Finding?
        get() = (tree.lastSelectedPathComponent as? DefaultMutableTreeNode)?.userObject as? Finding

    init {
        tree.isRootVisible = false
        tree.showsRootHandles = true
        tree.selectionModel.selectionMode = TreeSelectionModel.SINGLE_TREE_SELECTION
        tree.cellRenderer = FindingRenderer()
        tree.addTreeSelectionListener { showDetails() }
        tree.registerKeyboardAction(
            { selected?.let(actions::goTo) },
            KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0),
            WHEN_FOCUSED,
        )
        EditSourceOnDoubleClickHandler.install(tree) { selected?.let(actions::goTo) }

        val findingActions = findingActions()
        PopupHandler.installPopupMenu(tree, findingActions, "NullifyFindings")
        val manager = ActionManager.getInstance()
        val detailToolbar = manager.createActionToolbar("NullifyFinding", findingActions, true)
        detailToolbar.targetComponent = tree
        val detailPanel = SimpleToolWindowPanel(true, true).apply {
            toolbar = detailToolbar.component
            setContent(details.inScrollPane())
        }

        val mainActions = DefaultActionGroup(filterGroup(), manager.getAction("Nullify.ToolWindow"))
        val mainToolbar = manager.createActionToolbar("NullifyToolWindow", mainActions, false)
        mainToolbar.targetComponent = tree
        toolbar = mainToolbar.component
        setContent(
            JBSplitter(false, "ai.nullify.ide.findings.splitter", 0.45f).apply {
                firstComponent = ScrollPaneFactory.createScrollPane(tree, true)
                secondComponent = detailPanel
            },
        )

        val updates = nullify.scope.launch(Dispatchers.EDT) {
            nullify.findings.combine(application.account) { findings, _ -> findings }.collect(::render)
        }
        Disposer.register(this) { updates.cancel() }
    }

    override fun dispose() = Unit

    private fun render(state: FindingsState) {
        val current = selected?.id
        root.removeAllChildren()
        if (state is FindingsState.Loaded) {
            for ((priority, findings) in filter.group(state.page.findings)) {
                val group = DefaultMutableTreeNode(PriorityGroup(priority, findings.size))
                findings.take(MAX_PER_PRIORITY).forEach { group.add(DefaultMutableTreeNode(it)) }
                if (findings.size > MAX_PER_PRIORITY) {
                    group.add(DefaultMutableTreeNode("${findings.size - MAX_PER_PRIORITY} more in Nullify"))
                }
                root.add(group)
            }
            if (state.page.truncated) {
                val page = state.page
                root.add(DefaultMutableTreeNode("Showing ${page.findings.size} of ${page.total}. Raise the limit in the settings to read more."))
            }
        }
        model.reload()
        describe(state, tree.emptyText)

        val nodes = TreeUtil.treeNodeTraverser(root).filter(DefaultMutableTreeNode::class.java).toList()
        nodes.filter { (it.userObject as? PriorityGroup)?.priority in setOf(Priority.URGENT, Priority.IMPORTANT) }
            .forEach { tree.expandPath(TreeUtil.getPathFromRoot(it)) }
        nodes.firstOrNull { current != null && (it.userObject as? Finding)?.id == current }
            ?.let { TreeUtil.selectNode(tree, it) }
        showDetails()
    }

    private fun describe(state: FindingsState, text: StatusText) {
        text.clear()
        when (state) {
            is FindingsState.NotLoaded, is FindingsState.Loading -> text.appendText("Loading findings…")
            is FindingsState.Untrusted -> text.appendText("Trust this project to see its findings.")
            is FindingsState.SignedOut -> {
                text.appendText("Sign in to Nullify to see the findings of this repository.")
                text.appendSecondaryText("Sign in", SimpleTextAttributes.LINK_PLAIN_ATTRIBUTES) { signIn(project) }
            }
            is FindingsState.NoRepository ->
                text.appendText("Open a git repository with a remote to see its findings.")
            is FindingsState.Failed -> {
                text.appendText(state.message)
                text.appendSecondaryText("Try again", SimpleTextAttributes.LINK_PLAIN_ATTRIBUTES) { nullify.refreshFindings() }
                text.appendText("   ", SimpleTextAttributes.REGULAR_ATTRIBUTES)
                text.appendText("Open settings", SimpleTextAttributes.LINK_PLAIN_ATTRIBUTES) {
                    ShowSettingsUtil.getInstance().showSettingsDialog(project, NullifyConfigurable::class.java)
                }
            }
            is FindingsState.Loaded ->
                text.appendText("No open findings match the filter in ${state.repository.name}.")
        }
    }

    private fun showDetails() {
        val finding = selected
        if (finding == null) details.text = "" else details.show(summaryReport(finding))
    }

    private fun changeFilter(next: FindingFilter) {
        filter = next
        render(nullify.findings.value)
    }

    private fun findingActions(): DefaultActionGroup = DefaultActionGroup(
        FindingAction("Go to Line", AllIcons.Actions.EditSource, actions::goTo),
        FindingAction("Explain", AllIcons.Actions.Help, actions::explain),
        FindingAction("Fix with Nullify", AllIcons.Actions.IntentionBulb, actions::fix),
        FindingAction("Allowlist or Mark False Positive…", AllIcons.Actions.Cancel, actions::allowlist),
        FindingAction("Create Ticket…", AllIcons.General.Add, actions::createTicket),
        FindingAction("Open in Nullify", AllIcons.Ide.External_link_arrow, actions::openInNullify),
    )

    private fun filterGroup(): ActionGroup = DefaultActionGroup("Filter Findings", true).apply {
        templatePresentation.icon = AllIcons.General.Filter
        addSeparator("Priority")
        for (priority in Priority.entries) {
            add(FilterAction(priority.label, { priority in filter.priorities }) { on ->
                changeFilter(filter.copy(priorities = filter.priorities.with(priority, on)))
            })
        }
        addSeparator("Type (none selected shows every type)")
        for (type in FindingType.entries) {
            add(FilterAction(type.label, { type in filter.types }) { on ->
                changeFilter(filter.copy(types = filter.types.with(type, on)))
            })
        }
    }

    private inner class FindingAction(text: String, icon: Icon, private val run: (Finding) -> Unit) :
        DumbAwareAction(text, null, icon) {
        override fun getActionUpdateThread() = ActionUpdateThread.EDT

        override fun update(event: AnActionEvent) {
            event.presentation.isEnabled = selected != null
        }

        override fun actionPerformed(event: AnActionEvent) {
            selected?.let(run)
        }
    }
}

private fun <T> Set<T>.with(item: T, present: Boolean): Set<T> = if (present) this + item else this - item

private class FilterAction(text: String, private val on: () -> Boolean, private val change: (Boolean) -> Unit) :
    DumbAwareToggleAction(text) {
    override fun getActionUpdateThread() = ActionUpdateThread.EDT

    override fun isSelected(event: AnActionEvent): Boolean = on()

    override fun setSelected(event: AnActionEvent, state: Boolean) = change(state)
}

private class PriorityGroup(val priority: Priority, val count: Int)

private class FindingRenderer : ColoredTreeCellRenderer() {
    override fun customizeCellRenderer(
        tree: JTree, value: Any?, selected: Boolean, expanded: Boolean, leaf: Boolean, row: Int, hasFocus: Boolean,
    ) {
        when (val item = (value as? DefaultMutableTreeNode)?.userObject) {
            is PriorityGroup -> {
                icon = priorityIcon(item.priority)
                append(item.priority.label, SimpleTextAttributes.REGULAR_BOLD_ATTRIBUTES)
                append("  ${item.count}", SimpleTextAttributes.GRAYED_ATTRIBUTES)
            }
            is Finding -> {
                icon = priorityIcon(item.priority)
                append(item.title)
                append("  ${item.location.ifEmpty { item.kind.label }}", SimpleTextAttributes.GRAYED_ATTRIBUTES)
            }
            is String -> append(item, SimpleTextAttributes.GRAYED_ATTRIBUTES)
        }
    }
}

private fun priorityIcon(priority: Priority): Icon = when (priority) {
    Priority.URGENT, Priority.IMPORTANT -> AllIcons.General.Error
    Priority.MEDIUM -> AllIcons.General.Warning
    else -> AllIcons.General.Information
}
