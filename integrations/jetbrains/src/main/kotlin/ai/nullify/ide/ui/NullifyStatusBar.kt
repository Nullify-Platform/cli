package ai.nullify.ide.ui

import ai.nullify.ide.NullifyApplication
import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.ActionPlaces
import com.intellij.openapi.actionSystem.ActionGroup
import com.intellij.openapi.application.EDT
import com.intellij.openapi.project.Project
import com.intellij.openapi.wm.StatusBar
import com.intellij.openapi.wm.StatusBarWidget
import com.intellij.openapi.wm.StatusBarWidgetFactory
import com.intellij.util.Consumer
import java.awt.Component
import java.awt.event.MouseEvent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

private const val WIDGET_ID = "ai.nullify.ide.account"

/** Shows the sign-in state in the status bar. */
class NullifyStatusBarFactory : StatusBarWidgetFactory {
    override fun getId(): String = WIDGET_ID

    override fun getDisplayName(): String = "Nullify"

    override fun createWidget(project: Project, scope: CoroutineScope): StatusBarWidget = AccountWidget(scope)
}

private class AccountWidget(private val scope: CoroutineScope) : StatusBarWidget, StatusBarWidget.TextPresentation {
    private val account = NullifyApplication.getInstance().account

    override fun ID(): String = WIDGET_ID

    override fun getPresentation(): StatusBarWidget.WidgetPresentation = this

    override fun install(statusBar: StatusBar) {
        scope.launch(Dispatchers.EDT) { account.collect { statusBar.updateWidget(WIDGET_ID) } }
    }

    override fun getText(): String = if (account.value.signedIn) "Nullify" else "Nullify: Sign In"

    override fun getAlignment(): Float = Component.CENTER_ALIGNMENT

    override fun getTooltipText(): String {
        val current = account.value
        if (!current.signedIn) return current.reason.ifEmpty { "Sign in to Nullify" }
        val organisation = if (current.organisation.isEmpty()) "" else " (${current.organisation})"
        return "Nullify: ${current.host}$organisation"
    }

    override fun getClickConsumer(): Consumer<MouseEvent> = Consumer { event ->
        val group = ActionManager.getInstance().getAction("Nullify.Account") as ActionGroup
        ActionManager.getInstance().createActionPopupMenu(ActionPlaces.STATUS_BAR_PLACE, group)
            .component.show(event.component, event.x, event.y)
    }
}
