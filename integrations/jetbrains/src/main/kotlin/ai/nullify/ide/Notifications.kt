package ai.nullify.ide

import ai.nullify.ide.core.describeError
import ai.nullify.ide.core.escapeHtml
import com.intellij.notification.Notification
import com.intellij.notification.NotificationAction
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.project.Project

/** Shows a balloon. [text] is plain text. */
fun notify(
    project: Project,
    text: String,
    type: NotificationType = NotificationType.INFORMATION,
    vararg actions: Pair<String, () -> Unit>,
) {
    val notification: Notification = NotificationGroupManager.getInstance().getNotificationGroup("Nullify")
        .createNotification("Nullify", escapeHtml(text).replace("\n", "<br>"), type)
    for ((label, run) in actions) {
        notification.addAction(NotificationAction.createSimpleExpiring(label, run))
    }
    notification.notify(project)
}

fun notifyError(project: Project, what: String, error: Throwable) =
    notify(project, "$what. ${describeError(error)}", NotificationType.ERROR)
