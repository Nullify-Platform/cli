package ai.nullify.ide.ui

import ai.nullify.ide.core.AllowlistKind
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.ui.components.JBTextArea
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.bindItem
import com.intellij.ui.dsl.builder.bindText
import com.intellij.ui.dsl.builder.panel
import com.intellij.ui.dsl.builder.rows
import com.intellij.ui.dsl.builder.toNullableProperty
import com.intellij.ui.dsl.listCellRenderer.textListCellRenderer
import javax.swing.JComponent

private const val MAX_REASON = 1000

/** Why a developer allowlists a finding. */
data class AllowlistChoice(val kind: AllowlistKind, val reason: String)

/** Asks for the kind and the reason before a finding is allowlisted. */
class AllowlistDialog(project: Project, private val findingTitle: String) : DialogWrapper(project) {
    private var kind = AllowlistKind.FALSE_POSITIVE
    private var reason = ""

    val choice: AllowlistChoice get() = AllowlistChoice(kind, reason.trim())

    init {
        title = "Allowlist or Mark False Positive"
        setOKButtonText("Allowlist")
        init()
    }

    override fun createCenterPanel(): JComponent = panel {
        row { label(findingTitle) }
        row("Allowlist as:") {
            comboBox(AllowlistKind.entries, textListCellRenderer { it?.label }).bindItem(::kind.toNullableProperty())
        }
        row("Why?") {
            textArea()
                .rows(4)
                .align(AlignX.FILL)
                .bindText(::reason)
                .focused()
                .comment("Nullify records this reason with the finding.")
                .validationOnApply { validateReason(it) }
        }
    }

    private fun com.intellij.ui.layout.ValidationInfoBuilder.validateReason(area: JBTextArea) = when {
        area.text.isBlank() -> error("A reason is required.")
        area.text.length > MAX_REASON -> error("Use at most $MAX_REASON characters.")
        else -> null
    }
}
