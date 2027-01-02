package ai.nullify.ide.ui

import ai.nullify.ide.NullifyApplication
import ai.nullify.ide.NullifySettings
import ai.nullify.ide.core.MAX_FINDINGS
import ai.nullify.ide.core.isHttpsUrl
import ai.nullify.ide.nullifyChanged
import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory
import com.intellij.openapi.options.BoundSearchableConfigurable
import com.intellij.openapi.project.ProjectManager
import com.intellij.openapi.ui.DialogPanel
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.MAX_LINE_LENGTH_WORD_WRAP
import com.intellij.ui.dsl.builder.bindIntText
import com.intellij.ui.dsl.builder.bindSelected
import com.intellij.ui.dsl.builder.bindText
import com.intellij.ui.dsl.builder.panel
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.Path

/** Settings | Tools | Nullify. The settings belong to the application, so a project cannot change them. */
class NullifyConfigurable : BoundSearchableConfigurable("Nullify", "ai.nullify.ide.settings", "ai.nullify.ide.settings") {
    private val values = NullifySettings.getInstance().state

    override fun createPanel(): DialogPanel = panel {
        row("Path to the nullify CLI:") {
            textFieldWithBrowseButton(FileChooserDescriptorFactory.createSingleFileNoJarsDescriptor())
                .align(AlignX.FILL)
                .bindText({ values.cliPath.orEmpty() }, { values.cliPath = it.trim() })
                .comment(
                    NullifyApplication.getInstance().installedCli.value?.let { "Now in use: ${it.path}. Leave empty to look on your PATH." }
                        ?: "Leave empty to look on your PATH and in the standard install folders.",
                    MAX_LINE_LENGTH_WORD_WRAP,
                )
                .validationOnApply { if (isUsableCli(it.text)) null else error("Choose the nullify program file.") }
        }
        row("Dashboard address:") {
            textField()
                .align(AlignX.FILL)
                .bindText({ values.dashboardUrl.orEmpty() }, { values.dashboardUrl = it.trim() })
                .comment("Only when Nullify cannot work it out from your host.")
                .validationOnApply {
                    if (it.text.isBlank() || isHttpsUrl(it.text.trim())) null else error("Enter an https address.")
                }
        }
        group("Editor") {
            row { checkBox("Show Nullify results in the editor").bindSelected(values::showInEditor) }
            row { checkBox("Scan open files for secrets on this computer").bindSelected(values::scanSecrets) }
            row { checkBox("Check changed packages in manifests").bindSelected(values::checkPackages) }
            row("Most findings to read:") {
                intTextField(1..MAX_FINDINGS).bindIntText(values::findingsLimit)
            }
        }
        group("Git") {
            row { checkBox("Check secrets and package policy before a commit").bindSelected(values::checkCommits) }
            row { checkBox("Check the policy of your organisation before a push").bindSelected(values::checkPushes) }
        }
    }

    override fun apply() {
        super.apply()
        NullifyApplication.getInstance().refreshAccountLater()
        ProjectManager.getInstance().openProjects.forEach(::nullifyChanged)
    }
}

private fun isUsableCli(text: String): Boolean {
    if (text.isBlank()) return true
    return try {
        Path.of(text.trim()).let { it.isAbsolute && Files.isExecutable(it) && Files.isRegularFile(it) }
    } catch (_: InvalidPathException) {
        false
    }
}
