package ai.nullify.ide.ui

import ai.nullify.ide.core.FileEdit
import ai.nullify.ide.core.FixException
import ai.nullify.ide.core.FixProposal
import ai.nullify.ide.core.escapeHtml
import ai.nullify.ide.core.resolveFixTarget
import ai.nullify.ide.notify
import com.intellij.diff.DiffContentFactory
import com.intellij.diff.DiffManager
import com.intellij.diff.requests.SimpleDiffRequest
import com.intellij.notification.NotificationType
import com.intellij.openapi.application.EDT
import com.intellij.openapi.application.readAction
import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.editor.Document
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.fileTypes.FileTypeManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.util.text.StringUtil
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.openapi.vfs.VfsUtil
import com.intellij.ui.dsl.builder.panel
import com.intellij.util.ui.JBUI
import java.io.IOException
import java.nio.file.Path
import javax.swing.JComponent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Shows each file of a fix in the diff viewer, and writes only the files that the developer accepts. */
class FixReview(
    private val project: Project,
    private val root: Path,
    private val versionOf: (Document) -> Int? = { null },
    private val accept: suspend (FileEdit, String, String, String) -> Boolean = { change, before, after, explanation ->
        withContext(Dispatchers.EDT) { FixDialog(project, change, before, after, explanation).showAndGet() }
    },
) {
    /** Reviews every file and returns how many files changed. */
    suspend fun review(proposal: FixProposal): Int {
        var applied = 0
        for (change in proposal.files) {
            try {
                if (review(change, proposal.explanation)) applied++
            } catch (e: FixException) {
                notify(project, "Cannot apply the fix to ${change.path}: ${e.message}.", NotificationType.WARNING)
            }
        }
        notify(
            project,
            if (applied == 0) "No change was applied."
            else "Applied the fix to $applied ${StringUtil.pluralize("file", applied)}. Review and commit it.",
        )
        return applied
    }

    private suspend fun review(change: FileEdit, explanation: String): Boolean {
        if (change.isDeleted) throw FixException("the fix deletes this file. Delete it yourself if you agree")
        val target = withContext(Dispatchers.IO) { resolveFixTarget(root, change) }
        val document = if (change.isNew) null else documentOf(target)
        if (document != null && change.version != null && versionOf(document) != change.version) {
            throw FixException("the file changed after Nullify made the fix")
        }
        val before = document?.let { readAction { it.text } }.orEmpty()
        val after = change.apply(before)
        if (!accept(change, before, after, explanation)) return false

        if (withContext(Dispatchers.IO) { resolveFixTarget(root, change) } != target) {
            throw FixException("the file changed while the fix was open. Nothing was written")
        }
        if (document != null) documentOf(target)
        withContext(Dispatchers.EDT) {
            if (document == null) create(target, after) else replace(document, before, after)
        }
        return true
    }

    /** Returns the document of a file, after the IDE reads the changes that another program made to the file. */
    private suspend fun documentOf(target: Path): Document {
        val file = withContext(Dispatchers.IO) {
            LocalFileSystem.getInstance().refreshAndFindFileByNioFile(target)?.also { it.refresh(false, false) }
        }
        return readAction { file?.let(FileDocumentManager.getInstance()::getDocument) }
            ?: throw FixException("Nullify cannot read the file")
    }

    private fun replace(document: Document, before: String, after: String) {
        if (document.text != before) throw FixException("the file changed while the fix was open. Nothing was written")
        val writable = FileDocumentManager.getInstance().requestWriting(document, project)
        if (!writable) throw FixException("the file is read-only")
        WriteCommandAction.writeCommandAction(project).withName(COMMAND).run<FixException> {
            document.setText(after)
            FileDocumentManager.getInstance().saveDocument(document)
        }
    }

    private fun create(target: Path, text: String) {
        WriteCommandAction.writeCommandAction(project).withName(COMMAND).run<FixException> {
            try {
                val folder = VfsUtil.createDirectoryIfMissing(target.parent.toString())
                    ?: throw FixException("Nullify cannot create the folder")
                VfsUtil.saveText(folder.createChildData(this, target.fileName.toString()), text)
            } catch (e: IOException) {
                throw FixException("the file cannot be written: ${e.message}")
            }
        }
    }

    private companion object {
        const val COMMAND = "Apply Nullify Fix"
    }
}

private class FixDialog(
    private val project: Project,
    private val change: FileEdit,
    private val before: String,
    private val after: String,
    private val explanation: String,
) : DialogWrapper(project) {
    init {
        title = "Nullify Fix: ${change.path}"
        setOKButtonText("Accept Change")
        setCancelButtonText("Reject Change")
        init()
    }

    override fun getDimensionServiceKey(): String = "ai.nullify.ide.fix"

    override fun createNorthPanel(): JComponent? =
        explanation.takeIf { it.isNotEmpty() }?.let { text -> panel { row { text(escapeHtml(text).replace("\n", "<br>")) } } }

    override fun createCenterPanel(): JComponent {
        val type = FileTypeManager.getInstance().getFileTypeByFileName(change.path.substringAfterLast('/'))
        val contents = DiffContentFactory.getInstance()
        val request = SimpleDiffRequest(
            change.path,
            if (change.isNew) contents.createEmpty() else contents.create(project, before, type),
            contents.create(project, after, type),
            "Your file",
            "With the Nullify fix",
        )
        val panel = DiffManager.getInstance().createRequestPanel(project, disposable, window)
        panel.setRequest(request)
        panel.component.preferredSize = JBUI.size(960, 600)
        return panel.component
    }
}
