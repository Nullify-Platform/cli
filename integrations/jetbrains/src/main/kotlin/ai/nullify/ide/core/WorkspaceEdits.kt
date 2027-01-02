package ai.nullify.ide.core

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject

/** A position in a document: a line and a UTF-16 column, both from 0. */
data class TextPosition(val line: Int, val column: Int)

/** Replaces the text from [start] to [end] with [text]. */
data class TextReplacement(val start: TextPosition, val end: TextPosition, val text: String)

/** The edits of one file in a workspace edit. [version] is the document version that they are for. */
data class EditedFile(
    override val path: String,
    override val isNew: Boolean,
    override val version: Int?,
    val edits: List<TextReplacement>,
) : FileEdit {
    override val isDeleted: Boolean get() = false

    override fun apply(original: String): String {
        val lineStarts = listOf(0) + original.indices.filter { original[it] == '\n' }.map { it + 1 }

        fun offset(position: TextPosition): Int {
            val start = lineStarts.getOrNull(position.line) ?: throw mismatch()
            val end = lineStarts.getOrNull(position.line + 1)?.minus(1) ?: original.length
            return (start + position.column).takeIf { position.column >= 0 && it <= end } ?: throw mismatch()
        }

        val result = StringBuilder()
        var cursor = 0
        for ((from, to, text) in edits.map { Triple(offset(it.start), offset(it.end), it.text) }.sortedBy { it.first }) {
            if (from < cursor || to < from) throw mismatch()
            result.append(original, cursor, from).append(text)
            cursor = to
        }
        return result.append(original, cursor, original.length).toString()
    }

    private fun mismatch() = FixException("the fix does not match your local copy of the file")
}

/**
 * Reads a WorkspaceEdit of the language server. [pathOf] turns a file URI into a path in the repository, and returns an
 * empty string for a file outside it. An edit that is not only new files and text edits throws [FixException].
 */
fun parseWorkspaceEdit(edit: JsonElement?, pathOf: (String) -> String): List<EditedFile> {
    val data = edit.asObject() ?: throw unreadable()
    fun path(uri: String): String =
        pathOf(uri).ifEmpty { throw FixException("the fix names a file outside the repository") }

    val changes = data.array("documentChanges")?.map { it.asObject() ?: throw unreadable() }
        ?: return data.obj("changes")?.entrySet().orEmpty()
            .map { (uri, edits) -> EditedFile(path(uri), false, null, parseEdits(edits)) }
            .ifEmpty { throw unreadable() }

    val created = mutableSetOf<String>()
    val files = mutableListOf<EditedFile>()
    for (change in changes) {
        val document = change.obj("textDocument")
        if (document == null) {
            if (change.string("kind") != "create") throw FixException("the fix deletes or renames a file")
            created += change.string("uri")
            continue
        }
        val uri = document.string("uri")
        files += EditedFile(path(uri), uri in created, document.int("version"), parseEdits(change.get("edits")))
    }
    if (files.isEmpty() || files.distinctBy { it.path }.size != files.size) throw unreadable()
    return files
}

private fun parseEdits(edits: JsonElement?): List<TextReplacement> =
    (edits as? JsonArray ?: throw unreadable()).map { row ->
        val edit = row.asObject() ?: throw unreadable()
        val range = edit.obj("range")
        TextReplacement(
            position(range?.obj("start")),
            position(range?.obj("end")),
            edit.string("newText").replace("\r\n", "\n").replace('\r', '\n'),
        )
    }

private fun position(value: JsonObject?): TextPosition =
    TextPosition(value?.int("line") ?: throw unreadable(), value.int("character") ?: throw unreadable())

private fun unreadable() = FixException("Nullify cannot read the fix")
