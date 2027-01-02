package ai.nullify.ide.core

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

private const val MAX_FIX_FILES = 20
private const val MAX_FIX_LINES = 20_000
private const val MAX_PATH = 1024
private const val LINE_ADDED = 0
private const val LINE_REMOVED = 1
private const val LINE_UNCHANGED = 2
private val HUNK_HEADER = Regex("^@@ -(\\d+)(?:,(\\d+))? \\+\\d+(?:,\\d+)? @@")
private val SHORT_GIT_NAME = Regex("^git~\\d+$")

/** A line of a hunk. [mode] is 0 for added, 1 for removed and 2 for unchanged. */
data class FixLine(val mode: Int, val content: String)

/** One hunk of a fix. */
data class FixHunk(val header: String, val lines: List<FixLine>)

/** The change of a fix to one file. */
interface FileEdit {
    val path: String
    val isNew: Boolean
    val isDeleted: Boolean

    /** The version of the open document that the change is for, or null when the change does not depend on one. */
    val version: Int?

    /** Returns the text after the change. [original] has `\n` line ends, as every IDE document does. */
    fun apply(original: String): String
}

/** The hunks for one file. For a deleted file, [path] is the old path. */
data class FileChange(
    override val path: String,
    override val isNew: Boolean,
    override val isDeleted: Boolean,
    val hunks: List<FixHunk>,
) : FileEdit {
    override val version: Int? get() = null

    override fun apply(original: String): String = applyChange(original, this)
}

/** A fix that the developer accepts or rejects for each file. */
data class FixProposal(val explanation: String, val files: List<FileEdit>)

/** Thrown when a fix cannot be shown or applied. The message is for the developer. */
class FixException(message: String) : Exception(message)

/** Reads the diff object of `nullify findings fix-diff -o json`. It returns null when there is no diff. */
fun parseFixDiff(data: JsonElement?): FixProposal? {
    val diff = data.asObject() ?: return null
    val files = diff.array("diffs")?.take(MAX_FIX_FILES).orEmpty().map { row ->
        parseFile(row.asObject() ?: throw CliException(CliErrorKind.BAD_OUTPUT, "The fix has a file Nullify cannot read."))
    }
    if (files.isEmpty()) return null
    return FixProposal(truncate(safeText(diff.string("explanation")).trim(), 4000), files)
}

/** Reads the output of `nullify fix -o json`. Its `diff` field holds the same object as fix-diff. */
fun fixFromRun(data: JsonElement?): FixProposal? = parseFixDiff(data.asObject()?.get("diff"))

private fun parseFile(file: JsonObject): FileChange {
    val oldName = file.string("origName")
    val newName = file.string("newName")
    val isNew = oldName.isEmpty() || oldName == "/dev/null"
    val isDeleted = newName.isEmpty() || newName == "/dev/null"
    val path = normalizeRepoPath((if (isDeleted) oldName else newName).removePrefix("a/").removePrefix("b/"))
    if (path.isEmpty()) throw CliException(CliErrorKind.BAD_OUTPUT, "The fix names a file outside the repository.")

    val hunks = file.array("hunks")?.mapNotNull { it.asObject() }.orEmpty().map { hunk ->
        val lines = hunk.obj("wholeRange")?.array("lines")?.mapNotNull { it.asObject() }.orEmpty()
        FixHunk(hunk.string("header"), lines.map { FixLine(it.int("mode") ?: -1, it.string("content").removeSuffix("\r")) })
    }
    return FileChange(path, isNew, isDeleted, hunks)
}

/**
 * Applies the change to [original], which has `\n` line ends as every IDE document does. It throws [FixException] when
 * a context or removed line differs from the local file.
 */
fun applyChange(original: String, change: FileChange): String {
    val source = if (original.isEmpty()) emptyList() else original.removeSuffix("\n").split("\n")
    val result = mutableListOf<String>()
    var cursor = 0
    var total = 0

    for (hunk in change.hunks) {
        val header = HUNK_HEADER.find(hunk.header) ?: throw FixException("the fix has a hunk Nullify cannot read")
        val first = header.groupValues[1].toIntOrNull() ?: throw FixException("the fix has a hunk Nullify cannot read")
        var index = maxOf(0, first - if (header.groupValues[2] == "0") 0 else 1)
        if (index < cursor || index > source.size) {
            throw FixException("the fix does not match your local copy of the file")
        }
        result += source.subList(cursor, index)

        total += hunk.lines.size
        if (total > MAX_FIX_LINES) throw FixException("the fix is too large to show")
        for (line in hunk.lines) {
            if (line.mode == LINE_ADDED) {
                result += line.content
                continue
            }
            if (line.mode != LINE_REMOVED && line.mode != LINE_UNCHANGED) {
                throw FixException("the fix has a line Nullify cannot read")
            }
            if (source.getOrNull(index) != line.content) {
                throw FixException(
                    "the fix does not match your local copy of the file. Pull the latest changes, or open the fix in Nullify",
                )
            }
            if (line.mode == LINE_UNCHANGED) result += line.content
            index++
        }
        cursor = index
    }
    result += source.subList(cursor, source.size)

    val text = result.joinToString("\n")
    return if (text.isEmpty() || (original.isNotEmpty() && !original.endsWith("\n"))) text else text + "\n"
}

/**
 * Returns the file that a fix may write. The path must stay in the repository after links are followed, must not be
 * in `.git`, and a file that the fix creates must not exist. It throws [FixException] for any other path.
 */
fun resolveFixTarget(root: Path, change: FileEdit): Path {
    val relative = change.path
    if (relative.length > MAX_PATH) throw FixException("the path is too long")
    if (relative.contains(':')) throw FixException("the path names a file stream or drive")
    if (relative.split('/', '\\').any(::isGitFolder)) throw FixException("the fix changes git internals")
    val target = root.resolve(relative).normalize()
    if (target == root || !target.startsWith(root)) throw FixException("the path is outside the repository")

    val existing = generateSequence(target, Path::getParent).first { Files.exists(it, LinkOption.NOFOLLOW_LINKS) }
    val inside = try {
        existing.toRealPath().startsWith(root.toRealPath())
    } catch (_: IOException) {
        throw FixException("the path is a broken link")
    }
    if (!inside) throw FixException("the path leaves the repository through a link")
    if (change.isNew && existing == target) throw FixException("the fix creates a file that already exists")
    if (!change.isNew && existing != target) throw FixException("the file is not in your local copy")
    return target
}

private fun isGitFolder(segment: String): Boolean {
    val name = segment.trimEnd('.', ' ').lowercase()
    return name == ".git" || SHORT_GIT_NAME.matches(name)
}
