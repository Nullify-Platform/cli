package ai.nullify.ide.core

import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class FixTest {
    @get:Rule
    val folder = TemporaryFolder()

    private fun change(header: String, vararg lines: Pair<Int, String>, isNew: Boolean = false) =
        FileChange("a.txt", isNew, false, listOf(FixHunk(header, lines.map { FixLine(it.first, it.second) })))

    @Test
    fun `reads a fix`() {
        val file = """{"origName":"a/x.go","newName":"b/x.go","hunks":[{"header":"@@ -1 +1 @@",
            "wholeRange":{"lines":[{"mode":0,"content":"new\r"}]}}]}"""
        val want = FixProposal("why", listOf(FileChange("x.go", false, false, listOf(FixHunk("@@ -1 +1 @@", listOf(FixLine(0, "new")))))))
        assertEquals(want, parseFixDiff(parseJson("""{"explanation":"why","diffs":[$file]}""")))
        assertEquals(want, fixFromRun(parseJson("""{"diff":{"explanation":"why","diffs":[$file]}}""")))
        listOf("", "{}", """{"diffs":null}""", """{"diffs":[]}""").forEach { assertNull(it, parseFixDiff(parseJson(it))) }
        assertNull(fixFromRun(parseJson("""{"state":"done"}""")))
    }

    @Test
    fun `refuses a fix outside the repository`() {
        val diff = parseJson("""{"diffs":[{"origName":"a/../../x","newName":"b/../../x"}]}""")
        assertThrows(CliException::class.java) { parseFixDiff(diff) }
    }

    @Test
    fun `applies hunks`() {
        listOf(
            Triple("a\nb\nc\n", change("@@ -2 +2 @@", 1 to "b", 0 to "B"), "a\nB\nc\n"),
            Triple("a\nb", change("@@ -1,2 +1,3 @@", 2 to "a", 0 to "x", 2 to "b"), "a\nx\nb"),
            Triple("a\n", change("@@ -1,0 +2 @@", 0 to "b"), "a\nb\n"),
            Triple("", change("@@ -0,0 +1 @@", 0 to "new", isNew = true), "new\n"),
            Triple("a\n", change("@@ -1 +0,0 @@", 1 to "a"), ""),
        ).forEach { (original, change, want) -> assertEquals(change.toString(), want, applyChange(original, change)) }
    }

    @Test
    fun `refuses a fix that does not match the file`() {
        listOf(
            change("@@ -1 +1 @@", 1 to "other", 0 to "x"),
            change("@@ -9 +9 @@", 1 to "a"),
            change("@@ -2 +2 @@", 2 to "b", 2 to "past the end"),
            change("no header", 0 to "x"),
            change("@@ -1 +1 @@", 7 to "a"),
        ).forEach { assertThrows(it.toString(), FixException::class.java) { applyChange("a\nb\n", it) } }
    }

    @Test
    fun `writes only in the repository`() {
        val root = folder.newFolder("repo").toPath()
        val outside = folder.newFolder("outside").toPath()
        Files.writeString(root.resolve("a.txt"), "a")
        Files.writeString(outside.resolve("secret.txt"), "s")
        Files.createSymbolicLink(root.resolve("link"), outside)
        Files.createSymbolicLink(root.resolve("broken"), outside.resolve("missing"))

        fun change(path: String, isNew: Boolean) = FileChange(path, isNew, false, emptyList())
        listOf(change("a.txt", false), change("new/b.txt", true)).forEach {
            assertEquals(root.resolve(it.path), resolveFixTarget(root, it))
        }
        listOf(
            change("a.txt", true), change("missing.txt", false), change("link/secret.txt", false),
            change("link/new.txt", true), change("broken", false), change(".git/hooks/pre-commit", true),
            change("sub/.GIT./config", true), change("git~1/config", true), change("a.txt:stream", true),
            change("../x", true), change("x".repeat(2000), true),
        ).forEach { assertThrows(it.toString(), FixException::class.java) { resolveFixTarget(root, it) } }
    }

    @Test
    fun `applies the edits of the language server`() {
        fun edit(fromLine: Int, from: Int, toLine: Int, to: Int, text: String) =
            TextReplacement(TextPosition(fromLine, from), TextPosition(toLine, to), text)

        fun file(vararg edits: TextReplacement) = EditedFile("a.txt", false, 1, edits.toList())
        listOf(
            Triple("a\nb\nc\n", file(edit(1, 0, 2, 0, "B\n")), "a\nB\nc\n"),
            Triple("a\nb", file(edit(1, 0, 1, 1, "x")), "a\nx"),
            Triple("a\nb\n", file(edit(2, 0, 2, 0, "c\n"), edit(0, 0, 0, 1, "A")), "A\nb\nc\n"),
            Triple("\uD83D\uDE00x\n", file(edit(0, 2, 0, 3, "y")), "\uD83D\uDE00y\n"),
            Triple("", file(edit(0, 0, 0, 0, "new\n")), "new\n"),
        ).forEach { (original, change, want) -> assertEquals(change.toString(), want, change.apply(original)) }

        listOf(
            file(edit(9, 0, 9, 0, "x")), file(edit(0, 5, 0, 6, "x")), file(edit(0, -1, 0, 0, "x")),
            file(edit(1, 0, 0, 0, "x")), file(edit(0, 0, 1, 0, "x"), edit(0, 1, 0, 1, "y")),
        ).forEach { assertThrows(it.toString(), FixException::class.java) { it.apply("a\nb\n") } }
    }

    @Test
    fun `reads a workspace edit`() {
        fun pathOf(uri: String) = if (uri.startsWith("file:///repo/")) uri.removePrefix("file:///repo/") else ""
        val range = """"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}}"""
        val edits = """"edits":[{$range,"newText":"x\r\ny\r\n"}]"""
        val replacement = listOf(TextReplacement(TextPosition(0, 0), TextPosition(0, 0), "x\ny\n"))
        listOf(
            """{"documentChanges":[{"textDocument":{"uri":"file:///repo/a","version":3},$edits},
                {"kind":"create","uri":"file:///repo/b"},{"textDocument":{"uri":"file:///repo/b","version":null},$edits}]}""" to
                listOf(EditedFile("a", false, 3, replacement), EditedFile("b", true, null, replacement)),
            """{"changes":{"file:///repo/a":[{$range,"newText":"x\ny\n"}]}}""" to
                listOf(EditedFile("a", false, null, replacement)),
        ).forEach { (edit, want) -> assertEquals(edit, want, parseWorkspaceEdit(parseJson(edit), ::pathOf)) }

        listOf(
            "", "{}", """{"documentChanges":[]}""", """{"documentChanges":[{"kind":"delete","uri":"file:///repo/a"}]}""",
            """{"documentChanges":[{"textDocument":{"uri":"file:///etc/passwd"},$edits}]}""",
            """{"documentChanges":[{"textDocument":{"uri":"file:///repo/a"},"edits":[{"newText":"x"}]}]}""",
        ).forEach { assertThrows(it, FixException::class.java) { parseWorkspaceEdit(parseJson(it), ::pathOf) } }
    }
}
