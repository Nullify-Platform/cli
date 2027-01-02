package ai.nullify.ide.ui

import ai.nullify.ide.NullifyTestCase
import ai.nullify.ide.core.FileChange
import ai.nullify.ide.core.FixHunk
import ai.nullify.ide.core.FixLine
import ai.nullify.ide.core.FixProposal
import java.nio.file.Files

class FixReviewTest : NullifyTestCase() {
    private val edit = change("src/a.txt", false, "@@ -2 +2 @@", 1 to "two", 0 to "TWO")
    private val add = change("src/new/b.txt", true, "@@ -0,0 +1 @@", 0 to "added")

    private fun change(path: String, isNew: Boolean, header: String, vararg lines: Pair<Int, String>) =
        FileChange(path, isNew, false, listOf(FixHunk(header, lines.map { FixLine(it.first, it.second) })))

    fun `test writes only the files that the developer accepts`() {
        data class Case(val accepted: Set<String>, val applied: Int, val edited: String, val added: Boolean)
        listOf(
            Case(emptySet(), 0, "one\ntwo\n", false),
            Case(setOf("src/new/b.txt"), 1, "one\ntwo\n", true),
            Case(setOf("src/a.txt"), 1, "one\nTWO\n", true),
        ).forEach { case ->
            repository.write("src/a.txt", "one\ntwo\n")
            val review = FixReview(project, repository.root) { change, _, _, _ -> change.path in case.accepted }
            assertEquals(case.toString(), case.applied, background { review.review(FixProposal("", listOf(edit, add))) })
            assertEquals(case.toString(), case.edited, Files.readString(repository.root.resolve("src/a.txt")))
            assertEquals(case.toString(), case.added, Files.exists(repository.root.resolve("src/new/b.txt")))
        }
    }

    fun `test does not write over a change made during the review`() {
        val file = repository.root.resolve("src/a.txt")
        val mine = repository.root.resolve("src/new/b.txt")
        repository.write("src/new/b.txt", "mine")
        listOf<() -> Unit>(
            { Files.delete(file) },
            { Files.writeString(file, "one\ntwo\nfrom another program\n") },
        ).forEach { change ->
            repository.write("src/a.txt", "one\ntwo\n")
            val review = FixReview(project, repository.root) { _, _, _, _ ->
                change()
                true
            }
            assertEquals(0, background { review.review(FixProposal("", listOf(edit, add))) })
            assertFalse(Files.exists(file) && "TWO" in Files.readString(file))
            assertEquals("mine", Files.readString(mine))
        }
    }
}
