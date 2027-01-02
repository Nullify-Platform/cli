package ai.nullify.ide.lsp

import ai.nullify.ide.FindingActions
import ai.nullify.ide.FixAnswer
import ai.nullify.ide.NullifySettings
import ai.nullify.ide.NullifyTestCase
import ai.nullify.ide.core.AllowlistKind
import ai.nullify.ide.core.Finding
import ai.nullify.ide.core.FindingType
import ai.nullify.ide.ui.FixReview
import com.intellij.ide.trustedProjects.TrustedProjects
import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.editor.Document
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.platform.lsp.api.LspClient
import com.intellij.platform.lsp.api.LspClientDescriptor
import com.intellij.platform.lsp.api.LspClientManager
import com.intellij.platform.lsp.api.LspIntegrationProvider
import com.intellij.platform.lsp.api.LspServerState
import com.intellij.psi.PsiManager
import com.intellij.testFramework.PsiTestUtil
import com.intellij.testFramework.fixtures.impl.CodeInsightTestFixtureImpl
import kotlin.time.Duration.Companion.seconds
import org.eclipse.lsp4j.Command

class LanguageClientTest : NullifyTestCase() {
    private fun file(): VirtualFile {
        repository.write("src/a.txt", "one\nkey=AKIAIOSFODNN7EXAMPLE\n")
        val root = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(repository.root)!!
        PsiTestUtil.addContentRoot(module, root)
        return root.findFileByRelativePath("src/a.txt")!!
    }

    fun `test starts only in a trusted project with the setting on`() {
        val file = file()
        data class Case(val trusted: Boolean, val shown: Boolean, val starts: Int)
        findCli()
        listOf(Case(true, true, 1), Case(false, true, 0), Case(true, false, 0)).forEach { case ->
            TrustedProjects.setProjectTrusted(project, case.trusted)
            NullifySettings.getInstance().state.showInEditor = case.shown
            val started = mutableListOf<LspClientDescriptor>()
            val starter = object : LspIntegrationProvider.LspClientStarter {
                override fun ensureClientStarted(descriptor: LspClientDescriptor) {
                    started.add(descriptor)
                }
            }
            NullifyLspIntegrationProvider().fileOpened(project, file, starter)
            assertEquals(case.toString(), case.starts, started.size)
        }
    }

    fun `test asks one time for an update of a CLI that has no language server`() {
        val file = file()
        fake.downgrade()
        repeat(2) { findCli() }
        FileEditorManager.getInstance(project).openFile(file, true)
        await("message") { balloons.firstOrNull() }
        assertEquals(
            listOf("Update the nullify CLI to see Nullify problems in the editor: run &quot;nullify update&quot; in a terminal."),
            balloons,
        )
        assertEquals(1, fake.probes)
        assertEquals(emptyList<Pair<String, String>>(), fake.runs)
    }

    fun `test shows the problems of the server`() {
        val file = file()
        findCli()
        val editor = FileEditorManager.getInstance(project).openTextEditor(OpenFileDescriptor(project, file), true)!!
        val source = PsiManager.getInstance(project).findFile(file)!!
        val problem = await("problem from the server") {
            CodeInsightTestFixtureImpl.instantiateAndRun(source, editor, intArrayOf(), false)
                .firstOrNull { it.severity == HighlightSeverity.ERROR }
        }
        assertEquals("A secret is in this file. Remove it and rotate it.", problem.description)
        assertEquals("AKIAIOSFODNN7EXAMPLE", problem.text)
        assertEquals(
            "initialize {\"findings\": true, \"findingsLimit\": 500, \"packages\": true, \"secrets\": true, \"trusted\": true} {\"nullify\": {\"dialogs\": true}}",
            fake.runs.single { it.second.startsWith("initialize") }.second,
        )
    }

    private fun connect(): LspClient {
        repository.write("src/db.py", "import db\n\ndef find(db, name):\n    return db.execute(\"SELECT \" + name)\n")
        val file = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(repository.root.resolve("src/db.py"))!!
        PsiTestUtil.addContentRoot(module, LocalFileSystem.getInstance().findFileByNioFile(repository.root)!!)
        findCli()
        FileEditorManager.getInstance(project).openFile(file, true)
        return await("running language server") {
            LspClientManager.getInstance(project).getClients(NullifyLspIntegrationProvider::class.java)
                .firstOrNull { it.state == LspServerState.Running && it.getDocumentVersion(document(file)) >= 0 }
        }
    }

    private fun document(file: VirtualFile): Document = FileDocumentManager.getInstance().getDocument(file)!!

    fun `test runs the actions of a quick fix on the server`() {
        val service = ServerFindingService(connect())
        val finding = Finding("f-sql", FindingType.CODE, "SQL injection")
        val page = background { service.report(finding) }!!
        assertEquals("https://app.acme.nullify.ai/findings?id=f-sql", page.link)
        assertTrue(page.html, "Urgent" in page.html && "<img" !in page.html)
        background { service.allowlist(finding, AllowlistKind.ACCEPT_RISK, "Only a test") }
        background { service.createTicket(finding) }
        assertEquals(FixAnswer.Done, background { service.fix(finding.copy(id = "f-pr"), start = true) })
        assertEquals(
            listOf(
                "nullify.explainFinding {\"id\": \"f-sql\", \"type\": \"sast\"}",
                "nullify.allowlistFinding {\"id\": \"f-sql\", \"kind\": \"UserAssumeRisk\", \"reason\": \"Only a test\", \"type\": \"sast\"}",
                "nullify.createTicket {\"id\": \"f-sql\", \"type\": \"sast\"}",
                "nullify.fixFinding {\"id\": \"f-pr\", \"start\": true, \"type\": \"sast\"}",
            ),
            fake.runs.map { it.second }.filter { it.startsWith("nullify.") },
        )
    }

    fun `test tells the developer when the server does not answer or stops`() {
        val client = connect()
        data class Case(val id: String, val service: ServerFindingService, val want: String)
        listOf(
            Case(
                "f-hang", ServerFindingService(client, answerTime = 1.seconds),
                "Could not read the triage report. The nullify CLI did not finish in time.",
            ),
            Case(
                "f-crash", ServerFindingService(client),
                "Could not read the triage report. The nullify CLI failed. The language server stopped before it answered.",
            ),
        ).forEach { case ->
            balloons.clear()
            FindingActions(project, case.service).explain(Finding(case.id, FindingType.CODE, "SQL injection"))
            await("message for ${case.id}") { balloons.firstOrNull() }
            assertEquals(case.id, listOf(case.want), balloons)
        }
    }

    fun `test applies the fix of the server only to the text that it is for`() {
        val client = connect()
        val service = ServerFindingService(client)
        val finding = Finding("f-sql", FindingType.CODE, "SQL injection")
        val file = LocalFileSystem.getInstance().findFileByNioFile(repository.root.resolve("src/db.py"))!!
        val question = background { service.fix(finding, start = false) }
        assertEquals(FixAnswer.NeedsStart("Start a fix now?"), question)

        val stale = background { service.fix(finding, start = true) } as FixAnswer.Ready
        WriteCommandAction.runWriteCommandAction(project) { document(file).insertString(0, "# a new line\n") }
        assertEquals(0, background { FixReview(project, stale.root, stale.versionOf) { _, _, _, _ -> true }.review(stale.proposal) })

        val fresh = await("fix for the new text") {
            (background { service.fix(finding, start = true) } as FixAnswer.Ready)
                .takeIf { it.proposal.files.single().version == client.getDocumentVersion(document(file)) }
        }
        assertEquals(1, background { FixReview(project, fresh.root, fresh.versionOf) { _, _, _, _ -> true }.review(fresh.proposal) })
        assertEquals(
            "# a new line\nimport db\n\ndef find(db, name):\n    return db.execute(\"SELECT * FROM users WHERE name = ?\", (name,))\n",
            document(file).text,
        )
    }

    fun `test reads the argument of a finding command`() {
        listOf(
            Command("t", "c", listOf(mapOf("type" to "sast", "id" to "f-1"))) to Finding("f-1", FindingType.CODE, "Code finding"),
            Command("t", "c", listOf(mapOf("type" to "sast", "id" to "--yes"))) to null,
            Command("t", "c", listOf(mapOf("type" to "other", "id" to "f-1"))) to null,
            Command("t", "c", listOf("f-1")) to null,
            Command("t", "c", emptyList()) to null,
            Command("t", "c") to null,
        ).forEach { (command, want) -> assertEquals(want, findingOf(command)) }
    }
}
