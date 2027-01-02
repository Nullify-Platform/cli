package ai.nullify.ide

import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.testFramework.PsiTestUtil
import java.nio.file.Files

class FindingServiceTest : NullifyTestCase() {
    fun `test a fix runs in the repository of the finding and not in that of the open file`() {
        NullifySettings.getInstance().state.showInEditor = false
        nullify.refreshFindings()
        val loaded = await("findings") { nullify.findings.value as? FindingsState.Loaded }
        val finding = loaded.page.find("f-sql")!!

        val other = TestRepository(Files.createDirectory(repository.root.resolve("web")), "git@github.com:acme/web.git")
        other.write("src/db.py", "import db\n")
        val files = LocalFileSystem.getInstance()
        PsiTestUtil.addContentRoot(module, files.refreshAndFindFileByNioFile(other.root)!!)
        val open = files.refreshAndFindFileByNioFile(other.root.resolve("src/db.py"))!!
        FileEditorManager.getInstance(project).openFile(open, true)
        assertEquals("acme/web", background { nullify.activeRepository() }?.name)

        val answer = background { CliFindingService(project).fix(finding, start = false) } as FixAnswer.Ready
        assertEquals(repository.root, answer.root)
        assertEquals(repository.root.toString() to "findings fix-diff --type=sast -o json -- f-sql", fake.runs.last())
    }
}
