package ai.nullify.ide

import ai.nullify.ide.core.CliErrorKind
import ai.nullify.ide.core.CliException
import ai.nullify.ide.core.Commands
import ai.nullify.ide.core.Repository
import com.intellij.ide.trustedProjects.TrustedProjects

class TrustTest : NullifyTestCase() {
    fun `test an untrusted project starts nothing in its folder`() {
        TrustedProjects.setProjectTrusted(project, false)
        val folder = repository.root
        listOf<suspend () -> Any?>(
            { nullify.json(Commands.findings("acme/api", 1), folder) },
            { nullify.output(Commands.chat) },
            { nullify.gitText(folder, "status") },
            { nullify.reviewChanges(Repository(folder, "acme/api")) },
            { nullify.gitChecks() },
            { nullify.repositories() },
        ).forEach { run ->
            val error = generateSequence(runCatching { background(run) }.exceptionOrNull()) { it.cause }.last()
            assertEquals(CliErrorKind.UNTRUSTED, (error as CliException).kind)
        }
        nullify.refreshFindings()
        assertEquals(FindingsState.Untrusted, await("state") { nullify.findings.value as? FindingsState.Untrusted })
        assertEquals(NullifyApplication.HOME, nullify.folder())
        assertEquals(emptyList<Pair<String, String>>(), fake.runs)
    }

    fun `test a trusted project reads its findings`() {
        nullify.refreshFindings()
        val loaded = await("findings") { nullify.findings.value as? FindingsState.Loaded }
        assertEquals("acme/api", loaded.repository.name)
        assertEquals(listOf("f-sql", "f-dep", "f-log", "f-low"), loaded.page.findings.map { it.id })
        assertEquals(
            repository.root.toString() to "findings list --status=open --repo=acme/api --limit=500 -o json",
            fake.runs.last(),
        )
    }

    fun `test a review keeps its issues`() {
        val outcome = background { nullify.reviewChanges(Repository(repository.root, "acme/api")) }
        assertEquals(listOf("src/db.py" to 4), outcome.issues.map { it.path to it.startLine })
        assertEquals(outcome, nullify.review.value?.outcome)
    }

    fun `test a review that did not finish keeps its issues`() {
        repository.write("stops.txt", "")
        val outcome = background { nullify.reviewChanges(Repository(repository.root, "acme/api")) }
        assertEquals(listOf("src/db.py" to 4), outcome.issues.map { it.path to it.startLine })
        assertFalse(outcome.finished)
        assertEquals(outcome, nullify.review.value?.outcome)
    }
}
