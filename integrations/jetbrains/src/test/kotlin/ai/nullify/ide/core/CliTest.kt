package ai.nullify.ide.core

import java.nio.file.Path
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class CliTest {
    @Test
    fun `maps exit codes to error kinds`() {
        data class Case(val code: Int, val stderr: String, val want: CliErrorKind)
        listOf(
            Case(2, "Error: run nullify auth login", CliErrorKind.AUTH),
            Case(3, "Error: API error 403: forbidden", CliErrorKind.ACCESS),
            Case(3, "Error: API error 404: no finding", CliErrorKind.NOT_FOUND),
            Case(3, "Error: dial tcp: timeout", CliErrorKind.NETWORK),
            Case(4, "Error: unknown flag", CliErrorKind.USAGE),
            Case(1, "Error: this needs the security admin role", CliErrorKind.FAILED),
            Case(1, "Error: requires an admin role", CliErrorKind.ACCESS),
            Case(137, "", CliErrorKind.FAILED),
        ).forEach { assertEquals(it.toString(), it.want, classifyExit(it.code, it.stderr)) }
    }

    @Test
    fun `cleans the error output`() {
        assertEquals("not found", errorDetail("Error: not found\n"))
        assertEquals("b c d e", errorDetail("a\nb\n\nc\nd\ne\n"))
        assertEquals("safe text", errorDetail("safe\u202E \u001Btext"))
    }

    @Test
    fun `finds the CLI only in absolute folders`() {
        data class Case(val setting: String, val path: String, val files: Set<String>, val want: String?)
        val brew = "/opt/homebrew/bin/nullify"
        listOf(
            Case("", "/usr/bin:/home/me/bin", setOf("/home/me/bin/nullify", brew), "/home/me/bin/nullify"),
            Case("", "/usr/bin", setOf(brew), brew),
            Case("", ".:bin:", setOf("nullify", "./nullify", "bin/nullify"), null),
            Case(" /custom/nullify ", "/usr/bin", setOf("/custom/nullify", "/usr/bin/nullify"), "/custom/nullify"),
            Case("/custom/nullify", "/usr/bin", setOf("/usr/bin/nullify"), null),
            Case("tools/nullify", "/usr/bin", setOf("tools/nullify", "/usr/bin/nullify"), null),
            Case("nullify", "/usr/bin", setOf("/usr/bin/nullify"), null),
        ).forEach { case ->
            val found = resolveExecutable(case.setting, case.path, listOf(Path.of("/opt/homebrew/bin")), false) {
                it.toString() in case.files
            }
            assertEquals(case.toString(), case.want, found?.toString())
        }
    }

    @Test
    fun `reports a failed run`() {
        val cli = Cli({ Path.of("/bin/nullify") }) { ProcessResult(3, "", "Error: API error 403") }
        val error = assertThrows(CliException::class.java) { runBlocking { cli.output(Commands.whoami, Path.of("/")) } }
        assertEquals(CliErrorKind.ACCESS, error.kind)
    }

    @Test
    fun `reports a missing CLI and starts nothing`() {
        val cli = Cli({ null }) { error("a process started") }
        val error = assertThrows(CliException::class.java) { runBlocking { cli.output(Commands.whoami, Path.of("/")) } }
        assertEquals(CliErrorKind.MISSING, error.kind)
    }
}
