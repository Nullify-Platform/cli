package ai.nullify.ide.core

import java.nio.file.Path
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

private val ROOT = Path.of("/repository")

class ParsingTest {
    @Test
    fun `reads open findings and skips the rest`() {
        val page = parseFindings(
            parseJson(
                """{"total": 9, "truncated": true, "findings": [
                {"id":"a","type":"Code","title":"raw","aiTitle":"SQL\n injection","severity":"HIGH","priorityLabel":"LOW",
                 "effectivePriority":"urgent","filePath":"./src//db.go","startLine":4,"endLine":2,"cwe":"CWE-89",
                 "ruleId":"go.sqli","triageEnd":"2026"},
                {"id":"b","type":"Dependencies","packageFilePath":"go.mod","line":3,"package":"x"},
                {"id":"c","type":"Code","isResolved":true},
                {"id":"d","type":"Code","isAllowlisted":true},
                {"id":"e","type":"Unheard"},
                {"id":"--type","type":"Code"},
                "text", null]}""",
            ),
            ROOT,
        )
        val want = listOf(
            Finding(
                "a", FindingType.CODE, "SQL injection", Severity.HIGH, Priority.URGENT, "src/db.go", 4, 4, "CWE-89",
                triaged = true, root = ROOT,
            ),
            Finding("b", FindingType.DEPENDENCY, "Untitled finding", path = "go.mod", startLine = 3, endLine = 3, packageName = "x", root = ROOT),
        )
        assertEquals(FindingsPage(want, 9, true), page)
    }

    @Test
    fun `refuses output that is not a findings list`() {
        listOf("", "null", "[]", "{}", "not json", "{").forEach { output ->
            val error = assertThrows(output, CliException::class.java) { parseFindings(parseJson(output), ROOT) }
            assertEquals(output, CliErrorKind.BAD_OUTPUT, error.kind)
        }
    }

    @Test
    fun `keeps paths in the repository`() {
        listOf(
            "src/a.go" to "src/a.go", "./src/../b.go" to "b.go", "/src/a.go" to "src/a.go", "src\\a.go" to "src/a.go",
            "../a.go" to "", "src/../../a.go" to "", "" to "", "." to "",
        ).forEach { (path, want) -> assertEquals(path, want, normalizeRepoPath(path)) }
    }

    @Test
    fun `groups and filters findings by priority`() {
        val low = Finding("low", FindingType.CODE, "l", priority = Priority.LOW)
        val medium = Finding("m", FindingType.CLOUD, "m", Severity.MEDIUM, Priority.URGENT)
        val critical = Finding("c", FindingType.CODE, "c", Severity.CRITICAL, Priority.URGENT)
        val falsePositive = Finding("f", FindingType.CODE, "f", priority = Priority.FALSE_POSITIVE)
        val all = listOf(low, medium, critical, falsePositive)
        listOf(
            FindingFilter() to mapOf(Priority.URGENT to listOf(critical, medium), Priority.LOW to listOf(low)),
            FindingFilter(types = setOf(FindingType.CLOUD)) to mapOf(Priority.URGENT to listOf(medium)),
            FindingFilter(setOf(Priority.FALSE_POSITIVE)) to mapOf(Priority.FALSE_POSITIVE to listOf(falsePositive)),
        ).forEach { (filter, want) ->
            assertEquals(want, filter.group(all))
            assertEquals(want.keys.toList(), filter.group(all).keys.toList())
        }
    }

    @Test
    fun `reads the sign-in state`() {
        listOf(
            """{"authenticated":true,"host":"acme.nullify.ai","org":"acme"}""" to Account(true, "acme.nullify.ai", "acme"),
            """{"authenticated":false,"host":"acme.nullify.ai","error":"expired"}""" to
                Account(false, "acme.nullify.ai", reason = "expired"),
            """{"authenticated":true}""" to Account(false),
            """{"authenticated":"true","host":"h"}""" to Account(false, "h"),
            "" to Account(false, reason = "unreadable whoami output"),
        ).forEach { (output, want) -> assertEquals(output, want, parseWhoami(parseJson(output))) }
    }

    @Test
    fun `works out the dashboard address`() {
        listOf(
            Triple("acme", "", "https://app.acme.nullify.ai"),
            Triple("https://api.acme.nullify.ai/", "", "https://app.acme.nullify.ai"),
            Triple("api.nullify.ai", "", "https://app.nullify.ai"),
            Triple("api.nullify.corp.example", "", "https://nullify.corp.example"),
            Triple("corp.example/nullify/api", "", "https://corp.example/nullify"),
            Triple("acme", "https://dash.example/", "https://dash.example"),
            Triple("acme", "http://dash.example", null),
            Triple("bad host", "", null),
        ).forEach { (host, override, want) -> assertEquals(host, want, dashboardUrl(host, override)) }
        assertEquals("https://app.nullify.ai/findings?id=a%3Ab", findingUrl("https://app.nullify.ai", "a:b"))
    }

    @Test
    fun `accepts the hosts of the CLI`() {
        listOf(
            "acme" to true, "acme.nullify.ai" to true, "https://nullify.corp.example:8443/api" to true, "-x" to false,
            "a b" to false, "a?b" to false, "http://a" to false,
        ).forEach { (host, want) -> assertEquals(host, want, isValidHost(host)) }
    }

    @Test
    fun `reads the repository name from a remote`() {
        listOf(
            "git@github.com:acme/api.git" to "acme/api",
            "https://user:token@github.com/acme/api.git" to "acme/api",
            "ssh://git@gitlab.example.com:2222/group/sub/api" to "sub/api",
            "https://github.com/acme/api/" to "acme/api",
            "https://github.com/api" to "",
            "/srv/git/acme/api.git" to "",
            "" to "",
        ).forEach { (remote, want) -> assertEquals(remote, want, repositoryName(remote)) }
    }

    @Test
    fun `reads a review and its secrets`() {
        val outcome = parseReview(
            parseJson(
                """{"finished":true,"summary":"s","notChecked":"n","findings":[
                {"file":"a.go","line":7,"severity":"HIGH","title":"Bad","explanation":"why","exploit":"how"},
                {"file":"../x","line":1}],"localSecrets":[{"file":"b.env","line":0,"rule":"aws"}]}""",
            ),
        )
        val want = listOf(
            ReviewIssue("a.go", 7, Severity.HIGH, "Bad", "why\n\nhow"),
            ReviewIssue("b.env", 1, Severity.HIGH, "A secret is on an added line", "Remove it and rotate it before you push."),
        )
        assertEquals(ReviewOutcome(true, "s", "n", want), outcome)
    }

    @Test
    fun `keeps the issues of a review that did not finish`() {
        val partial = """{"finished":false,"summary":"s","findings":[{"file":"a.go","line":7,"severity":"HIGH","title":"Bad"}]}"""
        val issues = listOf(ReviewIssue("a.go", 7, Severity.HIGH, "Bad", ""))
        listOf(
            ProcessResult(1, partial.replace("false", "true"), "") to ReviewOutcome(true, "s", "", issues),
            ProcessResult(3, partial, "Error: not finished") to ReviewOutcome(false, "s", "", issues),
        ).forEach { (result, want) -> assertEquals(want, reviewOutcome(result)) }

        listOf(
            ProcessResult(3, "", "Error: dial tcp") to CliErrorKind.NETWORK,
            ProcessResult(3, "{\"finished\":", "Error: dial tcp") to CliErrorKind.NETWORK,
            ProcessResult(2, partial, "Error: sign in") to CliErrorKind.AUTH,
            ProcessResult(0, "", "") to CliErrorKind.BAD_OUTPUT,
        ).forEach { (result, want) ->
            assertEquals(want, assertThrows(CliException::class.java) { reviewOutcome(result) }.kind)
        }
    }

    @Test
    fun `shows only the parts of a triage that are for a reader`() {
        val finding = Finding("a", FindingType.CODE, "Title", Severity.HIGH, Priority.URGENT, "a.go", 3)
        val report = triageReport(
            finding,
            parseJson(
                """{"finding":{"triage":{"title":"<b>Better</b>","descriptionSummary":"found","agentThoughts":"internal",
                "impact":{"label":"VERY_HIGH","description":"bad","confidence":"HIGH","unknowns":["x"]},
                "investigationConfidence":"LOW","investigationUnknowns":["y"]}}}""",
            ),
        )
        assertEquals(
            listOf(
                ReportSection("What Nullify found", listOf("found")),
                ReportSection("Impact", listOf("Very high", "bad", "Confidence: high."), listOf("Not known: x")),
                ReportSection("How sure Nullify is", listOf("Investigation confidence: low."), listOf("Not checked: y")),
            ),
            report.sections,
        )
        assertEquals(listOf("Priority: Urgent", "High severity", "Code", "a.go:3"), report.facts)
        assertFalse(report.toHtml().contains("<b>"))
        assertFalse(report.toHtml().contains("internal"))
    }
}
