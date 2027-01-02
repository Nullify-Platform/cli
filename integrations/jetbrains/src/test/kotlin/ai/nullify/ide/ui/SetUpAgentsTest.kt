package ai.nullify.ide.ui

import ai.nullify.ide.NullifyTestCase
import ai.nullify.ide.core.CodingAgent
import ai.nullify.ide.core.IntegrationScope

class SetUpAgentsTest : NullifyTestCase() {
    private fun setUp(agent: CodingAgent, scope: IntegrationScope, agree: Boolean = true): Set<CodingAgent> {
        var offered = emptySet<CodingAgent>()
        val agents = SetUpAgents(
            project,
            { integrations, _ ->
                offered = integrations.agents
                AgentChoice(listOf(agent), scope)
            },
            { agree },
        )
        background { agents.run() }
        return offered
    }

    fun `test sets up the scope that the developer selects and says when it adds no checks`() {
        val done = "Nullify is set up for Junie. Start each agent again to use it."
        data class Case(val scope: IntegrationScope, val agree: Boolean, val runs: List<String>, val balloons: List<String>)
        listOf(
            Case(
                IntegrationScope.USER, true,
                listOf("integrate --help", "integrate junie --scope=user --dry-run", "integrate junie --scope=user --yes"),
                listOf(done),
            ),
            Case(
                IntegrationScope.PROJECT, true,
                listOf("integrate --help", "integrate junie --scope=project --dry-run", "integrate junie --scope=project --yes"),
                listOf("$done<br>No checks were added for Junie. To add them, set up the coding agents again for your user account."),
            ),
            Case(
                IntegrationScope.USER, false,
                listOf("integrate --help", "integrate junie --scope=user --dry-run"),
                emptyList(),
            ),
        ).forEach { case ->
            balloons.clear()
            val before = fake.runs.size
            setUp(CodingAgent.JUNIE, case.scope, case.agree)
            assertEquals(case.toString(), case.runs, fake.runs.drop(before).map { it.second })
            assertEquals(case.toString(), case.balloons, balloons)
        }
    }

    fun `test offers only the agents that the CLI can set up`() {
        assertEquals(
            setOf(CodingAgent.JUNIE, CodingAgent.CLAUDE_CODE, CodingAgent.CURSOR, CodingAgent.OPENCODE),
            setUp(CodingAgent.CURSOR, IntegrationScope.USER),
        )
        fake.downgrade()
        balloons.clear()
        assertEquals(setOf(CodingAgent.CLAUDE_CODE, CodingAgent.CURSOR), setUp(CodingAgent.CURSOR, IntegrationScope.USER))
        val want = "Nullify is set up for Cursor. Start each agent again to use it.<br>No checks were added for Cursor. " +
            "Run &quot;nullify update&quot; and set up the coding agents again to add them."
        assertTrue(balloons.toString(), want in balloons)
    }
}
