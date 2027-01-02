#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
import argparse
import asyncio
import json
import os
import ssl
import subprocess
import tempfile
from pathlib import Path

from aiohttp import web
from playwright.async_api import async_playwright

from terminal import XTERM, Terminal


async def start_fixture(runner, home):
    key, pem = home / "key.pem", home / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            key,
            "-out",
            pem,
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        stderr=subprocess.PIPE,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem, key)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ctx).start()
    port = runner.addresses[0][1]
    host = f"127.0.0.1:{port}/api"
    (home / ".nullify").mkdir()
    login = dict(
        access_token="local-fixture",
        expires_at=4102444800,
        query_parameters={"githubOwnerId": "42"},
        installation="demo",
    )
    (home / ".nullify/hosts.json").write_text(json.dumps({host: {"tenant": "GitHub-42"}}))
    (home / ".nullify/credentials.json").write_text(
        json.dumps({host: login, host + "#GitHub-42": login})
    )
    return dict(NULLIFY_HOST=f"https://{host}", NULLIFY_CA_BUNDLE=str(pem))


class Fixture:
    def __init__(self):
        self.open_socket = asyncio.Event()
        self.chats = 0
        self.sent = []
        self.history = []
        self.work_requests = []
        self.discovery = []
        self.context_reads = []
        self.fail_posture = True
        self.assistant_requests = []
        self.agent_reads = []
        self.agent_writes = []

    async def handle(self, req):
        if req.path.endswith("/auth/tenants"):
            return web.json_response(dict(tenants=[dict(
                id="GitHub-42", displayName="demo", current=True,
                queryParameters={"githubOwnerId": "42"},
            )]))
        if req.path.endswith("/auth/ai-gateway/token"):
            return web.json_response(dict(token="fixture-voice-free", allowedModels=["demo"]))
        if req.path.endswith("/anthropic/v1/messages"):
            assert req.headers["X-Api-Key"] == "fixture-voice-free"
            messages = (await req.json())["messages"]
            self.assistant_requests.append(messages)
            last = messages[-1]["content"][0]
            if last.get("text") == "Which jobs are running?":
                block = dict(
                    type="tool_use", id="list", name="list_agent_sessions",
                    input=dict(state="running"),
                )
            elif last.get("text") == "Pause it":
                block = dict(
                    type="tool_use", id="pause", name="control_agent_session",
                    input=dict(session_id="agent1", action="pause"),
                )
            elif last.get("tool_use_id") == "list":
                assert "agent1" in last["content"]
                block = dict(type="text", text="Build is running.")
            else:
                assert last.get("tool_use_id") == "pause" and last["is_error"]
                assert "declined" in last["content"]
                block = dict(type="text", text="No change made.")
            return web.json_response(dict(content=[block], model="demo"))
        if req.path.endswith("/manager/agent-sessions"):
            self.agent_reads.append(req.query.get("group"))
            return web.json_response(dict(sessions=[dict(
                id="agent1", status="running", hostKind="sandbox",
                agentBackend="nullify", display=dict(title="Build"),
            )]))
        if "/manager/agent-sessions/" in req.path and req.method != "GET":
            self.agent_writes.append(req.path)
            return web.json_response({}, status=400)
        if req.path.endswith("/admin/installations"):
            return web.json_response(
                {
                    "installations": [
                        {
                            "name": "demo",
                            "provider": {"id": "GitHub", "github": {"ownerId": 42}},
                            "queryParameters": {"githubOwnerId": "42"},
                            "provisioningStatus": "ready",
                        }
                    ]
                }
            )
        if req.path.endswith("/admin/repositories"):
            self.context_reads.append(("lookup", req.query.get("search")))
            return web.json_response(
                dict(
                    repositories=[
                        dict(
                            owner="demo",
                            repository="project",
                            isEnrolled=True,
                            repositoryId="17",
                            defaultBranch="main",
                        )
                    ]
                )
            )
        if req.path.endswith("/context/repositories/17"):
            self.context_reads.append(("repo", req.query.get("preferUrl")))
            return web.json_response(
                dict(
                    repository=dict(
                        contextSummary=dict(
                            technicalSummary="Checkout API and settlement workers for the payments team."
                        ),
                        projects=[
                            dict(
                                name="Checkout API",
                                pathPrefix="services/checkout",
                                languages=["Go"],
                                description="Validates an order and creates the payment.",
                            ),
                            dict(
                                name="Settlement worker",
                                pathPrefix="workers/settlement",
                                languages=["Python"],
                                description="Reconciles daily payments.",
                            ),
                        ],
                        cloudAccounts=[
                            dict(accountId="payments-prod"),
                            dict(accountId="payments-test"),
                        ],
                        metadata=dict(generatedAt="2026-12-09T04:00:00Z"),
                        cacheKey="private-data",
                    )
                )
            )
        if req.path.endswith("/overview") and "/cloud-recon/accounts/" in req.path:
            account = req.path.split("/")[-2]
            self.context_reads.append(("network", account))
            if account != "payments-prod":
                return web.json_response({}, status=403)
            return web.json_response(
                dict(
                    overview=dict(
                        provider="AWS",
                        accountId=account,
                        scanStatus="completed",
                        discoveryCompleteness="partial",
                        graphGapsBlocking=1,
                        metadata=dict(completedAt="2026-12-10T07:30:00Z"),
                        exposure=dict(
                            criticalNetworkExposureCount=2,
                            publicDataStoreCount=0,
                            internetReachableServiceCount=7,
                            internetReachableFlowCount=9,
                            wideOpenCrossAccountCount=1,
                        ),
                        summary="private-data",
                    )
                )
            )
        if req.path.endswith("/admin/findings") and self.fail_posture:
            return web.json_response({}, status=503)
        if req.path.endswith("/manager/chat/general"):
            return web.json_response(
                dict(
                    chatId="general",
                    newChats=True,
                    localTools=True,
                    models=[
                        dict(id="sonnet-5.5", name="Sonnet 5.5", default=True),
                        dict(id="haiku-5.5", name="Haiku 5.5"),
                    ],
                )
            )
        if req.path.endswith("/manager/chat/sessions"):
            if req.method == "GET":
                start = 21 if req.query.get("nextToken") else 1
                return web.json_response(
                    dict(
                        sessions=[
                            dict(id=f"chat{i}", title=f"Demo chat {i:02}")
                            for i in range(start, start + 20)
                        ],
                        nextToken="second" if start == 1 else "",
                    )
                )
            self.chats += 1
            return web.json_response(dict(chatId=f"demo{self.chats}"))
        if req.path.endswith("/history"):
            chat = req.path.split("/")[-2]
            self.history.append(chat)
            return web.json_response(
                dict(messages=[dict(body=f"Saved message from {chat}", isNullify=True)])
            )
        if req.path.endswith("/actions"):
            return web.json_response(dict(actions=[]))
        if "/manager/action-items" in req.path or "/manager/campaigns" in req.path:
            self.work_requests.append((req.method, req.path.split("/manager/")[-1]))
            assert req.method == "GET"
        if req.path.endswith("/manager/action-items"):
            assert req.query["status"] == "OPEN" and req.query["sort"] == "priority"
            if req.query.get("teamId"):
                assert req.query["teamId"] == "Payments"
                assert req.query["pageSize"] == "1"
                if req.query["state"] in ("snoozed", "waiting"):
                    assert req.query["page"] == "1"
                    return web.json_response(dict(actionItems=[], numItems=0))
                assert req.query["state"] == "active"
                n = int(req.query["page"])
                assert n in (1, 2)
                return web.json_response(
                    dict(
                        actionItems=[
                            dict(
                                id=f"payments-{n}",
                                severity="High",
                                blocked=n == 2,
                                title="Confirm ownership"
                                if n == 2
                                else "Check release",
                                callerMayDecide=False,
                                teamId="Payments",
                            )
                        ],
                        numItems=2,
                    )
                )
            assert req.query["state"] == "waiting"
            return web.json_response(
                dict(
                    actionItems=[
                        dict(
                            id="A-102",
                            title="Confirm the repository owner",
                            severity="High",
                            teamId="Payments",
                            callerMayDecide=False,
                        ),
                        dict(
                            id="A-106",
                            title="Review the dependency update",
                            severity="Medium",
                            teamId="Core",
                            callerMayDecide=True,
                        ),
                    ],
                    numItems=2,
                )
            )
        if req.path.endswith("/manager/action-items/payments-2"):
            return web.json_response(
                dict(
                    actionItem=dict(
                        id="payments-2",
                        status="OPEN",
                        state="active",
                        blocked=True,
                        teamId="Payments",
                        callerMayDecide=False,
                        title="Confirm ownership",
                        detailedQuestion="Can the team confirm ownership of the payments repository before the scheduled release window?",
                    )
                )
            )
        if req.path.endswith("/manager/action-items/A-102"):
            return web.json_response(
                dict(
                    actionItem=dict(
                        id="A-102",
                        status="OPEN",
                        state="waiting",
                        callerMayDecide=False,
                        title="Confirm the repository owner",
                        detailedQuestion="Which team maintains this repository?",
                    )
                )
            )
        if req.path.endswith("/manager/action-items/A-106"):
            return web.json_response(
                dict(
                    actionItem=dict(
                        id="A-106",
                        status="OPEN",
                        state="waiting",
                        callerMayDecide=True,
                        teamId="Core",
                        title="Review the dependency update",
                        detailedQuestion="The failing build is now green. Is the dependency update ready for the next release?",
                        findings=[
                            dict(
                                findingId="F-42",
                                findingType="Dependencies",
                                title="Update the runtime",
                            )
                        ],
                        pullRequests=[
                            dict(
                                status="OPEN",
                                title="Update the runtime",
                                url="https://example.invalid/demo/pull/74",
                            )
                        ],
                    )
                )
            )
        if req.path.endswith("/manager/campaigns"):
            return web.json_response(
                dict(
                    campaigns=[
                        dict(
                            id="C-7",
                            title="Update payments dependencies",
                            status="ACTIVE",
                            endDate="2027-03-12",
                        )
                    ],
                    numItems=1,
                )
            )
        if req.path.endswith("/manager/campaigns/C-7"):
            return web.json_response(
                dict(
                    campaign=dict(
                        id="C-7",
                        title="Update payments dependencies",
                        status="ACTIVE",
                        endDate="2027-03-12",
                        summary="Upgrade the remaining runtime packages.",
                    ),
                    mappedFindings=[
                        dict(status="BACKLOG", hasOpenTicket=True),
                        dict(status="IN_PROGRESS", hasOpenAutoFixPR=True),
                        dict(status="RESOLVED"),
                    ],
                )
            )
        if req.path.endswith("/context/memories/search"):
            self.discovery.append(("memories", (await req.json())["query"]))
            return web.json_response(
                dict(
                    results=[
                        dict(
                            memory=dict(
                                id="M-7",
                                memoryType="Decision",
                                content="Payments uses a staged rollout for checkout.",
                            )
                        ),
                        dict(
                            memory=dict(
                                id="M-8",
                                memoryType="Ownership",
                                content="The Payments team owns the release checklist.",
                            )
                        ),
                    ]
                )
            )
        if req.path.endswith("/context/asset-graph/retrieve"):
            self.discovery.append(("assets", req.query["q"]))
            if req.query["q"] == "restricted":
                return web.json_response(
                    {"error": "insufficient permissions"}, status=403
                )
            return web.json_response(
                dict(
                    results=[
                        dict(
                            nodeId="R-18", nodeKind="repository", name="demo/payments"
                        ),
                        dict(
                            nodeId="L-31",
                            nodeKind="code_location",
                            text="demo/payments/src/checkout.go:18–47",
                        ),
                    ]
                )
            )
        if req.path.endswith("/context/vault/search"):
            self.discovery.append(("documents", (await req.json())["query"]))
            return web.json_response(
                dict(
                    results=[
                        dict(
                            documentId="D-9",
                            fileName="payments-runbook.pdf",
                            startPage=7,
                            endPage=8,
                            text="Checkout release checklist. Verify the canary metrics and confirm the on-call rotation before the rollout.",
                        )
                    ]
                )
            )
        if req.path.endswith("/admin/ticketing/tickets"):
            self.discovery.append(("tickets", req.query["q"]))
            return web.json_response(
                dict(
                    total=2,
                    tickets=[
                        dict(
                            id="T-24",
                            ticketIdentifier="PAY-24",
                            ticketTitle="Update payments dependencies",
                            ticketStatus="Open",
                            platform="Jira",
                            findingId="F-42",
                        ),
                        dict(
                            id="T-31",
                            ticketIdentifier="ENG-31",
                            ticketTitle="Confirm checkout ownership",
                            ticketStatus="Open",
                            platform="Linear",
                            findingId="F-86",
                        ),
                    ],
                )
            )
        if req.path.endswith("/admin/integrations/catalog"):
            self.discovery.append(("catalog", ""))
            return web.json_response(
                dict(
                    connectors=[
                        dict(
                            providerId=name.lower(),
                            displayName=name,
                            capability=category,
                            category=category,
                            status=status,
                        )
                        for name, category, status in [
                            ("Linear", "ticketing", "connected"),
                            ("Slack", "notifications", "connected"),
                            ("Jira", "ticketing", "connected"),
                            ("GitHub", "source control", "connected"),
                            ("Google Cloud", "cloud", "needs_attention"),
                            ("Asana", "ticketing", "not_connected"),
                        ]
                    ]
                )
            )
        if req.path.endswith("/admin/integrations/linear/teams"):
            self.discovery.append(("linear", ""))
            return web.json_response(
                dict(
                    teams=[
                        dict(id="T-1", key="PAY", name="Payments"),
                        dict(id="T-2", key="OPS", name="Operations"),
                    ]
                )
            )
        if req.path.endswith("/admin/integrations/slack/channels"):
            cursor = req.query.get("cursor", "")
            self.discovery.append(("slack", cursor))
            if cursor:
                return web.json_response(
                    dict(connected=True, channels=[dict(id="C3", name="releases")])
                )
            return web.json_response(
                dict(
                    connected=True,
                    nextCursor="next-page",
                    channels=[
                        dict(id="C1", name="payments", isMember=True),
                        dict(
                            id="C2",
                            name="payments-on-call",
                            isPrivate=True,
                            isMember=True,
                            description="omitted description",
                        ),
                    ],
                )
            )
        if req.path.endswith("/admin/findings"):
            body = (await req.json())["query"]
            if body.get("search"):
                self.discovery.append(("findings", body["search"]))
                return web.json_response(
                    dict(
                        total=1,
                        findings=[
                            dict(
                                id="F-42",
                                type="Code",
                                title="Dependency update pending",
                                repository="demo/payments",
                                severity="HIGH",
                            )
                        ],
                    )
                )
            filtered = body.get("priorityLabel") or body.get("pastSla")
            return web.json_response({"total": 1 if filtered else 2})
        if not req.path.endswith("/broadcast"):
            raise web.HTTPNotFound()
        await self.open_socket.wait()
        ws = web.WebSocketResponse()
        await ws.prepare(req)
        topic = ""
        async for msg in ws:
            a = msg.json()
            rid = a.get("requestId", "")

            if a["action"] == "subscribe":
                topic = "chat#" + a["runId"]

            async def frame(kind, topic=topic, rid=rid, **data):
                await ws.send_json(
                    dict(v=1, type=kind, topic=topic, data=dict(requestId=rid, **data))
                )

            if a["action"] == "subscribe":
                await frame("subscription.cursor")
            if a["action"] == "sendMessage":
                self.sent.append(a)
                await frame(
                    "chat.subagentStart",
                    taskId="task1",
                    status="In Progress",
                    taskName="Read action items",
                    description="The user (Demo, Admin) asks for open action items. List open action items using available tools. Be concise and include dashboard links.",
                )
                await asyncio.sleep(1.05)
                await frame(
                    "chat.subagentEnd",
                    taskId="task1",
                    status="In Progress",
                    summary="I found two waiting items. Confirm the repository owner and review the dependency update.",
                    durationMs=1000,
                )
                await frame(
                    "chat.response",
                    status="Finished",
                    messageId=rid,
                    message="**Two waiting items** are visible to your teams. The queue does not establish personal assignment.\n\n1. **Payments** · Confirm the repository owner.\n2. **Core** · Review the dependency update.\n\nUse `/inbox A-102` to see the first question and check your decision permission.",
                )
        return ws


async def run(browser, exe, output, before=False):
    fixture = Fixture()
    if before:
        fixture.open_socket.set()
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", fixture.handle)
    runner = web.AppRunner(app)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        env = dict(
            PATH=os.environ["PATH"],
            HOME=tmp,
            LANG="en_US.UTF-8",
            TERM="xterm-256color",
            COLORTERM="truecolor",
            NULLIFY_DISABLE_AUTOUPDATE="1",
        )
        env.update(await start_fixture(runner, home))
        project = home / "project"
        (project / "bin").mkdir(parents=True)
        (project / "bin/cli").symlink_to(exe)
        gh = project / "bin/gh"
        gh.write_text("""#!/bin/sh
case "$*" in
*assignee:@me*) echo '{"total_count":2,"items":[{"title":"High ticket","labels":[{"name":"p1"}],"html_url":"https://github.com/demo/api/issues/3"},{"title":"Restore CI","labels":[{"name":"P0"}],"html_url":"https://github.com/demo/api/issues/2"}]}'; exit ;;
esac
echo '{"total_count":2,"items":[{"title":"Autofix dependency","html_url":"https://github.com/demo/api/pull/21","user":{"login":"nullify[bot]"}},{"title":"Improve docs","html_url":"https://github.com/demo/docs/pull/34","user":{"login":"alex"}}]}'
""")
        gh.chmod(0o700)
        env["PATH"] = str(gh.parent) + os.pathsep + env["PATH"]
        for cmd in [
            ["init", "-q", "-b", "main"],
            ["remote", "add", "origin", "https://github.com/demo/project.git"],
        ]:
            subprocess.run(["git"] + cmd, cwd=project, env=env, check=True)

        t = Terminal(await browser.new_page(), output)
        try:
            env.pop("LINEAR_API_KEY", None)
            await t.start(project, env, 110, 30)
            await exercise(t, fixture, project, before)
        except Exception:
            if t.proc:
                await t.shot("failure")
                print(await t.screen())
            raise
        finally:
            fixture.open_socket.set()
            await t.close()
            await runner.cleanup()


async def exercise(t, fixture, project, before):
    await t.expect("No, chat without local tools")
    if before:
        await t.expect("● connected")
    await asyncio.sleep(0.55)
    await t.key("2")
    if not before:
        await t.expect("❯")
        await t.keys.type("early draft")
        screen = await t.expect("early draft")
        assert "Connecting" not in screen and "● connected" not in screen
        await t.shot("before-socket")
        fixture.open_socket.set()
        await t.expect("● connected")
        await t.expect("early draft")
        await t.key("Control+u")
    await t.expect("posture unavailable")
    fixture.fail_posture = False

    if not before:
        await t.expect("Restore CI")
        await t.expect("Autofix dependency")
        home = await t.expect("Click to fill")
        await t.shot("welcome")
        row = await t.row("Continue a chat")
        col = home.splitlines()[row - 1].index("Continue a chat") + 1
        await t.click(col, row)
        await t.expect("❯ /resume")
        await t.key("Control+Shift+Minus")
        await t.expect("Click to fill")

        await t.resize(52, 16)
        await t.expect("Quick start")
        await t.shot("compact")
        row = await t.row("Action items")
        await t.drag((3, row), (9, row))
        await t.expect("Ctrl+C to copy")
        await t.key("Escape")
        await t.click(16, row)
        await t.expect("❯ /inbox")
        await t.keys.type("--state active")
        await t.expect("❯ /inbox --state active")
        await t.shot("shortcut")
        await t.key("Control+u")
        await t.expect("Quick start")
        assert fixture.work_requests == [("GET", "action-items")] and not fixture.sent
        fixture.work_requests.clear()
        await t.resize(110, 30)
        await t.submit("/i")
        assert not (project / "NULLIFY.md").exists()
        await t.expect("❯ /init")
        await t.key("Enter")
        await t.expect("requires a trusted folder")
        assert not (project / "NULLIFY.md").exists()
        await t.submit("/model")
        await t.expect("Choose a model")
        await t.click(11, await t.row("Haiku 5.5"))
        await t.expect("❯ Haiku 5.5")
        await t.key("Escape")
        await t.expect("Auto (Sonnet 5.5)")
        await t.submit("/model")
        await t.click(11, await t.row("Sonnet 5.5 ·"))
        await t.expect("❯ Sonnet 5.5")
        await t.key("ArrowDown")
        await t.expect("❯ Haiku 5.5")
        await t.shot("model")
        await t.key("Enter")
        await t.expect("Haiku 5.5")
    await t.submit("What are my current action items?")
    await t.expect("Two waiting items")
    await t.shot("before" if before else "after")
    if before:
        return
    assert fixture.sent[-1]["modelId"] == "haiku-5.5"
    assert "Demo, Admin" not in await t.screen()

    await t.resize(52, 18)
    await t.expect("What are my current action items?")
    await t.expect("check your decision permission.")
    await t.expect("done ")
    await t.shot("narrow-chat")
    await t.resize(110, 30)

    await t.submit("/posture")
    await t.expect("important open")
    await t.expect("posture unavailable", absent=True)

    await t.submit("/inbox")
    await t.expect("Inbox · page 1")
    await t.click(15, await t.row("Medium · Review"))
    await t.expect("❯ Medium · Review")
    assert fixture.work_requests == [("GET", "action-items")]
    await t.shot("inbox")
    await t.expect("g GitHub PRs")
    await t.key("g")
    await t.expect("Autofix dependency")
    await t.key("Escape")
    await t.expect("❯ Medium · Review")
    assert fixture.work_requests == [("GET", "action-items")]
    await t.key("Enter")
    await t.expect("for the next release?")
    await t.expect("F-42")
    await t.expect("demo/pull/74")
    await t.shot("action-detail")
    await t.key("Escape")
    await t.expect("❯ Medium · Review")
    await t.key("Escape")
    row = await t.row("A-106")
    await t.drag((1, row), (42, row))
    await t.expect("Ctrl+C to copy")
    await t.shot("selection")
    await t.key("Escape")
    await t.key("F2")
    await t.expect("Terminal selection")
    await t.drag((1, row), (27, row))
    assert "A-106" in await t.page.evaluate("t.getSelection()")
    await t.key("F2")

    await t.resize(110, 17)
    await t.key("PageUp")
    await t.expect("lines above latest")
    row = await t.row("Two waiting items")
    await t.drag((5, row), (22, row))
    await t.expect("Ctrl+C to copy")
    await t.click(5, row)
    await t.expect("Ctrl+C to copy", absent=True)
    await t.expect("lines above latest")
    await t.key("End")
    await t.resize(110, 30)

    reads, prompts = list(fixture.work_requests), list(fixture.sent)
    await t.submit("/inbox reviews")
    await t.expect("PR reviews · page 1")
    await t.expect("Autofix dependency")
    await t.key("ArrowDown")
    await t.expect("@alex")
    await t.shot("reviews")
    await t.key("Enter")
    await t.expect("demo/docs/pull/34")
    await t.shot("review-detail")
    await t.key("Escape")
    await t.key("Escape")
    assert fixture.work_requests == reads and fixture.sent == prompts

    await t.submit("/find A-106")
    await t.expect("Matching lines")
    await t.key("Escape")
    await t.submit("/inbox A-102")
    await t.expect("View only")

    await t.resize(42, 10)
    await t.submit("/inbox --team Payments --state active --limit 1")
    await t.expect("❯ High · Check release")
    await t.key("ArrowRight")
    await t.expect("❯ Blocked · High · Confirm ownership")
    await t.shot("team-inbox")
    await t.key("Enter")
    await t.expect("Inbox · 1/1")
    await t.key("End")
    await t.expect("release window?")
    await t.key("Escape")
    await t.expect("Inbox · page 2")
    await t.key("r")
    await t.expect("Loading", absent=True)
    await t.key("Tab")
    await t.expect("snoozed · 0 visible · team Payments")
    await t.key("Enter")
    await t.expect("No items on this page.")
    await t.shot("empty-inbox")
    await t.key("Tab")
    await t.expect("waiting · 0 visible · team Payments")
    await t.key("Tab")
    await t.expect("❯ High · Check release")
    await t.key("ArrowRight")
    await t.expect("Inbox · page 2")
    await t.key("ArrowLeft")
    await t.expect("❯ High · Check release")
    await t.key("Escape")
    await t.resize(82, 18)
    await t.submit("/campaigns")
    await t.expect("Campaigns · page 1")
    await t.key("Enter")
    await t.expect("3 mapped findings")
    await t.expect("1 finding with an open autofix PR")
    await t.expect("1 finding with an open ticket")
    await t.shot("campaign")
    await t.key("Escape")
    await t.key("Escape")
    assert fixture.work_requests == [
        ("GET", path)
        for path in [
            "action-items",
            "action-items/A-106",
            "action-items/A-102",
            "action-items",
            "action-items",
            "action-items/payments-2",
            *(["action-items"] * 6),
            "campaigns",
            "campaigns/C-7",
        ]
    ]
    assert len(fixture.sent) == 1
    await t.resize(110, 30)

    await t.submit("/tickets")
    await t.expect("Restore CI")
    await t.expect("High ticket")
    await t.shot("assigned-tickets")
    await t.key("Escape")
    await t.submit("/reviews --help")
    await t.expect("/reviews [--page")
    await t.shot("filtered-help")
    await t.key("Escape")
    await t.keys.type("/")
    await t.expect("❯ /home")
    await t.key("ArrowDown")
    await t.expect("❯ /help")
    await t.key("ArrowDown")
    await t.expect("❯ /clear")
    await t.shot("slash")
    await t.key("Tab")
    await t.expect("❯ /clear")
    await t.key("Control+u")

    await t.keys.type("abc")
    await t.click(4, await t.row("❯ abc"))
    await t.keys.type("d")
    await t.expect("adbc")
    await t.key("Control+Shift+Minus")
    await t.expect("❯ abc")
    await t.key("Control+r")
    await t.expect("search:")
    await t.key("Escape")
    await t.keys.type("X")
    await t.expect("aXbc")
    await t.key("Control+c")

    await t.paste("prefix " * 17 + "\nTARGET")
    await t.keys.type("Z")
    await t.expect("TARGETZ")
    await t.resize(56, 12)
    await t.key("Control+Shift+Minus")
    await t.expect("TARGETZ", absent=True)
    await t.keys.type("X")
    await t.expect("TARGETX")
    await t.key("Control+c")
    await t.resize(110, 30)

    for i in range(12):
        (project / f"module{i:02}.go").touch()
    (project / "guide.md").touch()
    await t.paste("Compare @module")
    await t.expect("@module00.go")
    await t.key("PageDown")
    await t.expect("❯ @module08.go")
    await t.key("Tab")
    await t.expect("❯ Compare @module08.go")
    await t.key("Control+c")

    await t.paste("Review  before shipping.")
    await t.click(10, await t.row("❯ Review"))
    await t.keys.type("@gui")
    await t.expect("❯ @guide.md")
    await t.shot("file")
    await t.key("Tab")
    await t.keys.type("carefully ")
    await t.expect("Review @guide.md carefully before shipping.")
    await t.key("Control+c")

    await t.paste("/find @gui")
    await t.expect("❯ @guide.md")
    await t.key("Enter")
    await t.expect("❯ /find @guide.md")
    await t.key("Control+c")

    await t.paste(" ".join(f"word{i:02}" for i in range(49)))
    await t.expect("word48")
    row = await t.row("word00")
    await t.click(4, row)
    await t.keys.type("X")
    await t.expect("wXord00")
    await t.key("ArrowUp")
    await t.expect("word48")
    await t.shot("wrapped")
    await t.key("Control+c")

    await t.paste("\n".join(f"line {i:02}" for i in range(1, 17)))
    await t.resize(56, 10)
    await t.expect("line 16")
    await t.shot("small")
    await t.key("Control+c")

    await t.resize(82, 22)
    await t.submit("/sessions")
    await t.expect("Demo chat 01")
    await t.key("F3")
    await t.expect("F3 Home · F4 Sessions")
    await t.expect("Restore CI")
    await t.shot("session-home")
    await t.key("F4")
    await t.expect("Demo chat 01")
    for _ in range(19):
        await t.keys.press("ArrowDown")
    await t.expect("❯ Demo chat 20")
    await t.shot("resume")
    await t.key("PageDown")
    await t.expect("Demo chat 21")
    await t.resize(42, 10)
    await t.click(11, await t.row("Demo chat 23"))
    await t.expect("❯ Demo chat 23")
    await t.shot("resume-click")
    await t.mouse.wheel(0, -60)
    await t.expect("❯ Demo chat 22")
    await t.keys.type("03")
    await t.expect("No matching chats on this page")
    await t.key("Enter")
    await t.expect("No matching chats on this page")
    await t.key("ArrowLeft")
    await t.expect("❯ Demo chat 03")
    await t.shot("resume-filter")
    await t.key("Control+u")
    await t.expect("❯ Demo chat 01")
    await t.paste("chat12")
    await t.expect("❯ Demo chat 12")
    await t.key("Escape")
    await t.expect("Saved chats", absent=True)
    assert not fixture.history

    await t.resize(82, 22)
    await t.submit("/resume")
    await t.click(11, await t.row("Demo chat 03"))
    await t.expect("❯ Demo chat 03")
    await t.key("Enter")
    await t.expect("Saved message from chat3")
    assert fixture.history == ["chat3"]
    assert len(fixture.sent) == 1
    await t.shot("resumed")

    old = fixture.chats
    await t.submit("/c")
    assert fixture.chats == old
    await t.key("Control+c")
    await t.submit("/clear")
    await t.expect("Saved message from chat3", absent=True)
    await t.submit("/export check.md")
    await t.expect("Nothing to export")
    assert not (project / "check.md").exists()
    await discovery(t, fixture)


async def discovery(t, fixture):
    sent = len(fixture.sent)
    await t.resize(92, 22)
    await t.submit("/search payments")
    await t.expect("Search · All")
    await t.expect("❯ Memories · Payments")
    await t.shot("search")
    await t.click(14, await t.row("Documents · Checkout"))
    await t.expect("❯ Documents")
    await t.key("Enter")
    await t.expect("Pages 7–8")
    await t.expect("before the rollout.")
    await t.shot("document")
    await t.key("Escape")
    await t.expect("❯ Documents")
    for source in ["Memories", "Assets", "Findings", "Documents", "All"]:
        await t.key("Tab")
        await t.expect("Search · " + source)
    assert sorted(fixture.discovery) == [
        (key, "payments") for key in ["assets", "documents", "findings", "memories"]
    ]
    await t.key("Escape")
    await t.expect("Search · All", absent=True)
    await t.submit("/search --source tickets checkout")
    await t.expect("Search · Tickets")
    await t.key("ArrowDown")
    await t.expect("Finding F-86")
    await t.shot("tickets")
    await t.key("Escape")
    await t.submit("/integrations")
    await t.expect("❯ Connected · Linear")
    await t.click(12, await t.row("Connected · Slack"))
    await t.expect("❯ Connected · Slack")
    await t.expect("Connected 4   Needs attention 1   Failing 0")
    await t.expect("/integrations slack")
    await t.shot("connections")
    assert fixture.discovery[4:] == [("tickets", "checkout"), ("catalog", "")]
    await t.key("Enter")
    await t.resize(46, 12)
    await t.expect("Slack channels · page 1")
    await t.key("ArrowDown")
    await t.expect("❯ Private · #payments-on-call")
    assert "omitted description" not in await t.screen()
    await t.shot("slack")
    await t.key("ArrowRight")
    await t.expect("❯ Public · #releases")
    await t.key("ArrowLeft")
    await t.expect("❯ Public · #payments")
    await t.key("Escape")
    await t.expect("❯ Connected · Slack")
    await t.key("ArrowUp")
    await t.key("Enter")
    await t.expect("❯ PAY · Payments")
    await t.shot("linear")
    assert fixture.discovery[4:] == [
        ("tickets", "checkout"),
        ("catalog", ""),
        ("slack", ""),
        ("slack", "next-page"),
        ("slack", ""),
        ("linear", ""),
    ]
    await t.key("Escape")
    await t.expect("❯ Connected · Linear")
    await t.key("Escape")
    await t.resize(92, 22)
    await t.submit("/search restricted")
    await t.expect("Assets · Permission denied")
    await t.expect("❯ Memories")
    await t.key("Tab")
    await t.expect("Search · Memories")
    await t.key("Tab")
    await t.expect("Search · Assets")
    await t.expect("Permission denied")
    assert "No matches" not in await t.screen()
    await t.shot("denied")
    assert sorted(fixture.discovery[10:]) == [
        (key, "restricted") for key in ["assets", "documents", "findings", "memories"]
    ]
    assert len(fixture.sent) == sent
    await t.key("Escape")
    await t.expect("Search · Assets", absent=True)
    await t.resize(100, 24)
    await t.expect("╭" + "─" * 98 + "╮")
    await t.submit("/clear")
    await t.expect("Click to fill")
    await t.shot("shortcuts")
    home = await t.expect("Repo context")
    row, line = next(
        (i, line)
        for i, line in enumerate(home.splitlines(), 1)
        if "Repo context" in line
    )
    await t.click(line.index("Repo context") + 1, row)
    await t.expect("❯ /repo")
    assert not fixture.context_reads
    await t.key("Enter")
    await t.expect("Repository · demo/project")
    await t.click(12, await t.row("Project · Checkout API"))
    await t.expect("❯ Project · Checkout API")
    await t.shot("repo")
    await t.key("Enter")
    await t.expect("Validates an order")
    await t.shot("project")
    await t.key("Escape")
    await t.click(12, await t.row("Network · payments-prod"))
    await t.expect("❯ Network · payments-prod")
    assert fixture.context_reads == [("lookup", "project"), ("repo", "true")]
    await t.key("Enter")
    await t.expect("2 · High or critical exposures")
    await t.expect("Coverage partial")
    assert "private-data" not in await t.screen()
    await t.shot("network")
    await t.resize(48, 13)
    await t.key("End")
    await t.expect("❯ 1 · Blocking coverage gaps")
    await t.shot("coverage")
    await t.key("Enter")
    await t.expect("Resolve coverage gaps")
    await t.key("Escape")
    await t.key("Escape")
    await t.expect("❯ Network · payments-prod")
    await t.key("ArrowDown")
    await t.key("Enter")
    await t.expect("Access denied")
    await t.key("Escape")
    await t.expect("Ask Nullify")
    await t.resize(90, 22)
    await t.submit("/network payments-prod")
    await t.expect("2 · High or critical exposures")
    assert fixture.context_reads[2:] == [
        ("network", "payments-prod"),
        ("network", "payments-test"),
        ("network", "payments-prod"),
    ]
    assert len(fixture.sent) == sent

    await t.key("Control+Space")
    await t.expect("Alt+F agents")
    await t.submit("Which jobs are running?")
    await t.expect("Build is running.")
    assert "running" in fixture.agent_reads
    await t.shot("assistant")
    await t.submit("Pause it")
    await t.expect("Review Assistant action")
    await t.expect("control_agent_session")
    await t.shot("assistant-review")
    await t.key("Escape")
    await t.expect("No change made.")
    assert len(fixture.assistant_requests) == 4
    assert fixture.assistant_requests[-1][0]["content"][0]["text"] == "Which jobs are running?"
    assert not fixture.agent_writes
    await t.key("Escape")
    await t.expect("2 · High or critical exposures")
    await t.key("Escape")
    await t.expect("Ask Nullify")
    await t.paste("ordinary draft")
    t.send("\x1b[32;6u")
    await t.resize(42, 10)
    await t.expect("No change made.")
    await t.paste("assistant draft")
    await t.expect("assistant draft")
    await t.expect("/agents")
    await t.shot("assistant-compact")
    await t.key("Escape")
    await t.expect("❯ ordinary draft")
    await t.key("F6")
    await t.expect("assistant draft")
    await t.page.evaluate("() => { t.options.macOptionIsMeta = true }")
    await t.key("Alt+v")
    await t.expect("/voice start or F8")
    await t.expect("Send microphone audio")
    await t.shot("assistant-microphone")
    await t.key("Escape")
    await t.expect("/voice start or F8", absent=True)
    await t.expect("Send microphone audio", absent=True)
    await t.expect("❯ ordinary draft")
    await t.resize(90, 22)
    await t.key("F6")
    await t.expect("assistant draft")
    await t.expect("Send microphone audio", absent=True)
    await t.key("Home")
    await t.key("Alt+f")
    await t.paste("!")
    await t.expect("assistant! draft")
    await t.key("End")
    await t.key("Control+u")
    await t.expect("Alt+F agents")
    await t.key("Alt+f")
    await t.expect("Build")
    await t.expect("RUNNING")
    await t.shot("assistant-fleet")
    await t.key("Escape")
    await t.expect("❯ ordinary draft")
    await t.key("Control+Space")
    await t.expect("Alt+F agents")
    await t.submit("/agents")
    await t.expect("RUNNING")
    assert len(fixture.sent) == sent and len(fixture.assistant_requests) == 4


async def main():
    parser = argparse.ArgumentParser(
        description="Exercise the Nullify CLI in a browser terminal."
    )
    parser.add_argument("--binary", type=Path, default=Path("bin/cli"))
    parser.add_argument(
        "--baseline",
        type=Path,
        help="Also capture the same question in an older build.",
    )
    args = parser.parse_args()
    for exe in (args.binary, args.baseline):
        if exe and not (exe.is_file() and os.access(exe, os.X_OK)):
            parser.error(f"Missing executable {exe}. Build the CLI with make build.")
    if not (XTERM / "lib/xterm.js").is_file():
        parser.error(
            "Install @xterm/xterm@6.0.0 under bin/tui as described in SKILL.md."
        )
    if not __debug__:
        parser.error("Enable Python assertions for this test.")

    output = Path(tempfile.mkdtemp(prefix="run-", dir="bin/tui"))
    print(f"Captures: {output}", flush=True)
    async with async_playwright() as pw:
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        browser = await pw.chromium.launch(
            executable_path=chrome if chrome.exists() else None
        )
        try:
            if args.baseline:
                await run(browser, args.baseline.resolve(), output, before=True)
            await run(browser, args.binary.resolve(), output)
        finally:
            await browser.close()
    print(f"PASS terminal replay: {output}")


if __name__ == "__main__":
    asyncio.run(main())
