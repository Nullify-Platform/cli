#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
"""Run the `nullify agent` commands in a real terminal against a fixture with the agent session contract."""

import argparse
import asyncio
import base64
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from aiohttp import WSMsgType, web
from playwright.async_api import async_playwright

sys.path.insert(0, str(Path(".agents/skills/test-cli-tui/scripts").resolve()))
from replay import Fixture, start_fixture
from terminal import XTERM, Terminal

SESSION = "01JFQ3Y0A1B2C3D4E5F6G7H8J9"
REQUEST = "01JFQ3ZK5M6N7P8Q9R0S1T2V3W"
NOW = "2026-12-24T08:00:00Z"
EVENT_TIME = "01MAKH0T00"
COMMAND = "go test ./internal/login/... && git push origin fix/login-retry"
ATTACK = b"\x1b]0;evil title\x07\x1b]52;c;ZXZpbA==\x07\x1b[6n\x1b[c"


class AgentFixture(Fixture):
    def __init__(self):
        super().__init__()
        self.starts = []
        self.answers = []
        self.commands = []
        self.inputs = b""
        self.events = [
            self.update({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "I found the cause: the retry reuses a closed response body.\x1b]0;evil\x07"}}),
            self.update({"sessionUpdate": "tool_call", "toolCallId": "t1", "title": "login/retry.go", "status": "completed", "rawOutput": "1 file changed, 6 insertions(+), 2 deletions(-)", "_meta": {"nullify": {"tool_name": "Edit"}}}),
        ]

    def update(self, data, kind="session.update"):
        self.count = getattr(self, "count", 0) + 1
        return {"id": f"{EVENT_TIME}{self.count:016d}", "type": kind, "createdAt": NOW, "source": {"epoch": "1", "seq": self.count}, "data": data}

    def session(self):
        waiting = bool(self.starts) and not self.answers
        ended = bool(self.answers)
        status = "Waiting for you" if waiting else "Completed" if ended else "Running"
        return {
            "id": SESSION, "tenantId": "t", "status": "completed" if ended else "running", "mode": "coding",
            "agentBackend": "nullify", "hostKind": "sandbox", "hostLabel": "Nullify sandbox", "repoName": "demo/project",
            "needsMe": waiting, "waiting": waiting, "controlledByMe": False, "capabilities": [] if ended else ["pty", "pause", "takeover"],
            "viewerCan": ["view", "watch", "message", "input", "answer", "cancel"] + (["publish"] if ended else []),
            "owner": {"kind": "user", "id": "u1", "name": "Ada"}, "origin": {"kind": "cli"}, "display": {"title": "Fix the flaky login test", "status": status},
            "budgetLimitCents": 500, "ttlSeconds": 3600, "tokenSource": "nullify", "createdAt": NOW, "updatedAt": NOW,
            "spend": {"usdMicros": 420000}, "diffSummary": "1 file changed, 6 insertions(+), 2 deletions(-)",
            "openRequests": [self.request()] if waiting else [],
        }

    def request(self):
        return {
            "id": REQUEST, "title": "Run a command", "detailedQuestion": "Allow the agent to run this command?", "answerType": "single_choice",
            "toolCall": json.dumps({"tool_name": "Bash", "input": {"command": COMMAND + "\x1b[2K", "timeout": 120}}),
            "answerSpec": {"options": [
                {"id": "once", "label": "Allow once", "kind": "allow_once"},
                {"id": "always", "label": "Always allow Bash", "kind": "allow_always"},
                {"id": "reject", "label": "Reject", "kind": "reject_once"},
            ]},
        }

    async def handle(self, req):
        path = req.path.split("/api", 1)[-1]
        assert "local-fixture" not in str(req.rel_url)
        if path == "/broadcast" and req.headers.get("Upgrade"):
            return await self.live(req)
        if path == "/admin/repositories":
            return web.json_response({"repositories": [{"id": "r1", "owner": "demo", "repository": "project"}]})
        if path == "/manager/agent-sessions" and req.method == "POST":
            self.starts.append(await req.json())
            return web.json_response(self.session())
        if path == "/manager/agent-sessions":
            return web.json_response({"sessions": [self.session()]})
        if path == f"/manager/action-items/{REQUEST}/answer":
            self.answers.append((await req.json())["answer"])
            self.events.append(self.update({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "The test passes and the branch is pushed."}}))
            return web.json_response({"actionItem": {}})
        if path == f"/manager/agent-sessions/{SESSION}":
            return web.json_response(self.session())
        if path == f"/manager/agent-sessions/{SESSION}/events":
            after = req.query.get("after", "")
            return web.json_response({"events": [e for e in self.events if e["id"] > after]})
        if path == f"/manager/agent-sessions/{SESSION}/commands":
            body = await req.json()
            self.commands.append(body)
            self.events.append(self.update({"controlId": body["controlId"], "status": "applied"}, "control.ack"))
            return web.json_response({"controlId": body["controlId"]})
        if path == f"/manager/agent-sessions/{SESSION}/streams":
            return web.json_response({"streamId": "s1", "sessionId": SESSION, "kind": "pty"})
        if path == f"/manager/agent-sessions/{SESSION}/diff":
            return web.json_response({"patch": "diff --git a/login/retry.go b/login/retry.go\n--- a/login/retry.go\n+++ b/login/retry.go\n@@ -10,2 +10,3 @@\n-\tresp.Body.Close()\n+\tdefer resp.Body.Close()\n+\tbody = bytes.NewReader(raw)\n"})
        if path == f"/manager/agent-sessions/{SESSION}/publish-pr":
            return web.json_response({"sessionId": SESSION, "branch": "fix/login-retry", "prNumber": 42, "prUrl": "https://github.com/demo/project/pull/42"})
        if path.startswith("/manager/agent-sessions/"):
            return web.json_response({"code": "not_found", "message": "The session does not exist."}, status=404)
        return await super().handle(req)

    async def live(self, req):
        assert req.headers["Cookie"] == "access_token=local-fixture"
        assert "Authorization" not in req.headers
        ws = web.WebSocketResponse()
        await ws.prepare(req)
        seq = 0

        async def draw(data):
            nonlocal seq
            seq += 1
            await ws.send_json({"action": "stream", "type": "data", "streamId": "s1", "epoch": 1, "seq": seq, "data": base64.b64encode(data).decode()})

        async for message in ws:
            if message.type != WSMsgType.TEXT:
                break
            body = json.loads(message.data)
            if body["action"] == "agent":
                drive = [c["kind"] for c in self.commands if c["kind"] in ("takeover", "release")][-1:] == ["takeover"]
                await ws.send_json({"action": "agent", "v": body["v"], "id": SESSION, "type": "stream.joined", "body": {"streamId": "s1", "epoch": 1, "mayInput": drive, "expiresAt": "2030-01-01T00:00:00Z"}})
                if seq == 0:
                    await draw(ATTACK + b"\x1b[2J\x1b[H\x1b[1;36mNullify agent\x1b[0m  demo/project\r\n\r\n  Editing login/retry.go\r\n  Running go test ./internal/login\r\n\r\n> ")
            if body["action"] == "stream" and body["type"] == "input":
                keys = base64.b64decode(body["data"])
                self.inputs += keys
                await draw(keys)
        return ws


async def exercise(browser, binary, output):
    fixture = AgentFixture()
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", fixture.handle)
    runner = web.AppRunner(app)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        env = dict(PATH=f"{tmp}/project/bin:" + os.environ["PATH"], HOME=tmp, LANG="en_US.UTF-8", TERM="xterm-256color", NULLIFY_DISABLE_AUTOUPDATE="1", PS1="$ ", BASH_SILENCE_DEPRECATION_WARNING="1")
        env.update(await start_fixture(runner, home))
        project = home / "project"
        (project / "bin").mkdir(parents=True)
        (project / "bin/nullify").symlink_to(binary)
        (project / "bin/cli").symlink_to("/bin/sh")
        for command in (["init", "-q", "-b", "main"], ["remote", "add", "origin", "https://github.com/demo/project.git"]):
            subprocess.run(["git", *command], cwd=project, env=env, check=True)

        t = Terminal(await browser.new_page(viewport={"width": 1240, "height": 700}), output)
        try:
            await t.start(project, env, cols=120, rows=32, args=["-i"])
            await t.expect("$ ")
            await t.submit('nullify agent start --prompt "fix the flaky login test" --budget-credits 5')
            await t.expect("Started session " + SESSION)
            assert fixture.starts[0]["repositoryId"] == "r1" and fixture.starts[0]["budgetLimitCents"] == 500, fixture.starts
            await t.submit("nullify agent list --needs-me")
            await t.expect("Waiting for you")
            await t.shot("01-start-and-list")

            await t.submit("clear")
            await t.submit(f"nullify agent follow {SESSION} --once")
            await t.expect("nullify> the session waits for an answer")
            await t.expect("tool> Edit  login/retry.go: done")
            await t.shot("02-follow")

            await t.submit("clear")
            await t.submit(f"nullify agent attach {SESSION}")
            await t.expect("View only.")
            await t.expect("Running go test")
            await t.keys.type("rm")
            await t.key("Control+]")
            await t.keys.type("t")
            await t.expect("You have control.")
            await t.keys.type("run it with -race")
            await t.expect("> run it with -race")
            await t.shot("03-attach")
            await t.key("Control+]")
            await t.keys.type("d")
            await t.expect("$ ")
            assert fixture.inputs == b"run it with -race", fixture.inputs
            assert [c["kind"] for c in fixture.commands] == ["takeover", "release"], fixture.commands

            await t.submit("clear")
            await t.submit(f"nullify agent answer {SESSION}")
            await t.expect("Type the id of an answer")
            await t.expect("Tool:     Bash")
            await t.expect(COMMAND + "\\u001b[2K")
            await t.shot("04-answer")
            assert fixture.answers == [], fixture.answers
            await t.submit("once")
            await t.expect("Answered.")
            assert fixture.answers == [{"optionId": "once"}], fixture.answers

            await t.submit("clear")
            await t.submit(f"nullify agent diff {SESSION}")
            await t.expect("defer resp.Body.Close()")
            await t.submit(f"nullify agent publish {SESSION}")
            await t.expect("Opened pull request #42")
            await t.shot("05-diff-and-publish")
        except Exception:
            if t.proc:
                await t.shot("failure")
                print(await t.screen(), flush=True)
            raise
        finally:
            await t.close()
            await runner.cleanup()


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("bin/cli"))
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if not (XTERM / "lib/xterm.js").is_file():
        parser.error("Install @xterm/xterm@6.0.0 under bin/tui first.")
    if not __debug__:
        parser.error("Enable Python assertions for this test.")

    output = Path("bin/tui") / f"agent-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}"
    output.mkdir(parents=True)
    async with async_playwright() as pw:
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        browser = await pw.chromium.launch(executable_path=chrome if chrome.exists() else None)
        try:
            await exercise(browser, binary, output)
        finally:
            await browser.close()
    print(f"PASS agent replay: {output.resolve()}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
