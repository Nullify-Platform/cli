#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
"""Exercise backend selection and the real CLI bridge with inert local data."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(".agents/skills/test-cli-tui/scripts").resolve()))
from replay import Fixture, start_fixture
from terminal import Terminal, XTERM
from aiohttp import web
from playwright.async_api import async_playwright


ADAPTER = r'''
import json, os, sys, urllib.request
assert not os.getenv("NULLIFY_TOKEN")
prompt = sys.stdin.read()
assert prompt
if "fresh request" in prompt:
    assert "inert fixture finding" not in prompt
    assert "Fixture defensive read succeeded" not in prompt
def call(name, args):
    payload = {"jsonrpc":"2.0", "id":1, "method":"tools/call",
               "params":{"name":name, "arguments":args}}
    request = urllib.request.Request(os.environ["NULLIFY_AGENT_MCP_URL"],
        data=json.dumps(payload).encode(), headers={
            "Authorization":"Bearer " + os.environ["NULLIFY_AGENT_MCP_TOKEN"],
            "Content-Type":"application/json", "Accept":"application/json, text/event-stream"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read().decode()
result = call("nullify_get_finding", {"type":"sast", "id":"fixture-finding"})
assert "inert-defensive-finding" in result, result
denied = call("fixture_outside_allowlist", {})
assert "error" in denied, denied
print("Fixture defensive read succeeded; unknown tool denied.")
'''


PROVIDER = r"""
import json, os, sys, time
from pathlib import Path
assert not os.getenv("NULLIFY_TOKEN")
prompt = sys.stdin.read()
home = Path.home()
if "child-" in prompt:
    assert "synthetic question" not in prompt
    with (home / "children.jsonl").open("a") as log:
        print(json.dumps(prompt), file=log)
else:
    assert "synthetic question" in prompt
    assert "Explorer evidence" not in prompt and "Planner recommendation" not in prompt
assert os.getenv("NULLIFY_AGENT_MCP_TOKEN")
if Path(sys.argv[0]).name == "claude":
    assert "-p" in sys.argv and "--strict-mcp-config" in sys.argv
    assert os.getenv("CLAUDE_CONFIG_DIR").endswith("/subscriptions/claude/work-claude")
    assert not os.getenv("CLAUDE_CODE_OAUTH_TOKEN")
    if "simulate quota" in prompt:
        release = Path(os.environ["CLAUDE_CONFIG_DIR"]) / "release"
        deadline = time.monotonic() + 15
        while not release.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert release.exists()
        print(json.dumps({"type":"result","is_error":True,"api_error_status":429,
                          "result":"private provider diagnostic"}))
        sys.exit(1)
    answer = "Reviewer evidence" if "child-review" in prompt else "Claude Code fixture answered"
    print(json.dumps({"type":"result","result":answer}))
else:
    assert sys.argv[1] == "exec" and "--ephemeral" in sys.argv
    assert os.getenv("CODEX_HOME").endswith("/work-codex")
    if "child-hold" in prompt:
        (home / "child.pid").write_text(str(os.getpid()))
        time.sleep(30)
        raise AssertionError("Background provider was never stopped")
    if "child-plan" in prompt:
        answer = "Planner recommendation" if "Explorer evidence" in prompt else "Explorer evidence"
    elif "continue parent" in prompt:
        answer = "Parent history intact"
    else:
        answer = "Codex fixture answered"
    print(json.dumps({"type":"item.completed","item":{"type":"agent_message","text":answer}}))
    print(json.dumps({"type":"turn.completed"}))
"""


def child_calls(home):
    return [json.loads(line) for line in (home / "children.jsonl").read_text().splitlines()]


async def close_agent_detail(t):
    await t.key("Escape")
    await t.expect("Agent Fleet ·")
    await t.key("Escape")
    await t.expect("Agent Fleet", absent=True)


async def claude_agents(t, home):
    await t.submit("/agent reviewer child-review")
    await t.expect("Agent #1 done")
    await t.submit("/agents")
    await t.expect("#1  done")
    await asyncio.sleep(0.55)
    await t.key("Enter")
    await t.expect("Reviewer evidence")
    await t.shot("agent-review")
    await close_agent_detail(t)
    await t.submit("/workflow plan child-fail simulate quota")
    await t.expect("Agent #2 failed")
    await t.submit("/agents")
    await t.expect("#2  failed")
    await t.key("Home")
    await asyncio.sleep(0.55)
    await t.key("Enter")
    await t.expect("Agent #2 ·")
    view = await t.expect("HTTP 429")
    assert "HTTP 429" in view.rsplit("Agent #2", 1)[-1] and "private provider diagnostic" not in view
    await t.shot("workflow-failed")
    await close_agent_detail(t)
    review, failed = child_calls(home)
    assert "child-review" in review and "child-fail" in failed
    assert "Reviewer evidence" not in failed
    (home / "children.jsonl").unlink()


async def codex_agents(t, home):
    await t.submit("/agent reviewer child-hold")
    await t.expect("Agent #1 started")
    async with asyncio.timeout(6):
        while not (home / "child.pid").exists():
            await asyncio.sleep(0.05)
    await t.submit("/workflow plan child-plan")
    await t.expect("Agent #2 done")
    await t.submit("continue parent")
    await t.expect("Parent history intact")
    await t.resize(52, 16)
    await t.submit("/agents")
    await t.expect("Agent Fleet")
    view = await t.expect("#2  done")
    assert "#1  running" in view
    await t.shot("agents-narrow")
    await asyncio.sleep(0.55)
    await t.key("ArrowDown")
    await t.key("i")
    await t.expect("Agent Fleet", absent=True)
    await t.expect("Planner recommendation")
    await t.shot("workflow-draft")
    await t.key("Control+c")
    await t.expect("Planner recommendation", absent=True)
    await t.submit("/agents")
    await t.expect("Agent Fleet")
    await t.key("ArrowUp")
    await asyncio.sleep(0.55)
    await t.key("x")
    await t.expect("Press y to confirm")
    await asyncio.sleep(0.55)
    await t.key("y")
    await t.expect("#1  stopped")
    pid = int((home / "child.pid").read_text())
    async with asyncio.timeout(6):
        while True:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            await asyncio.sleep(0.05)
    await t.shot("agents-stopped")
    await t.key("Escape")
    await t.resize(110, 35)
    await t.submit("/context")
    await t.expect("Saved turns            2")

    held, explorer, planner = child_calls(home)
    assert "child-hold" in held
    assert "child-plan" in explorer and "Explorer evidence" not in explorer
    assert "child-plan" in planner and "Explorer evidence" in planner


class BackendFixture(Fixture):
    def __init__(self):
        super().__init__()
        self.open_socket.set()
        self.fail_posture = False
        self.reads = 0

    async def handle(self, req):
        if req.path.endswith("/sast/findings/fixture-finding"):
            assert req.method == "GET"
            assert req.query.get("githubOwnerId") == "42"
            assert req.headers.get("Authorization") == "Bearer local-fixture"
            self.reads += 1
            return web.json_response({"finding": {
                "id": "fixture-finding", "aiTitle": "inert-defensive-finding"}})
        return await super().handle(req)


async def choose_chat_only(t):
    await t.expect("No, chat without local tools")
    await t.expect("● connected")
    await asyncio.sleep(0.55)
    await t.key("2")
    await t.expect("No, chat without local tools", absent=True)


async def switch_backend(t, config, name):
    await t.submit("/backend " + name)
    if name == "websocket":
        await choose_chat_only(t)
    view = await t.expect("Switched active backend to " + name + " (")
    if name == "websocket":
        await t.submit("/backend")
        await t.expect("Active: websocket. Saved for next interactive chat: websocket")
    else:
        assert (name + " · ") in view.splitlines()[-2], view
    assert json.loads(config.read_text())["backend"] == name


async def exercise(browser, output, binary):
    fixture = BackendFixture()
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", fixture.handle)
    runner = web.AppRunner(app)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        env = dict(PATH=os.environ["PATH"], HOME=tmp, LANG="en_US.UTF-8",
                   TERM="xterm-256color", NULLIFY_DISABLE_AUTOUPDATE="1")
        env.update(await start_fixture(runner, home))
        project = home / "project"
        (project / "bin").mkdir(parents=True)
        (project / "bin/cli").symlink_to(binary)
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=project, env=env, check=True)
        adapter = home / "adapter.py"
        adapter.write_text(ADAPTER)
        config = home / ".nullify/config.json"
        config.write_text(json.dumps({"host": env["NULLIFY_HOST"],
                                      "adapter": [sys.executable, str(adapter)]}))
        t = Terminal(await browser.new_page(), output)
        try:
            await t.start(project, env, 110, 40)
            await choose_chat_only(t)
            await t.submit("/backend")
            await t.expect("Active: websocket")
            await t.shot("backend-list")
            for name in ("claude-code", "codex"):
                await switch_backend(t, config, name)
            await t.submit("/backend invalid")
            await t.expect("Unknown backend")
            assert json.loads(config.read_text())["backend"] == "codex"
            await switch_backend(t, config, "adapter")
            await t.submit("/backend")
            await t.expect("Active: adapter. Saved for next interactive chat: adapter")
            await t.shot("backend-saved")
            await t.close()

            t = Terminal(await browser.new_page(), output)
            await t.start(project, env, 110, 40)
            await t.expect("● connected")
            await t.submit("/backend")
            await t.expect("Active: adapter")
            await t.submit("Read the inert fixture finding.")
            await t.expect("Fixture defensive read succeeded; unknown tool denied.")
            assert fixture.reads == 1
            assert not fixture.sent
            await t.shot("backend-defensive-bridge")
            await t.submit("/context")
            await t.expect("Saved turns            1")
            await t.expect("1 MiB limit")
            await t.submit("/clear")
            await t.expect("Conversation cleared. Still using adapter.")
            await t.submit("/context")
            await t.expect("Saved turns            0")
            await t.shot("backend-cleared")
            await t.submit("fresh request")
            await t.expect("Fixture defensive read succeeded; unknown tool denied.")
            assert fixture.reads == 2 and not fixture.sent
            await t.submit("/new")
            await t.expect("Conversation cleared. Still using adapter.")

            process = await asyncio.create_subprocess_exec(
                str(binary), "-p", "headless fixture", cwd=project, env=env,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(process.communicate(), 30)
            assert process.returncode == 0, stderr.decode()
            assert b"Two waiting items" in stdout
            assert len(fixture.sent) == 1 and fixture.reads == 2

            profiles = home / ".nullify/subscriptions"
            for directory in (profiles, profiles / "claude", profiles / "claude/work-claude"):
                directory.mkdir(mode=0o700)
            (profiles / "claude/.active").write_text("work-claude\n")
            env.update(PATH=str(project / "bin") + os.pathsep + env["PATH"],
                       CLAUDE_CODE_OAUTH_TOKEN="ambient", CODEX_HOME=str(home / "work-codex"))
            for name, exe, answer in (("claude-code", "claude", "Claude Code"), ("codex", "codex", "Codex")):
                provider = project / "bin" / exe
                provider.write_text("#!" + sys.executable + "\n" + PROVIDER)
                provider.chmod(0o700)
                await switch_backend(t, config, name)
                await t.close()
                t = Terminal(await browser.new_page(), output)
                await t.start(project, env, 110, 35)
                await t.expect("● connected")
                await t.submit("synthetic question")
                view = await t.expect(answer + " fixture answered")
                active = name
                assert (active + " · ") in view.splitlines()[-2], view
                assert len(fixture.sent) == 1
                await t.shot("backend-" + name)
                await t.resize(52, 16)
                await t.submit("/status")
                view = await t.expect("Backend         " + active)
                assert "Chat model      Auto" not in view
                assert "Read-only Nullify tools" in view and "Mode            " not in view
                assert (active + " · ") in view.splitlines()[-2], view
                await t.shot("backend-" + name + "-narrow")
                await t.resize(110, 35)
                if name == "claude-code":
                    await t.submit("simulate quota")
                    await t.submit("dependent follow-up")
                    await t.expect("queued: dependent follow-up")
                    (profiles / "claude/work-claude/release").touch()
                    view = await t.expect("HTTP 429")
                    assert "queued: dependent follow-up" in view
                    assert "private provider diagnostic" not in view
                    assert len(fixture.sent) == 1
                    await t.shot("backend-rate-limit")
                    await t.key("ArrowUp")
                    await t.expect("❯ dependent follow-up")
                    await t.key("Control+u")
                    await t.expect("dependent follow-up", absent=True)
                    await claude_agents(t, home)
                else:
                    await codex_agents(t, home)
                assert len(fixture.sent) == 1

            await switch_backend(t, config, "websocket")
            await t.close()
            t = Terminal(await browser.new_page(), output)
            await t.start(project, env, 110, 40)
            await choose_chat_only(t)
            await t.submit("/backend")
            await t.expect("Active: websocket")
            await t.shot("backend-restored")
            before = fixture.chats
            await t.submit("/workflow")
            await t.expect("Choose a workflow")
            await t.shot("workflow-picker")
            await t.key("ArrowDown")
            await asyncio.sleep(0.55)
            await t.key("Enter")
            await t.expect("/workflow plan")
            assert fixture.chats == before
            await t.paste("review these items")
            await t.key("Enter")
            await t.expect("Agent #1 done")
            assert fixture.chats == before + 2
            first, second = fixture.sent[1:]
            assert first["chatID"] != second["chatID"]
            assert "review these items" in first["message"]
            assert "Two waiting items" in second["message"]
            assert not first.get("localTools") and not second.get("localTools")
            await t.submit("/agents")
            await t.expect("#1  done")
            await t.shot("hosted-workflow")
        except Exception:
            if t.proc:
                await t.shot("backend-failure")
            raise
        finally:
            await t.close()
            await runner.cleanup()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=Path("bin/cli"))
    binary = parser.parse_args().binary.resolve(strict=True)
    assert (XTERM / "lib/xterm.js").is_file(), "Install xterm per test-cli-tui SKILL.md"
    output = Path(tempfile.mkdtemp(prefix="backend-", dir="bin/tui"))
    async with async_playwright() as pw:
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        browser = await pw.chromium.launch(
            executable_path=chrome if chrome.exists() else None
        )
        try:
            await exercise(browser, output, binary)
        finally:
            await browser.close()
    print(f"PASS backend selection, restart, defensive bridge, agents, workflows and headless fallback: {output}")


if __name__ == "__main__":
    asyncio.run(main())
