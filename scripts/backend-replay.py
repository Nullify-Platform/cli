#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
"""Exercise backend selection and the real CLI bridge with inert local data."""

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
assert sys.stdin.read()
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


class BackendFixture(Fixture):
    def __init__(self):
        super().__init__()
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


async def exercise(browser, output):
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
        binary = Path("bin/cli").resolve()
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
            await t.expect("No, chat without local tools")
            await t.expect("● connected")
            await asyncio.sleep(0.55)
            await t.key("2")
            await t.expect("No, chat without local tools", absent=True)
            await t.submit("/backend")
            await t.expect("Active: websocket")
            await t.shot("backend-list")
            for name in ("claude-code", "codex"):
                await t.submit("/backend " + name)
                await t.expect("Saved backend: " + name)
                assert json.loads(config.read_text())["backend"] == name
            await t.submit("/backend invalid")
            await t.expect("Unknown backend")
            assert json.loads(config.read_text())["backend"] == "codex"
            await t.submit("/backend adapter")
            await t.expect("Saved backend: adapter")
            await t.expect("Active: websocket")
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

            process = await asyncio.create_subprocess_exec(
                str(binary), "-p", "headless fixture", cwd=project, env=env,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(process.communicate(), 30)
            assert process.returncode == 0, stderr.decode()
            assert b"Two waiting items" in stdout
            assert len(fixture.sent) == 1 and fixture.reads == 1

            await t.submit("/backend websocket")
            await t.expect("Saved backend: websocket")
            await t.close()
            t = Terminal(await browser.new_page(), output)
            await t.start(project, env, 110, 40)
            await t.expect("No, chat without local tools")
            await t.expect("● connected")
            await asyncio.sleep(0.55)
            await t.key("2")
            await t.expect("No, chat without local tools", absent=True)
            await t.submit("/backend")
            await t.expect("Active: websocket")
            await t.shot("backend-restored")
        except Exception:
            if t.proc:
                await t.shot("backend-failure")
            raise
        finally:
            await t.close()
            await runner.cleanup()


async def main():
    assert Path("bin/cli").is_file(), "Run make build first"
    assert (XTERM / "lib/xterm.js").is_file(), "Install xterm per test-cli-tui SKILL.md"
    output = Path(tempfile.mkdtemp(prefix="backend-", dir="bin/tui"))
    async with async_playwright() as pw:
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        browser = await pw.chromium.launch(
            executable_path=chrome if chrome.exists() else None
        )
        try:
            await exercise(browser, output)
        finally:
            await browser.close()
    print(f"PASS backend selection, restart, defensive bridge and headless fallback: {output}")


if __name__ == "__main__":
    asyncio.run(main())
