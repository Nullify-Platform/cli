#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
"""Verify cursor replay after repeated WebSocket interruptions in a real terminal."""

import asyncio
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from aiohttp import web
from playwright.async_api import async_playwright

sys.path.insert(0, str(Path(".agents/skills/test-cli-tui/scripts").resolve()))
from replay import Fixture, start_fixture
from terminal import Terminal


class Interruptions(Fixture):
    def __init__(self):
        super().__init__()
        self.fail_posture = False
        self.frames = []
        self.subscriptions = []

    async def handle(self, req):
        if not req.path.endswith("/broadcast"):
            return await super().handle(req)
        ws = web.WebSocketResponse()
        await ws.prepare(req)
        async for line in ws:
            data = line.json()
            if data["action"] == "subscribe":
                self.subscriptions.append(data)
                topic = "chat#" + data["runId"]
                high_water = f"v1:{3:020}" if self.frames else ""
                await ws.send_json(dict(v=1, type="subscription.cursor", topic=topic, cursor=high_water, data={}))
                if not self.frames:
                    continue
                if len(self.subscriptions) == 2:
                    await asyncio.sleep(0.08)
                    req.transport.abort()
                    break
                await ws.send_json(self.frames[-1])
            elif data["action"] == "sendMessage":
                self.sent.append(data)
            else:
                continue

            n = len(self.frames) + 1
            frame = dict(v=1, type="chat.statusMessage", topic=topic, id=f"f{n}", cursor=f"v1:{n:020}",
                         data=dict(requestId=self.sent[0]["requestId"], status="In Progress", message=f"Stage {n}"))
            self.frames.append(frame)
            await ws.send_json(frame)
            if n == 3:
                rid = self.sent[0]["requestId"]
                await ws.send_json(dict(v=1, type="chat.response", id="final", topic=topic, cursor=f"v1:{4:020}",
                    data=dict(requestId=rid, status="Finished", messageId=rid,
                              message="Recovered exactly once.")))
                continue
            await asyncio.sleep(0.08)
            req.transport.abort()
            break
        return ws


async def exercise(browser, home, output):
    fixture = Interruptions()
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", fixture.handle)
    runner = web.AppRunner(app)
    term = Terminal(await browser.new_page(), output)
    try:
        env = dict(PATH=os.environ["PATH"], HOME=str(home), LANG="C.UTF-8",
                   TERM="xterm-256color", NULLIFY_DISABLE_AUTOUPDATE="1")
        env.update(await start_fixture(runner, home))
        project = home / "project"
        (project / "bin").mkdir(parents=True)
        (project / "bin/cli").symlink_to(Path("bin/cli").resolve(strict=True))
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=project, env=env, check=True)
        await term.start(project, env, 110, 35)
        await term.expect("● connected")
        await term.expect("No, chat without local tools")
        await asyncio.sleep(0.55)
        await term.key("2")
        await term.expect("No, chat without local tools", absent=True)
        await term.paste("synthetic question")
        started = time.monotonic()
        await term.keys.press("Enter")
        view = await term.expect("Recovered exactly once.")
        elapsed = time.monotonic() - started
        assert view.count("Recovered exactly once.") == 1
        assert len(fixture.sent) == 1
        assert len(fixture.frames) == 3
        assert [s.get("sinceId") for s in fixture.subscriptions[1:]] == [f"v1:{n:020}" for n in (1, 1, 2)]
        await term.shot("reconnected")
        print(f"PASS three disconnects and one reply in {elapsed:.3f}s")
    except Exception:
        if term.proc:
            await term.shot("failure")
        raise
    finally:
        await term.close()
        await runner.cleanup()


async def main():
    output = Path(tempfile.mkdtemp(prefix="websocket-", dir="bin/tui"))
    async with async_playwright() as pw:
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        browser = await pw.chromium.launch(executable_path=chrome if chrome.exists() else None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                await exercise(browser, Path(tmp), output)
        finally:
            await browser.close()


if __name__ == "__main__":
    asyncio.run(main())
