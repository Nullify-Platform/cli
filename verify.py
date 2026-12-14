#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
import sys, os, asyncio, subprocess, tempfile, json
from pathlib import Path
from aiohttp import web
from playwright.async_api import async_playwright

base = Path(__file__).resolve().parent
sys.path.insert(0, str(base / "driver"))
import lab

lab.XTERM = base / "node_modules/@xterm/xterm"
lab.OUT = base / "proof"
lab.OUT.mkdir(exist_ok=True)
calls = []
sent = []
chats = 0
fails = True


async def fixture(req):
    global chats
    calls.append(req.path)
    if req.path.endswith("/admin/findings") and fails:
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
        chats += 1
        return web.json_response(dict(chatId=f"demo{chats}"))
    if req.path.endswith("/manager/action-items"):
        assert (
            req.query["state"] == "waiting"
            and req.query["status"] == "OPEN"
            and req.query["sort"] == "priority"
        )
        return web.json_response(
            dict(
                actionItems=[
                    dict(
                        id="A-102",
                        title="Confirm the repository owner",
                        severity="High",
                        teamId="Payments",
                    ),
                    dict(
                        id="A-106",
                        title="Review the dependency update",
                        severity="Medium",
                        teamId="Core",
                    ),
                ],
                numItems=2,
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
    if req.path.endswith("/manager/campaigns"):
        n = int(req.query["pageSize"])
        i = (int(req.query["page"]) - 1) * n
        return web.json_response(
            dict(
                campaigns=[
                    dict(id=f"C{j}", title=f"Campaign {j}", status="OPEN")
                    for j in range(i, min(i + n, 11))
                ],
                numItems=max(0, min(11 - i, n)),
            )
        )
    if req.path.endswith("/context/cloud-scan/start"):
        return web.json_response(dict(scanId="01JABCDEFGHJKMNPQRSTVWXYZ0"))
    if not req.path.endswith("/broadcast"):
        return await lab.fixture(req)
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
            sent.append(a)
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


async def run(browser, exe, before):
    global fails
    fails = True
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", fixture)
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
        env.update(await lab.start_fixture(runner, home))
        lab.ROOT = home / "project"
        (lab.ROOT / "bin").mkdir(parents=True)
        (lab.ROOT / "bin/cli").symlink_to(exe)
        for cmd in [
            ["init", "-q", "-b", "main"],
            ["remote", "add", "origin", "https://github.com/demo/project.git"],
        ]:
            subprocess.run(["git"] + cmd, cwd=lab.ROOT, env=env, check=True)

        async def command(args, expected=0):
            idx = len(calls)
            proc = await asyncio.create_subprocess_exec(
                "./bin/cli",
                *args.split(),
                env=env,
                cwd=lab.ROOT,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out, err = await proc.communicate()
            print(args, proc.returncode, calls[idx:], flush=True)
            assert proc.returncode == expected, (args, err[:180])
            if expected:
                assert idx == len(calls)
            else:
                return json.loads(out)

        t = lab.Terminal(await browser.new_page())

        async def key(k):
            await t.keys.press(k)
            await asyncio.sleep(0.16)

        async def paste(s):
            await t.page.evaluate("s=>t.paste(s)", s)
            await asyncio.sleep(0.23)

        async def submit(s):
            await paste(s)
            await key("Enter")

        try:
            await t.start(env, 110, 30)
            await t.expect("No, chat without local tools")
            await t.expect("● connected")
            await asyncio.sleep(0.55)
            await key("2")
            await t.expect("posture unavailable")
            fails = False
            if not before:
                await submit("/i")
                assert not (lab.ROOT / "NULLIFY.md").exists()
                await t.expect("❯ /init")
                await key("Enter")
                await t.expect("requires a trusted folder")
                assert not (lab.ROOT / "NULLIFY.md").exists()
                await submit("/model")
                await t.expect("Choose a model")
                await asyncio.sleep(0.45)
                await key("ArrowDown")
                await key("ArrowDown")
                await t.shot("model")
                await key("Enter")
                await t.expect("Haiku 5.5")
            await submit("What are my current action items?")
            await t.expect("Two waiting items")
            await t.shot("before" if before else "after")
            if before:
                return
            assert sent[-1]["modelId"] == "haiku-5.5"
            assert "Demo, Admin" not in await t.screen()
            await submit("/posture")
            await t.expect("important open")
            await t.expect("posture unavailable", absent=True)
            await submit("/inbox")
            view = await t.expect("A-106")
            await t.shot("inbox")
            row = next(i for i, l in enumerate(view.splitlines(), 1) if "A-106" in l)
            await t.move(1, row)
            await t.mouse.down()
            await t.move(42, row)
            await t.mouse.up()
            await t.expect("Ctrl+C to copy")
            await t.shot("selection")
            await key("Escape")
            await key("F2")
            await t.expect("Terminal selection")
            await t.move(1, row)
            await t.mouse.down()
            await t.move(27, row)
            await t.mouse.up()
            assert "A-106" in await t.page.evaluate("t.getSelection()")
            await key("F2")
            await submit("/find A-106")
            await t.expect("Matching lines")
            await key("Escape")
            await submit("/inbox A-102")
            await t.expect("View only")
            await t.keys.type("/")
            await key("ArrowDown")
            await t.expect("❯ /clear")
            await t.shot("slash")
            await key("Tab")
            await t.expect("❯ /clear")
            await key("Control+u")
            await paste("abc")
            await t.click(4, 27)
            await t.keys.type("d")
            await t.expect("adbc")
            await key("Control+c")
            await paste(" ".join(f"word{i:02}" for i in range(49)))
            view = await t.expect("word48")
            row = next(i for i, l in enumerate(view.splitlines(), 1) if "word00" in l)
            await t.click(4, row)
            await t.keys.type("X")
            await t.expect("wXord00")
            await key("ArrowUp")
            await t.expect("word48")
            await t.shot("wrapped")
            await key("Control+c")
            await paste("\n".join(f"line {i:02}" for i in range(1, 17)))
            await t.resize(56, 10)
            await t.shot("small")
            await t.expect("line 16")
            await key("Control+c")
            await t.resize(82, 22)
            await submit("/resume")
            await t.expect("Demo chat 01")
            for _ in range(19):
                await t.keys.press("ArrowDown")
            await t.expect("❯ Demo chat 20")
            await t.shot("resume")
            await key("PageDown")
            await t.expect("Demo chat 21")
            await key("Escape")
            old = chats
            await submit("/c")
            assert chats == old
            await key("Control+c")
            await submit("/clear")
            await t.expect("Two waiting items", absent=True)
            await submit("/export check.md")
            await t.expect("Nothing to export")
            assert not (lab.ROOT / "check.md").exists()
            for arg in [
                "scan start sast",
                "scan start --output sarif",
                "scan start -o typo",
            ]:
                await command(arg, 4)
            assert (await command("scan start"))["scanId"]
            assert (
                len([p for p in calls if p.endswith("/context/cloud-scan/start")]) == 1
            )
            assert (await command("campaigns list"))["nextPage"] == 2
            assert (await command("campaigns list --page 2"))["campaigns"][0][
                "id"
            ] == "C10"
            assert len((await command("campaigns list --all"))["campaigns"]) == 11
            assert (await command("actions list"))["numItems"] == 2
            assert (await command("actions get A-102"))["actionItem"][
                "callerMayDecide"
            ] is False
            print("PASS terminal and CLI fixture", flush=True)
        except Exception:
            if t.proc:
                print(await t.screen())
            raise
        finally:
            await t.close()
            await runner.cleanup()


async def main():
    async with async_playwright() as pw:
        path = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        browser = await pw.chromium.launch(
            executable_path=path if Path(path).exists() else None
        )
        for exe in sys.argv[1:]:
            await run(browser, Path(exe).resolve(), exe != sys.argv[-1])
        await browser.close()


asyncio.run(main())
