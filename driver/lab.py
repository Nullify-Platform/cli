#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
import asyncio
import errno
import json
import os
import ssl
import subprocess
import sys
import termios
from pathlib import Path

from aiohttp import web

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[1]
XTERM = BASE / "node_modules/@xterm/xterm"
OUT = BASE / "screens"


async def fixture(request):
    if request.path.endswith("/admin/installations"):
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
    if request.path.endswith("/manager/chat/general"):
        return web.json_response(
            {"chatId": "01JGENERAL", "newChats": True, "localTools": True}
        )
    if request.path.endswith("/manager/chat/sessions"):
        return web.json_response({"chatId": "01JCHAT"})
    if request.path.endswith("/admin/findings"):
        body = (await request.json())["query"]
        filtered = body.get("priorityLabel") or body.get("pastSla")
        return web.json_response({"total": 1 if filtered else 2})
    if not request.path.endswith("/broadcast"):
        return web.json_response({}, status=404)

    ws = web.WebSocketResponse()
    await ws.prepare(request)
    async for msg in ws:
        action = msg.json()
        kind = action["action"]
        frame = {"v": 1, "topic": "chat#01JCHAT"}
        if kind == "subscribe":
            await ws.send_json(dict(frame, type="subscription.cursor", data={}))
        elif kind == "sendMessage":
            rid = action["requestId"]
            reply = "\n".join(
                f"- Row {i:02d} of the local scroll test" for i in range(1, 61)
            )
            data = {
                "requestId": rid,
                "message": reply,
                "messageId": rid,
                "status": "Finished",
            }
            await ws.send_json(dict(frame, type="chat.response", data=data, id=rid))
    return ws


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
    (home / ".nullify/credentials.json").write_text(
        json.dumps(
            {
                host: {
                    "access_token": "local-fixture",
                    "expires_at": 4102444800,
                    "query_parameters": {"githubOwnerId": "42"},
                    "installation": "demo",
                }
            }
        )
    )
    return dict(NULLIFY_HOST=f"https://{host}", NULLIFY_CA_BUNDLE=str(pem))


class Terminal:
    def __init__(self, page):
        self.page = page
        self.keys = page.keyboard
        self.mouse = page.mouse
        self.sent = []
        self.fd, self.slave = os.openpty()
        self.proc = None

    async def start(self, env, cols=110, rows=32):
        p = self.page
        await p.set_content(
            '<style>body{margin:0;padding:16px;background:#10151d}</style><div id="term"></div>'
        )
        await p.add_style_tag(path=XTERM / "css/xterm.css")
        await p.add_script_tag(path=XTERM / "lib/xterm.js")
        await p.expose_function("toPty", self.send)
        await p.evaluate(
            """([cols,rows]) => {
            window.t = new Terminal({cols,rows,fontSize:16,fontFamily:'Menlo, monospace',
                theme:{background:'#10151d',foreground:'#e2e8f0'},cursorBlink:false});
            t.open(document.getElementById('term'));
            t.onData(toPty);
            t.focus();
        }""",
            [cols, rows],
        )
        await self.resize(cols, rows)
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            "import os,sys; os.login_tty(int(sys.argv[1])); os.execv('./bin/cli',['./bin/cli'])",
            str(self.slave),
            cwd=ROOT,
            env=env,
            pass_fds=(self.slave,),
        )
        os.close(self.slave)
        self.slave = None
        self.reader = asyncio.create_task(self.drain())

    def send(self, data):
        self.sent.append(data)
        os.write(self.fd, data.encode())

    async def drain(self):
        loop = asyncio.get_running_loop()
        while True:
            ready = asyncio.Event()
            loop.add_reader(self.fd, ready.set)
            try:
                await ready.wait()
            finally:
                loop.remove_reader(self.fd)
            try:
                data = os.read(self.fd, 65536)
            except OSError as e:
                if e.errno == errno.EIO:
                    return
                raise
            if not data:
                return
            await self.page.evaluate(
                "b => new Promise(ok => t.write(new Uint8Array(b),ok))", list(data)
            )

    async def resize(self, cols, rows):
        termios.tcsetwinsize(self.fd, (rows, cols))
        await self.page.evaluate("([c,r]) => t.resize(c,r)", [cols, rows])
        box = await self.page.locator(".xterm-screen").bounding_box()
        self.dx, self.dy = box["width"] / cols, box["height"] / rows
        await self.page.set_viewport_size(
            {"width": round(box["width"]) + 32, "height": round(box["height"]) + 32}
        )

    async def move(self, col, row):
        await self.mouse.move(16 + (col - 0.5) * self.dx, 16 + (row - 0.5) * self.dy)

    async def screen(self):
        return await self.page.evaluate("""() => {
            const b=t.buffer.active;
            return Array.from({length:t.rows},(_,i)=>b.getLine(i+b.viewportY).translateToString(true)).join('\\n')
        }""")

    async def shot(self, name):
        await asyncio.sleep(0.15)
        view = await self.screen()
        print(OUT / f"{name}.png", flush=True)
        (OUT / f"{name}.txt").write_text(view)
        await self.page.screenshot(path=OUT / f"{name}.png")

    async def close(self):
        if self.slave is not None:
            os.close(self.slave)
        if self.proc:
            if self.proc.returncode is None:
                self.proc.terminate()
                try:
                    await asyncio.wait_for(self.proc.wait(), 2)
                except TimeoutError:
                    self.proc.kill()
                    await self.proc.wait()
            await asyncio.wait_for(self.reader, 3)
        os.close(self.fd)

    async def expect(self, text, absent=False):
        end = asyncio.get_running_loop().time() + 6
        while True:
            view = await self.screen()
            if (text in view) != absent:
                return view
            if self.reader.done():
                await self.reader
                break
            if asyncio.get_running_loop().time() > end:
                break
            await asyncio.sleep(0.03)
        raise AssertionError(
            f"Expected {text!r}, absent={absent}. Screen follows\n{view}"
        )

    async def click(self, col, row):
        await self.move(col, row)
        await self.mouse.down()
        await self.mouse.up()
