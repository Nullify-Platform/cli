import asyncio
import errno
import os
import sys
import termios
from pathlib import Path

XTERM = Path("bin/tui/node_modules/@xterm/xterm")


class Terminal:
    def __init__(self, page, output):
        self.page = page
        self.keys = page.keyboard
        self.mouse = page.mouse
        self.output = output
        self.fd, self.slave = os.openpty()
        self.proc = None

    async def start(self, project, env, cols=110, rows=32):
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
            cwd=project,
            env=env,
            pass_fds=(self.slave,),
        )
        os.close(self.slave)
        self.slave = None
        self.reader = asyncio.create_task(self.drain())

    def send(self, data):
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
        self.left, self.top = box["x"], box["y"]
        self.dx, self.dy = box["width"] / cols, box["height"] / rows
        await self.page.set_viewport_size(
            {"width": round(box["width"]) + 32, "height": round(box["height"]) + 32}
        )

    async def move(self, col, row):
        await self.mouse.move(
            self.left + (col - 0.5) * self.dx, self.top + (row - 0.5) * self.dy
        )

    async def screen(self):
        return await self.page.evaluate("""() => {
            const b=t.buffer.active;
            return Array.from({length:t.rows},(_,i)=>b.getLine(i+b.viewportY).translateToString(true)).join('\\n')
        }""")

    async def shot(self, name):
        await asyncio.sleep(0.15)
        view = await self.screen()
        print(self.output / f"{name}.png", flush=True)
        (self.output / f"{name}.txt").write_text(view)
        await self.page.screenshot(path=self.output / f"{name}.png")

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
        await self.page.close()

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

    async def key(self, key):
        await self.keys.press(key)
        await asyncio.sleep(0.16)

    async def paste(self, text):
        await self.page.evaluate("s => t.paste(s)", text)
        await asyncio.sleep(0.23)

    async def submit(self, text):
        await self.paste(text)
        await self.key("Enter")

    async def drag(self, start, end):
        await self.move(*start)
        await self.mouse.down()
        await self.move(*end)
        await self.mouse.up()

    async def row(self, text):
        view = await self.expect(text)
        return next(i for i, line in enumerate(view.split("\n"), 1) if text in line)
