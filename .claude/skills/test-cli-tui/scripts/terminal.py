import asyncio
import errno
import math
import os
import sys
import termios
import time
from pathlib import Path

XTERM = Path("bin/tui/node_modules/@xterm/xterm")


def _percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


class Terminal:
    def __init__(self, page, output):
        self.page = page
        self.keys = page.keyboard
        self.mouse = page.mouse
        self.output = output
        self.fd, self.slave = os.openpty()
        self.proc = None
        self.reader = None
        self.startup_ms = None
        self._write_seq = 0
        self._write_cond = asyncio.Condition()

    async def _init_xterm(self, cols=110, rows=32):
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
            window.__writeSeq = 0;
            window.__renderSeq = 0;
            window.__renderWaiters = [];
            t.onWriteParsed(() => { window.__writeSeq++; });
            t.onRender(() => {
                window.__renderSeq++;
                const waiters = window.__renderWaiters.splice(0);
                for (const fn of waiters) fn();
            });
            window.__waitRendered = (minSeq, timeoutMs) => new Promise(resolve => {
                if (window.__renderSeq > minSeq) {
                    resolve(window.__renderSeq);
                    return;
                }
                let done = false;
                const finish = () => {
                    if (done) return;
                    done = true;
                    clearTimeout(timer);
                    resolve(window.__renderSeq);
                };
                const timer = setTimeout(finish, timeoutMs);
                window.__renderWaiters.push(finish);
            });
            t.open(document.getElementById('term'));
            t.onData(toPty);
            t.focus();
        }""",
            [cols, rows],
        )
        await self.resize(cols, rows)

    async def _spawn_cli(self, project, env, args=None):
        argv = ["./bin/cli"] + (list(args) if args else [])
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            "import json,os,sys; os.login_tty(int(sys.argv[1])); argv=json.loads(sys.argv[2]); os.execv(argv[0],argv)",
            str(self.slave),
            __import__("json").dumps(argv),
            cwd=project,
            env=env,
            pass_fds=(self.slave,),
        )
        os.close(self.slave)
        self.slave = None
        self.reader = asyncio.create_task(self.drain())

    async def start(self, project, env, cols=110, rows=32, args=None):
        await self._init_xterm(cols, rows)
        await self._spawn_cli(project, env, args=args)

    async def start_timed(
        self,
        project,
        env,
        cols=110,
        rows=32,
        args=None,
        ready_text=("Nullify", "❯"),
        timeout=10.0,
    ):
        await self._init_xterm(cols, rows)
        start_render_seq = await self.page.evaluate("() => window.__renderSeq")
        t0 = time.perf_counter()
        await self._spawn_cli(project, env, args=args)
        needles = (ready_text,) if isinstance(ready_text, str) else tuple(ready_text)
        await self.wait_for_any(needles, timeout=timeout, min_render_seq=start_render_seq)
        self.startup_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return self.startup_ms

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
            async with self._write_cond:
                self._write_seq += 1
                self._write_cond.notify_all()

    async def wait_for_any(self, needles, timeout=6.0, min_render_seq=None):
        deadline = time.perf_counter() + timeout
        view = ""
        while True:
            seq = self._write_seq
            view = await self.screen()
            if any(n in view for n in needles):
                if min_render_seq is not None:
                    await self.page.evaluate(
                        "([s,ms]) => window.__waitRendered(s, ms)", [min_render_seq, 60]
                    )
                return view, time.perf_counter()
            if self.reader and self.reader.done():
                await self.reader
                break
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            async with self._write_cond:
                if self._write_seq == seq:
                    try:
                        await asyncio.wait_for(self._write_cond.wait(), timeout=remaining)
                    except TimeoutError:
                        break
        raise AssertionError(
            f"Expected any of {needles!r} within {timeout}s. Screen follows\n{view}"
        )

    async def wait_for_text(self, text, timeout=6.0, min_render_seq=None):
        return await self.wait_for_any(
            (text,), timeout=timeout, min_render_seq=min_render_seq
        )

    async def measure_keystrokes(self, text: str, timeout: float = 5.0) -> dict:
        samples = []
        typed = ""
        for ch in text:
            typed += ch
            start_render_seq = await self.page.evaluate("() => window.__renderSeq")
            seq = self._write_seq
            t0 = time.perf_counter()
            os.write(self.fd, ch.encode("utf-8"))
            deadline = t0 + timeout
            while True:
                if self._write_seq > seq:
                    view = await self.screen()
                    if typed in view:
                        await self.page.evaluate(
                            "([s,ms]) => window.__waitRendered(s, ms)",
                            [start_render_seq, 50],
                        )
                        samples.append((time.perf_counter() - t0) * 1000.0)
                        break
                if self.reader and self.reader.done():
                    await self.reader
                    raise AssertionError(f"PTY closed while waiting for keystroke {typed!r}")
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    view = await self.screen()
                    raise AssertionError(
                        f"Keystroke timeout waiting for {typed!r}. Screen follows\n{view}"
                    )
                cur = self._write_seq
                async with self._write_cond:
                    if self._write_seq == cur:
                        try:
                            await asyncio.wait_for(self._write_cond.wait(), timeout=remaining)
                        except TimeoutError:
                            pass
        return {
            "count": len(samples),
            "p50_ms": round(_percentile(samples, 50), 2),
            "p95_ms": round(_percentile(samples, 95), 2),
            "max_ms": round(max(samples) if samples else 0.0, 2),
            "mean_ms": round(sum(samples) / len(samples), 2) if samples else 0.0,
            "samples_ms": [round(s, 2) for s in samples],
        }

    async def measure_resize(self, cols: int, rows: int, timeout: float = 5.0) -> float:
        start_render_seq = await self.page.evaluate("() => window.__renderSeq")
        start_write_seq = self._write_seq
        t0 = time.perf_counter()
        await self.resize(cols, rows)
        deadline = t0 + timeout
        while self._write_seq == start_write_seq:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            async with self._write_cond:
                if self._write_seq == start_write_seq:
                    try:
                        await asyncio.wait_for(self._write_cond.wait(), timeout=remaining)
                    except TimeoutError:
                        break
        await self.page.evaluate(
            "([s,ms]) => window.__waitRendered(s, ms)", [start_render_seq, 80]
        )
        return round((time.perf_counter() - t0) * 1000.0, 2)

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
