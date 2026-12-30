#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
"""End-to-end real Daemon Mode + Multi-Agent TUI Replay & Screenshot Suite."""

import argparse
import asyncio
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from aiohttp import web
from playwright.async_api import async_playwright

for _skill_dir in (
    Path(".agents/skills/test-cli-tui/scripts"),
    Path(".claude/skills/test-cli-tui/scripts"),
):
    if (_skill_dir / "terminal.py").is_file():
        sys.path.insert(0, str(_skill_dir.resolve()))
        break

from replay import Fixture, start_fixture
from terminal import XTERM, Terminal


STREAM_WORKER_SCRIPT = r"""
import signal
import sys
import time

running = True

def handle_term(_signum, _frame):
    global running
    running = False

signal.signal(signal.SIGTERM, handle_term)
signal.signal(signal.SIGINT, handle_term)

for i in range(1, 17):
    if not running:
        sys.exit(0)
    print(f"TICK-{i:02d} analyzing auth middleware check #{i}", flush=True)
    time.sleep(0.16)

print("STREAM-IDLE-READY", flush=True)
while running:
    time.sleep(0.1)
"""

DIFF_WORKER_SCRIPT = r"""
import signal
import sys
import time

running = True

def handle_term(_signum, _frame):
    global running
    running = False

signal.signal(signal.SIGTERM, handle_term)
signal.signal(signal.SIGINT, handle_term)

n = 0
while running:
    n += 1
    print(f"DIFF-WORKER-BEAT-{n:03d} watching internal/auth/query.go", flush=True)
    time.sleep(0.20)
"""


class DaemonFactoryFixture(Fixture):
    """Loopback Cloud Sandbox + AI Limits fixture paired with the real local daemon."""

    def __init__(self):
        super().__init__()
        self.open_socket.set()
        self.fail_posture = False
        self.sessions = {
            "sbx-code-01": {
                "id": "sbx-code-01",
                "tenantId": "ten-demo-01",
                "mode": "coding",
                "agentBackend": "claude-code",
                "model": "claude-sonnet-4-5",
                "status": "running",
                "hostKind": "sandbox",
                "hostLabel": "Nullify sandbox",
                "repoName": "demo/checkout-api",
                "branch": "nullify/fix-sqli-auth",
                "needsMe": True,
                "capabilities": ["pty"],
                "viewerCan": ["view", "watch", "message", "input", "answer", "cancel"],
                "owner": {"kind": "user", "id": "usr-dev-01", "name": "Dev"},
                "origin": {"kind": "cli"},
                "display": {
                    "title": "demo/checkout-api",
                    "status": "Waiting for you",
                    "reason": "Patched SQL injection in auth middleware; awaiting git push approval.",
                },
                "openRequests": [
                    {
                        "id": "apr-push-42",
                        "title": "git push origin nullify/fix-sqli-auth",
                        "detailedQuestion": "Push the branch?",
                        "answerType": "single_choice",
                        "toolCall": json.dumps(
                            {
                                "tool_name": "Bash",
                                "input": {"command": "git push origin nullify/fix-sqli-auth"},
                            }
                        ),
                        "answerSpec": {
                            "options": [
                                {"id": "once", "label": "Allow once", "kind": "allow_once"},
                                {"id": "reject", "label": "Reject", "kind": "reject_once"},
                            ]
                        },
                    }
                ],
                "budgetLimitCents": 1000,
                "ttlSeconds": 3600,
                "tokenSource": "nullify",
                "createdAt": "2026-12-19T00:45:00Z",
                "updatedAt": "2026-12-19T00:58:00Z",
            },
            "sbx-sec-02": {
                "id": "sbx-sec-02",
                "tenantId": "ten-demo-01",
                "mode": "security",
                "agentBackend": "codex",
                "model": "gpt-5",
                "status": "running",
                "hostKind": "sandbox",
                "hostLabel": "Nullify sandbox",
                "repoName": "demo/payments-worker",
                "branch": "main",
                "needsMe": False,
                "capabilities": ["pty"],
                "viewerCan": ["view", "watch", "message", "input", "answer", "cancel"],
                "owner": {"kind": "user", "id": "usr-dev-01", "name": "Dev"},
                "origin": {"kind": "cli"},
                "display": {
                    "title": "demo/payments-worker",
                    "status": "Running",
                    "reason": "Validating SSRF remediation across webhook handlers (4/6 checks)",
                },
                "openRequests": [],
                "budgetLimitCents": 1500,
                "ttlSeconds": 3600,
                "tokenSource": "nullify",
                "createdAt": "2026-12-19T00:50:00Z",
                "updatedAt": "2026-12-19T00:57:00Z",
            },
        }

    async def handle(self, req):
        path = req.path
        if path.endswith("/admin/ai-limits/me") and req.method == "GET":
            return web.json_response(
                {
                    "userId": "usr-dev-01",
                    "dailySpentCents": 640,
                    "dailyLimitCents": 2000,
                    "monthlySpentCents": 4800,
                    "monthlyLimitCents": 25000,
                    "softWarningPct": 75,
                    "enforcementMode": "soft_warn",
                    "softWarningActive": False,
                    "hardBlocked": False,
                    "isBlocked": False,
                    "allowedModels": ["claude-sonnet-4-5", "gpt-5"],
                }
            )
        if path.endswith("/manager/agent-sessions") and req.method == "GET":
            return web.json_response({"sessions": list(self.sessions.values())})
        if "/manager/agent-sessions/" in path and req.method == "GET":
            session_id, _, rest = path.split("/manager/agent-sessions/", 1)[1].partition("/")
            session = self.sessions.get(session_id)
            if not session:
                return web.json_response(
                    {"code": "not_found", "message": "The session does not exist."},
                    status=404,
                )
            if rest == "events":
                return web.json_response({"events": []})
            if not rest:
                return web.json_response(session)
        return await super().handle(req)


class StdioBridge:
    """Async client speaking nullify-daemon/1 NDJSON over `bin/cli daemon serve --stdio`."""

    def __init__(self, binary: Path, daemon_dir: Path, env: dict):
        self.binary = binary
        self.daemon_dir = daemon_dir
        self.env = env
        self.proc: asyncio.subprocess.Process | None = None
        self._req_seq = 0
        self.hello: dict = {}

    def _next_id(self) -> str:
        self._req_seq += 1
        return f"py-req-{self._req_seq}"

    async def start(self) -> dict:
        self.proc = await asyncio.create_subprocess_exec(
            str(self.binary),
            "daemon",
            "serve",
            "--stdio",
            "--auto-start=false",
            "--dir",
            str(self.daemon_dir),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self.env,
        )
        self.hello = await self.call(
            "hello",
            payload={"protocol": "nullify-daemon/1", "client": "daemon-replay"},
        )
        assert self.hello["protocol"] == "nullify-daemon/1", self.hello
        return self.hello

    async def send(self, env_obj: dict):
        assert self.proc is not None and self.proc.stdin is not None
        line = (json.dumps(env_obj) + "\n").encode("utf-8")
        self.proc.stdin.write(line)
        await self.proc.stdin.drain()

    async def read_envelope(self, timeout: float = 10.0) -> dict:
        assert self.proc is not None and self.proc.stdout is not None
        deadline = time.perf_counter() + timeout
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for NDJSON envelope after {timeout}s")
            raw = await asyncio.wait_for(self.proc.stdout.readline(), timeout=remaining)
            if not raw:
                stderr_text = ""
                if self.proc.stderr is not None:
                    stderr_text = (await self.proc.stderr.read()).decode("utf-8", "replace")
                raise EOFError(f"stdio bridge closed unexpectedly; stderr={stderr_text!r}")
            frame = json.loads(raw.decode("utf-8"))
            if frame.get("type") == "ping":
                await self.send({"v": 1, "id": frame.get("id", ""), "type": "pong"})
                continue
            if frame.get("type") == "pong":
                continue
            return frame

    async def call(
        self,
        method: str,
        session_id: str = "",
        payload: dict | None = None,
        timeout: float = 10.0,
    ) -> dict:
        req_id = self._next_id()
        req: dict = {"v": 1, "id": req_id, "type": method}
        if session_id:
            req["sessionId"] = session_id
        if payload is not None:
            req["payload"] = payload
        await self.send(req)
        while True:
            reply = await self.read_envelope(timeout=timeout)
            if reply.get("id") != req_id:
                continue
            if reply.get("type") == "error":
                raise RuntimeError(f"daemon RPC {method} failed: {reply.get('error')}")
            assert reply.get("type") == "ok", reply
            return reply.get("payload") or {}

    async def kill_abruptly(self):
        """Simulate an abrupt SSH drop with SIGKILL."""
        if self.proc is None:
            return
        if self.proc.returncode is None:
            self.proc.kill()
            await self.proc.wait()
        self.proc = None

    async def close(self):
        """Cleanly close stdin and assert exit code 0."""
        if self.proc is None:
            return
        if self.proc.returncode is None:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
            try:
                rc = await asyncio.wait_for(self.proc.wait(), timeout=5.0)
            except TimeoutError:
                self.proc.kill()
                await self.proc.wait()
                raise AssertionError("stdio bridge did not exit cleanly on stdin EOF")
            stderr_text = ""
            if self.proc.stderr is not None:
                stderr_text = (await self.proc.stderr.read()).decode("utf-8", "replace")
            assert rc == 0, f"stdio bridge exited {rc}: {stderr_text!r}"
        self.proc = None


def run_cli(binary: Path, args: list[str], env: dict, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(binary), *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def setup_project(home: Path, binary: Path, env: dict) -> tuple[Path, Path]:
    project = home / "project"
    (project / "bin").mkdir(parents=True)
    (project / "bin/cli").symlink_to(binary)
    gh = project / "bin/gh"
    gh.write_text(
        """#!/bin/sh
case "$*" in
*assignee:@me*) echo '{"total_count":1,"items":[{"title":"Rotate JWT signing key","labels":[{"name":"P0"}],"html_url":"https://github.com/demo/checkout-api/issues/14"}]}'; exit ;;
esac
echo '{"total_count":1,"items":[{"title":"Fix parameterized SQL in auth","html_url":"https://github.com/demo/checkout-api/pull/88","user":{"login":"nullify[bot]"}}]}'
"""
    )
    gh.chmod(0o700)
    env["PATH"] = str(gh.parent) + os.pathsep + env["PATH"]
    for cmd in [
        ["init", "-q", "-b", "main"],
        ["remote", "add", "origin", "https://github.com/demo/project.git"],
    ]:
        subprocess.run(["git"] + cmd, cwd=project, env=env, check=True)

    # Separate real git repository with a committed vulnerable file and an uncommitted fix
    # so `session.diff` and TUI `v` diff inspection show a real unified git diff.
    work_repo = home / "checkout-api"
    (work_repo / "internal/auth").mkdir(parents=True)
    git_env = dict(env)
    git_env["GIT_CONFIG_GLOBAL"] = os.devnull
    git_env["GIT_CONFIG_NOSYSTEM"] = "1"
    git_cfg = [
        "-c",
        "user.name=Nullify Daemon Test",
        "-c",
        "user.email=daemon-test@nullify.local",
        "-c",
        "commit.gpgsign=false",
    ]
    query_file = work_repo / "internal/auth/query.go"
    query_file.write_text(
        """package auth

import (
\t"database/sql"
\t"fmt"
)

func FindUser(db *sql.DB, email string) (*sql.Row, error) {
\tq := fmt.Sprintf("SELECT id, role FROM users WHERE email = '%s'", email)
\treturn db.QueryRow(q), nil
}
"""
    )
    for args in [
        ["init", "-q", "-b", "main"],
        ["add", "-A"],
        ["commit", "-q", "-m", "initial vulnerable auth query"],
    ]:
        subprocess.run(["git", *git_cfg, *args], cwd=work_repo, env=git_env, check=True)

    # Apply uncommitted security patch in working tree
    query_file.write_text(
        """package auth

import "database/sql"

func FindUser(db *sql.DB, email string) (*sql.Row, error) {
\treturn db.QueryRow("SELECT id, role FROM users WHERE email = $1", email), nil
}
"""
    )
    return project, work_repo


async def select_overlay_row(t: Terminal, target_name: str, max_steps: int = 8) -> str:
    """Move the /agents selection cursor until `❯ ` sits on the row containing target_name."""
    for _ in range(max_steps):
        view = await t.screen()
        for line in view.splitlines():
            if "❯" in line and target_name in line:
                return view
        await t.key("ArrowDown")
    view = await t.screen()
    raise AssertionError(f"Could not select row {target_name!r} in /agents overlay.\n{view}")


async def exercise(browser, binary: Path, output: Path) -> dict:
    fixture = DaemonFactoryFixture()
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", fixture.handle)
    runner = web.AppRunner(app)

    screenshots: list[str] = []
    daemon_pid = 0
    worker_pids: list[int] = []
    bridges: list[StdioBridge] = []

    async def capture(t: Terminal, name: str):
        await t.shot(name)
        screenshots.append(str((output / f"{name}.png").resolve()))

    # Short prefix keeps the Unix domain socket path well below macOS sun_path (104 bytes).
    with tempfile.TemporaryDirectory(prefix="nd-") as tmp:
        home = Path(tmp)
        daemon_dir = home / ".nullify" / "daemon"
        env = dict(
            PATH=os.environ["PATH"],
            HOME=tmp,
            LANG="en_US.UTF-8",
            TERM="xterm-256color",
            COLORTERM="truecolor",
            NULLIFY_DISABLE_AUTOUPDATE="1",
        )
        env.update(await start_fixture(runner, home))
        env.pop("LINEAR_API_KEY", None)
        project, work_repo = setup_project(home, binary, env)

        t: Terminal | None = None
        try:
            # 1. Start real background daemon and verify `daemon status --json`
            start_out = run_cli(binary, ["daemon", "start", "--dir", str(daemon_dir), "-o", "table"], env)
            assert "Daemon running" in start_out.stdout, start_out.stdout

            status_raw = run_cli(
                binary, ["daemon", "status", "--dir", str(daemon_dir), "--json"], env
            )
            status = json.loads(status_raw.stdout)
            assert status["running"] is True, status
            assert status["pid"] > 0, status
            assert status["epoch"], status
            assert Path(status["socketPath"]).resolve() == (daemon_dir / "daemon.sock").resolve(), status
            assert status.get("sessions", 0) == 0, status
            daemon_pid = status["pid"]
            daemon_epoch = status["epoch"]
            print(
                f"[daemon] started pid={daemon_pid} epoch={daemon_epoch} socket={status['socketPath']}",
                flush=True,
            )

            # 2. Spawn 2 real persistent sessions over `bin/cli daemon serve --stdio`
            bridge1 = StdioBridge(binary, daemon_dir, env)
            bridges.append(bridge1)
            hello1 = await bridge1.start()
            assert hello1["daemonPid"] == daemon_pid, hello1
            assert hello1["epoch"] == daemon_epoch, hello1

            stream_info = await bridge1.call(
                "session.create",
                payload={
                    "id": "daemon-stream",
                    "name": "daemon-stream",
                    "agent": "codex",
                    "command": sys.executable,
                    "args": ["-u", "-c", STREAM_WORKER_SCRIPT],
                    "workDir": str(project),
                },
            )
            assert stream_info["id"] == "daemon-stream", stream_info
            assert stream_info["status"] == "running", stream_info
            worker_pids.append(stream_info["pid"])

            diff_info = await bridge1.call(
                "session.create",
                payload={
                    "id": "daemon-diff-worker",
                    "name": "daemon-diff-worker",
                    "agent": "claude-code",
                    "command": sys.executable,
                    "args": ["-u", "-c", DIFF_WORKER_SCRIPT],
                    "workDir": str(work_repo),
                },
            )
            assert diff_info["id"] == "daemon-diff-worker", diff_info
            assert diff_info["status"] == "running", diff_info
            worker_pids.append(diff_info["pid"])

            # Verify `bin/cli daemon sessions --json` reports both live sessions
            sessions_cli = json.loads(
                run_cli(binary, ["daemon", "sessions", "--dir", str(daemon_dir), "--json"], env).stdout
            )
            cli_ids = {s["id"]: s["status"] for s in sessions_cli}
            assert cli_ids == {
                "daemon-stream": "running",
                "daemon-diff-worker": "running",
            }, cli_ids

            # 3. Attach to `daemon-stream` via stdio bridge1, read up to seq N (TICK-05),
            #    then abruptly SIGKILL bridge1 to simulate an SSH connection drop!
            attach1 = await bridge1.call(
                "session.attach",
                session_id="daemon-stream",
                payload={"sinceEpoch": "", "sinceSeq": 0},
            )
            assert attach1["currentEpoch"] == daemon_epoch, attach1
            assert attach1["resumeAfter"] == 0, attach1

            pre_drop_seqs: list[int] = []
            all_stdout_chunks: list[str] = []
            cursor_epoch = ""
            cursor_seq = 0
            while True:
                frame = await bridge1.read_envelope(timeout=8.0)
                if frame["type"] == "replay.done":
                    continue
                if frame["type"] != "event":
                    continue
                ev = frame["payload"]
                seq = frame["seq"]
                assert ev["seq"] == seq, frame
                if pre_drop_seqs:
                    assert seq == pre_drop_seqs[-1] + 1, (pre_drop_seqs[-1], seq)
                pre_drop_seqs.append(seq)
                cursor_epoch = frame["epoch"]
                cursor_seq = seq
                if ev.get("kind") == "stdout":
                    all_stdout_chunks.append(ev.get("data", ""))
                    if "TICK-05" in "".join(all_stdout_chunks):
                        break

            assert cursor_epoch == daemon_epoch and cursor_seq > 0, (cursor_epoch, cursor_seq)
            print(
                f"[stdio-drop] received pre-drop events up to seq N={cursor_seq}; killing bridge1 (SIGKILL)",
                flush=True,
            )
            await bridge1.kill_abruptly()

            # Let `daemon-stream` emit events N+1 .. M inside the daemon with zero attached clients!
            await asyncio.sleep(1.05)

            # 4. Reconnect with fresh `bin/cli daemon serve --stdio` using (sinceEpoch, sinceSeq: N)
            #    and verify EXACT zero-loss replay of N+1 .. M PLUS live stream continuation!
            bridge2 = StdioBridge(binary, daemon_dir, env)
            bridges.append(bridge2)
            await bridge2.start()

            attach2 = await bridge2.call(
                "session.attach",
                session_id="daemon-stream",
                payload={"sinceEpoch": cursor_epoch, "sinceSeq": cursor_seq},
            )
            assert attach2["resumeAfter"] == cursor_seq, attach2
            assert attach2["currentEpoch"] == daemon_epoch, attach2
            assert attach2["lastSeq"] > cursor_seq, (
                f"Expected daemon to buffer events while disconnected: lastSeq={attach2['lastSeq']} <= N={cursor_seq}"
            )

            replayed_seqs: list[int] = []
            live_after_replay_seqs: list[int] = []
            replay_done_seq = 0

            while True:
                frame = await bridge2.read_envelope(timeout=8.0)
                if frame["type"] == "replay.done":
                    replay_done_seq = frame["seq"]
                    break
                assert frame["type"] == "event", frame
                ev = frame["payload"]
                seq = frame["seq"]
                replayed_seqs.append(seq)
                if ev.get("kind") == "stdout":
                    all_stdout_chunks.append(ev.get("data", ""))

            assert len(replayed_seqs) >= 3, f"Expected >=3 replayed offline events, got {replayed_seqs}"
            expected_replay = list(range(cursor_seq + 1, replay_done_seq + 1))
            assert replayed_seqs == expected_replay, (
                f"Replay gap/duplicate! got={replayed_seqs} expected={expected_replay}"
            )
            print(
                f"[stdio-replay] exact zero-loss replay verified: seq {replayed_seqs[0]}..{replayed_seqs[-1]} "
                f"({len(replayed_seqs)} events replayed after N={cursor_seq})",
                flush=True,
            )

            # Continue reading LIVE stream events after replay.done until TICK-16 + STREAM-IDLE-READY
            while "STREAM-IDLE-READY" not in "".join(all_stdout_chunks):
                frame = await bridge2.read_envelope(timeout=10.0)
                if frame["type"] != "event":
                    continue
                ev = frame["payload"]
                seq = frame["seq"]
                expected_next = (
                    live_after_replay_seqs[-1] + 1 if live_after_replay_seqs else replay_done_seq + 1
                )
                assert seq == expected_next, f"Live continuation gap: got {seq}, expected {expected_next}"
                live_after_replay_seqs.append(seq)
                if ev.get("kind") == "stdout":
                    all_stdout_chunks.append(ev.get("data", ""))

            assert len(live_after_replay_seqs) >= 2, (
                f"Expected live events after replay.done, got {live_after_replay_seqs}"
            )
            full_output = "".join(all_stdout_chunks)
            found_ticks = re.findall(r"TICK-\d{2}", full_output)
            expected_ticks = [f"TICK-{i:02d}" for i in range(1, 17)]
            assert found_ticks == expected_ticks, f"Marker mismatch! got={found_ticks} expected={expected_ticks}"
            print(
                f"[stdio-live] live continuation verified: seq {live_after_replay_seqs[0]}..{live_after_replay_seqs[-1]}; "
                f"all 16 markers TICK-01..TICK-16 intact with zero loss or duplicates!",
                flush=True,
            )

            await bridge2.call("session.detach", session_id="daemon-stream")
            await bridge2.close()

            # 5. Exercise session.pause -> session.resume -> session.diff over stdio on `daemon-diff-worker`
            bridge3 = StdioBridge(binary, daemon_dir, env)
            bridges.append(bridge3)
            await bridge3.start()

            pause_res = await bridge3.call("session.pause", session_id="daemon-diff-worker")
            assert pause_res["status"] == "paused", pause_res
            paused_info = await bridge3.call("session.get", session_id="daemon-diff-worker")
            assert paused_info["status"] == "paused", paused_info
            paused_seq = paused_info["lastSeq"]

            # Confirm SIGSTOP genuinely freezes output while paused
            await asyncio.sleep(0.55)
            still_paused = await bridge3.call("session.get", session_id="daemon-diff-worker")
            assert still_paused["status"] == "paused", still_paused
            assert still_paused["lastSeq"] == paused_seq, (
                f"Paused session advanced seq from {paused_seq} to {still_paused['lastSeq']}"
            )

            resume_res = await bridge3.call("session.resume", session_id="daemon-diff-worker")
            assert resume_res["status"] == "running", resume_res
            resumed_advanced = False
            for _ in range(20):
                resumed_info = await bridge3.call("session.get", session_id="daemon-diff-worker")
                assert resumed_info["status"] == "running", resumed_info
                if resumed_info["lastSeq"] > paused_seq + 1:
                    resumed_advanced = True
                    break
                await asyncio.sleep(0.1)
            assert resumed_advanced, "Resumed session did not emit new events after SIGCONT"
            print(
                f"[stdio-pause-resume] daemon-diff-worker paused at seq={paused_seq} (frozen 550ms) and resumed cleanly",
                flush=True,
            )

            diff_res = await bridge3.call("session.diff", session_id="daemon-diff-worker")
            assert Path(diff_res["workDir"]).resolve() == work_repo.resolve(), diff_res
            diff_text = diff_res["diff"]
            assert "diff --git a/internal/auth/query.go b/internal/auth/query.go" in diff_text, diff_text
            assert 'SELECT id, role FROM users WHERE email = $1' in diff_text, diff_text
            assert 'fmt.Sprintf("SELECT id, role FROM users WHERE email =' in diff_text, diff_text
            print(
                f"[stdio-diff] real unified git diff verified ({len(diff_text.splitlines())} lines)",
                flush=True,
            )
            await bridge3.close()

            # 6. Open REAL interactive TUI (`bin/cli --mode dev`) in Chromium + xterm.js
            #    connected to BOTH the running local daemon AND the mock Cloud Sandbox API!
            t = Terminal(await browser.new_page(), output)
            await t.start(project, env, cols=130, rows=36, args=["--mode", "dev"])
            await t.expect("No, chat without local tools")
            await t.expect("● connected")
            await asyncio.sleep(0.5)
            await t.key("2")
            await t.expect("No, chat without local tools", absent=True)
            await t.expect("[DEV]")

            # Screenshot 1: 130x36 F5 Fleet Rail showing BOTH [dmn] local daemon sessions AND [vm] cloud sandboxes
            await t.key("F5")
            await t.expect("Fleet (4) !1 ●3")
            await t.expect("[dmn]")
            await t.expect("daemon-stream")
            await t.expect("daemon-diff-worker")
            await t.expect("[vm]")
            await t.expect("demo/checkout-api")
            await t.expect("APPROVE: git push")
            await t.expect("demo/payments-worker")
            await capture(t, "01-daemon-plus-sandbox-fleet-rail")
            await t.key("F5")

            # Screenshot 2: 120x36 /agents filtered to [3:Daemon] + real git diff inspection with `v`
            await t.resize(120, 36)
            await t.submit("/agents")
            await t.expect("Agent Fleet · 4 total · 1 needs approval · 3 running")
            await t.key("3")
            await t.expect("[3:Daemon]")
            await t.expect("[dmn]@local")
            await t.expect("daemon-diff-worker")
            await t.expect("daemon-stream")
            await t.expect("demo/checkout-api", absent=True)
            await t.expect("demo/payments-worker", absent=True)
            await capture(t, "02-fleet-filter-daemon")

            # Select `daemon-diff-worker` and press `v` to inspect REAL git diff from local daemon!
            await select_overlay_row(t, "daemon-diff-worker")
            await t.key("v")
            await t.expect("Diff · daemon-diff-worker")
            await t.expect("internal/auth/query.go")
            await t.expect("SELECT id, role FROM users WHERE email = $1")
            await capture(t, "02b-daemon-real-diff")

            # Close diff pager -> verify back-stack returns directly to /agents -> [3:Daemon]
            await t.key("Escape")
            await t.expect("Diff · daemon-diff-worker", absent=True)
            await t.expect("Agent Fleet · 4 total")

            # Screenshot 3: Stop `daemon-stream` from TUI (`x` -> confirm `y`) and verify clean status update
            await t.key("3")
            await t.expect("[3:Daemon]")
            await select_overlay_row(t, "daemon-stream")
            await t.key("x")
            await t.expect("Press y to confirm")
            await asyncio.sleep(0.45)
            await t.key("y")
            await t.expect("Stopped daemon-stream")
            await t.expect("■ stopped")
            await t.expect("daemon-diff-worker")
            await capture(t, "03-daemon-stop-and-status")

            # Verify CLI daemon sessions reflects the TUI stop immediately
            after_tui_stop = {
                s["id"]: s["status"]
                for s in json.loads(
                    run_cli(binary, ["daemon", "sessions", "--dir", str(daemon_dir), "--json"], env).stdout
                )
            }
            assert after_tui_stop == {
                "daemon-stream": "stopped",
                "daemon-diff-worker": "running",
            }, after_tui_stop

            await t.close()
            t = None

            # 7. Exercise `session.stop` via stdio protocol on remaining session `daemon-diff-worker`
            bridge4 = StdioBridge(binary, daemon_dir, env)
            bridges.append(bridge4)
            await bridge4.start()
            stop_res = await bridge4.call(
                "session.stop", session_id="daemon-diff-worker", payload={"force": False}
            )
            assert stop_res["status"] == "stopped", stop_res
            stopped_info = await bridge4.call("session.get", session_id="daemon-diff-worker")
            assert stopped_info["status"] == "stopped", stopped_info
            await bridge4.close()
            print("[stdio-stop] daemon-diff-worker stopped cleanly via nullify-daemon/1", flush=True)

            # 8. Stop local daemon cleanly and verify zero orphan processes remain
            stop_out = run_cli(binary, ["daemon", "stop", "--dir", str(daemon_dir), "-o", "table"], env)
            assert "Daemon stopped" in stop_out.stdout, stop_out.stdout
            final_status = json.loads(
                run_cli(binary, ["daemon", "status", "--dir", str(daemon_dir), "--json"], env).stdout
            )
            assert final_status["running"] is False, final_status

            for pid in [daemon_pid, *worker_pids]:
                assert not pid_alive(pid), f"Orphan process still alive after daemon stop: pid={pid}"
            print(
                f"[cleanup] daemon stopped cleanly; verified zero orphan processes (checked pids={[daemon_pid, *worker_pids]})",
                flush=True,
            )

            summary = {
                "daemon_pid": daemon_pid,
                "daemon_epoch": daemon_epoch,
                "drop_cursor_seq": cursor_seq,
                "replayed_seq_range": [replayed_seqs[0], replayed_seqs[-1]],
                "replayed_event_count": len(replayed_seqs),
                "live_continuation_seq_range": [
                    live_after_replay_seqs[0],
                    live_after_replay_seqs[-1],
                ],
                "verified_markers": len(expected_ticks),
                "diff_lines": len(diff_text.splitlines()),
                "output_dir": str(output.resolve()),
                "screenshots": screenshots,
                "orphan_pids_remaining": 0,
            }
            (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
            return summary
        except Exception:
            if t is not None and t.proc:
                await t.shot("failure")
                print(await t.screen(), flush=True)
            raise
        finally:
            for b in bridges:
                await b.kill_abruptly()
            if t is not None:
                await t.close()
            # Ensure test daemon and any workers are stopped even on failure
            subprocess.run(
                [str(binary), "daemon", "stop", "--dir", str(daemon_dir)],
                env=env,
                capture_output=True,
            )
            for pid in [daemon_pid, *worker_pids]:
                if pid > 0 and pid_alive(pid):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            await runner.cleanup()


async def main():
    parser = argparse.ArgumentParser(
        description="Run the Daemon Mode + Multi-Agent TUI E2E replay and screenshot suite."
    )
    parser.add_argument("--binary", type=Path, default=Path("bin/cli"))
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if not os.access(binary, os.X_OK):
        parser.error(f"Binary is not executable: {binary}")
    if not (XTERM / "lib/xterm.js").is_file():
        parser.error("Install @xterm/xterm@6.0.0 under bin/tui first.")
    if not __debug__:
        parser.error("Enable Python assertions for this test.")

    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    output = Path("bin/tui") / f"daemon-{ts}"
    output.mkdir(parents=True, exist_ok=True)
    print(f"Captures: {output.resolve()}", flush=True)

    async with async_playwright() as pw:
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        browser = await pw.chromium.launch(
            executable_path=chrome if chrome.exists() else None
        )
        try:
            summary = await exercise(browser, binary, output)
        finally:
            await browser.close()

    print("DAEMON_SUMMARY_JSON=" + json.dumps(summary, indent=2), flush=True)
    print(f"PASS daemon replay: {output.resolve()}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
