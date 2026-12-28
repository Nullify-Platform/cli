#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
"""Drive native sessions through the CLI, a loopback SSH fixture and real tmux."""

import argparse
import asyncio
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

from playwright.async_api import async_playwright

sys.path.insert(0, str(Path(".agents/skills/test-cli-tui/scripts").resolve()))
from terminal import Terminal


SSH = r"""#!/bin/sh
set -eu
tty=$1
if [ "$tty" = -t ]; then
    test "$2 $3 $4 $5" = "-o ControlMaster=no -o ControlPath=none"
fi
while [ "$1" != -- ]; do shift; done
test "$2" = builder
printf '%s\n' "$3" >> "$HOME/calls"
case "$3" in
    'exec nullify session attach '*)
        test "$tty" = -t
        sh -c "$3"
        if [ -f "$HOME/drop" ]; then
            rm "$HOME/drop"
            exit 255
        fi
        ;;
    *)
        test "$tty" = -T
        exec sh -c "$3"
        ;;
esac
"""

PROVIDER = r"""#!/bin/sh
set -eu
test -z "${NULLIFY_TOKEN:-}"
test "$PWD" = "$HOME/my project"
case "${0##*/}" in
    claude) test "$CLAUDE_CONFIG_DIR" = "$HOME/claude-work" ;;
    codex) test "$CODEX_HOME" = "$HOME/codex-work" ;;
esac
printf '%s ready pid=%s\n' "${0##*/}" "$$"
while IFS= read -r line; do printf 'pid=%s received %s\n' "$$" "$line"; done
"""


async def exercise(browser, root, binary, output):
    tools = root / "bin"
    project = root / "my project"
    tools.mkdir()
    project.mkdir()
    (tools / "nullify").symlink_to(binary)
    for name, body in (("ssh", SSH), ("claude", PROVIDER), ("codex", "#!/bin/sh\nexit 9\n")):
        (tools / name).write_text(body)
        (tools / name).chmod(0o700)
    env = dict(HOME=str(root), PATH=str(tools) + os.pathsep + os.environ["PATH"],
               TMUX_TMPDIR=str(root), TERM="xterm-256color", LANG="C.UTF-8",
               NULLIFY_DISABLE_AUTOUPDATE="1", NULLIFY_TOKEN="fixture",
               CLAUDE_CONFIG_DIR=str(root / "claude-work"), CODEX_HOME=str(root / "codex-work"))

    def run(*args, success=True):
        result = subprocess.run(args, cwd=root, env=env, text=True,
                                capture_output=True, timeout=15)
        assert (result.returncode == 0) == success, (args, result.stdout, result.stderr)
        return result.stdout + result.stderr

    def session(*args, **kwargs):
        return run("nullify", "session", *args, **kwargs)

    def tmux(*args, **kwargs):
        return run("tmux", "-L", "nullify-cli", *args, **kwargs)

    async def open_terminal(*args):
        wrapper = tools / "cli"
        wrapper.write_text('#!/bin/sh\nexec nullify session ' + " ".join(args) + '\n')
        wrapper.chmod(0o700)
        t = Terminal(await browser.new_page(), output)
        await t.start(root, env, 95, 24)
        return t

    server = ("--server", "builder")
    t = None
    try:
        assert "No running sessions" in session("list", "--output", "table")
        assert json.loads(session("list")) == []
        assert json.loads(session("list", *server)) == []
        assert "needs a terminal" in session("attach", "review", success=False)
        session("new", "review", "--agent", "claude-code", "--dir", str(project), "--detach")
        assert "duplicate session" in session("new", "review", "--agent", "claude-code",
                                              "--detach", success=False)
        t = await open_terminal("attach", "review")
        await t.expect("claude ready")
        await t.shot("local-claude")
        await t.key("Control+b")
        await t.key("d")
        assert await asyncio.wait_for(t.proc.wait(), 5) == 0
        await t.close()
        t = None

        second = root / "second"
        second.mkdir()
        (second / "codex").write_text(PROVIDER)
        (second / "codex").chmod(0o700)
        env["PATH"] = str(second) + os.pathsep + env["PATH"]
        session("new", "build", "--agent", "codex", "--dir", str(project), "--detach", *server)
        assert "build " in session("list", "--output", "table", *server)
        items = json.loads(session("list", *server))
        assert sorted(item["name"] for item in items) == ["build", "review"], items
        assert all(item["server"] == "builder" and item["transport"] == "tmux"
                   and item["status"] == "running" for item in items), items
        assert "--yes" in session("stop", "build", *server, success=False)
        assert "can't find session" in session("stop", "buil", "--yes", *server, success=False)
        t = await open_terminal("attach", "build", *server)
        screen = await t.expect("codex ready pid=")
        pid = re.search(r"codex ready pid=(\d+)", screen).group(1)
        await t.shot("remote-codex")
        (root / "drop").touch()
        tmux("detach-client", "-s", "=build")
        await t.expect("Retrying attachment")
        await t.shot("disconnected")
        await t.expect("codex ready pid=" + pid)
        await t.resize(52, 16)
        await t.keys.type("after reconnect")
        await t.key("Enter")
        await t.expect("pid=" + pid + " received after reconnect")
        await t.shot("reattached")
        await t.key("Control+b")
        await t.key("d")
        assert await asyncio.wait_for(t.proc.wait(), 5) == 0
        session("stop", "build", "--yes", *server)
        calls = (root / "calls").read_text()
        assert calls.count("session new build") == 1 and calls.count("session attach build") == 2
        assert "review " in session("list", "--output", "table")
        session("stop", "review", "--yes")
        assert "No running sessions" in session("list", "--output", "table")
    except Exception:
        if t and t.proc:
            await t.shot("failure")
        raise
    finally:
        if t:
            await t.close()
        subprocess.run(["tmux", "-L", "nullify-cli", "kill-server"], env=env,
                       stderr=subprocess.DEVNULL)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=Path("bin/cli"))
    binary = parser.parse_args().binary.resolve(strict=True)
    output = Path(tempfile.mkdtemp(prefix="session-", dir="bin/tui"))
    async with async_playwright() as pw:
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        browser = await pw.chromium.launch(executable_path=chrome if chrome.exists() else None)
        try:
            with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
                await exercise(browser, Path(tmp).resolve(), binary, output)
        finally:
            await browser.close()
    print(f"PASS native sessions, detach and reconnect in {output}")


if __name__ == "__main__":
    asyncio.run(main())
