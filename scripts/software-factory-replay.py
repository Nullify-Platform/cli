#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.0", "aiohttp==3.14.5"]
# ///
"""End-to-end real-PTY + Chromium + xterm.js replay and latency benchmark for Software Factory CLI."""

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from aiohttp import web
from playwright.async_api import async_playwright

sys.path.insert(0, str(Path(".agents/skills/test-cli-tui/scripts").resolve()))
from replay import Fixture, start_fixture
from terminal import XTERM, Terminal, _percentile


STREAM_CHUNKS = [
    ("c01", "## Auth Middleware Review\n\n"),
    ("c02", "1. **Parameterized SQL** verified in `internal/auth/query.go` "),
    ("c03", "— removes string interpolation (`$1` placeholder).\n"),
    ("c04", "2. **JWT verification** enforces `RS256` algorithm pinning "),
    ("c05", "and rejects unsigned tokens (`alg: none`).\n"),
    ("c06", "3. **Rate limiting** guards `/login` at 20 req/min per IP.\n\n"),
    ("c07", "Cloud sandbox `ses-code-01` patch is ready; "),
    ("c08", "all unit checks green across `checkout-api`."),
]


def agent_session(session_id, title, repo, backend, display, requests):
    return {
        "id": session_id,
        "status": "running",
        "mode": "coding",
        "agentBackend": backend,
        "hostKind": "sandbox",
        "hostLabel": "Nullify sandbox",
        "repoName": repo,
        "needsMe": bool(requests),
        "capabilities": ["pty"],
        "viewerCan": ["view", "watch", "message", "input", "answer", "cancel"],
        "owner": {"kind": "user", "id": "usr-dev-01", "name": "Dev"},
        "origin": {"kind": "cli"},
        "display": {"title": title, **display},
        "openRequests": requests,
        "budgetLimitCents": 1000,
        "ttlSeconds": 3600,
        "tokenSource": "nullify",
        "tenantId": "ten-demo-01",
        "createdAt": "2026-12-19T00:45:00Z",
        "updatedAt": "2026-12-19T00:58:00Z",
    }


class FactoryFixture(Fixture):
    def __init__(self):
        super().__init__()
        self.open_socket.set()
        self.fail_posture = False
        self.base_url = ""
        self.gateway_tokens_minted = 0
        self.gateway_requests = []
        self.approvals = []
        self.diff_reads = []
        self.observability_searches = []
        self.chunk_sent_at = {}
        self.finish_stream = asyncio.Event()
        self.stream_paused = asyncio.Event()
        self.sessions = {
            "ses-code-01": agent_session(
                "ses-code-01",
                "Fix SQL injection in checkout-api",
                "demo/checkout-api",
                "claude-code",
                {"status": "Waiting for you", "reason": "a request is open"},
                [
                    {
                        "id": "apr-push-42",
                        "title": "git push origin nullify/fix-sqli-auth",
                        "detailedQuestion": "Push the branch?",
                        "answerType": "single_choice",
                        "toolCall": json.dumps(
                            {"tool_name": "Bash", "input": {"command": "git push origin nullify/fix-sqli-auth"}}
                        ),
                        "answerSpec": {
                            "options": [
                                {"id": "once", "label": "Allow once", "kind": "allow_once"},
                                {"id": "reject", "label": "Reject", "kind": "reject_once"},
                            ]
                        },
                    }
                ],
            ),
            "ses-sec-02": agent_session(
                "ses-sec-02",
                "Check SSRF fixes in payments-worker",
                "demo/payments-worker",
                "codex",
                {"status": "Running"},
                [],
            ),
        }

    async def handle(self, req):
        path = req.path

        if path.endswith("/auth/ai-gateway/token") and req.method == "POST":
            self.gateway_tokens_minted += 1
            return web.json_response(
                {
                    "token": "gw-local-fixture-jwt",
                    "expiresAt": "2030-01-01T00:00:00Z",
                    "gatewayUrl": self.base_url,
                    "allowedModels": ["claude-sonnet-4-5", "gpt-5"],
                    "userId": "usr-dev-01",
                    "tenantId": "ten-demo-01",
                }
            )

        if path.endswith("/ai/v1/anthropic/v1/messages") and req.method == "POST":
            payload = await req.json()
            self.gateway_requests.append(payload)
            resp = web.StreamResponse(
                status=200,
                headers={
                    "Content-Type": "text/event-stream",
                    "Cache-Control": "no-cache",
                    "X-Nullify-Gateway-Metered": "true",
                    "X-Nullify-User-Budget-Warning": "true",
                    "X-Nullify-User-Daily-Remaining-Usd": "4.20",
                    "X-Nullify-User-Monthly-Remaining-Usd": "108.00",
                },
            )
            await resp.prepare(req)

            async def send_sse(event_name, data_obj):
                frame = f"event: {event_name}\ndata: {json.dumps(data_obj)}\n\n"
                await resp.write(frame.encode("utf-8"))

            await send_sse(
                "message_start",
                {
                    "type": "message_start",
                    "message": {
                        "id": "msg_factory_01",
                        "usage": {"input_tokens": 312, "output_tokens": 0},
                    },
                },
            )
            await send_sse(
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "text", "text": ""},
                },
            )

            for chunk_id, text in STREAM_CHUNKS:
                self.chunk_sent_at[chunk_id] = time.perf_counter()
                await send_sse(
                    "content_block_delta",
                    {
                        "type": "content_block_delta",
                        "index": 0,
                        "delta": {"type": "text_delta", "text": text},
                    },
                )
                await asyncio.sleep(0.045)

            self.stream_paused.set()
            await self.finish_stream.wait()

            await send_sse(
                "content_block_stop",
                {"type": "content_block_stop", "index": 0},
            )
            await send_sse(
                "message_delta",
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": "end_turn"},
                    "usage": {"output_tokens": 84},
                },
            )
            await send_sse("message_stop", {"type": "message_stop"})
            await resp.write_eof()
            return resp

        if path.endswith("/admin/ai-limits/me") and req.method == "GET":
            return web.json_response(
                {
                    "userId": "usr-dev-01",
                    "dailySpentCents": 1580,
                    "dailyLimitCents": 2000,
                    "monthlySpentCents": 14200,
                    "monthlyLimitCents": 25000,
                    "softWarningPct": 75,
                    "enforcementMode": "soft_warn",
                    "softWarningActive": True,
                    "hardBlocked": False,
                    "isBlocked": False,
                    "allowedModels": ["claude-sonnet-4-5", "gpt-5"],
                    "dailyResetAt": "2026-12-20T00:00:00Z",
                    "monthlyResetAt": "2027-01-01T00:00:00Z",
                    "bySource": [
                        {"source": "cli_chat", "dailyCents": 480, "monthlyCents": 4100},
                        {"source": "ai_gateway", "dailyCents": 520, "monthlyCents": 4900},
                        {"source": "cloud_sandbox", "dailyCents": 390, "monthlyCents": 3400},
                        {"source": "cli_proxy", "dailyCents": 190, "monthlyCents": 1800},
                    ],
                }
            )

        if path.endswith("/manager/agent-sessions") and req.method == "GET":
            return web.json_response({"sessions": list(self.sessions.values())})

        if "/manager/agent-sessions/" in path and req.method == "GET":
            session_id, _, rest = path.split("/manager/agent-sessions/", 1)[1].partition("/")
            if session_id not in self.sessions:
                return web.json_response({"code": "not_found", "message": "The session does not exist."}, status=404)
            if rest == "events":
                return web.json_response({"events": []})
            if rest == "diff":
                self.diff_reads.append(session_id)
                return web.json_response(
                    {
                        "patch": (
                            "diff --git a/internal/auth/query.go b/internal/auth/query.go\n"
                            "--- a/internal/auth/query.go\n"
                            "+++ b/internal/auth/query.go\n"
                            "@@ -41,7 +41,7 @@ func FindUser(db *sql.DB, email string) (*User, error) {\n"
                            "-\tq := fmt.Sprintf(\"SELECT id, role FROM users WHERE email = '%s'\", email)\n"
                            "-\trow := db.QueryRow(q)\n"
                            "+\trow := db.QueryRow(\"SELECT id, role FROM users WHERE email = $1\", email)\n"
                            " \treturn scanUser(row)\n"
                            "}\n"
                        ),
                    }
                )
            return web.json_response(self.sessions[session_id])

        if path.endswith("/answer") and "/manager/action-items/" in path:
            request_id = path.split("/manager/action-items/", 1)[1].split("/")[0]
            self.approvals.append((request_id, (await req.json())["answer"]))
            session = self.sessions["ses-code-01"]
            session.update(needsMe=False, openRequests=[])
            session["display"] = {"title": session["display"]["title"], "status": "Pushing the branch"}
            return web.json_response({"actionItem": {}})

        if path.endswith("/admin/code-ownership") and req.method == "GET":
            return web.json_response(
                {
                    "team": "Payments Platform",
                    "lead": "@sarah-chen",
                    "owners": ["@demo/payments-eng", "@demo/appsec"],
                    "slackChannel": "#payments-eng",
                    "ticketProject": "PAY",
                    "reviewers": ["@alex-kim", "@priya-patel"],
                }
            )

        if path.endswith("/admin/observability/sources") and req.method == "GET":
            return web.json_response(
                {
                    "sources": [
                        {
                            "connectionId": "obs-datadog-prod",
                            "signals": ["logs", "traces"],
                        }
                    ]
                }
            )

        if (
            "/admin/integrations/connections/" in path
            and path.endswith("/observability/search")
            and req.method == "POST"
        ):
            body = await req.json()
            self.observability_searches.append(body)
            return web.json_response(
                {
                    "rows": [
                        {
                            "timestamp": "2026-12-19T00:54:12Z",
                            "service": "checkout-api",
                            "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                            "durationMs": 412,
                            "excerpt": "WARN auth middleware rejected malformed JWT token (401)",
                        }
                    ],
                    "limited": False,
                }
            )

        if path.endswith("/admin/git-firewall/policy") and req.method == "GET":
            return web.json_response(
                {
                    "revision": 12,
                    "vulnMinSeverity": "high",
                    "rules": {
                        "secrets": "block",
                        "codeVulns": "block_with_override",
                        "dependencies": "block_with_override",
                        "protectedRefs": "block",
                        "signatures": "warn",
                    },
                    "policy": {
                        "version": 1,
                        "kind": "git-firewall-policy",
                        "owners": "github.com/demo",
                        "domains": "demo.example",
                        "destination": "block",
                        "signatures": "warn",
                        "author": "warn",
                        "committer": "warn",
                        "protectedRefs": "block",
                        "secrets": "block",
                        "codeVulns": "block_with_override",
                        "dependencies": "block_with_override",
                        "packages": "block_with_override",
                        "integrity": "warn",
                        "automation": "off",
                        "incomplete": "warn",
                        "vulnMinSeverity": "high",
                        "overrideNotifySecurity": True,
                    },
                }
            )

        if path.endswith("/admin/git-firewall/events") and req.method == "GET":
            return web.json_response(
                {
                    "events": [
                        {
                            "rule": "codeVulns",
                            "repository": "demo/checkout-api",
                            "reason": "Emergency hotfix tracked under PAY-412",
                            "createdAt": "2026-12-19T00:30:00Z",
                        }
                    ]
                }
            )

        if path.endswith("/pkgfirewall/policy") and req.method == "GET":
            return web.json_response(
                {
                    "policyRevision": 9,
                    "enforcementTier": "block_with_override",
                    "vulnBlockSeverity": "HIGH",
                    "ecosystems": ["go", "npm", "pypi"],
                    "policy": {
                        "enforcementTier": "block_with_override",
                        "allowLicenseOverride": True,
                        "overrideNotifySecurity": True,
                        "vulnBlockSeverity": "HIGH",
                    },
                }
            )

        if path.endswith("/pkgfirewall/overrides") and req.method == "GET":
            return web.json_response(
                {
                    "overrides": [
                        {
                            "ecosystem": "npm",
                            "package": "semver@7.5.4",
                            "reason": "Dev-only build tool; upgrade queued in PAY-418",
                        }
                    ]
                }
            )

        return await super().handle(req)


def setup_project(home: Path, binary: Path, env: dict) -> Path:
    project = home / "project"
    (project / "bin").mkdir(parents=True)
    (project / "bin/cli").symlink_to(binary)
    gh = project / "bin/gh"
    gh.write_text(
        """#!/bin/sh
case "$*" in
*assignee:@me*) echo '{"total_count":2,"items":[{"title":"Rotate JWT signing key","labels":[{"name":"P0"}],"html_url":"https://github.com/demo/checkout-api/issues/14"},{"title":"Tighten CORS origins","labels":[{"name":"P1"}],"html_url":"https://github.com/demo/checkout-api/issues/18"}]}'; exit ;;
esac
echo '{"total_count":2,"items":[{"title":"Fix parameterized SQL in auth","html_url":"https://github.com/demo/checkout-api/pull/88","user":{"login":"nullify[bot]"}},{"title":"Add webhook HMAC verification","html_url":"https://github.com/demo/payments-worker/pull/51","user":{"login":"alex"}}]}'
"""
    )
    gh.chmod(0o700)
    env["PATH"] = str(gh.parent) + os.pathsep + env["PATH"]
    for cmd in [
        ["init", "-q", "-b", "main"],
        ["remote", "add", "origin", "https://github.com/demo/project.git"],
    ]:
        subprocess.run(["git"] + cmd, cwd=project, env=env, check=True)
    return project


async def exercise(browser, binary: Path, output: Path):
    fixture = FactoryFixture()
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", fixture.handle)
    runner = web.AppRunner(app)

    screenshots = []
    resize_samples = []

    async def capture(t: Terminal, name: str):
        await t.shot(name)
        screenshots.append(str((output / f"{name}.png").resolve()))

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
        env.update(await start_fixture(runner, home))
        env.pop("LINEAR_API_KEY", None)
        fixture.base_url = env["NULLIFY_HOST"]
        project = setup_project(home, binary, env)

        t = Terminal(await browser.new_page(), output)
        try:
            # 1. Timed startup in --mode dev at 126x36
            startup_ms = await t.start_timed(
                project,
                env,
                cols=126,
                rows=36,
                args=["--mode", "dev"],
                ready_text=("No, chat without local tools", "Nullify"),
            )
            await t.expect("No, chat without local tools")
            await t.expect("● connected")
            await asyncio.sleep(0.6)
            await t.key("2")
            await t.expect("No, chat without local tools", absent=True)
            await t.expect("[DEV]")
            await t.expect("AI $15.80/$20 (79%) !")
            await capture(t, "01-dev-welcome-wide")

            # Non-sleeping keystroke latency measurement on the live prompt
            keystroke_stats = await t.measure_keystrokes("audit checkout middleware")
            await t.key("Control+u")
            await t.expect("audit checkout middleware", absent=True)

            # 2. F3 Developer Home dashboard at 126x36
            await t.key("F3")
            await t.expect("Developer Mode")
            await t.expect("Local firewall")
            await t.expect("Sandboxes & daemon")
            await t.expect("1 needs approval")
            await t.expect("AI budget")
            await capture(t, "02-dev-home-wide")

            # 3. /mode sec + F3 Security Engineer Home dashboard at 126x36
            await t.submit("/mode sec")
            await t.expect("[SEC]")
            await t.expect("Security Engineer Mode")
            await t.key("F3")
            await t.expect("Firewall policy")
            await t.expect("Git rev 12")
            await t.expect("Sandboxes & fleet")
            await t.expect("AI budget")
            await capture(t, "03-sec-home-wide")

            # Switch back to dev for Fleet Rail & Fleet Overlay
            await t.submit("/mode dev")
            await t.expect("[DEV]")

            # 4. Resize to 130x36 (measured) + F5 collapsible right-hand Agent Fleet Rail
            resize_wide_ms = await t.measure_resize(130, 36)
            resize_samples.append(resize_wide_ms)
            await t.key("F5")
            await t.expect("Fleet (2) !1 ●1")
            await t.expect("Fix SQL injection in ch…")
            await t.expect("APPROVE: git push")
            await t.expect("Check SSRF fixes in pay…")
            await t.expect("F5 hide · click open")
            await capture(t, "04-fleet-rail-wide")
            await t.key("F5")

            # 5. Resize to 120x36 + /agents Fleet Overlay -> filter -> diff -> back-stack -> confirm approve!
            resize_overlay_ms = await t.measure_resize(120, 36)
            resize_samples.append(resize_overlay_ms)
            await t.submit("/agents")
            await t.expect("Agent Fleet · 2 total · 1 needs approval · 1 running")
            await t.expect("APPROVAL: git push")

            # Filter to Sandbox tab ('4')
            await t.key("4")
            await t.expect("[4:Sandbox]")
            await t.expect("Fix SQL injection in checkout-api")
            await t.expect("Check SSRF fixes in payments-worker")

            # Inspect diff ('v') for waiting_approval sandbox
            await t.key("v")
            await t.expect("Diff · Fix SQL injection")
            await t.expect("SELECT id, role FROM users")
            assert fixture.diff_reads == ["ses-code-01"], fixture.diff_reads

            # Close diff pager -> verify back-stack returns directly to /agents, then confirm approve ('a' -> 'y')
            await t.key("Escape")
            await t.expect("Diff · Fix SQL injection", absent=True)
            await t.expect("Agent Fleet · 2 total · 1 needs approval · 1 running")
            await t.key("4")
            await t.expect("[4:Sandbox]")
            await t.key("a")
            await t.expect("Tool:     Bash")
            await t.expect("Press y confirm")
            await capture(t, "05-fleet-overlay-request")
            await asyncio.sleep(0.45)
            await t.key("y")
            await t.expect("Approved Fix SQL injection")
            await t.expect("Agent Fleet · 2 total · 2 running")
            await t.expect("Pushing the branch")
            assert len(fixture.approvals) == 1, fixture.approvals
            request_id, answer = fixture.approvals[0]
            assert (request_id, answer.get("optionId")) == ("apr-push-42", "once"), fixture.approvals
            await capture(t, "05-fleet-overlay-approve")

            await t.key("Escape")

            # Live-switch to gateway backend in-place (no restart required!) and verify streaming
            await t.submit("/backend gateway")
            await t.expect("gateway")
            await t.expect("claude-sonnet-4-5")
            await t.expect("AI $15.80/$20 (79%) !")

            # 6. Direct AI Gateway SSE streaming + live soft budget warning + TTFT & chunk lag!
            prompt_text = "Summarize the auth middleware SQLi patch"
            await t.paste(prompt_text)
            await t.expect(prompt_text)

            t_submit = time.perf_counter()
            os.write(t.fd, b"\r")

            # Measure TTFT and per-chunk render lag using unique substrings from STREAM_CHUNKS
            chunk_markers = [
                ("c01", "Auth Middleware Review"),
                ("c02", "Parameterized SQL"),
                ("c03", "$1"),
                ("c04", "RS256"),
                ("c05", "unsigned"),
                ("c06", "20 req/min"),
                ("c07", "ses-code-01"),
                ("c08", "checkout-api"),
            ]
            ttft_ms = None
            chunk_lags = []
            for chunk_id, marker in chunk_markers:
                _, seen_at = await t.wait_for_text(marker, timeout=8.0)
                if ttft_ms is None:
                    ttft_ms = round((seen_at - t_submit) * 1000.0, 2)
                sent_at = fixture.chunk_sent_at.get(chunk_id)
                if sent_at is not None:
                    chunk_lags.append(max(0.0, (seen_at - sent_at) * 1000.0))

            await asyncio.wait_for(fixture.stream_paused.wait(), timeout=6.0)
            await t.expect("AI budget warning: daily remaining $4.20")
            await capture(t, "06-gateway-streaming")

            fixture.finish_stream.set()
            await t.expect("AI budget warning", absent=True)
            assert fixture.gateway_tokens_minted >= 1
            assert len(fixture.gateway_requests) == 1

            # Verify observability /logs command as well before clearing for crisp slash-commands shot
            await t.submit("/logs auth")
            await t.expect("checkout-api")
            await t.expect("malformed JWT token")
            assert len(fixture.observability_searches) == 1

            # 7. Slash commands: /budget, /owners, /firewall at 120x36
            await t.submit("/clear")
            await t.expect("Conversation cleared")
            await t.submit("/budget")
            await t.expect("Personal AI Budget")
            await t.expect("$15.80 / $20.00")
            await t.expect("$142.00 / $250.00")
            await t.expect("SOFT WARNING")
            await t.expect("cloud_sandbox")

            await t.submit("/owners")
            await t.expect("Payments Platform")
            await t.expect("@sarah-chen")
            await t.expect("#payments-eng")

            await t.submit("/firewall")
            await t.expect("Firewall Status")
            await t.expect("Revision: 12")
            await t.expect("block_with_override")
            await t.expect("Recent overrides:")
            await capture(t, "07-slash-commands")

            # 8. Responsive narrow terminal layout check at 60x20 (measured resize)
            await t.key("F3")
            await t.expect("Developer Mode")
            resize_narrow_ms = await t.measure_resize(60, 20)
            resize_samples.append(resize_narrow_ms)
            narrow_view = await t.expect("[DEV]")
            await t.expect("Quick start")
            await t.expect("● connected")
            for idx, line in enumerate(narrow_view.splitlines(), 1):
                assert len(line) <= 60, f"Narrow line {idx} overflowed 60 cols ({len(line)}): {line!r}"
            await capture(t, "08-dev-narrow")

            latency = {
                "startup_ms": startup_ms,
                "keystroke_p50_ms": keystroke_stats["p50_ms"],
                "keystroke_p95_ms": keystroke_stats["p95_ms"],
                "keystroke_max_ms": keystroke_stats["max_ms"],
                "stream_ttft_ms": ttft_ms,
                "chunk_lag_p50_ms": round(_percentile(chunk_lags, 50), 2),
                "chunk_lag_p95_ms": round(_percentile(chunk_lags, 95), 2),
                "resize_ms": round(_percentile(resize_samples, 50), 2),
                "resize_samples_ms": resize_samples,
                "chunk_lag_samples_ms": [round(x, 2) for x in chunk_lags],
                "keystroke_samples_ms": keystroke_stats["samples_ms"],
                "output_dir": str(output.resolve()),
                "screenshots": screenshots,
            }
            (output / "latency.json").write_text(json.dumps(latency, indent=2) + "\n")
            assert latency["startup_ms"] < 2000, f"startup latency SLO exceeded: {latency}"
            assert latency["keystroke_p95_ms"] < 100, f"keystroke p95 SLO exceeded: {latency}"
            assert latency["resize_ms"] < 150, f"resize p50 SLO exceeded: {latency}"
            assert latency["stream_ttft_ms"] < 2000, f"stream TTFT SLO exceeded: {latency}"
            return latency
        except Exception:
            if t.proc:
                await t.shot("failure")
                print(await t.screen(), flush=True)
            raise
        finally:
            fixture.finish_stream.set()
            await t.close()
            await runner.cleanup()


async def main():
    parser = argparse.ArgumentParser(
        description="Run the Software Factory CLI TUI E2E replay, screenshots, and latency suite."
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
    output = Path("bin/tui") / f"factory-{ts}"
    output.mkdir(parents=True, exist_ok=True)
    print(f"Captures: {output.resolve()}", flush=True)

    async with async_playwright() as pw:
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        browser = await pw.chromium.launch(
            executable_path=chrome if chrome.exists() else None
        )
        try:
            latency = await exercise(browser, binary, output)
        finally:
            await browser.close()

    print("LATENCY_JSON=" + json.dumps(latency, indent=2), flush=True)
    print(f"PASS software factory replay: {output.resolve()}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
