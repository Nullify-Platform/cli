import errno, fcntl, hashlib, http.server, json, os, pathlib, pty, select, shutil, ssl, subprocess, sys, tempfile, threading, time

with tempfile.TemporaryDirectory(prefix="cli187-") as tmp:
    root = pathlib.Path(tmp)
    exe = root / "nullify"
    shutil.copy2(sys.argv[1], exe)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    cert, key = root / "fixture.pem", root / "fixture.key"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=CLI fixture","-addext","subjectAltName=DNS:api.github.com,DNS:github.com","-out",str(cert),"-keyout",str(key)],check=True,capture_output=True)
    requests = []
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert,key)
    class Fixture(http.server.BaseHTTPRequestHandler):
        def do_CONNECT(self):
            assert self.path in ("api.github.com:443","github.com:443"), self.path
            self.send_response(200)
            self.end_headers()
            with tls.wrap_socket(self.connection,server_side=True) as sock:
                sock.settimeout(5)
                with sock.makefile("rb") as reader:
                    _, path, _ = reader.readline().decode().split()
                    while reader.readline().strip():
                        pass
                requests.append(path)
                if path.endswith("/latest"):
                    status, body = "200 OK", b'{"tag_name":"v1.3.0"}'
                elif path.endswith("/checksums.txt"):
                    status, body = "200 OK", b"fixture manifest"
                else:
                    status, body = "404 Not Found", b""
                sock.sendall(f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()+body)
        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1",0), Fixture)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    home = root / "home"
    state = home / ".nullify" / "update.json"
    state.parent.mkdir(parents=True)
    env = {"PATH":os.environ["PATH"],"HOME":str(home),"USERPROFILE":str(home),
           "HTTPS_PROXY":f"http://127.0.0.1:{server.server_port}","NULLIFY_CA_BUNDLE":"missing.pem","TERM":"xterm","NO_COLOR":"1"}
    def run(*args, tty=True, extra=None, binary=exe, ok=True):
        master, slave = pty.openpty()
        try:
            process = subprocess.run([str(binary),"--ca-bundle",cert.name,*args],cwd=root,env=env | (extra or {}),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=slave if tty else subprocess.PIPE,timeout=12)
            if tty:
                chunks = []
                while select.select([master], [], [], 0.2)[0]:
                    chunk = os.read(master, 8192)
                    if not chunk:
                        break
                    chunks.append(chunk)
                stderr = b"".join(chunks)
            else:
                stderr = process.stderr
            output = (process.stdout + stderr).decode()
            assert (process.returncode == 0) == ok, (args, process.returncode, output)
            return output
        finally:
            if slave is not None:
                os.close(slave)
            os.close(master)
    auth = ("auth","status")
    run(*auth,tty=False)
    run(*auth,extra={"CI":"true"})
    run(*auth,extra={"NULLIFY_DISABLE_AUTOUPDATE":""})
    run("__complete","",extra={"NULLIFY_CA_BUNDLE":str(cert)})
    run("version")
    assert not state.exists() and not requests
    print("Non-terminal, CI=true, empty opt-out, version and shell completion leave scheduler state and network untouched", flush=True)
    run(*auth)
    for _ in range(100):
        if json.loads(state.read_text()).get("notice_key"):
            break
        time.sleep(.05)
    assert json.loads(state.read_text())["notice_key"] == "signature-invalid:v1.3.0", (state.read_text(), requests)
    assert len(requests) == 3 and requests[-1].endswith("/checksums.txt.release.sigstore.json"), requests
    assert "release signature is not valid" not in run(*auth,tty=False)
    assert "release signature is not valid" not in run(*auth,"--quiet")
    with (state.parent/"update.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
    before_notice = json.loads(state.read_text()).get("notice")
    output = run(*auth)
    after_notice = json.loads(state.read_text()).get("notice")
    assert output.count("release signature is not valid") == 1, (before_notice, output, after_notice)
    assert "release signature is not valid" not in run(*auth)
    assert len(requests) == 3
    print("Real CLI PTY -> detached child -> local TLS fixture via relative flag CA -> unsigned refusal -> quiet preserves notice -> next PTY displays once; no archive request", flush=True)
    with (state.parent/"update.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        state.unlink()
        run(*auth)
        assert not state.exists() and len(requests) == 3
    link = root / "managed"
    link.symlink_to(exe)
    run(*auth,binary=link)
    assert len(requests) == 3
    print("Contended scheduler and symlink-managed invocation do not contact release service", flush=True)
    assert "1.3.0" in run("update","--check") and len(requests) == 4
    assert "release signature is not valid" in run("update",ok=False) and len(requests) == 8
    assert hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("Manual --check reports the release without asset requests; manual update refuses unsigned release and leaves installed bytes intact", flush=True)
    server.shutdown()
