#!/usr/bin/env python3
"""Gate 2 of docs/design.md section 12.3: `pg.challenge` against cancho-db's real engine. Run by hand (CI does not build
cancho-db):

    CANCHO=... CANCHO_DB=<a cancho-db checkout with build/engine, build/logexport, build/verify> \
        PYTHON_CRYPTO=<a python3 with `cryptography`> python3 tests/challenge_e2e.py [--tls] [port]

With --tls (docs/design.md section 13.2), the engine also has `tls=` a certificate from tests/tls_certs.sh, and the client comes in
over `verify-full` to the name `pg.test` (`pg.challenge_tls`); one case more, a trust store without the server's authority.

Starts the engine with a signing key, a root and `logins=challenge` on a page file in a fresh directory, creates a table
with an administrator's token, then drives build/challenge_drive (built here) through the cases below, each line checked
exactly. Ends by exporting the engine's log and checking it with cancho-db's two verifiers. The keys are cancho-db's test
keys (derived from fixed strings) and a log key made here.
"""
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CANCHO = os.environ.get("CANCHO", "cancho")
DB = os.environ["CANCHO_DB"]
PY = os.environ.get("PYTHON_CRYPTO", sys.executable)
TLS = "--tls" in sys.argv[1:]
ARGS = [a for a in sys.argv[1:] if a != "--tls"]
PORT = ARGS[0] if ARGS else "5491"


def mint(*args):
    return subprocess.run([PY, os.path.join(DB, "tools/mint.py"), *args], check=True, capture_output=True, text=True).stdout.strip()


def main():
    drive = os.path.join(ROOT, "build/challenge_drive")
    deps = sorted(os.path.join("build/deps", f) for f in os.listdir(os.path.join(ROOT, "build/deps")) if f.endswith(".cho"))
    subprocess.run([CANCHO, "build", "--std", "tests/challenge_drive.cho", "src/challenge.cho", "src/challenge_tls.cho", "src/ssl.cho", "src/pg.cho", *deps, "-o", drive],
                   cwd=ROOT, check=True, capture_output=True)
    work = tempfile.mkdtemp(prefix="challenge-e2e-")
    extra = []
    tail = []
    if TLS:
        certs = os.path.join(work, "certs")
        subprocess.run(["sh", "tests/tls_certs.sh", certs], cwd=ROOT, check=True, capture_output=True)
        ident = os.path.join(work, "ident")
        os.mkdir(ident)
        with open(os.path.join(certs, "server.crt"), "rb") as f, open(os.path.join(ident, "chain.pem"), "wb") as g:
            g.write(f.read())
        with open(os.path.join(certs, "server.key"), "rb") as f, open(os.path.join(ident, "key.pem"), "wb") as g:
            g.write(f.read())
        extra = ["tls=" + ident]
        tail = ["pg.test", os.path.join(certs, "ca.crt")]
    seed = os.urandom(32)
    with open(os.path.join(work, "log.seed"), "w") as f:
        f.write(seed.hex() + "\n")
    with open(os.path.join(work, "root.hex"), "w") as f:
        f.write(mint("root") + "\n")
    log_key = subprocess.run([PY, "-c", "import sys\nfrom cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K\n"
                              "from cryptography.hazmat.primitives import serialization as s\n"
                              "print(K.from_private_bytes(bytes.fromhex(sys.argv[1])).public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex())",
                              seed.hex()], check=True, capture_output=True, text=True).stdout.strip()
    pages = os.path.join(work, "e2e.pages")
    engine = subprocess.Popen([os.path.join(DB, "build/engine"), pages, PORT, os.path.join(work, "log.seed"), os.path.join(work, "root.hex"),
                               "logins=challenge", *extra], stderr=subprocess.PIPE, text=True)
    failures = 0
    try:
        assert engine.stderr.readline().strip() == "listening"
        admin = mint("password", "--effects", "r:*,w:*,d:*,c:*,n:*")
        app = mint("password", "--effects", "r:items,r:items.*,w:items,w:items.*,c:count")

        def run(name, pw, key, sql, want, database="main", trust=None):
            nonlocal failures
            t = tail if trust is None else [tail[0], trust]
            got = subprocess.run([drive, "127.0.0.1", PORT, "app", database, pw, key, sql, *t], capture_output=True, text=True).stdout.split("\n")[:2]
            ok = got == want
            failures += 0 if ok else 1
            print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": got {got}, want {want}"))

        run("the administrator creates the table", admin, "-", "create table items (id bigserial primary key, name text not null)", ["login 0", "tag CREATE TABLE"])
        run("the app inserts, holding the server to its log key", app, log_key, "insert into items (name) values ('one')", ["login 0", "tag INSERT 0 1"])
        run("the app counts", app, "-", "select count(*) from items", ["login 0", "row 1"])
        run("the app's token does not drop", app, "-", "drop table items", ["login 0", "error cancho-db: refused effect-denied"])
        run("another log key is refused before anything is signed", app, "ab" * 32, "select 1", ["login 10", "tag "])
        run("a token under another root", mint("password", "--foreign"), "-", "select 1", ["login 4", "error cancho-db: refused login-bad-signature"])
        run("a seed that is not the token's last key", mint("password", "--wrong-seed"), "-", "select 1", ["login 4", "error cancho-db: refused login-bad-proof"])
        run("a database no branch has", app, "-", "select 1", ["login 4", "error cancho-db: refused login-branch-unknown"], database="nowhere")
        if TLS:
            run("a trust store without the server's authority", app, "-", "select 1", ["login 15", "tag x509-unknown-issuer"],
                trust=os.path.join(work, "certs", "other.crt"))
        # the same password, through a cleartext login, is refused: this engine takes challenges only
        r = subprocess.run(["psql", f"host=127.0.0.1 port={PORT} user=app dbname=main sslmode=disable", "-tAc", "select 1"],
                           env=dict(os.environ, PGPASSWORD=app), capture_output=True, text=True)
        ok = "login-challenge-required" in r.stderr
        failures += 0 if ok else 1
        print(("ok   " if ok else "FAIL ") + "the password login is refused")
    finally:
        engine.terminate()
        engine.wait()
    for what in ("log", "tokens"):
        with open(os.path.join(work, what), "wb") as f:
            subprocess.run([os.path.join(DB, "build/logexport"), pages, what], stdout=f, check=True)
    root = mint("root")
    args = [os.path.join(work, "log"), "--root", root, "--tokens", os.path.join(work, "tokens")]
    for name, cmd in (("python", [PY, os.path.join(DB, "tools/verify.py"), *args]), ("cancho", [os.path.join(DB, "build/verify"), *args])):
        out = subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
        ok = out == "ok commits=2 branches=1 level=2"
        failures += 0 if ok else 1
        print(("ok   " if ok else "FAIL ") + f"the log verifies ({name}): {out}")
    print("failures", failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
