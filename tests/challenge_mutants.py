#!/usr/bin/env python3
"""Gate 3 of docs/design.md sections 12.3 and 13.2: single-edit mutants of src/challenge.cho and of src/challenge_tls.cho, each of which must make a test fail.

    CANCHO=... python3 tests/challenge_mutants.py                     unit tests only (tests/challenge_test.cho)
    CANCHO=... CANCHO_DB=... PYTHON_CRYPTO=... python3 tests/challenge_mutants.py
                                                                     and then tests/challenge_e2e.py, plain and --tls, for those the unit tests miss

For each mutant: save the file, make the edit, run the suites until the first failure, restore the file and check with `cmp`
that it is the same bytes. Prints one line per mutant (`killed by <suite>` or `SURVIVED`) and a count; exit 1 if any survived.
"""
import filecmp
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CANCHO = os.environ.get("CANCHO", "cancho")
CHALLENGE = os.path.join(ROOT, "src/challenge.cho")
TLS = os.path.join(ROOT, "src/challenge_tls.cho")

# (name, old text, new text[, file])
MUTANTS = [
    ("the database is not signed", "    return buffer.append(heap, buffer.append(heap, m, data), database);",
     "    return buffer.append(heap, m, data);"),
    ("the nonce and the log key are signed the other way round", "    return buffer.append(heap, buffer.append(heap, m, data), database);",
     "    return buffer.append(heap, buffer.append(heap, buffer.append(heap, m, data[32..64]), data[0..32]), database);"),
    ("cancho.attest is not sent", '    m = cstr(heap, m, "cancho.attest");\n    m = cstr(heap, m, "1");\n', ""),
    ("the log key is not checked", "        if len(log_key) != 0 && !bytes.equal(data[32..64], log_key) {", "        if false {"),
    ("a short challenge is taken", "            if pg.size(m, at) != 9 + 64 {", "            if pg.size(m, at) < 9 {"),
    ("a mechanism that only starts with the name is taken", "                if bytes.equal(m[p..q], mechanism()) {",
     "                if q - p >= 13 && bytes.equal(m[p..p + 13], mechanism()[0..13]) {"),
    ("the tail bits of a password are not checked", "    if bits != 0 {\n        ok = false;", "    if false {\n        ok = false;"),
    ("a refusal after the signature is called a success", "    if bad {\n        return (third, 4);\n    }", "    if false {\n        return (third, 4);\n    }"),
    ("over TLS, the log key is not checked", "        if len(log_key) != 0 && !bytes.equal(data[32..64], log_key) {", "        if false {", TLS),
    ("over TLS, a refusal after the signature is called a success", "    if bad {\n        return (third, 4);\n    }",
     "    if false {\n        return (third, 4);\n    }", TLS),
]


def unit():
    return subprocess.run([CANCHO, "test", "tests/challenge_test.cho", "src/challenge.cho", "src/pg.cho", "--std"], cwd=ROOT,
                          capture_output=True).returncode == 0


def e2e():
    return subprocess.run([sys.executable, "tests/challenge_e2e.py"], cwd=ROOT, capture_output=True).returncode == 0


def e2e_tls():
    return subprocess.run([sys.executable, "tests/challenge_e2e.py", "--tls"], cwd=ROOT, capture_output=True).returncode == 0


def main():
    suites = [("unit", unit)]
    if os.environ.get("CANCHO_DB"):
        suites.append(("e2e", e2e))
        suites.append(("e2e --tls", e2e_tls))
    for name, run in suites:
        if not run():
            print(f"the {name} suite fails before any mutant")
            return 2
    saved = tempfile.mkdtemp(prefix="challenge-mutants-")
    survived = 0
    for name, old, new, *where in MUTANTS:
        FILE = where[0] if where else CHALLENGE
        copy = os.path.join(saved, os.path.basename(FILE))
        shutil.copyfile(FILE, copy)
        text = open(copy).read()
        if text.count(old) != 1:
            print(f"NOT FOUND  {name}")
            survived += 1
            continue
        with open(FILE, "w") as f:
            f.write(text.replace(old, new))
        killer = None
        try:
            for suite, run in suites:
                if not run():
                    killer = suite
                    break
        finally:
            shutil.copyfile(copy, FILE)
            assert filecmp.cmp(copy, FILE, shallow=False)
        print(f"killed by {killer}  {name}" if killer else f"SURVIVED  {name}")
        survived += 0 if killer else 1
    print(f"{len(MUTANTS) - survived} killed of {len(MUTANTS)}")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
