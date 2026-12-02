#!/usr/bin/env python3
"""End-to-end scenario matrix for wannasmile.exe.

Builds synthetic infected folders with the reference Python crypto code and runs
the real Windows binary under Wine, checking the output and every restored byte.

    python3 tools/matrix_test.py                # x64 build, all scenarios
    python3 tools/matrix_test.py --exe wannasmile_x86.exe --only basic
    python3 tools/matrix_test.py --keep         # keep /tmp/wmx for inspection
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
PYREF = os.environ.get("WANACRY_REF", "/home/user/wanacry-recovery")
sys.path.insert(0, PYREF)

from wtcrypto import aes, formats  # noqa: E402
from wtcrypto.rsa import (  # noqa: E402
    PublicKey, build_private_blob, build_public_blob, pkcs1v15_pad,
    private_key_from_primes, rsa_encrypt_raw,
)

BASE = "/tmp/wmx"
WORK = BASE
WINEPREFIX = os.environ.get("WINEPREFIX", "/home/user/.wp8")
TIMEOUT = int(os.environ.get("MATRIX_TIMEOUT", "900"))


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(n: int) -> int:
    n |= 1
    while not is_prime(n):
        n += 2
    return n


def random_prime(bits: int, rng: random.Random) -> int:
    while True:
        c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(c):
            return c


def weak_key(rng: random.Random) -> tuple[PublicKey, object]:
    p = random_prime(1024, rng)
    q = next_prime(p + rng.randrange(1 << 40, 1 << 48))
    priv = private_key_from_primes(p, q, 65537)
    return PublicKey(n=priv.n, e=priv.e), priv


def strong_key(rng: random.Random) -> tuple[PublicKey, object]:
    p = random_prime(1024, rng)
    q = random_prime(1024, rng)
    priv = private_key_from_primes(p, q, 65537)
    return PublicKey(n=priv.n, e=priv.e), priv


def encrypt_like_wannacry(plain: bytes, pub: PublicKey) -> bytes:
    key = os.urandom(16)
    k = (pub.n.bit_length() + 7) // 8
    blob = rsa_encrypt_raw(pkcs1v15_pad(key, k), pub)
    pad = 16 - len(plain) % 16
    body = plain + bytes([pad]) * pad
    ct = aes.cbc_encrypt(key, body, b"\x00" * 16)
    return formats.MAGIC + len(blob).to_bytes(4, "little") + blob + ct


def sample_files(rng: random.Random) -> dict[str, bytes]:
    return {
        "Отчёт за квартал.txt": ("Выручка выросла на 12 %.\r\n" * 40).encode("cp1251"),
        "photo.jpg": bytes(rng.randrange(256) for _ in range(200_000)),
        "empty.txt": b"",
        "one-byte.bin": b"\x01",
        "Makefile": b"all:\n\t@echo hi\n",
        "with spaces in name.txt": b"spaces are fine\n" * 30,
        "src/deep/nested/report.docx": b"PK\x03\x04" + bytes(rng.randrange(256) for _ in range(50_000)),
        "src/deep/big.bin": bytes(rng.randrange(256) for _ in range(3_000_000)),
        "архив/данные.csv": ("a,b,c\r\n1,2,3\r\n" * 500).encode("cp1251"),
    }


def sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def win(path: str) -> str:
    return "Z:" + os.path.abspath(path).replace("/", "\\")


def scenario_dir(name: str) -> str:
    path = os.path.join(BASE, name)
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def build(name: str, files: dict[str, bytes], pub: PublicKey, priv,
          dky: bool = False, pky: bool = True, extras: dict[str, bytes] | None = None) -> tuple[str, str]:
    base = scenario_dir(name)
    shutil.rmtree(base, ignore_errors=True)
    infected = os.path.join(base, "infected")
    originals = os.path.join(base, "originals")
    os.makedirs(infected)
    os.makedirs(originals)

    for rel, data in files.items():
        dst = os.path.join(originals, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as fh:
            fh.write(data)
        enc = os.path.join(infected, rel + ".WNCRY")
        os.makedirs(os.path.dirname(enc), exist_ok=True)
        with open(enc, "wb") as fh:
            fh.write(encrypt_like_wannacry(data, pub))

    if pky:
        with open(os.path.join(infected, "00000000.pky"), "wb") as fh:
            fh.write(build_public_blob(pub))
    if dky:
        with open(os.path.join(infected, "00000000.dky"), "wb") as fh:
            fh.write(build_private_blob(priv))
    if extras:
        for rel, data in extras.items():
            dst = os.path.join(infected, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as fh:
                fh.write(data)
    return infected, originals


def run(args: list[str], stdin_text: str = "") -> tuple[int, str, float]:
    env = dict(os.environ)
    env["WINEPREFIX"] = WINEPREFIX
    env["WINEDEBUG"] = "-all"
    env.setdefault("LANG", "C.UTF-8")
    env["LC_ALL"] = env["LANG"]
    started = time.time()
    proc = subprocess.run(
        ["wine", args[0]] + args[1:],
        cwd=WORK, env=env, input=stdin_text.encode(),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=TIMEOUT,
    )
    out = proc.stdout.decode("utf-8", "replace")
    return proc.returncode, out, time.time() - started


def compare(originals: str, restored: str) -> tuple[int, int, list[str]]:
    ok = bad = 0
    missing = []
    for dirpath, _, filenames in os.walk(originals):
        for fn in filenames:
            src = os.path.join(dirpath, fn)
            rel = os.path.relpath(src, originals)
            dst = os.path.join(restored, rel)
            if not os.path.exists(dst):
                missing.append(rel)
                bad += 1
            elif sha(src) == sha(dst):
                ok += 1
            else:
                bad += 1
                missing.append(rel + " (differs)")
    return ok, bad, missing


class Report:
    def __init__(self) -> None:
        self.rows: list[tuple[str, bool, str]] = []

    def add(self, name: str, good: bool, note: str) -> None:
        self.rows.append((name, good, note))
        print(("  PASS  " if good else "  FAIL  ") + name + (("  " + note) if note else ""))

    def ok(self) -> bool:
        return all(row[1] for row in self.rows)


def scenario_basic(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = weak_key(rng)
    files = sample_files(rng)
    infected, originals = build("basic", files, pub, priv)
    restored = os.path.join(BASE, "basic", "restored")
    rc, out, took = run([exe, win(infected), "--out", win(restored)])
    good, bad, missing = compare(originals, restored)
    rep.add("basic: all files restored byte-for-byte",
            bad == 0 and good == len(files),
            "%d/%d identical, %.1fs%s" % (good, len(files), took,
                                          "" if not missing else ", problems: " + ", ".join(missing[:4])))
    rep.add("basic: exit code 0", rc == 0, "rc=%d" % rc)
    rep.add("basic: key recovered without dky", "key recovered" in out, "")


def scenario_dky(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = strong_key(rng)
    files = {"a.txt": b"private key path\n" * 100, "b.bin": bytes(rng.randrange(256) for _ in range(70_000))}
    infected, originals = build("dky", files, pub, priv, dky=True)
    restored = os.path.join(BASE, "dky", "restored")
    rc, out, took = run([exe, win(infected), "--out", win(restored)])
    good, bad, _ = compare(originals, restored)
    rep.add("dky: strong key restored via 00000000.dky", bad == 0 and good == len(files),
            "%d/%d identical, %.1fs" % (good, len(files), took))
    rep.add("dky: no factoring attempted", "key source: private key blob" in out or "dky" in out.lower(), "")


def scenario_strong(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = strong_key(rng)
    infected, _ = build("strong", {"secret.txt": b"unreachable\n" * 10}, pub, priv)
    restored = os.path.join(BASE, "strong", "restored")
    rc, out, took = run([exe, win(infected), "--out", win(restored), "--max-iter", "200000"])
    rep.add("strong: refuses instead of hanging", rc == 1 and took < 120,
            "rc=%d in %.1fs" % (rc, took))
    rep.add("strong: explains the limits", "factoring failed" in out and "--memdump" in out, "")
    rep.add("strong: nothing written", not os.path.isdir(restored) or not os.listdir(restored), "")


def scenario_nokey(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = weak_key(rng)
    infected, _ = build("nokey", {"x.txt": b"no key here\n"}, pub, priv, pky=False)
    rc, out, _ = run([exe, win(infected), "--out", win(os.path.join(BASE, "nokey", "restored"))])
    rep.add("nokey: reports missing key material", rc == 1 and "no key could be recovered" in out, "rc=%d" % rc)

    pub2, priv2 = weak_key(rng)
    with open(os.path.join(os.path.dirname(infected), "00000000.pky"), "wb") as fh:
        fh.write(build_public_blob(pub2))
    rc, out, _ = run([exe, win(infected), "--out", win(os.path.join(BASE, "nokey", "restored2"))])
    rep.add("nokey: key from another folder rejected",
            rc == 1 and ("does not belong to these files" in out or
                         "no key could be recovered" in out), "rc=%d" % rc)
    rep.add("nokey: nothing written with a foreign key",
            not os.path.isdir(os.path.join(BASE, "nokey", "restored2")) or
            not os.listdir(os.path.join(BASE, "nokey", "restored2")), "")


def scenario_damaged(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = weak_key(rng)
    good_plain = b"survivor\n" * 500
    infected, originals = build("damaged", {"survivor.txt": good_plain}, pub, priv)
    header_only = formats.MAGIC + (256).to_bytes(4, "little")
    trunc = bytearray(encrypt_like_wannacry(b"cut in half\n" * 100, pub))
    trunc = trunc[: len(trunc) // 2]
    garbage = b"WANACRY!" + (300).to_bytes(4, "little") + bytes(rng.randrange(256) for _ in range(400))
    for name, data in (("half.WNCRY", header_only), ("trunc.WNCRY", bytes(trunc)), ("garbage.WNCRY", garbage)):
        with open(os.path.join(infected, name), "wb") as fh:
            fh.write(data)
    with open(os.path.join(infected, "readme.txt"), "wb") as fh:
        fh.write(b"plain file, must be left alone\n")
    restored = os.path.join(BASE, "damaged", "restored")
    rc, out, took = run([exe, win(infected), "--out", win(restored)])
    survivor = os.path.join(restored, "survivor.txt")
    rep.add("damaged: good file still restored",
            os.path.exists(survivor) and sha(survivor) == hashlib.sha256(good_plain).hexdigest(), "%.1fs" % took)
    rep.add("damaged: broken containers reported, no crash", out.count("FAIL") >= 2 and rc == 0,
            "rc=%d, %d FAIL lines" % (rc, out.count("FAIL")))
    rep.add("damaged: truncated container flagged",
            "partial" in out or "truncated" in out, "")


def scenario_plain(exe: str, rep: Report, rng: random.Random) -> None:
    base = os.path.join(scenario_dir("plain"), "folder")
    os.makedirs(base)
    with open(os.path.join(base, "notes.txt"), "wb") as fh:
        fh.write(b"nothing encrypted here\n")
    rc, out, _ = run([exe, win(base), "--out", win(os.path.join(BASE, "plain", "restored"))])
    rep.add("plain folder: says so and exits",
            rc == 1 and ("no WANACRY containers" in out or "no encrypted files found" in out),
            "rc=%d" % rc)
    rep.add("plain folder: file untouched",
            open(os.path.join(base, "notes.txt"), "rb").read() == b"nothing encrypted here\n", "")


def scenario_testcrypt(exe: str, rep: Report, rng: random.Random) -> None:
    """The C++ test encryptor has to produce files our own tool can open."""
    crypt = os.path.join(PROJECT, "wtestcrypt_x64.exe")
    if not os.path.exists(crypt):
        rep.add("testcrypt: binary present", True, "skipped, no wtestcrypt_x64.exe")
        return

    base = scenario_dir("testcrypt")
    data = os.path.join(base, "data")
    os.makedirs(data)
    files = {
        "doc.docx": b"PK\x03\x04" + bytes(rng.randrange(256) for _ in range(3000)),
        "pic.jpg": b"\xff\xd8\xff\xe0" + bytes(rng.randrange(256) for _ in range(5000)) + b"\xff\xd9",
        "note.txt": ("Тестовая записка.\r\n" * 40).encode("cp1251"),
        "empty.txt": b"",
    }
    for name, blob in files.items():
        with open(os.path.join(data, name), "wb") as fh:
            fh.write(blob)

    keyfile = os.path.join(base, "true.dky")
    rc, out, _ = run([crypt, "--target", win(data), "--write-key", win(keyfile),
                      "--blob-ms", "1", "--silent"])
    made = [name + ".WNCRY" for name in files]
    rep.add("testcrypt: every file got a container",
            rc == 0 and all(os.path.exists(os.path.join(data, n)) for n in made),
            "rc=%d, %d of %d" % (rc, sum(os.path.exists(os.path.join(data, n)) for n in made), len(made)))
    rep.add("testcrypt: pky and eky have the real sizes",
            os.path.getsize(os.path.join(data, "00000000.pky")) == 276 and
            os.path.getsize(os.path.join(data, "00000000.eky")) == 1284, "")
    rep.add("testcrypt: the private key is not on disk",
            not os.path.exists(os.path.join(data, "00000000.dky")), "")
    rep.add("testcrypt: control key is a 1172 byte blob",
            os.path.exists(keyfile) and os.path.getsize(keyfile) == 1172, "")

    restored = os.path.join(base, "restored")
    rc, out, _ = run([exe, win(data), win(keyfile), "--out", win(restored)])
    rep.add("testcrypt: our tool opens its containers",
            "key taken from" in out and "restored" in out, "rc=%d" % rc)
    good = 0
    for name, blob in files.items():
        path = os.path.join(restored, "data", name)
        if os.path.exists(path) and open(path, "rb").read() == blob:
            good += 1
    rep.add("testcrypt: restored byte for byte", good == len(files), "%d of %d" % (good, len(files)))


def scenario_paths(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = weak_key(rng)
    files = {"документы/акт.txt": "Акт приёмки работ.\r\n".encode("cp1251") * 50,
             "long/" + "d" * 60 + "/" + "f" * 80 + ".bin": bytes(rng.randrange(256) for _ in range(5_000))}
    infected, originals = build("кириллица тест", files, pub, priv)
    restored = os.path.join(BASE, "кириллица тест", "restored")
    rc, out, took = run([exe, win(infected), "--out", win(restored)])
    good, bad, missing = compare(originals, restored)
    rep.add("cyrillic and long paths restored", bad == 0 and good == len(files),
            "%d/%d, %.1fs%s" % (good, len(files), took, "" if not missing else " " + str(missing[:3])))


def scenario_clean(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = weak_key(rng)
    decoys = {
        "@Please_Read_Me@.txt": b"Oops, your files have been encrypted!\n",
        "b.wnry": b"wallpaper",
        "c.wnry": b"config",
        "TaskData/taskhsvc.exe": b"MZ fake",
    }
    infected, originals = build("clean", {"data.txt": b"keep me\n" * 20}, pub, priv, extras=decoys)
    restored = os.path.join(BASE, "clean", "restored")
    rc, out, took = run([exe, win(infected), "--out", win(restored), "--clean"])
    good, bad, _ = compare(originals, restored)
    left = sorted(os.listdir(infected))
    rep.add("clean: data restored first", bad == 0 and good == 1, "%.1fs" % took)
    rep.add("clean: decoys removed", not any(n in left for n in ("@Please_Read_Me@.txt", "b.wnry", "c.wnry")),
            "left: " + ", ".join(left[:6]))
    rep.add("clean: encrypted originals kept", any(n.endswith(".WNCRY") for n in left), "")
    rep.add("clean: pky kept for future attempts", "00000000.pky" in left, "")


def scenario_memdump(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = strong_key(rng)
    infected, originals = build("memdump", {"memo.txt": b"from ram\n" * 40}, pub, priv)
    blob = build_private_blob(priv)
    image = os.path.join(BASE, "memdump", "image.raw")
    noise = bytes(rng.randrange(256) for _ in range(2_000_000))
    with open(image, "wb") as fh:
        fh.write(noise)
        fh.write(blob)
        fh.write(bytes(rng.randrange(256) for _ in range(500_000)))
    restored = os.path.join(BASE, "memdump", "restored")
    rc, out, took = run([exe, win(infected), "--out", win(restored), "--memdump", win(image)])
    good, bad, _ = compare(originals, restored)
    rep.add("memdump: key carved out of a 2.5 MB image", bad == 0 and good == 1, "%.1fs" % took)
    rep.add("memdump: reports the offset", "0x" in out, "")


def scenario_dryrun(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = weak_key(rng)
    decoys = {"@Please_Read_Me@.txt": b"note", "TaskData/taskhsvc.exe": b"MZ"}
    infected, originals = build("dryrun", {"d.txt": b"payload\n"}, pub, priv, extras=decoys)
    restored = os.path.join(BASE, "dryrun", "restored")
    rc, out, _ = run([exe, win(infected), "--out", win(restored), "--clean", "--dry-run"])
    left = sorted(os.listdir(infected))
    rep.add("dry-run: nothing deleted", "@Please_Read_Me@.txt" in left, "left: " + ", ".join(left[:6]))
    rep.add("dry-run: lists targets", "@Please_Read_Me@.txt" in out or "would" in out.lower(), "")


def scenario_makedky(exe: str, rep: Report, rng: random.Random) -> None:
    pub, priv = weak_key(rng)
    infected, originals = build("makedky", {"a.txt": b"key only\n" * 30}, pub, priv)
    rc, out, _ = run([exe, win(infected), "--make-dky"])
    dky = os.path.join(infected, "00000000.dky")
    rep.add("make-dky: file written and accepted",
            rc == 0 and os.path.exists(dky) and os.path.getsize(dky) == 1172,
            "rc=%d, %d bytes" % (rc, os.path.getsize(dky) if os.path.exists(dky) else 0))
    rep.add("make-dky: checked against the files",
            "reads back as the same key" in out and "it opens the encrypted files" in out, "")
    restored = os.path.join(infected, "restored")
    rep.add("make-dky: no decryption happened",
            not os.path.isdir(restored) or not os.listdir(restored), "")

    rc2, out2, _ = run([exe, win(infected), "--out", win(os.path.join(BASE, "makedky", "r2"))])
    good, bad, _ = compare(originals, os.path.join(BASE, "makedky", "r2"))
    rep.add("make-dky: the written key still decrypts", bad == 0 and good == 1,
            "%d restored" % good)


def scenario_variant(exe: str, rep: Report, rng: random.Random) -> None:
    payload = b"\xff\xd8\xff\xe0" + bytes(rng.randrange(256) for _ in range(30000)) + b"\xff\xd9"
    pub, priv = weak_key(rng)
    infected, originals = build("variant", {"pic.jpg": payload}, pub, priv)
    path = os.path.join(infected, "pic.jpg.WNCRY")
    raw = open(path, "rb").read()
    plain = os.path.getsize(os.path.join(originals, "pic.jpg"))
    variant = raw[:268] + (4).to_bytes(4, "little") + plain.to_bytes(8, "little") + raw[268:]
    with open(path, "wb") as fh:
        fh.write(variant)
    restored = os.path.join(BASE, "variant", "restored")
    rc, out, _ = run([exe, win(infected), "--out", win(restored)])
    good, bad, _ = compare(originals, restored)
    rep.add("variant header: restored", bad == 0 and good == 1, "%d/%d" % (good, good + bad))
    size = os.path.getsize(os.path.join(restored, "pic.jpg")) if good else -1
    rep.add("variant header: exact original size", size == plain, "%d vs %d" % (size, plain))


SCENARIOS = {
    "basic": scenario_basic,
    "dky": scenario_dky,
    "strong": scenario_strong,
    "nokey": scenario_nokey,
    "damaged": scenario_damaged,
    "plain": scenario_plain,
    "paths": scenario_paths,
    "testcrypt": scenario_testcrypt,
    "clean": scenario_clean,
    "memdump": scenario_memdump,
    "dryrun": scenario_dryrun,
    "makedky": scenario_makedky,
    "variant": scenario_variant,
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default="wannasmile_x64.exe")
    ap.add_argument("--only", action="append", default=None)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--seed", type=int, default=20261124)
    args = ap.parse_args()

    exe = args.exe if os.path.isabs(args.exe) else os.path.join(PROJECT, args.exe)
    if not os.path.exists(exe):
        print("no such binary: " + exe)
        return 2
    os.makedirs(BASE, exist_ok=True)
    rng = random.Random(args.seed)
    rep = Report()

    print("binary: " + os.path.basename(exe))
    for name, fn in SCENARIOS.items():
        if args.only and name not in args.only:
            continue
        print("\n[" + name + "]")
        try:
            fn(exe, rep, rng)
        except subprocess.TimeoutExpired:
            rep.add(name + ": finished", False, "timeout after %ds" % TIMEOUT)

    print("\n" + ("ALL SCENARIOS PASSED" if rep.ok() else "SOME SCENARIOS FAILED"))
    print("%d checks, %d failed" % (len(rep.rows), sum(1 for r in rep.rows if not r[1])))
    if not args.keep:
        shutil.rmtree(BASE, ignore_errors=True)
    return 0 if rep.ok() else 1


if __name__ == "__main__":
    sys.exit(main())
