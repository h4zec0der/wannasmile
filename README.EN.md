# wannasmile

Console utility that **recovers files encrypted by WannaCry (WanaCrypt0r 2.0)** and then
removes the ransomware from the machine.

Single executable, no dependencies, static build, runs on Windows 7 and newer.
Drop a folder or a `.WNCRY` file onto the exe — it finds the key, decrypts everything it can
and offers to clean up what is left.

```
  wannasmile 1.0.1
  WannaCry (WanaCrypt0r 2.0) data recovery and cleanup
  for your own machine and your own files only

  target: C:\Users\user\Documents

[*] scanned: 3 encrypted file(s), 9 KiB
[*] keys found: 1 pky, 0 dky, 0 eky
[*] public key: 2048 bits  (C:\Users\user\Documents\00000000.pky)
[*] trying Fermat factorisation, this takes a moment
[+] key recovered in 812 ms

Decrypting:
  OK    notes.txt.WNCRY   ->  text [AES-128-CBC]
  OK    photo.jpg.WNCRY   ->  JPEG [AES-128-CBC]
  OK    report.docx.WNCRY ->  ZIP/OOXML [AES-128-CBC]

[*] recovered 3 of 3 file(s), 8 KiB written to C:\Users\user\Documents\restored

Remove the ransomware from this machine now? [y/N]
```

> Scope: the original WannaCry / WanaCrypt0r 2.0 sample and its repacks of the same code.
> Custom rewrites with a different container format are out of scope and will simply fail
> validation instead of producing broken files.

## Why decryption is possible at all

WannaCry generates a local RSA-2048 key pair on the victim machine, wraps every per-file
AES-128 key with the local public key, and stores the private key only in RAM. It leaves
`00000000.pky` (public key) in every encrypted folder. That file is enough when the key pair
was created by the old Windows CryptoAPI: it generated `p` and `q` too close to each other,
so `n` cracks with Fermat factorisation in seconds.

| Key source | What is needed | When it works |
|---|---|---|
| `00000000.dky` | the private key file itself | found in shadow copies, `$Recycle.Bin`, pagefile, hiberfil |
| `--memdump` | raw memory image taken **before reboot** | key still resident in RAM |
| `00000000.pky` | only the public key | key made on Windows XP / Vista / 7 / 2003 |

On Windows 8 and newer the CryptoAPI bug is fixed and no tool can recover the key.
wannasmile says so instead of pretending.

## Container format

| Offset | Size | Content |
|---|---|---|
| 0 | 8 | `WANACRY!` |
| 8 | 4 | key blob length, little-endian (normally `0x100`) |
| 12 | 256 | RSA-2048 ciphertext of the per-file AES key |
| 268 | … | AES ciphertext of the original file |

The block mode differs between builds (AES-128-CBC with a zero IV, ECB), and block zero is
identical in both, so the tool never guesses: it validates the decrypted head against a
signature table and the tail against the container's trailer (`PK\x05\x06`, `%%EOF`, `IEND`,
`FFD9`). If nothing validates, nothing is written — you get `FAIL`, not a corrupt file.

## Usage

```
wannasmile.exe <folder-or-file> [options]

  --out <dir>        output directory (default: <folder>\restored)
  --memdump <file>   raw memory image to carve the private key from
  --clean            remove the malware without asking
  --dry-run          only list what cleanup would delete
  --force            keep output even when the file type is not recognised
  --max-iter <n>     Fermat iteration limit (default 4000000)
  --help
```

Drag and drop works: a folder or a single `.WNCRY` file as the first argument is enough.
Started without arguments, the tool prompts for a path.

## Cleanup

Applied only after decryption and only after confirmation (or with `--clean`):

- **processes** — `@WanaDecryptor@.exe`, `tasksche.exe`, `taskdl.exe`, `taskse.exe`, `taskhsvc.exe`, `tor.exe`, `wcry.exe`, `mssecsvc.exe`;
- **services** — `mssecsvc2.0`, `Microsoft Security Center (2.0) Service`;
- **registry** — `HKCU\Software\WanaCrypt0r`, autostart entries in `Run` / `RunOnce`, desktop wallpaper;
- **files** — ransom notes, `*.wnry`, the bundled Tor client in `TaskData`, `mssecsvc.exe` / `tasksche.exe` in `C:\Windows`.

Removal is strictly name-based; user documents are never touched. `00000000.pky` and
`00000000.eky` are intentionally kept — they are public keys, harmless, and useful if the
decryption has to be repeated.

## Build

Prebuilt: `wannasmile_x86.exe` (works on both 32-bit and 64-bit Windows) and `wannasmile_x64.exe`.

From source you need a C++17 compiler and nothing else:

```
build_win7.bat                 MinGW-w64 or MSVC on Windows
cmake -B build && cmake --build build
```

Cross-compiling from Linux (the `res` step adds the icon and the version info shown in the
file properties; drop it and you still get a working exe):

```
i686-w64-mingw32-windres -Ires -ires/resource.rc -ores/resource_x86.o
i686-w64-mingw32-g++ -std=c++17 -O2 -municode -static -static-libgcc -static-libstdc++ \
  -o wannasmile_x86.exe src/main.cpp src/aes.cpp src/bigint.cpp src/recover.cpp \
  res/resource_x86.o -lpsapi -ladvapi32 -luser32
```

AES, RSA, PKCS#1 v1.5 and the CAPI blob parser are implemented from scratch, so the binary
links only against `kernel32`, `advapi32` and `user32` — no runtime redistributable needed.

## Project layout

```
src/bigint.{h,cpp}   2048-bit arithmetic: multiply, division, modexp, isqrt, modular inverse
src/aes.{h,cpp}      AES-128 decryption (CBC / ECB)
src/recover.{h,cpp}  CAPI blobs, Fermat factorisation, memory carving, container parsing
src/main.cpp         console interface, drag and drop, Windows cleanup
tools/selftest_core.cpp  FIPS-197 vector and full-chain regression test
tools/fermat_probe.py    standalone check whether a 00000000.pky key is weak
tools/matrix_test.py     end-to-end scenario matrix (10 cases, 25 checks) against the real exe
tools/make-testfiles.ps1 test data generator for VM runs
res/                 icon and VERSIONINFO resource
```

## Tests

```
g++ -std=c++17 -O2 -o selftest tools/selftest_core.cpp src/aes.cpp src/bigint.cpp src/recover.cpp
./selftest
```

Covers the FIPS-197 AES-128 vector, big integer modexp, modular inverse, and — with a dataset
path — the whole chain: `./selftest <infected-dir> <expected-dir> <out-dir>` recovers the key
from `00000000.pky` and compares every decrypted file against the original.

## Limitations

- Keys created on Windows 8 / 10 / 11 cannot be recovered by any tool.
- A memory image must be taken before the infected machine is rebooted.
- The tool does not repair the system; reinstall after recovery, otherwise live ransomware
  encrypts the restored files again.
- Always decrypt into a copy, never over the originals.

## Legal

Use it on your own machines and files, or with written permission from the owner.
No exploits, no network activity, nothing is installed silently.

MIT — see [LICENSE](LICENSE).

---

Русская версия: [README.ru.md](README.ru.md)
