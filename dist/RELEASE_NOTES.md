# wannasmile 2.1.0

WannaCry (WanaCrypt0r 2.0) data recovery and cleanup for your own machine and your own files.

## What changed in 2.1.0

- **New program `wtestcrypt.exe`**, a safe stand in for the sample, shipped for 32 and 64 bit
  Windows. It builds a real RSA-2048 pair, writes `00000000.pky` and `00000000.eky`, encrypts a
  folder into real `.WNCRY` containers, keeps the private key in memory for `--blob-ms`
  milliseconds and then wipes it. Nothing else: no network, no persistence, no spreading, no
  originals deleted unless `--delete` is given. `TESTVIRUS.ru.md` walks through both test paths.
- **Fixed: the key blob inside a `.WNCRY` was read in the wrong byte order.** CryptoAPI writes that
  blob least significant byte first, and the parser read it the other way round. The demo files
  were generated with the opposite order, so the bug stayed hidden. Both orders are handled now,
  and the new `testcrypt` scenario in the matrix covers it.
- **New program `wannascan.exe`**, a live memory scanner, shipped for 32 and 64 bit Windows next
  to `wannasmile.exe`. Start it before the sample, start the sample, and it keeps `key.bin`.
- It enumerates processes every 120 ms and gives every newly started process its own thread, so
  several processes unpacked at once are all covered. Each thread re-reads the private memory of
  its process with a 40 ms pause, hashes every 4 KB page and writes only the pages that changed to
  `scan_<pid>.raw`. Nothing that changed is ever missed, even if it was overwritten milliseconds
  later.
- Every changed block is checked for the modulus taken from `00000000.pky`, in both byte orders,
  and for the `RSA1`, `RSA2` and `07 02 00 00` key blob markers. A hit is copied to
  `hot_<pid>_<n>.bin` and analysed in the background while the capture keeps running.
- The analysis tries the private key blob carve first, then the two primes around each copy of the
  modulus, and validates every candidate against the real `.WNCRY` files. When one fits, the key
  is written as `key.bin`, ready for `wannasmile --make-dky`.
- No 100 percent promise: a process whose single pass is longer than the life of the key, a
  process that dies and returns its memory instantly, or a key that lands in a page the reader may
  not touch can still be missed. All three have a knob, and the raw capture stays on disk so the
  main tool can look again.

- `wannasmile` now takes the key the scanner produces as a second argument:
  `wannasmile.exe <folder> key.bin --make-dky`, and says on the spot whether that key opens the
  files.
- The scanner no longer refuses to start when `00000000.pky` is not there yet: it keeps watching
  and picks the key file up the moment the sample writes it, which is the normal case when it is
  started before the infection. It also re-reads the folder for new `.WNCRY` files so the check has
  something to test against.

Verified: a 24 MB test process that wrote a real 1172 byte private key blob into its heap, slept
1.5 s, wiped it and freed the block. The scanner caught the modulus, kept the hot windows, rebuilt
the key and wrote `key.bin` byte identical to the true blob. Repeated five runs, same result every
time, with the key found both during the window and after it was wiped.

- Suite version is 2.1.0, `res/scan.rc` gives the scanner its own icon and version info.

## What changed in 2.0.2

- Containers that carry an extra field after the key block are read correctly now. In that variant
  four bytes of a flag and eight bytes of the original file size sit between the RSA block and the
  ciphertext, so the data starts twelve bytes later and the length never divided by sixteen. The
  header is detected automatically: the tool looks for the shift where the body divides by sixteen
  and the eight bytes before it match the size after padding removal.
- The output is trimmed to the original size from the header instead of relying on padding alone.
- Found in a real sample: a 192674 byte jpeg in a 192968 byte container. Before this fix the tool
  reported `FAIL` on such a file even with the correct key. Now it restores byte for byte.
- Version in the exe properties 2.0.2.0.

## What changed in 2.0.1

- New `--make-dky`: build `00000000.dky` from the recovered key and stop there, no decryption and
  no `restored` folder. Useful when the file is meant for the original decryptor UI.
- After writing the key file the tool reads it back, parses it again and checks that the key
  inside actually unwraps the key blocks of the encrypted files. The journal shows three plain
  lines: the size, whether it reads back as the same key, and whether it opens the files. A key
  that does not open them is reported instead of being left as a silent trap.
- If `00000000.pky` is missing the key file is still written, next to the result folder, so a key
  recovered from a dump is not thrown away.
- The version in the exe properties now matches the program version. It had stayed at 1.0.9.

Verified: on a folder with `00000000.pky` and three `.WNCRY` files the factorisation path writes a
1172 byte key file, it reads back as the same key and opens 3 of 3 files. The same file produced
from a 5 MB image with the primes is byte identical. A strong key produces no file and exit code 1.

## What changed in 2.0.0

- **Automatic mode.** With no options at all the tool now walks through every method it has and
  stops at the first one that produces a key that opens real files: keys already on disk
  (`00000000.dky`), then memory images and dumps, then the two primes and Fermat factorisation,
  then decryption, then cleanup. Nothing to prepare, nothing to remember.
- **Memory images are found, not asked for.** Whatever is dragged in or sits next to the target
  folder is tried: `.dmp`, `.raw`, `.vmem`, `.bin`, `.img`, `.mem`, `.dump`, `.core`, `.sys`,
  `.vmss`, any file above 4 MB, plus `pagefile.sys`, `hiberfil.sys` and `swapfile.sys` on the
  drive of the given folder. Inside every image the order is private key blob, then the primes
  around each copy of the modulus, then a full sweep.
- **`--gui`** opens a window with a target list, a journal and four buttons: add folder, add
  file, start, open the result. Folders, `.WNCRY` files, key files and dumps are all accepted by
  drag and drop. Work happens in a worker thread, so the window never freezes. The cleanup
  checkbox does the last step without a question.
- **`--budget <sec>`** caps the automatic search, 900 seconds by default and 1200 in the window.
  When time runs out the tool reports what it managed to check and decrypts whatever the key it
  already has can open.
- Plain double click still behaves as before: a console asks for a path, Enter takes the folder
  the exe sits in, then the same automatic run starts.
- Cleanup moved to its own translation unit, so the console and the window share exactly the same
  code. `--dry-run` now works in automatic mode too and only lists what would be removed.
- Any option from 1.x switches the tool back to the step by step behaviour, so old notes and
  scripts keep working unchanged.

## How it was checked

- Automatic mode against a folder with `00000000.pky`, three `.WNCRY` files and a 5 MB image that
  held the primes: key found in the image, `00000000.dky` written, all three files restored and
  compared byte for byte with the originals.
- Same folder without the image: key recovered by Fermat factorisation from the public key alone.
- Cleanup accepted at the prompt: the ransom note went away, `00000000.pky` and the encrypted
  originals stayed.
- The scenario matrix, 31 checks over 12 scenarios, runs against the real Windows binary under
  Wine and covers a plain folder, a foreign key, damaged containers, Cyrillic and long paths,
  a ready `.dky`, a strong key, `--memdump`, `--clean` and `--dry-run`.
- The window was started under Wine with a folder passed on the command line, then the Start
  button was pressed: the journal showed every step, all three files were restored and the
  result button turned active. `docs/gui.png` is that run.

## Files

- `wannasmile_x86.exe`: 32-bit, runs on 32 and 64 bit Windows, Windows 7 and newer.
- `wannasmile_x64.exe`: 64-bit.
- `GUIDE_2.0.0.ru.md`: the new guide, automatic mode and the window.
- `docs/gui.png`: the window during a run.

## What changed in 1.0.9

- New `--write-dky`: the recovered private key is written beside `00000000.pky` as
  `00000000.dky`, in the exact CryptoAPI `PRIVATEKEYBLOB` form the ransomware decryptor UI
  expects. The untouched `@WanaDecryptor@.exe` then accepts it and decrypts the files by
  itself, which is the same route the authors take after a payment.
- The writer was verified byte for byte against the private key blob embedded in the genuine
  `@WanaDecryptor@.exe` at offset 0x20794: parsing that blob and building it again reproduces
  all 1172 bytes.
- `DECRYPTOR_ANALYSIS.ru.md` documents what the decryptor UI contains, including that embedded
  key, and why a patched UI still could not decrypt files encrypted by a different infection.

## What changed in 1.0.8

- `--grab` works without a process name. Every process that starts during the watch is
  checked, so a renamed sample is caught as well, and the report names the process.
- Process age comes from the process creation time, so pid reuse no longer hides a process.

## What changed in 1.0.7

- New `--grab` mode: the key exists for about a second, so the tool polls private memory every
  150 ms and keeps only the blocks that hold the modulus or a private key blob.

## What changed in 1.0.6

- `--dump-process` takes a comma separated list of names and dumps every one that shows up.

## What changed in 1.0.5

- The program copies the memory of a process by itself with `--dump-process`, `--delay` and
  `--dump-out`, page aligned, while the ransomware is still alive.

## What changed in 1.0.4

- The folder key can be recovered from its two primes: every hit is proven by unwrapping the
  key blob of a real file, and `--prime-hunt` sweeps the whole image when needed.

## What changed in 1.0.3

- A memory image is judged by whether a key unwraps the files, not by the folder key file.

## What changed in 1.0.2

- A memory image without a key is reported in detail, and `--any-key` takes a foreign key.

## What changed in 1.0.1

- Fixed the output tree, wide paths, padding check and Fermat progress output.

## 1.0.0

First release: drag and drop, automatic key discovery, decryption with a type check, cleanup.
