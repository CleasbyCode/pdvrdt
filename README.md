# pdvrdt

pdvrdt is a Linux command-line tool that embeds an encrypted file in a PNG image and recovers it with a **recovery KEY**. The [experimental Rust port](https://github.com/CleasbyCode/pdvrdt-rs) and this C++ CLI can recover each other’s version 6.0 images.

**Save the KEY when concealment finishes.** The CLI prints it once to standard output and does not save a separate copy. You need both the image and the KEY to recover the file. Use a legacy release for images created with a numeric PIN before version 6.0.

[Download the demo PNG](https://raw.githubusercontent.com/CleasbyCode/pdvrdt/main/demo_image/prdt_986700.png) and run `pdvrdt recover prdt_986700.png`. At the prompt, enter `V8zh-FPeF-C1cU-rjC1-e5nF-Lazc`. This public KEY is for the demo only.

![Demo cover containing an embedded file](https://raw.githubusercontent.com/CleasbyCode/pdvrdt/main/demo_image/prdt_986700.png)

You can also use the [web edition](https://cleasbycode.co.uk/pdvrdt/app/). Its upload limits may differ from the CLI limits below.

## How pdvrdt conceals data

The CLI prepares the secret file as a zlib stream using libdeflate and zlib. It encrypts the filename and file contents with [libsodium secretstream](https://doc.libsodium.org/secret-key_cryptography/secretstream) (XChaCha20-Poly1305). Argon2id derives the 256-bit encryption key from a randomly generated 128-bit recovery KEY and a salt stored in the image.

| Mode | Where the encrypted data goes | When to use it |
| --- | --- | --- |
| Default | An extra IDAT chunk after the image’s compressed pixel data | Local storage or services that preserve the original PNG |
| `-m` | An iCCP colour profile | Mastodon, or X within the [compatibility thresholds](#compatible-platforms) |
| `-r` | RGB pixel samples | Reddit, or Mastodon within those thresholds |

[PNG defines IDAT as critical image data and iCCP as an ancillary colour profile](https://www.w3.org/TR/png-3/). Re-encoding can rebuild the IDAT stream and discard the extra bytes, even when the picture looks identical. Removing colour profiles can destroy an `-m` payload. The presence of a payload in either chunk can be detected, and its size gives information about the compressed file size.

### How the Reddit carrier works

The pixel carrier uses content-adaptive least significant bit (LSB) matching with [Hamming-code matrix embedding](https://www2.htw-dresden.de/~westfeld/publikationen/21370289.pdf). A 24-byte carrier header occupies the first 576 keyed RGB samples using 3× majority-voted repetition. After the header, each group of 15 RGB samples carries four payload bits: the encoder makes no change if the group already represents the target bits, and otherwise adjusts one sample by ±1, or two samples if their combined distortion cost is lower. Costs reflect local image activity, channel sensitivity and smoothness relative to the same channel of the eight surrounding pixels.

Argon2id and ChaCha20 derive the sample order, header/payload whitening keystreams and tie-break bits from the recovery KEY. The decoder rejects unsuitable images, such as those with transparent pixels or too few samples, before asking for a KEY. Once it checks a candidate carrier, an incorrect KEY and the absence of a matching carrier produce the same message.

Larger dimensions increase capacity. Image content affects PNG size and how visible the changes may be. Use [capsize](#checking-capacity-with-capsize) to measure the cover before embedding.

### Demonstrations

These recordings show earlier releases. Follow the [version 6.0 instructions](#usage) for the current KEY format. Videos showing a numeric PIN require a legacy release to reproduce.

- [Check capacity and embed a JPEG with the Linux CLI in Reddit mode](https://github.com/user-attachments/assets/5c045cab-515c-4d7a-92ca-4ec79477f929)
- [Conceal a JPEG in the web edition and post the PNG to Reddit (v4.9)](https://github.com/user-attachments/assets/ea5420e3-88a3-4dbc-9218-25b93f96575f)
- [Recover a text document from a PNG downloaded from X with the Linux CLI](https://github.com/user-attachments/assets/8dea1edc-df1f-479e-99d9-37ed4f7dd170)

## Requirements & Compilation (Linux)

Building requires **CMake 3.20 or newer**, `flock` from **util-linux**, and either **Ninja** (preferred) or **Make**. The compiler must be **GCC 14 or newer**, or **Clang 18 or newer** paired with **libstdc++ 14 or newer** (for C++23 features such as `std::format`, `std::print`, `std::views::zip` and `std::move_only_function`). The native libraries required are **libsodium**, **zlib** and **libdeflate** (1.8 or newer). LodePNG is vendored in `src/lodepng`, so it needs no separate package.

```console
$ sudo apt update
$ sudo apt install git g++ cmake ninja-build util-linux libsodium-dev zlib1g-dev libdeflate-dev

$ g++ --version   # confirm the reported version is 14 or newer

$ git clone https://github.com/CleasbyCode/pdvrdt.git
$ cd pdvrdt/src

$ chmod +x compile_pdvrdt.sh
$ ./compile_pdvrdt.sh

$ sudo install -m 0755 pdvrdt /usr/local/bin/pdvrdt
```

The build is tuned for the CPU of the machine that compiles it (`-march=native`), so the binary may fail with "Illegal instruction" on a different or older one. Compile pdvrdt on the machine that will run it.

If your distribution ships GCC 14 as a versioned package, install `g++-14` and build with `CXX=g++-14 ./compile_pdvrdt.sh`.

The wrapper keeps dependency-tracked object files under `src/build/`, so later invocations rebuild only what changed, and it replaces the published `pdvrdt` binary only after a complete, successful build. Set `PDVRDT_JOBS=<count>` to change the parallelism limit (defaults to the processor count, capped at 8) or `PDVRDT_BUILD_DIR=<path>` to use a separate build cache.

For an ASan/UBSan build, set a separate output name to preserve the release executable. Both modes otherwise publish to `./pdvrdt`.

```bash
PDVRDT_BUILD_MODE=sanitize PDVRDT_OUTPUT=pdvrdt-san ./compile_pdvrdt.sh
```

## Usage

```console
$ pdvrdt

Usage: pdvrdt conceal [-m|-r] <cover_image> <secret_file>
       pdvrdt recover <cover_image>
       pdvrdt capsize <cover_image>
       pdvrdt --info
```

Run `pdvrdt --info` for the built-in guide.

Use `conceal` to embed a file, `recover` to extract it and `capsize` to measure a Reddit cover without saving an image.

The CLI writes output in the current directory. Recovery uses the embedded filename if available and never overwrites an existing entry. If the name is taken, the CLI tries `_1`, `_2` and so on before the extension. In this example the original file is still present. Your output image name and KEY will differ.

```console
$ pdvrdt conceal your_cover_image.png your_secret_file.doc

Cover image: your_cover_image.png (1.1MiB).
Data file:   your_secret_file.doc (18KiB).

Preparing cover image...
 ✓ 900x600, 8-bit RGB, color metadata kept, other metadata removed.
Compressing data file...
 ✓ 18KiB -> 2KiB (87% smaller).
Encrypting...
 ✓ XChaCha20-Poly1305, 256-bit key derived by Argon2id from the 128-bit recovery KEY.
Embedding...
 ✓ Final IDAT chunk (2KiB).
Writing output image...
 ✓ 1.1MiB.

Platform compatibility for output image:-

 ✓ Flickr
 ✓ ImgBB
 ✓ PostImage
 ✓ ImgPile
 ✓ X-Twitter

Saved "file-embedded" PNG image: prdt_221863.png (1183991 bytes).

Recovery KEY: [***Ad1u-LDhm-KKmU-opwq-FkZp-FCzc***]

Important: Keep your KEY safe, so that you can extract the hidden file.

Complete!

$ pdvrdt recover prdt_221863.png

Image file: prdt_221863.png (1.1MiB).

Locating hidden data...
 ✓ Default mode, IDAT chunk (2KiB).

KEY: ****-****-****-****-****-****

Deriving key...
 ✓ Argon2id from the 128-bit recovery KEY.
Decrypting...
 ✓ XChaCha20-Poly1305, authenticated.
Decompressing...
 ✓ 2.3KiB -> 18.5KiB.
Writing output file...
 ✓ your_secret_file_1.doc (18.5KiB).

Complete! Please check your file.
```

## File requirements

Both inputs must be non-empty regular files. Image filenames must end in `.png` (case-insensitive), including during recovery. The general limit is **3 GiB per input file**. Concealment applies these additional limits.

| Mode | Maximum cover size | Maximum width and height | Maximum secret input | Maximum finished PNG |
| --- | ---: | ---: | ---: | ---: |
| Default | 4 MiB | 4096 × 4096 | 3 GiB | 2 GiB |
| Mastodon (`-m`) | 4 MiB | 4096 × 4096 | 3 GiB | 16 MiB |
| Reddit (`-r`) | 16 MiB | 8192 × 8192 | 20 MiB | 20 MiB |

A secret file can exceed the output limit if it compresses sufficiently and meets the input limit. Decoded/inflated cover scanlines are also capped at **272 MiB**, so `8192 × 8192` covers in Reddit mode are limited to 8-bit colour depths (16-bit truecolor covers require smaller dimensions). For the two chunk modes, the **finished PNG** includes the prepared cover, stored data, filename, encryption and authentication overhead, recovery metadata and PNG framing. In Reddit mode, the encrypted data must fit the [pixel carrier](#checking-capacity-with-capsize) and the re-encoded PNG must fit the output limit.

### Cover images

- Use a static PNG. The CLI rejects animated PNGs (APNG). Supported colour chunks must be unique and precede the palette and image data. A cover cannot declare both iCCP and sRGB.
- Default and Mastodon (`-m`) modes remove recognised stale payloads and may convert a suitable 8-bit RGB or RGBA cover (at most 256 colours) to indexed colour, favouring the smaller representation unless indexing makes the dimensions eligible for sharing on X.
- Default mode preserves supported colour metadata where compatible with the output encoding.
- Mastodon mode replaces iCCP or sRGB with an RGB profile containing the payload. It converts greyscale covers to RGB or RGBA (without palettizing them) and retains compatible colour metadata.
- Reddit mode requires fully opaque pixels. It writes a non-interlaced, metadata-free, 8-bit RGB PNG.

### Filenames and compression

- Input basenames must exclude ASCII control characters, DEL and the characters `/ \ : * ? " < > |` (`/` separates directory components).
- The embedded filename is the secret file’s basename. During `conceal`, it must be **at most 20 UTF-8 bytes**, including the extension (non-ASCII characters take 2–4 bytes each). It cannot be `.` or `..`, start with `.` or `-`, end with a space or `.`, or contain C1 controls, bidirectional formatting characters, zero-width/invisible spoofing characters, Unicode line/paragraph separators or Unicode Tag characters. During `recover`, names up to 255 bytes are accepted and unsafe Unicode code points are neutralized to `_` so older or foreign payloads remain recoverable.
- The CLI checks file headers for already-compressed formats such as ZIP, 7-Zip, RAR, gzip, MP4, MKV, MP3, JPEG and PNG. It wraps recognised formats in a level-0 zlib stream regardless of the extension. Precompressing a file lets you measure the archive size, but zlib framing and encryption still add bytes.

## Compatible Platforms

The report compares the finished PNG with the following **local thresholds**. The CLI uses binary units (1 MiB = 1,048,576 bytes). Services may publish different limits or change how they process uploads.

| Service | Mode | Maximum PNG size in the report | Additional checks |
| --- | --- | ---: | --- |
| [Flickr](https://www.flickrhelp.com/hc/en-us/articles/4404079649300-Flickr-upload-requirements) | Default | 200 MiB | None |
| [ImgBB](https://imgbb.com/) | Default | 32 MiB | None |
| [Postimages](https://postimages.org/faq) (`PostImage`) | Default | 32 MiB | None |
| ImgPile | Default | 8 MiB | None |
| X (Twitter) (`X-Twitter`) | Default or `-m` | 5 MiB | Each side must be 68–4096 pixels for indexed colour or 68–900 pixels for other encodings. In `-m`, iCCP data must fit in 10 KiB, excluding the 12-byte PNG chunk framing. |
| Mastodon | `-m` or `-r` | 16 MiB | Width × height ≤ 8,294,400 pixels |
| Reddit | `-r` | 20 MiB | Payload must fit the carrier |

The Mastodon check uses a total pixel count. Both 3840 × 2160 and 4000 × 2000 pass it. Larger images can still be created locally within the [file requirements](#file-requirements). Check the [instance’s media limits](https://docs.joinmastodon.org/entities/Instance/) before uploading.

**Verify a download before relying on a service.** Use the original PNG whenever possible. [Flickr may restrict access to originals](https://www.flickrhelp.com/hc/en-us/articles/4404079675156-Downloading-content-from-Flickr). Sign in before sharing on ImgPile. On Reddit or X, expand the image before saving and check that you received the full-resolution PNG. Resizing, lossy conversion or changes to RGB samples can break pixel recovery. Keep the original image and KEY separately.

## Checking capacity with capsize

Run `capsize` to validate the cover and measure its Reddit carrier capacity without saving an image. Example output is abbreviated.

```console
$ pdvrdt capsize basic_img_large_dims.png

Cover image: basic_img_large_dims.png (5.3MiB).
Capacity check for conceal -r (Reddit) mode only.

Preparing cover image...
 ✓ 1600x1600, 8-bit RGB, metadata removed.
Measuring carrier capacity...
 ✓ 255980 bytes (250KiB), adaptive (1,15,4) matrix embedding.
Calculating payload limits...
 ✓ 255783 bytes (249.8KiB) conservative maximum, 254759 bytes (248.8KiB) recommended, for a 20-byte filename.
```

The first figure is the total encrypted capacity. For a single encryption frame, the filename and encryption and recovery metadata use 178–197 bytes. Larger payloads add framing overhead. The conservative maximum assumes a 20-byte filename and applies to the **prepared zlib stream** (deflated for compressible inputs, or level-0 stored for already-compressed inputs). Where possible, leave at least 1 KiB below that maximum. Only `conceal -r` checks both the actual payload fit and the final PNG size.

## Conceal mode platform options

Use `-m` for the dedicated Mastodon profile mode. Use `-r` for Reddit’s pixel carrier, which can also work on Mastodon within the [report thresholds](#compatible-platforms).

```console
$ pdvrdt conceal -m my_image.png hidden.doc
$ pdvrdt conceal -r my_image.png hidden.doc
```

## Recovery KEY format

Both implementations use the following version 6.0 format.

The recovery KEY consists of 16 cryptographically random bytes. The all-zero value is invalid.

1. **Body** — the 16 bytes read as one 128-bit big-endian integer, written in Base58 as exactly 22 digits, most significant first, padded on the left with `1` (*the zero digit*). The Bitcoin Base58 alphabet is `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`.
2. **Check** — append two characters using integer division and zero-based indexing.

   ```
   digest = BLAKE2b-256(ASCII("pdvrdt key check v1") || key_bytes)   (19-byte label, no NUL, unkeyed)
   value  = big_endian_u32(digest[0..4]) mod 3364
   check  = alphabet[value / 58] || alphabet[value mod 58]
   ```
3. **Display** — the 24 characters in six groups of four, joined with `-`.

When a KEY is entered, spaces, tabs and `-` are ignored and letters are case-sensitive. The checksum detects most typing mistakes. A valid checksum alone cannot confirm that the KEY belongs to an image. The numeric PINs of images made before 6.0 are not accepted.

| Key bytes (hex) | KEY |
| --- | --- |
| `00000000000000000000000000000001` | `1111-1111-1111-1111-1111-12BZ` |
| `000000000000000000000000000001bb` | `1111-1111-1111-1111-1111-8e11` (*check value 0*) |
| `00000000000000000000000000003b26` | `1111-1111-1111-1111-1115-W5zz` (*check value 3363*) |
| `000102030405060708090a0b0c0d0e0f` | `112d-rXXU-ifSr-RnXL-GbXg-8Eyf` |
| `80000000000000000000000000000000` | `GokL-Usho-3eiV-vNYN-d1wg-fywf` |
| `ffffffffffffffffffffffffffffffff` | `YcVf-xkQb-6JRz-qk5k-F2tN-Lvdj` |

**Encryption key.** Use libsodium `crypto_pwhash` with `ALG_ARGON2ID13`, opslimit 2, memlimit 64 MiB and a 32-byte output. The password is the 16 raw KEY bytes. The 16-byte random salt is stored in KDF3 metadata in the image. The CLI reports legacy KDF2 profiles as unsupported.

**Reddit carrier key** (`-r`, version 4). Derive `D` with the same Argon2id settings and raw KEY bytes, using the fixed ASCII salt `pdvrdtcarrier-v4`. Compute BLAKE2b-256 of ASCII `pdvrdt carrier v4` keyed with `D`. Neither string includes a terminating NUL.

For KEY bytes `000102030405060708090a0b0c0d0e0f`, the carrier key is `6eba642bddf8a83f77945ef0d588a818a6810090beb97729990957f6f97e91c8`. This key drives the ChaCha20 sample permutation and whitening in [`src/reddit_steg.cpp`](src/reddit_steg.cpp). The CLI cannot read PIN-based carrier versions 1–3.

## Security limitations

- **KEY handling.** Protect terminal scrollback, redirected output and automation logs. They can retain the KEY printed by `conceal`. Keep it separate from the image and use a private directory for recovery.
- **Detectability.** Encryption protects the payload contents. Observers may still detect embedded data, including changes to pixel statistics in Reddit mode.
- **Output storage.** The CLI finishes writing before publishing a filename. It prefers an unnamed temporary file. Deletion does not securely erase data, and open references can delay space reclamation. Consider encrypted storage, backups and snapshots when handling sensitive files.
- **Interrupted runs.** If `O_TMPFILE` or `/proc/self/fd` is unavailable, the CLI can stage output in an owner-only `.pdvrdt_tmp_NNNNNN` file in the current directory (requested mode `0600`). It publishes using a no-replace rename or hard link. If both fail, it creates no placeholder. The CLI attempts cleanup on errors, but interruptions or cleanup failures can leave a staging file containing recovered plaintext (during `recover`) or a partial/complete embedded PNG (during `conceal`). After the process exits, check for and remove any leftover staging file from that run.
- **Memory.** The CLI makes a best effort to clear sensitive buffers it owns. Copies may remain in memory. It requests `PR_SET_DUMPABLE 0` and a zero `RLIMIT_CORE` to restrict process inspection and core dumps, warning and continuing if either request fails. Privileged processes may still read memory. Fixed-size key material (the recovery KEY, derived keys and interactive KEY input) is placed in guard-paged, `mlock()`’d `sodium_malloc` memory when the system permits it, falling back to zeroized memory otherwise. Bulk plaintext, compression and KDF buffers are not locked, so consider encrypted swap or disabling swap.

## Release checks

Run `bash tests/check_release.sh` from the Linux source directory for each release candidate. It builds the release executable, checks the linked ELF protections and runs all 14 regression suites. Add `--all` to build and test both web programs and the Rust port, including cross-recovery and CLI parity. The combined command requires all three trees and stops on failure. It writes each project's normal release binaries.

The default siblings are `../ypdv2_new_web` and `../pdvrdt-rust`. Set `PDVRDT_WEB_ROOT` and `PDVRDT_RUST_ROOT` to absolute paths for other layouts. The checks use Bash, Python 3.9 or newer, GNU binutils, `sha256sum` and `pkg-config` in addition to the build tools. The Rust checks also need Cargo and its locked dependencies.

Keep the release log with the build. It records binary hashes, ELF shared-library names, native development package versions, vendored LodePNG details and, with `--all`, the Cargo dependency tree. The development packages describe the build environment. A deployed system may load different shared library versions.

To inspect an existing executable without rebuilding, run `bash tests/verify_release.sh ./pdvrdt`. It checks PIE, GNU RELRO, immediate binding and a non-executable stack.

## Performance measurements

Use Python 3.9 or newer. Run `python3 tests/benchmark.py --bin ./pdvrdt --runs 3 > timings.csv` on an idle Linux system with a release build. The script creates temporary covers up to 8192 × 8192 and payloads up to 96 MiB, checks recovered bytes, and reports wall time, CPU time and peak resident memory per operation. Compare medians for each case on the same machine and filesystem. Timing includes key derivation and file publication.

Use `--baseline /path/to/previous/pdvrdt` to alternate two builds, or select a workload with `--mode capacity`, `--mode default`, `--mode mastodon` or `--mode reddit`. The same script accepts the Rust binary or the web pair with `--bin /path/to/pdv_in --web-out /path/to/pdv_out`.

### Earlier Reddit carrier experiments

These historical C++ measurements describe individual runs. The original machine, compiler flags and exact fixtures were not recorded here.

Sorting samples by memory address or grouping them by image row sped up the cost loop by 28–35%, but ordering the samples consumed most of the gain. On an 11 MP cover the speculation step went from 524 to 489 ms with 16 threads and from 2.83 to 3.02 s with one thread. The 6 MP case regressed.

Compacting decoded RGBA pixels to RGB in place left peak memory unchanged because LodePNG held its inflate buffer alongside the raw pixels during decoding. Decoding opaque covers directly to RGB avoids the extra channel, copy and alpha scan.

## Tests

Run the following from the `src` directory. Each command takes the binary to exercise.

```console
$ bash tests/run_golden_tests.sh --bin ./pdvrdt              # recover pre-built images with known KEYs; refuse pre-6.0 images
$ bash tests/run_roundtrip_tests.sh --bin ./pdvrdt           # fresh conceal/recover round-trips
$ bash tests/run_safety_regression_tests.sh --bin ./pdvrdt   # negative-path and boundary checks
$ bash tests/run_image_regression_tests.sh --bin ./pdvrdt    # cover-image handling and PNG output
$ python3 tests/run_boundary_tests.py --bin ./pdvrdt         # small covers, metadata, KEY separators and pixel limits
$ python3 tests/run_terminal_regression_tests.py --bin ./pdvrdt  # terminal / KEY-entry behaviour
$ python3 tests/run_recovery_path_tests.py --bin ./pdvrdt        # output-file publishing and recovery paths
$ python3 tests/run_process_hardening_tests.py --bin ./pdvrdt    # core dumps off, memory unreadable, escaped program name
$ python3 tests/run_degraded_system_tests.py --bin ./pdvrdt     # simulated filesystem and worker-thread restrictions
$ python3 tests/run_payload_privacy_tests.py --bin ./pdvrdt     # nothing about the filename in the clear, size limit on images read whole
```

The next four commands take no `--bin` argument. The first three build their own test binaries. The last checks the build scripts.

```console
$ bash tests/run_key_codec_tests.sh          # recovery KEY format: display, parsing, check characters
$ bash tests/run_carrier_kdf_tests.sh        # carrier key derivation, permutation, header checks
$ bash tests/run_png_decode_limit_tests.sh   # PNG decode bounds and zlib adapter limits
$ bash tests/run_build_flag_tests.sh         # control-flow protection flags on x86, ARM and other machines
```

## Third-Party Software and Assets

The C++ implementation uses the following libraries and assets.

- **LodePNG** by Lode Vandevenne
  - License: zlib/libpng (see [LICENSE](https://github.com/lvandeve/lodepng/blob/master/LICENSE) file)
  - Copyright (c) 2005-2026 Lode Vandevenne
- [**libsodium**](https://libsodium.org/) for cryptographic functions.
  - License: [ISC License](https://github.com/jedisct1/libsodium/blob/master/LICENSE)
  - Copyright (c) 2013-2026 Frank Denis (github@pureftpd.org)
- **zlib**: General-purpose compression library
  - License: zlib/libpng license (see [LICENSE](https://github.com/madler/zlib/blob/develop/LICENSE) file)
  - Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler
- **libdeflate**: Optimized DEFLATE/zlib compression library
  - License: MIT (see the upstream [***COPYING***](https://github.com/ebiggers/libdeflate/blob/master/COPYING) file)
  - Copyright 2016 Eric Biggers, Copyright 2024 Google LLC
- **Compact ICC Profiles**: the Mastodon ICC carrier template is derived from `sRGB-v2-nano.icc`
  - License: CC0 1.0 Universal (see the upstream [license](https://github.com/saucecontrol/Compact-ICC-Profiles/blob/master/license) file)
