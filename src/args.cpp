#include "args.h"
#include "image.h"
#include "io_utils.h"

#include <format>
#include <print>
#include <stdexcept>
#include <string_view>

namespace {

// The limits quoted in displayInfo() below are prose, so pin them to the
// constants they describe: the help text cannot silently drift out of date.
static_assert(MAX_PROGRAM_FILE_SIZE == 3uz * 1024 * 1024 * 1024,
	"displayInfo() quotes a 3 GiB general input limit; keep it in step with MAX_PROGRAM_FILE_SIZE.");
static_assert(MAX_COVER_IMAGE_SIZE == 4uz * 1024 * 1024,
	"displayInfo() quotes a 4 MiB cover-image limit; keep it in step with MAX_COVER_IMAGE_SIZE.");
static_assert(MAX_REDDIT_COVER_IMAGE_SIZE == 16uz * 1024 * 1024,
	"displayInfo() quotes a 16 MiB Reddit cover-image limit; keep it in step with MAX_REDDIT_COVER_IMAGE_SIZE.");
static_assert(REDDIT_UPLOAD_SIZE_LIMIT == 20uz * 1024 * 1024,
	"displayInfo() quotes a 20 MiB Reddit input limit; keep it in step with REDDIT_UPLOAD_SIZE_LIMIT.");
static_assert(MAX_COVER_DIMENSION == 4096,
	"displayInfo() quotes a 4096x4096 cover-dimension limit; keep it in step with MAX_COVER_DIMENSION.");
static_assert(MAX_REDDIT_COVER_DIMENSION == 8192,
	"displayInfo() quotes an 8192x8192 Reddit cover-dimension limit; keep it in step with MAX_REDDIT_COVER_DIMENSION.");

void displayInfo() {
	std::print("\n\nPNG Data Vehicle (pdvrdt v{})\n", PDVRDT_VERSION);
	std::print(R"(Created by Nicholas Cleasby (@CleasbyCode) 24/01/2023.

pdvrdt is a "steganography-like" command-line tool used for concealing and extracting
any file type within and from a PNG image. Default and Mastodon modes carry the payload
in PNG metadata chunks; Reddit mode carries it in the image pixels themselves.

──────────────────────────
Compile & run (Linux)
──────────────────────────

  Requirements: GCC 14+ (or Clang 18+ with libstdc++ 14+), CMake 3.20+,
  Ninja/Make, util-linux (flock), libsodium, zlib and libdeflate >= 1.8.

  $ sudo apt update
  $ sudo apt install g++ cmake ninja-build util-linux libsodium-dev zlib1g-dev libdeflate-dev

  $ chmod +x compile_pdvrdt.sh
  $ ./compile_pdvrdt.sh

  $ sudo install -m 0755 pdvrdt /usr/local/bin/pdvrdt
  $ pdvrdt

──────────────────────────
Usage
──────────────────────────

  pdvrdt conceal [-m|-r] <cover_image> <secret_file>
  pdvrdt recover <cover_image>
  pdvrdt capsize <cover_image>
  pdvrdt --info

──────────────────────────
Platform compatibility & size limits
──────────────────────────

Cover image limits: in the default and Mastodon modes the PNG cover must be
4 MiB or smaller, and neither side may exceed 4096 pixels. Reddit mode instead
permits a cover up to 16 MiB and 8192x8192, because its capacity comes from the
pixels themselves. Decoded/inflated scanlines are also capped at 272 MiB, so
8192x8192 covers are limited to 8-bit color depths (16-bit truecolor requires
smaller dimensions).

Payload limits: all modes limit any input file to 3 GiB. Reddit mode further
limits its payload input to 20 MiB, the same ceiling the finished image must
meet. Default (2 GiB output) and Mastodon (16 MiB output) apply their output
limits after compression.

Share your "file-embedded" PNG image on the following compatible sites.

Except for Reddit's adaptive in-pixel carrier, size limits are measured by the
combined size of cover image + compressed data file:

The original file may be larger than a platform limit. The limit is applied
after compression, so a larger, highly compressible input can still succeed.

	• Flickr    (200 MiB)
	• ImgBB     (32 MiB)
	• PostImage (32 MiB)
	• Mastodon  (16 MiB, up to 8,294,400 pixels) — (use -m option).
	• Reddit    (16 MiB cover, 20 MiB payload and output) — (use -r option).
	• ImgPile   (8 MiB)
	• X-Twitter (5 MiB)  — (*Dimension size limits; -m also requires iCCP <= 10 KiB).

X-Twitter Image Dimension Size Limits:

	• Non-indexed (Truecolor / grayscale) 68x68 Min. <-> 900x900 Max.
	• Indexed-color (PLTE)                68x68 Min. <-> 4096x4096 Max.

──────────────────────────
Modes
──────────────────────────

  conceal - Compresses, encrypts and embeds your secret data file within a PNG cover image.
  recover - Decrypts, uncompresses and extracts the concealed data file from a PNG cover image
            (recovery KEY required).
  capsize - Test-prepares a cover image and reports its adaptive Reddit carrier capacity.
            This information applies only to conceal -r; no image is saved.

──────────────────────────
Platform option for conceal mode
──────────────────────────

  -m (Mastodon) : Creates compatible "file-embedded" PNG images for posting on Mastodon.

      $ pdvrdt conceal -m my_image.png hidden.doc

  -r (Reddit) : Creates an adaptive spatial "file-embedded" RGB PNG for Reddit.

      $ pdvrdt conceal -r my_image.png hidden.doc

      Use "pdvrdt capsize my_image.png" to inspect a Reddit cover before choosing a payload.

      Method: content-adaptive spatial embedding in the pixel LSBs. A 24-byte
      carrier header occupies the first 576 keyed samples (3x repetition). After
      the header, each 4 bits of payload is carried by 15 RGB samples drawn from
      a permutation keyed by the recovery KEY, using (1,15,4) Hamming-syndrome
      matrix embedding: the syndrome is moved to the target by a single +/-1
      change (LSB matching, not LSB replacement). Which sample to change is
      chosen by a per-sample distortion cost from local image activity, channel
      sensitivity and neighbor smoothness, so edits land in textured regions
      rather than flat ones. Where two changes cost less than the one required
      change, it takes them -- measured on a 4.3-megapixel cover, 93% of groups
      need one change, 0.4% take two and 6% need none, about 4.25 bits per
      changed sample.

      Carrier positions, whitening and tie-break bits are derived from the 128-bit
      recovery KEY using Argon2id and ChaCha20, so testing whether an image holds
      a payload costs a full Argon2id evaluation per guessed KEY. Recovery reports
      the same error for a wrong KEY and an image with no matching carrier.

      A Reddit cover image must be no larger than 16 MiB and 8192x8192 pixels
      (within the 272 MiB inflated-scanline limit); the payload input file must be
      no larger than 20 MiB, as must the finished image. The payload is compressed
      before its carrier-capacity check.

      The finished image also posts to Mastodon when it is no larger than 16 MiB
      and has no more than 8,294,400 pixels (e.g. 3840x2160).

──────────────────────────
Notes
──────────────────────────

• To correctly download images from X-Twitter, click image within the post to fully expand it before saving.
• ImgPile: sign in to an account before sharing; otherwise, the embedded data will not be preserved.
• Animated PNG (APNG) covers are not supported. Default mode preserves supported static PNG color metadata; both default and Mastodon modes strip recognized stale payloads.
• Mastodon mode accepts iCCP/sRGB covers. Because its payload uses iCCP, those profile declarations are replaced; compatible color metadata is retained.
• Reddit mode emits a non-interlaced, metadata-free, 8-bit RGB PNG. Covers containing transparency are not supported.
• Conceal prints a 128-bit recovery KEY: 24 letters and digits in groups of four
  (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX). Its last two characters are a check, so most typing
  mistakes are reported before any decryption.
• Images made before pdvrdt 6.0 (numeric recovery PINs) need the legacy pdvrdt release to recover.
• Default and Mastodon modes carry the payload in a PNG chunk. That a chunk is present is visible to
  anyone; what is hidden is its contents. Reddit mode derives its carrier positions from the
  recovery KEY. Keyed positions alone do not guarantee that an image is undetectable as steganography.

)");
}

[[nodiscard]] std::string_view argAt(int argc, char** argv, int i) {
	if (i < 0 || i >= argc) {
		return {};
	}
	const char* const s = argv[i];
	return s ? std::string_view{s} : std::string_view{};
}

[[nodiscard]] std::string programName(int argc, char** argv) {
	// POSIX permits argc == 0 and argv[0] == nullptr; fall back to the binary name.
	if (argc >= 1 && argv[0] != nullptr) {
		// Escaped: a name holding terminal control bytes must not reach the terminal.
		if (const std::string name = fs::path(argv[0]).filename().string(); !name.empty()) {
			return printableFilename(name);
		}
	}
	return "pdvrdt";
}

[[nodiscard]] std::string buildUsage(std::string_view prog) {
	return std::format(
		"Usage: {} conceal [-m|-r] <cover_image> <secret_file>\n"
		"       {} recover <cover_image>\n"
		"       {} capsize <cover_image>\n"
		"       {} --info",
		prog, prog, prog, prog
	);
}

[[noreturn]] void dieUsage(int argc, char** argv) {
	throw std::runtime_error(buildUsage(programName(argc, argv)));
}

[[nodiscard]] ProgramArgs parseConcealArgs(int argc, char** argv) {
	ProgramArgs out{};
	out.mode = Mode::conceal;

	int i = 2;
	if (argAt(argc, argv, i) == "-m" || argAt(argc, argv, i) == "-r") {
		out.option = argAt(argc, argv, i) == "-m" ? Option::Mastodon : Option::Reddit;
		++i;
	}

	if (argc != i + 2 || argAt(argc, argv, i).empty() || argAt(argc, argv, i + 1).empty()) {
		dieUsage(argc, argv);
	}

	out.image_file_path = argAt(argc, argv, i);
	out.data_file_path = argAt(argc, argv, i + 1);
	return out;
}

} // namespace

std::optional<ProgramArgs> ProgramArgs::parse(int argc, char** argv) {
	const std::string_view mode = argAt(argc, argv, 1);
	if (argc == 2 && mode == "--info") {
		displayInfo();
		return std::nullopt;
	}

	if (mode == "conceal") return parseConcealArgs(argc, argv);
	if ((mode == "recover" || mode == "capsize") && argc == 3 && !argAt(argc, argv, 2).empty()) {
		ProgramArgs out{};
		out.mode = mode == "recover" ? Mode::recover : Mode::capsize;
		out.image_file_path = argAt(argc, argv, 2);
		return out;
	}
	dieUsage(argc, argv);
}
