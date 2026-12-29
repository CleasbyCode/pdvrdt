#include "recover.h"
#include "encryption.h"
#include "png_utils.h"
#include "reddit_steg.h"
#include "compression.h"
#include "io_utils.h"
#include "step_output.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <functional>
#include <optional>
#include <print>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace {

[[nodiscard]] bool pathEntryExistsOrThrow(const fs::path& path, std::string_view context) {
	std::error_code ec;
	// Check the directory entry itself: a dangling or looping symlink still
	// occupies the name and must be skipped before the atomic no-replace commit.
	const fs::file_status status = fs::symlink_status(path, ec);
	if (ec == std::errc::no_such_file_or_directory) {
		return false;
	}
	if (ec) {
		throw std::runtime_error(std::format("{}: {}", context, ec.message()));
	}
	return fs::exists(status);
}

// Linux NAME_MAX: the longest single path component the kernel accepts.
constexpr std::size_t MAX_FILENAME_BYTES = 255;

// The embedded filename, validated as a bare, safe name in the current directory.
// C1 controls and bidi-formatting characters are replaced rather than refused, so
// a payload from an older or foreign release is still recoverable.
[[nodiscard]] fs::path validatedRecoveryName(std::string decrypted_filename) {
	ScopedWipe decrypted_filename_wipe{decrypted_filename};
	if (decrypted_filename.empty()) {
		throw std::runtime_error("File Recovery Error: Recovered filename is unsafe.");
	}

	std::string neutralized = neutralizeUnsafeCodePoints(decrypted_filename);
	ScopedWipe neutralized_wipe{neutralized};
	if (!bareFilenameProblem(neutralized).empty()) {
		throw std::runtime_error("File Recovery Error: Recovered filename is unsafe.");
	}
	fs::path parsed(neutralized);
	if (parsed.has_root_path() ||
		parsed.has_parent_path() ||
		parsed != parsed.filename()) {
		throw std::runtime_error("File Recovery Error: Recovered filename is unsafe.");
	}
	return parsed.filename();
}

// `base` with "_<index>" inserted before its extension, shortened where needed to
// stay within NAME_MAX. The encryption layer allows 255-byte names, so appending
// the suffix untrimmed could produce a name the kernel refuses. The stem is cut
// on a UTF-8 sequence boundary; a pathologically long extension is dropped,
// including when it leaves no room for the fallback stem.
[[nodiscard]] fs::path numberedRecoveryName(const fs::path& base, std::size_t index) {
	constexpr std::string_view FALLBACK_STEM = "recovered";
	std::string stem = base.stem().string();
	std::string ext = base.extension().string();
	const std::string suffix = std::format("_{}", index);

	if (ext.size() + suffix.size() >= MAX_FILENAME_BYTES) {
		ext.clear();
	}
	const std::size_t max_stem = MAX_FILENAME_BYTES - ext.size() - suffix.size();
	if (stem.size() > max_stem) {
		std::size_t cut = max_stem;
		while (cut > 0 && (static_cast<unsigned char>(stem[cut]) & 0xC0) == 0x80) {
			--cut;
		}
		stem.resize(cut);
	}
	if (stem.empty()) {
		// The suffix is at most "_10000", so without the extension the
		// fallback always fits.
		if (FALLBACK_STEM.size() > max_stem) ext.clear();
		stem = FALLBACK_STEM;
	}
	return fs::path(std::format("{}{}{}", stem, suffix, ext));
}

// First free name for `base`: itself, then base_1, base_2, ...
[[nodiscard]] fs::path findAvailableRecoveryPath(const fs::path& base) {
	constexpr const char* CHECK_ERROR = "Write File Error: Failed to check output path";
	if (!pathEntryExistsOrThrow(base, CHECK_ERROR)) {
		return base;
	}
	for (std::size_t i = 1; i <= 10000; ++i) {
		fs::path next = numberedRecoveryName(base, i);
		if (!pathEntryExistsOrThrow(next, CHECK_ERROR)) {
			return next;
		}
	}
	throw std::runtime_error("Write File Error: Unable to create a unique output filename.");
}

// A Mastodon payload, inflated, and the data length of the chunk that carries
// it, for the step output.
struct MastodonProfile {
	vBytes profile{};
	std::size_t chunk_size{0};
};

// The payload fingerprint plus enough ciphertext to actually decrypt. Conceal's
// stripping predicate deliberately omits the length half; see
// hasPdvrdtProfileMarkers().
[[nodiscard]] bool isRecoverableProfile(std::span<const Byte> profile, const ProfileOffsets& offsets) {
	return hasPdvrdtProfileMarkers(profile, offsets) &&
		spanHasRange(profile, offsets.encrypted_file, minimumStreamCipherSize());
}

[[nodiscard]] std::optional<vBytes> tryExtractMastodonProfileFromIccp(std::span<const Byte> iccp_data) {
	// The cheap prefix-only identification is shared with conceal's stripping path.
	// A matching candidate is then inflated fully under the 64 MiB recovery ceiling.
	const auto compressed_profile = findPdvrdtIccpPayload(iccp_data);
	if (!compressed_profile) {
		return std::nullopt;
	}

	vBytes profile;
	try {
		profile = zlibInflateSpanBounded(*compressed_profile, MAX_MASTODON_PROFILE_BYTES);
	} catch (const std::runtime_error&) {
		return std::nullopt;
	}
	if (!isRecoverableProfile(profile, MASTODON_OFFSETS)) {
		return std::nullopt;
	}
	return profile;
}

[[nodiscard]] std::optional<vBytes> tryExtractMastodonProfileFromIccpFd(
	int fd, std::size_t data_offset, std::size_t length) {
	constexpr std::size_t PROFILE_PREFIX_SIZE = MASTODON_OFFSETS.pdv_signature + PDVRDT_SIG.size();
	if (length <= PDVRDT_ICCP_PREFIX.size()) {
		return std::nullopt;
	}
	std::array<Byte, PDVRDT_ICCP_PREFIX.size()> prefix{};
	preadExact(fd, prefix, data_offset);
	if (!bytesEqualAt(prefix, 0, PDVRDT_ICCP_PREFIX)) {
		return std::nullopt;
	}
	auto profile = zlibInflateFdBounded(
		fd,
		data_offset + PDVRDT_ICCP_PREFIX.size(),
		length - PDVRDT_ICCP_PREFIX.size(),
		MAX_MASTODON_PROFILE_BYTES,
		PROFILE_PREFIX_SIZE,
		[](std::span<const Byte> head) static {
			return hasPdvrdtProfileMarkers(head, MASTODON_OFFSETS);
		});
	if (!profile || !isRecoverableProfile(*profile, MASTODON_OFFSETS)) {
		return std::nullopt;
	}
	return profile;
}

struct StreamedProfile {
	std::size_t chunk_offset{};    // the payload IDAT chunk, in the file
	std::size_t chunk_length{};    // its data length
	std::size_t profile_offset{};  // the profile, after the 3-byte prefix
	std::size_t profile_length{};
};

// Both readers apply the same uniqueness rules. The streaming reader only
// needs the IDAT prefix and metadata, plus the declared chunk length.
struct PayloadDiscovery {
	std::optional<StreamedProfile> streamed;
	std::optional<MastodonProfile> mastodon;
	bool seen_iccp{};

	void checkHeader(std::uint32_t type) {
		if (type == TYPE_IHDR) {
			throw std::runtime_error("Image File Error: Corrupt PNG structure. Duplicate IHDR.");
		}
		if (type == TYPE_ICCP && std::exchange(seen_iccp, true)) {
			throw std::runtime_error("Image File Error: Corrupt PNG structure. Duplicate iCCP chunk.");
		}
	}

	void requireOnlyPayload() const {
		if (streamed || mastodon) {
			throw std::runtime_error("Image File Error: Multiple embedded payloads detected.");
		}
	}

	void inspectIccp(std::span<const Byte> data) {
		if (auto profile = tryExtractMastodonProfileFromIccp(data)) {
			requireOnlyPayload();
			mastodon = MastodonProfile{.profile = std::move(*profile), .chunk_size = data.size()};
		}
	}

	void inspectIccpFromFd(int fd, std::size_t data_offset, std::size_t length) {
		if (auto profile = tryExtractMastodonProfileFromIccpFd(fd, data_offset, length)) {
			requireOnlyPayload();
			mastodon = MastodonProfile{.profile = std::move(*profile), .chunk_size = length};
		}
	}

	bool inspectIdat(std::span<const Byte> head, std::size_t offset, std::size_t length) {
		constexpr auto prefix = PDVRDT_IDAT_PREFIX.size();
		if (length < prefix + DEFAULT_OFFSETS.encrypted_file + minimumStreamCipherSize() ||
			!bytesEqualAt(head, 0, PDVRDT_IDAT_PREFIX) ||
			!hasPdvrdtProfileMarkers(head.subspan(prefix), DEFAULT_OFFSETS)) return false;
		requireOnlyPayload();
		streamed = StreamedProfile{offset, length, offset + 8 + prefix, length - prefix};
		return true;
	}
};

// Recheck the whole image for detailed diagnostics and for large iCCP chunks.
[[nodiscard]] std::optional<MastodonProfile> locateMastodonProfile(vBytes& png_vec) {
	requirePngSignature(png_vec, "Image File Error: This is not a pdvrdt image.");
	const auto ihdr = readRequiredIhdr(png_vec);
	PayloadDiscovery found;
	std::size_t end_offset = 0;
	forEachChunkToIend(png_vec, ihdr.offset + ihdr.total_size, [&](const PngChunkView& chunk) {
		found.checkHeader(chunk.type);
		if (chunk.type == TYPE_ICCP) found.inspectIccp(chunk.data);
		if (chunk.type == TYPE_IDAT) found.inspectIdat(chunk.data, chunk.offset, chunk.length);
		end_offset = chunk.offset + chunk.total_size;
	});
	if (found.streamed) {
		throw std::runtime_error("File Recovery Error: Unable to read the image's default-mode payload.");
	}
	png_vec.resize(end_offset);  // Ignore bytes past IEND, as conceal does.
	return std::move(found.mastodon);
}

// Give the finished, flushed output its name: `base_name` or the first free
// numbered variant. Losing the race for a name is retried with the next free
// one rather than thrown away after a full decrypt and inflate.
[[nodiscard]] fs::path publishRecoveredOutput(OutputFile& output_file, const fs::path& base_name) {
	constexpr std::size_t MAX_COMMIT_ATTEMPTS = 16;
	// Flush the payload before publishing the name, so a crash cannot leave the
	// final filename pointing at a truncated or empty file.
	fsyncFdOrThrow(output_file.fd());

	for (std::size_t attempt = 0; attempt < MAX_COMMIT_ATTEMPTS; ++attempt) {
		fs::path output_path = findAvailableRecoveryPath(base_name);
		if (!output_file.publish(output_path)) {
			continue;
		}
		try {
			output_file.close();
		} catch (...) {
			cleanupPathNoThrow(output_path);
			throw;
		}
		fsyncParentDirectoryNoThrow(output_path);
		return output_path;
	}
	throw std::runtime_error("Write File Error: Unable to create a unique output filename.");
}

// ------------------------------- step output -------------------------------
//
// Recover reports its steps as conceal does: Locating hidden data, the KEY,
// Deriving key, Decrypting, Decompressing, Writing output file.

constexpr std::string_view KEY_DERIVATION_RESULT = "Argon2id from the 128-bit recovery KEY.";
constexpr std::string_view DECRYPTION_RESULT = "XChaCha20-Poly1305, authenticated.";
constexpr std::string_view REDDIT_CARRIER_RESULT =
	"Reddit mode, adaptive (1,15,4) matrix embedding in the least significant bits of keyed RGB samples.";
constexpr const char* WRONG_KEY_ERROR = "File Recovery Error: Invalid recovery KEY or file is corrupt.";

// Payloads above this size get the wait note on the Decrypting step.
constexpr std::size_t LARGE_PAYLOAD_SIZE = 300uz * 1024 * 1024;

// Conceal stores an already-compressed file instead of deflating it, and only
// that stored stream starts with this zlib header (FLEVEL 0); deflated payloads
// start 78 9C. A stored payload was never compressed, so it gets no
// Decompressing step, as in jdvrif.
[[nodiscard]] bool isStoredZlibStream(std::span<const Byte> payload) {
	return bytesEqualAt(payload, 0, ZLIB_STORED_HEADER);
}

[[nodiscard]] std::string decompressionResult(std::size_t compressed_size, std::size_t output_size) {
	return std::format("{} -> {}.", formatSizePrecise(compressed_size), formatSizePrecise(output_size));
}

// The two steps around one decrypt call: Deriving key until the Argon2id run
// ends (on_key_derived), then Decrypting until the caller reports the outcome.
class DecryptSteps {
public:
	explicit DecryptSteps(bool large_payload) : large_payload_(large_payload) {
		beginStep("Deriving key");
	}

	void keyDerived() {
		endStep(KEY_DERIVATION_RESULT);
		beginStep("Decrypting");
		wait_.emplace(large_payload_);
	}

	void succeeded() {
		if (wait_) {
			wait_->finish(DECRYPTION_RESULT);
			wait_.reset();
		} else {
			endStep(DECRYPTION_RESULT);
		}
	}

	[[noreturn]] void failed(std::string_view result, const char* error) {
		wait_.reset();
		failStep(result);
		throw std::runtime_error(error);
	}

private:
	bool large_payload_;
	std::optional<WaitNote> wait_;
};

// Writing output file: give the flushed output its name, then report it.
void finishRecovery(OutputFile& output_file, const fs::path& base_name, std::size_t recovered_size) {
	beginStep("Writing output file");
	const auto path = publishRecoveredOutput(output_file, base_name);
	// The name came from the image, so escape anything a terminal might act on.
	endStep(std::format("{} ({}).", printableFilename(path.string()), formatSizePrecise(recovered_size)));
	std::println("\nComplete! Please check your file.\n");
}

// Decompressing (unless the payload was stored) and Writing output file for a
// payload decrypted in memory.
void writeRecoveredPayload(const vBytes& compressed_payload, const fs::path& base_name) {
	// Unnamed until published, so an interrupted inflate leaves no partial
	// plaintext behind (see OutputFile).
	OutputFile output_file = OutputFile::createInCurrentDirectory();
	const bool stored = isStoredZlibStream(compressed_payload);
	if (!stored) beginStep("Decompressing");
	const std::size_t recovered_size = zlibInflateToFd(compressed_payload, output_file.fd());
	if (!stored) endStep(decompressionResult(compressed_payload.size(), recovered_size));
	finishRecovery(output_file, base_name, recovered_size);
}

// ------------------------- streamed default-mode recovery -------------------------
//
// A default-mode image can hold a payload of up to 2 GiB in one IDAT chunk.
// Reading the file whole to find and decrypt it held all of it in memory, so
// a default-mode payload is instead located by walking the chunk headers in
// the file, and then read once, frame by frame: each frame is authenticated,
// decrypted and inflated straight into the unnamed output, which is only
// given its name once the whole stream has authenticated, the inflate has
// ended cleanly and the chunk's CRC has matched. Memory stays at a few MiB.
//
// A validated Mastodon profile is retained for decryption. Other cases
// go through the size-limited whole-file path.

// A Mastodon payload's chunk is never larger: the whole image is limited to this.
constexpr std::size_t MAX_MASTODON_CHUNK_BYTES = 16uz * 1024 * 1024;
// Retain already-read PNG bytes during scan for images up to this size so a
// Reddit pixel carrier is read and CRC-checked only once, while huge files
// (or default-mode images once their payload IDAT is spotted) stay streaming.
constexpr std::size_t SCAN_RETAIN_MAX_BYTES = 32uz * 1024 * 1024;
constexpr std::size_t STREAM_READ_BYTES = 4uz * 1024 * 1024;

struct ScanOutcome {
	std::optional<StreamedProfile> streamed;
	std::optional<MastodonProfile> mastodon;
	vBytes retained_png;
	bool chunks_validated{false};
};

[[nodiscard]] std::uint32_t crcOfFileRange(vBytes& block, int fd, std::uint32_t crc, std::size_t offset, std::size_t length) {
	const auto needed = std::min(length, STREAM_READ_BYTES);
	if (block.size() < needed) block.resize(needed);
	while (length > 0) {
		const std::size_t take = std::min(length, block.size());
		preadExact(fd, std::span(block).first(take), offset);
		crc = pdvrdtCrc32Update(crc, std::span<const Byte>(block).first(take));
		offset += take;
		length -= take;
	}
	return crc;
}

// Scan a PNG's chunk sequence from `file`, validating every non-payload chunk's
// CRC. Returns a default-mode StreamedProfile, a MastodonProfile, or (when the
// scan reaches IEND cleanly with neither) `chunks_validated = true` and -- for
// files within SCAN_RETAIN_MAX_BYTES -- the exact validated bytes already read,
// avoiding a duplicate file read and 3 redundant CRC passes on Reddit carriers.
// Definitive structural violations (duplicate IHDR/iCCP, multiple payloads) and
// read I/O errors propagate rather than being masked by the whole-file limit.
[[nodiscard]] ScanOutcome scanForStreamedProfile(const OpenInputFile& file) {
	ScanOutcome outcome;
	const int fd = file.fd();
	const std::size_t size = file.size();
	std::array<Byte, PNG_HEADER_SIZE + PNG_CHUNK_OVERHEAD + IHDR_DATA_SIZE> head{};
	if (size < head.size()) {
		return outcome;
	}
	preadExact(fd, head, 0);
	if (!bytesEqualAt(head, 0, PNG_SIG) ||
		getValue(head, PNG_HEADER_SIZE) != IHDR_DATA_SIZE ||
		getValue(head, PNG_HEADER_SIZE + 4) != TYPE_IHDR ||
		getValue(head, PNG_HEADER_SIZE + 8 + IHDR_DATA_SIZE) !=
			pdvrdtCrc32Update(0, std::span<const Byte>(head).subspan(PNG_HEADER_SIZE + 4, 4 + IHDR_DATA_SIZE))) {
		return outcome;
	}

	// Retain scanned bytes in place for modest files (covers all standard Reddit
	// carriers up to 20 MiB); release immediately if a metadata payload is found.
	bool retain = size <= SCAN_RETAIN_MAX_BYTES;
	vBytes retained;
	if (retain) {
		retained.reserve(size);
		retained.insert(retained.end(), head.begin(), head.end());
	}
	const auto dropRetained = [&] {
		if (retain) {
			retain = false;
			vBytes{}.swap(retained);
		}
	};

	PayloadDiscovery found;
	vBytes block;
	std::size_t pos = head.size();
	vBytes profile_head(PDVRDT_IDAT_PREFIX.size() + DEFAULT_OFFSETS.encrypted_file);
	while (true) {
		if (size - pos < PNG_CHUNK_OVERHEAD) {
			return outcome;
		}
		std::array<Byte, 8> header{};
		preadExact(fd, header, pos);
		const std::size_t length = getValue(header, 0);
		const std::uint32_t type = getValue(header, 4);
		if (length > PNG_MAX_CHUNK_DATA_SIZE || length > size - pos - PNG_CHUNK_OVERHEAD) {
			return outcome;
		}
		std::array<Byte, 4> stored_crc{};
		preadExact(fd, stored_crc, pos + 8 + length);

		if (type == TYPE_IDAT &&
			length >= profile_head.size() + minimumStreamCipherSize()) {
			preadExact(fd, profile_head, pos + 8);
			if (found.inspectIdat(profile_head, pos, length)) {
				dropRetained();
				pos += PNG_CHUNK_OVERHEAD + length;
				continue;
			}
		}

		std::uint32_t crc = pdvrdtCrc32Update(0, std::span<const Byte>(header).subspan(4));
		if (type == TYPE_ICCP && length <= MAX_MASTODON_CHUNK_BYTES) {
			vBytes data(length);
			preadExact(fd, data, pos + 8);
			crc = pdvrdtCrc32Update(crc, data);
			if (crc != getValue(stored_crc, 0)) return outcome;
			found.checkHeader(type);
			found.inspectIccp(data);
			if (found.mastodon) {
				dropRetained();
			} else if (retain) {
				retained.insert(retained.end(), header.begin(), header.end());
				retained.insert(retained.end(), data.begin(), data.end());
				retained.insert(retained.end(), stored_crc.begin(), stored_crc.end());
			}
		} else if (retain) {
			const std::size_t chunk_start = retained.size();
			retained.resize(chunk_start + PNG_CHUNK_OVERHEAD + length);
			std::memcpy(retained.data() + chunk_start, header.data(), header.size());
			if (length > 0) {
				preadExact(fd, std::span(retained).subspan(chunk_start + 8, length), pos + 8);
				crc = pdvrdtCrc32Update(crc, std::span<const Byte>(retained).subspan(chunk_start + 8, length));
			}
			std::memcpy(retained.data() + chunk_start + 8 + length, stored_crc.data(), stored_crc.size());
			if (crc != getValue(stored_crc, 0)) return outcome;
			found.checkHeader(type);
			if (type == TYPE_ICCP) {
				found.inspectIccp(std::span<const Byte>(retained).subspan(chunk_start + 8, length));
				if (found.mastodon) dropRetained();
			}
		} else {
			crc = crcOfFileRange(block, fd, crc, pos + 8, length);
			if (crc != getValue(stored_crc, 0)) return outcome;
			found.checkHeader(type);
			if (type == TYPE_ICCP) {
				found.inspectIccpFromFd(fd, pos + 8, length);
			}
		}
		if (type == TYPE_IEND) {
			if (length != 0) return outcome;
			// Publish only after validating the entire chunk sequence.
			outcome.streamed = found.streamed;
			outcome.mastodon = std::move(found.mastodon);
			outcome.chunks_validated = true;
			if (retain && !outcome.streamed && !outcome.mastodon) {
				outcome.retained_png = std::move(retained);
			}
			return outcome;
		}
		pos += PNG_CHUNK_OVERHEAD + length;
	}
}

// Buffered ciphertext reader folding every byte read into the chunk CRC.
// Sized to 2 MiB + 4 KiB so two full 1 MiB secretstream frames (2,097,194 bytes
// including headers and tags) fit per pread64() with zero frame copies and only
// a tiny (~4 KiB) tail memmove between refills.
class CiphertextReader {
public:
	static constexpr std::size_t BUFFER_BYTES = 2uz * 1024 * 1024 + 4096uz;

	CiphertextReader(int fd, std::size_t offset, std::size_t length, std::uint32_t crc)
		: fd_(fd),
		  start_offset_(offset),
		  total_length_(length),
		  initial_crc_(crc),
		  next_(offset),
		  left_in_file_(length),
		  buffer_(std::min(length, BUFFER_BYTES)),
		  crc_(crc) {}

	void reset() noexcept {
		next_ = start_offset_;
		left_in_file_ = total_length_;
		filled_ = 0;
		at_ = 0;
		crc_ = initial_crc_;
	}

	[[nodiscard]] std::span<const Byte> fetch(std::size_t count) {
		if (count > buffer_.size()) {
			throw std::runtime_error("File Recovery Error: Embedded profile is corrupt.");
		}
		if (filled_ - at_ < count) {
			const std::size_t keep = filled_ - at_;
			if (keep > 0 && at_ > 0) {
				std::memmove(buffer_.data(), buffer_.data() + at_, keep);
			}
			at_ = 0;
			filled_ = keep;
			const std::size_t need = count - keep;
			if (need > left_in_file_) {
				throw std::runtime_error("File Recovery Error: Embedded profile is corrupt.");
			}
			const std::size_t take = std::min(left_in_file_, buffer_.size() - keep);
			preadExact(fd_, std::span(buffer_).subspan(keep, take), next_);
			crc_ = pdvrdtCrc32Update(crc_, std::span<const Byte>(buffer_).subspan(keep, take));
			next_ += take;
			left_in_file_ -= take;
			filled_ += take;
		}
		const std::span<const Byte> view(buffer_.data() + at_, count);
		at_ += count;
		return view;
	}

	[[nodiscard]] std::uint32_t crc() const noexcept { return crc_; }

private:
	int fd_;
	std::size_t start_offset_;
	std::size_t total_length_;
	std::uint32_t initial_crc_;
	std::size_t next_;
	std::size_t left_in_file_;
	vBytes buffer_;
	std::size_t filled_{0};
	std::size_t at_{0};
	std::uint32_t crc_;
};

// Fills the recovery KEY once the image has been found to take one: terminal
// entry here; the web build's pdv_out parses its KEY file instead.
using KeySource = std::move_only_function<void(RecoveryKey&) const>;

void recoverStreamedProfile(const OpenInputFile& file, const StreamedProfile& found, const KeySource& take_key) {
	const int fd = file.fd();
	vBytes head(DEFAULT_OFFSETS.encrypted_file);
	preadExact(fd, head, found.profile_offset);
	if (kdfMetadataVersionAt(head, DEFAULT_OFFSETS.kdf_metadata) != KdfVersion::key_v3) {
		throw std::runtime_error(UNSUPPORTED_FORMAT_ERROR);
	}
	RecoveryKey recovery_key;
	take_key(recovery_key);

	// The chunk CRC covers its type and all of its data: the prefix, the
	// profile head and the ciphertext, which the reader adds as it goes.
	static constexpr std::array<Byte, 4> IDAT_TYPE = {'I', 'D', 'A', 'T'};
	std::uint32_t crc = pdvrdtCrc32Update(0, IDAT_TYPE);
	crc = pdvrdtCrc32Update(crc, PDVRDT_IDAT_PREFIX);
	crc = pdvrdtCrc32Update(crc, head);
	const std::size_t ciphertext_length = found.profile_length - head.size();
	CiphertextReader reader(fd, found.profile_offset + head.size(), ciphertext_length, crc);

	std::array<Byte, 4> stored_crc{};
	preadExact(fd, stored_crc, found.chunk_offset + 8 + found.chunk_length);
	const std::uint32_t expected_crc = getValue(stored_crc, 0);

	// Defer creating the output file until the whole secretstream (including
	// TAG_FINAL) and the IDAT chunk CRC have verified: a wrong KEY, truncated
	// ciphertext, or damaged CRC never writes decrypted plaintext to disk.
	std::optional<OutputFile> output_file;
	std::optional<ZlibInflateToFd> inflater;

	// The plaintext starts with the filename: a length byte, then the name.
	std::string filename;
	ScopedWipe filename_wipe{filename};
	std::size_t filename_length = 0;
	bool have_length = false;
	std::optional<fs::path> base_name;
	// The zlib header's two bytes, to tell a stored payload from a deflated one.
	std::array<Byte, ZLIB_STORED_HEADER.size()> zlib_head{};
	std::size_t compressed_size = 0;
	const auto on_plaintext = [&](std::span<const Byte> plaintext) {
		if (!have_length && !plaintext.empty()) {
			filename_length = plaintext[0];
			if (filename_length == 0) {
				throw std::runtime_error("File Recovery Error: Embedded profile is corrupt.");
			}
			have_length = true;
			plaintext = plaintext.subspan(1);
		}
		if (!base_name) {
			const std::size_t take = std::min(plaintext.size(), filename_length - filename.size());
			filename.append(reinterpret_cast<const char*>(plaintext.data()), take);
			plaintext = plaintext.subspan(take);
			if (filename.size() == filename_length) {
				base_name = validatedRecoveryName(filename);
			}
		}
		if (compressed_size < zlib_head.size()) {
			const std::size_t take = std::min(plaintext.size(), zlib_head.size() - compressed_size);
			std::memcpy(zlib_head.data() + compressed_size, plaintext.data(), take);
		}
		compressed_size += plaintext.size();
		if (!plaintext.empty()) {
			inflater->feed(plaintext);
		}
	};

	// Pass 1 verifies all frames + TAG_FINAL + IDAT CRC; Pass 2 decrypts and
	// inflates straight to the unnamed output file.
	DecryptSteps steps(ciphertext_length > LARGE_PAYLOAD_SIZE);
	const auto on_stream_verified = [&] {
		if (reader.crc() != expected_crc) {
			steps.failed("IDAT chunk CRC does not match.", "PNG Error: Corrupt PNG chunk CRC.");
		}
		reader.reset();
		output_file.emplace(OutputFile::createInCurrentDirectory());
		inflater.emplace(output_file->fd());
	};
	if (!decryptStreamWithKey(head, ciphertext_length, recovery_key, [&] { steps.keyDerived(); },
			[&](std::size_t n) { return reader.fetch(n); }, on_stream_verified, on_plaintext)) {
		steps.failed("authentication failed.", WRONG_KEY_ERROR);
	}
	if (reader.crc() != expected_crc) {
		steps.failed("IDAT chunk CRC does not match.", "PNG Error: Corrupt PNG chunk CRC.");
	}
	if (!base_name) {
		steps.failed("embedded profile is corrupt.", "File Recovery Error: Embedded profile is corrupt.");
	}
	const std::size_t recovered_size = inflater->finish();
	steps.succeeded();
	if (!isStoredZlibStream(zlib_head)) {
		beginStep("Decompressing");
		endStep(decompressionResult(compressed_size, recovered_size));
	}
	finishRecovery(*output_file, *base_name, recovered_size);
}

void recoverWholeImage(
	vBytes& png_vec,
	const KeySource& take_key,
	std::optional<MastodonProfile> mastodon,
	bool crc_verified) {
	bool is_mastodon = false;
	RecoveryKey recovery_key;

	if (mastodon) {
		// The payload is in a chunk, which is locatable without any secret, so the
		// KEY is only needed to decrypt -- and an image too old for this build is
		// reported before the user is asked for one.
		is_mastodon = true;
		endStep(std::format("Mastodon mode, iCCP chunk ({}).", formatSize(mastodon->chunk_size)));
		png_vec = std::move(mastodon->profile);
		if (kdfMetadataVersionAt(png_vec, MASTODON_OFFSETS.kdf_metadata) != KdfVersion::key_v3) {
			throw std::runtime_error(UNSUPPORTED_FORMAT_ERROR);
		}
		take_key(recovery_key);
	} else {
		// No metadata payload, so the only place left is a Reddit pixel carrier.
		// Decoding needs no secret: an image that cannot be one, or will not
		// decode at all, is rejected before the user is asked for a KEY. Past
		// this point a missing carrier and a wrong KEY share one message.
		std::optional<RedditPngCarrier> carrier = decodeRedditRecoveryCarrier(png_vec, crc_verified);
		if (!carrier) {
			failStep("no hidden data found.");
			throw std::runtime_error("Image File Error: This is not a pdvrdt image.");
		}
		endStep("No IDAT or iCCP payload; the KEY is needed to check the pixels.");
		vBytes{}.swap(png_vec);  // the pixels now live in the carrier
		take_key(recovery_key);

		beginStep("Locating pixel carrier");
		auto reddit_profile = extractRedditPngPayload(*carrier, recovery_key);
		if (!reddit_profile) {
			failStep("no hidden data found for this KEY.");
			throw std::runtime_error(
				"File Recovery Error: Invalid recovery KEY, or this is not a pdvrdt image.");
		}
		endStep(REDDIT_CARRIER_RESULT);
		png_vec = std::move(*reddit_profile);
	}
	// Decryption is in-place. Install the guard before authentication/parsing so
	// every exception after plaintext first exists still scrubs the allocation.
	ScopedWipe plaintext_wiper{png_vec};

	DecryptSteps steps(false);  // Mastodon and Reddit payloads are small
	auto result = decryptDataFileWithKey(png_vec, recovery_key, is_mastodon, [&] { steps.keyDerived(); });
	if (!result) {
		steps.failed("authentication failed.", WRONG_KEY_ERROR);
	}
	steps.succeeded();

	// The std::move into validatedRecoveryName transfers ownership to fs::path
	// internal storage (which we can't portably wipe), but this still scrubs
	// *result on any exception path between here and the move.
	ScopedWipe filename_wiper{*result};

	const fs::path base_name = validatedRecoveryName(std::move(*result));
	writeRecoveredPayload(png_vec, base_name);
}

// Only a Mastodon or Reddit image still needs reading at this point, and those
// are at most 20 MiB as pdvrdt makes them. An image of any size could hold
// neither, so rather than load up to 3 GiB to find out, anything past a generous
// fixed size must be no larger than its pixels could account for (a Reddit
// image may have been saved again with little or no compression).
void requireWholeImageReadable(const OpenInputFile& file) {
	constexpr std::size_t ALWAYS_READABLE_BYTES = 64uz * 1024 * 1024;
	if (file.size() <= ALWAYS_READABLE_BYTES) {
		return;
	}
	std::array<Byte, PNG_HEADER_SIZE + PNG_CHUNK_OVERHEAD + IHDR_DATA_SIZE> head{};
	preadExact(file.fd(), head, 0);
	if (file.size() <= decodeInputBound(requirePngGeometryWithinDecodeLimit(head))) {
		return;
	}
	failStep("no intact default-mode payload found.");
	throw std::runtime_error(
		"Image File Error: No intact default-mode payload was found, and the image is "
		"too large to be a Mastodon or Reddit one.");
}

void recoverFromOpenedImage(OpenInputFile& file, const fs::path& image_path, const KeySource& take_key) {
	std::println("\nImage file: {} ({}).\n", printableFilename(image_path.filename().string()), formatSize(file.size()));
	beginStep("Locating hidden data");
	ScanOutcome scan = scanForStreamedProfile(file);
	if (scan.streamed) {
		endStep(std::format("Default mode, IDAT chunk ({}).", formatSize(scan.streamed->chunk_length)));
		recoverStreamedProfile(file, *scan.streamed, take_key);
		return;
	}
	if (scan.mastodon) {
		vBytes unused;
		recoverWholeImage(unused, take_key, std::move(scan.mastodon), true);
		return;
	}
	requireWholeImageReadable(file);
	vBytes png_vec;
	bool crc_verified = false;
	if (scan.chunks_validated && !scan.retained_png.empty()) {
		png_vec = std::move(scan.retained_png);
		crc_verified = true;
	} else {
		png_vec = readOpenedFile(file, image_path);
		scan.mastodon = locateMastodonProfile(png_vec);
		crc_verified = true;
	}
	recoverWholeImage(png_vec, take_key, std::move(scan.mastodon), crc_verified);
}

} // namespace

void recoverDataFromFile(const fs::path& image_path) {
	OpenInputFile file = openInputFile(image_path, FileTypeCheck::embedded_image);
	recoverFromOpenedImage(file, image_path, [](RecoveryKey& recovery_key) {
		getRecoveryKey(recovery_key);
		std::println("");
	});
}
