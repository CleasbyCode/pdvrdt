#include "compression.h"
#include "io_utils.h"
#include "parallel.h"

#include <libdeflate.h>
#include <sys/uio.h>
#include <zlib.h>

// libdeflate floor. The 1.8 minimum was originally set by level-0 (stored)
// compression; stored streams are now written by StoredZlibWriter below, so that
// reason is gone. The floor is kept because 1.8 is the oldest release pdvrdt has
// been checked against -- every libdeflate call it makes (level-6 compressors,
// zlib_compress_bound, zlib_decompress_ex, adler32, crc32) is older still, but
// lowering it needs a build and test run against that older release first.
// CMakeLists.txt enforces the same floor at configure time; this covers builds
// that bypass it.
#if !defined(LIBDEFLATE_VERSION_MAJOR) || !defined(LIBDEFLATE_VERSION_MINOR)
#  error "pdvrdt requires libdeflate >= 1.8 (version macros not found in libdeflate.h)."
#elif LIBDEFLATE_VERSION_MAJOR < 1 || \
	(LIBDEFLATE_VERSION_MAJOR == 1 && LIBDEFLATE_VERSION_MINOR < 8)
#  error "pdvrdt requires libdeflate >= 1.8. Please upgrade libdeflate."
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <format>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace {

constexpr std::size_t ZLIB_BUFSIZE = 2 * 1024 * 1024;
constexpr std::size_t MIN_INFLATE_INITIAL_RESERVE = 256 * 1024;
constexpr std::size_t MAX_INFLATE_INITIAL_RESERVE = 64uz * 1024 * 1024;

// Every input is held in memory, far below zlib's 32-bit limit for one call; the
// check keeps that from resting on the callers.
void setZlibInput(z_stream& strm, std::span<const Byte> input) {
	if (input.size() > std::numeric_limits<uInt>::max()) {
		throw std::invalid_argument("zlib input exceeds its 4 GiB limit.");
	}
	strm.next_in = const_cast<Byte*>(input.data());
	strm.avail_in = static_cast<uInt>(input.size());
}

[[nodiscard]] std::string zlibErrorMessage(const z_stream& strm, int ret) {
	return strm.msg ? std::string(strm.msg) : std::to_string(ret);
}

[[noreturn]] void throwZlibError(std::string_view operation, const z_stream& strm, int ret) {
	throw std::runtime_error(std::format("zlib {} failed: {}", operation, zlibErrorMessage(strm, ret)));
}

// zlib allocation callbacks that scrub every block before it is freed.
//
// zlib's internal state holds copies of the data streaming through it -- the
// deflate window and pending buffer, the inflate window -- and deflateEnd() /
// inflateEnd() release that memory as-is under the default allocator. zfree is
// not told the block's size, so each allocation carries it in a header sized to
// keep the returned pointer max-aligned, as malloc's would be.
constexpr std::size_t ZALLOC_HEADER_BYTES = alignof(std::max_align_t);
static_assert(ZALLOC_HEADER_BYTES >= sizeof(std::size_t));

void* wipingLibdeflateMalloc(std::size_t size) noexcept {
	if (size > std::numeric_limits<std::size_t>::max() - ZALLOC_HEADER_BYTES) {
		return nullptr;
	}
	auto* block = static_cast<Byte*>(std::malloc(ZALLOC_HEADER_BYTES + size));
	if (block == nullptr) return nullptr;
	std::memcpy(block, &size, sizeof(size));
	return block + ZALLOC_HEADER_BYTES;
}

void wipingLibdeflateFree(void* address) noexcept {
	if (address == nullptr) return;
	Byte* const block = static_cast<Byte*>(address) - ZALLOC_HEADER_BYTES;
	std::size_t bytes{};
	std::memcpy(&bytes, block, sizeof(bytes));
	sodium_memzero(block, ZALLOC_HEADER_BYTES + bytes);
	std::free(block);
}

voidpf wipingZalloc(voidpf /*opaque*/, uInt items, uInt size) {
	const std::size_t count = items, each = size;
	if (each != 0 && count > (std::numeric_limits<std::size_t>::max() - ZALLOC_HEADER_BYTES) / each) {
		return Z_NULL;
	}
	const std::size_t bytes = count * each;
	auto* block = static_cast<Byte*>(std::calloc(1, ZALLOC_HEADER_BYTES + bytes));
	if (block == nullptr) return Z_NULL;
	std::memcpy(block, &bytes, sizeof(bytes));
	return block + ZALLOC_HEADER_BYTES;
}

void wipingZfree(voidpf /*opaque*/, voidpf address) {
	wipingLibdeflateFree(address);
}

// Owns an inflate stream's lifetime. A failed init throws, so the destructor
// never runs on an uninitialised stream.
struct ZlibInflateGuard {
	z_stream strm{};

	explicit ZlibInflateGuard(int window_bits = MAX_WBITS) {
		strm.zalloc = wipingZalloc;
		strm.zfree = wipingZfree;
		if (inflateInit2(&strm, window_bits) != Z_OK) throw std::runtime_error("zlib inflateInit failed.");
	}
	~ZlibInflateGuard() { inflateEnd(&strm); }

	ZlibInflateGuard(const ZlibInflateGuard&) = delete;
	ZlibInflateGuard& operator=(const ZlibInflateGuard&) = delete;
};

// Uninitialised scratch buffer that scrubs itself on scope exit. Holds secret or
// reversibly-compressed data, and make_unique_for_overwrite() skips the zero-fill
// a vector would pay on every call for a buffer that is about to be overwritten.
struct ScratchBuffer {
	std::unique_ptr<Byte[]> owned;
	std::span<Byte> bytes;
	ScopedWipe<std::span<Byte>> wipe{bytes};

	explicit ScratchBuffer(std::size_t size)
		: owned(std::make_unique_for_overwrite<Byte[]>(size)), bytes(owned.get(), size) {}

	[[nodiscard]] Byte* data() const noexcept { return bytes.data(); }
};

[[nodiscard]] std::size_t inflateReserveHint(std::size_t input_size, std::size_t max_output_size) {
	if (max_output_size == 0) return 0;
	const std::size_t capped_limit = std::min(max_output_size, MAX_INFLATE_INITIAL_RESERVE);
	std::size_t hint = std::min(std::max(input_size, MIN_INFLATE_INITIAL_RESERVE), capped_limit);
	if (hint <= capped_limit / 2) hint *= 2;
	return hint;
}

// A zlib stream inflated as it arrives, in pieces of any size, with each run
// of output handed to `on_output` under a ceiling on the total. Bytes after
// the end of the stream are refused, whether in the piece that ends it or a
// later one, and finish() refuses a stream that never ended. Whole-buffer
// inflation is one feed() and finish(). (zlibInflatePrefix(), which stops
// short of the end on purpose, is separate.)
//
// Stored streams (0x78 0x01 opening with a type-0 stored block -- what conceal
// writes for already-compressed payloads) bypass zlib entirely: block headers
// are parsed directly, slices are handed straight to `on_output` without
// copying through a 2 MiB scratch buffer, and Adler-32 runs via libdeflate's
// SIMD implementation. A 32 KiB sliding window is kept so a mixed RFC 1950
// FLEVEL-0 stream that later switches to a Huffman block seamlessly falls back
// to raw zlib inflateInit2(-15) + inflateSetDictionary() with full fidelity.
class IncrementalInflater {
public:
	using OutputSink = std::move_only_function<void(std::span<const Byte>) const>;

	IncrementalInflater(std::size_t max_output_size, OutputSink on_output)
		: max_output_size_(max_output_size), on_output_(std::move(on_output)) {}

	void feed(std::span<const Byte> input) {
		if (input.empty()) {
			return;
		}
		if (ended_) {
			throw std::runtime_error("zlib inflate failed: trailing data after stream end.");
		}
		if (mode_ == Mode::probe) {
			const std::size_t need = probe_buf_.size() - probe_len_;
			const std::size_t take = std::min(need, input.size());
			std::memcpy(probe_buf_.data() + probe_len_, input.data(), take);
			probe_len_ += take;
			input = input.subspan(take);
			if (probe_len_ < probe_buf_.size()) {
				return;
			}
			// Check for RFC 1950 stored header (0x78 0x01) followed by a type-0
			// stored block header byte (BFINAL in bit 0, BTYPE=00 in bits 1..2,
			// remaining padding bits 0).
			if (probe_buf_[0] == ZLIB_STORED_HEADER[0] &&
				probe_buf_[1] == ZLIB_STORED_HEADER[1] &&
				(probe_buf_[2] & 0xFEU) == 0U) {
				mode_ = Mode::stored;
				stored_state_ = StoredState::read_block_hdr;
				small_buf_[0] = probe_buf_[2];
				small_len_ = 1;
				window_.emplace(WINDOW_BYTES);
			} else {
				enterZlibMode(MAX_WBITS);
				feedZlib(std::span<const Byte>(probe_buf_.data(), probe_len_), false);
			}
			if (input.empty()) {
				return;
			}
		}

		if (mode_ == Mode::stored) {
			feedStored(input);
		} else if (mode_ == Mode::raw_fallback) {
			feedRawFallback(input);
		} else {
			feedZlib(input, false);
		}
	}

	// Total bytes produced; throws unless the stream ended.
	[[nodiscard]] std::size_t finish() const {
		if (!ended_) {
			throw std::runtime_error("zlib inflate failed: stalled stream.");
		}
		return total_output_;
	}

	// True while emitOutput slices point directly into the caller's feed() input
	// buffer rather than the inflater's reusable internal scratch buffer.
	[[nodiscard]] bool emitsInputSlices() const noexcept {
		return mode_ == Mode::stored;
	}

private:
	static constexpr std::size_t WINDOW_BYTES = 32uz * 1024;
	enum class Mode : Byte { probe, stored, raw_fallback, zlib };
	enum class StoredState : Byte { read_block_hdr, read_block_data, read_adler };

	void enterZlibMode(int window_bits) {
		guard_.emplace(window_bits);
		buffer_.emplace(ZLIB_BUFSIZE);
		mode_ = (window_bits < 0) ? Mode::raw_fallback : Mode::zlib;
	}

	void recordWindow(std::span<const Byte> bytes) noexcept {
		if (bytes.empty() || !window_) return;
		Byte* const dst = window_->data();
		if (bytes.size() >= WINDOW_BYTES) {
			std::memcpy(dst, bytes.data() + (bytes.size() - WINDOW_BYTES), WINDOW_BYTES);
			window_filled_ = WINDOW_BYTES;
			return;
		}
		const std::size_t keep = std::min(window_filled_, WINDOW_BYTES - bytes.size());
		if (keep > 0) {
			std::memmove(dst, dst + (window_filled_ - keep), keep);
		}
		std::memcpy(dst + keep, bytes.data(), bytes.size());
		window_filled_ = keep + bytes.size();
	}

	void emitOutput(std::span<const Byte> bytes) {
		if (bytes.empty()) return;
		if (bytes.size() > max_output_size_ || total_output_ > max_output_size_ - bytes.size()) {
			throw std::runtime_error("Zlib Compression Error: Inflated data exceeds maximum program size limit.");
		}
		on_output_(bytes);
		total_output_ += bytes.size();
	}

	void consumeAdler(std::span<const Byte> input) {
		if (ended_) {
			if (!input.empty()) {
				throw std::runtime_error("zlib inflate failed: trailing data after stream end.");
			}
			return;
		}
		const std::size_t need = 4U - small_len_;
		const std::size_t take = std::min(need, input.size());
		std::memcpy(small_buf_.data() + small_len_, input.data(), take);
		small_len_ += take;
		input = input.subspan(take);
		if (small_len_ == 4U) {
			const std::uint32_t expected =
				(static_cast<std::uint32_t>(small_buf_[0]) << 24U) |
				(static_cast<std::uint32_t>(small_buf_[1]) << 16U) |
				(static_cast<std::uint32_t>(small_buf_[2]) << 8U) |
				static_cast<std::uint32_t>(small_buf_[3]);
			if (expected != adler_) {
				throw std::runtime_error("zlib inflate failed: incorrect data check.");
			}
			ended_ = true;
			if (!input.empty()) {
				throw std::runtime_error("zlib inflate failed: trailing data after stream end.");
			}
		}
	}

	void feedStored(std::span<const Byte> input) {
		// Every >=32 KiB stored block overwrites the entire 32 KiB sliding window,
		// so defer copying it until the end of feed() (or before a smaller block
		// or mixed-stream fallback). Small blocks (<32 KiB) record immediately so
		// arbitrary tiny-block sequences preserve all 32 KiB of history exactly.
		std::span<const Byte> deferred_full{};
		const auto flushDeferredWindow = [&] {
			if (!deferred_full.empty()) {
				recordWindow(deferred_full);
				deferred_full = {};
			}
		};

		while (!input.empty()) {
			if (ended_) {
				throw std::runtime_error("zlib inflate failed: trailing data after stream end.");
			}
			if (stored_state_ == StoredState::read_adler) {
				consumeAdler(input);
				return;
			}
			if (stored_state_ == StoredState::read_block_hdr) {
				if (small_len_ == 0) {
					small_buf_[0] = input[0];
					small_len_ = 1;
					input = input.subspan(1);
				}
				const unsigned btype = (small_buf_[0] >> 1U) & 3U;
				if (btype == 3U) {
					throw std::runtime_error("zlib inflate failed: invalid block type.");
				}
				if (btype != 0U) {
					// Mixed RFC 1950 stream (e.g. FLEVEL 0 switching to Huffman):
					// hand off seamlessly to raw deflate primed with the last 32 KiB.
					flushDeferredWindow();
					enterZlibMode(-15);
					if (window_filled_ > 0 &&
						inflateSetDictionary(&guard_->strm, window_->data(),
							static_cast<uInt>(window_filled_)) != Z_OK) {
						throw std::runtime_error("zlib inflateSetDictionary failed.");
					}
					window_.reset();
					const Byte first_byte = small_buf_[0];
					small_len_ = 0;
					feedRawFallback(std::span<const Byte>(&first_byte, 1));
					if (!input.empty()) {
						feedRawFallback(input);
					}
					return;
				}
				const std::size_t need = 5U - small_len_;
				const std::size_t take = std::min(need, input.size());
				std::memcpy(small_buf_.data() + small_len_, input.data(), take);
				small_len_ += take;
				input = input.subspan(take);
				if (small_len_ < 5U) {
					break;
				}
				const auto len = static_cast<std::uint16_t>(
					static_cast<std::uint16_t>(small_buf_[1]) |
					(static_cast<std::uint16_t>(small_buf_[2]) << 8U));
				const auto nlen = static_cast<std::uint16_t>(
					static_cast<std::uint16_t>(small_buf_[3]) |
					(static_cast<std::uint16_t>(small_buf_[4]) << 8U));
				if (static_cast<std::uint16_t>(~len) != nlen) {
					throw std::runtime_error("zlib inflate failed: invalid stored block lengths.");
				}
				is_final_block_ = (small_buf_[0] & 1U) != 0U;
				block_rem_ = len;
				small_len_ = 0;
				if (block_rem_ == 0) {
					stored_state_ = is_final_block_ ? StoredState::read_adler : StoredState::read_block_hdr;
				} else {
					stored_state_ = StoredState::read_block_data;
				}
				continue;
			}
			// StoredState::read_block_data
			const std::size_t take = std::min(input.size(), block_rem_);
			const std::span<const Byte> piece = input.first(take);
			adler_ = libdeflate_adler32(adler_, piece.data(), piece.size());
			if (piece.size() >= WINDOW_BYTES) {
				deferred_full = piece;
			} else {
				flushDeferredWindow();
				recordWindow(piece);
			}
			emitOutput(piece);
			block_rem_ -= take;
			input = input.subspan(take);
			if (block_rem_ == 0) {
				stored_state_ = is_final_block_ ? StoredState::read_adler : StoredState::read_block_hdr;
			}
		}
		flushDeferredWindow();
	}

	void feedRawFallback(std::span<const Byte> input) {
		if (raw_deflate_done_) {
			consumeAdler(input);
			return;
		}
		const std::size_t remaining_after_end = feedZlib(input, true);
		if (raw_deflate_done_ && remaining_after_end > 0) {
			consumeAdler(input.last(remaining_after_end));
		}
	}

	// Returns unused trailing input bytes when `raw_mode` hits Z_STREAM_END
	// (the start of the RFC 1950 Adler-32 trailer).
	std::size_t feedZlib(std::span<const Byte> input, bool raw_mode) {
		z_stream& strm = guard_->strm;
		setZlibInput(strm, input);
		// A full output buffer means zlib may hold more output than it returned,
		// so inflate is called again even once this piece is consumed.
		bool output_full = false;
		while (true) {
			if (strm.avail_in == 0 && !output_full) {
				return 0;
			}
			if (ended_) {
				throw std::runtime_error("zlib inflate failed: trailing data after stream end.");
			}
			strm.next_out = buffer_->data();
			strm.avail_out = static_cast<uInt>(ZLIB_BUFSIZE);
			const auto total_in_before = strm.total_in;
			const auto total_out_before = strm.total_out;
			const int ret = inflate(&strm, Z_NO_FLUSH);
			const std::size_t produced = ZLIB_BUFSIZE - strm.avail_out;
			if (produced > 0) {
				const std::span<const Byte> piece(buffer_->data(), produced);
				if (raw_mode) {
					adler_ = libdeflate_adler32(adler_, piece.data(), piece.size());
				}
				emitOutput(piece);
			}
			output_full = strm.avail_out == 0;
			const bool made_progress =
				strm.total_in != total_in_before || strm.total_out != total_out_before;

			if (ret == Z_STREAM_END) {
				if (raw_mode) {
					raw_deflate_done_ = true;
					small_len_ = 0;
					return strm.avail_in;
				}
				ended_ = true;
				if (strm.avail_in != 0) {
					throw std::runtime_error("zlib inflate failed: trailing data after stream end.");
				}
				return 0;
			}
			if (ret == Z_OK) {
				if (!made_progress) {
					throw std::runtime_error("zlib inflate failed: stalled stream.");
				}
				continue;
			}
			if (ret == Z_BUF_ERROR) {
				// No progress possible: either this piece is used up and the
				// stream needs the next one, or it is stuck.
				if (strm.avail_in == 0) {
					return 0;
				}
				throw std::runtime_error("zlib inflate failed: stalled stream.");
			}
			throwZlibError("inflate", strm, ret);
		}
	}

	std::optional<ZlibInflateGuard> guard_;
	std::optional<ScratchBuffer> buffer_;
	std::optional<ScratchBuffer> window_;
	std::size_t window_filled_{0};
	std::size_t max_output_size_;
	OutputSink on_output_;
	std::size_t total_output_{0};
	std::array<Byte, 3> probe_buf_{};
	std::size_t probe_len_{0};
	std::array<Byte, 5> small_buf_{};
	std::size_t small_len_{0};
	std::size_t block_rem_{0};
	std::uint32_t adler_{1};
	Mode mode_{Mode::probe};
	StoredState stored_state_{StoredState::read_block_hdr};
	bool is_final_block_{false};
	bool raw_deflate_done_{false};
	bool ended_{false};
};

// A compression level for each of the two back ends. Both emit a standard
// RFC 1950 zlib stream, so the recover-side inflate decodes either one and the
// pair must always describe the same intent.
//
// Z_DEFAULT_COMPRESSION (level 6), not Z_BEST_COMPRESSION (9): for
// parallel deflate, level 9 costs far more time for ~1-2% ratio. Measured on
// real corpora, libdeflate L9 costs ~2.6-2.9x the time of L6 for only ~1-2%
// smaller output (L10-12 are far worse). L6 is the ratio/time sweet spot, and it
// matches the level pdvrdt re-encodes PNG IDATs at (see makeLibdeflateCompressor()).
// Do NOT raise this back toward 9-12 without re-measuring.
//
// There is no stored counterpart here. Inputs that already live in a compressed
// container gain ~0% from a second deflate pass but cost real time, so they are
// stored instead of deflated -- and stored output is written directly by
// StoredZlibWriter below rather than asked of either back end. This holds in
// every mode: the Mastodon budget is the tightest one, but deflating a .zip/.mp4
// does not buy any of it back either.
struct DeflateLevels {
	int zlib;
	int libdeflate;
};

constexpr DeflateLevels DEFLATE_LEVELS { Z_DEFAULT_COMPRESSION, 6 };

// ------------------------------- stored output -------------------------------
//
// A deflate *stored* block applies no entropy coding, so once the block split is
// fixed the encoding is fully determined: the zlib header, then each block as a
// one-byte type field plus LEN and !LEN little-endian, then the Adler-32 of the
// input. Only the split is a choice, and the compressors disagree on it --
// libdeflate fills each block to the 65535-byte maximum, while zlib stops at
// 65531 and can add a trailing empty block, so the same bytes stored by zlib come
// out a few bytes longer.
//
// Writing the blocks here removes that choice from the back ends entirely. It
// keeps output identical to what libdeflate produced for inputs up to
// LIBDEFLATE_WHOLE_BUFFER_LIMIT, uses the same framing past that limit, and gives
// the Rust port a specification it can match exactly rather than by coincidence.

// Largest run a single stored block can carry: its length is a 16-bit field.
constexpr std::size_t STORED_BLOCK_MAX_BYTES = 65535;

[[nodiscard]] std::array<Byte, 4> bigEndian32(std::uint32_t value) noexcept {
	return {
		static_cast<Byte>(value >> 24), static_cast<Byte>(value >> 16),
		static_cast<Byte>(value >> 8), static_cast<Byte>(value)
	};
}

// Emits a stored RFC 1950 stream one block at a time, so a payload is never held
// whole: the callers below feed it a block at a time from memory or from a file.
class StoredZlibWriter {
public:
	explicit StoredZlibWriter(const DeflateChunkHandler& on_chunk) : on_chunk_(on_chunk) {
		on_chunk_(ZLIB_STORED_HEADER);
	}

	// `block` must be at most STORED_BLOCK_MAX_BYTES, and every block before the
	// final one must be exactly that size for the output to match libdeflate's.
	void writeBlock(std::span<const Byte> block, bool is_final) {
		// A real check, not [[assume]]: an oversized block would otherwise be
		// silently truncated by the 16-bit LEN field below.
		if (block.size() > STORED_BLOCK_MAX_BYTES) {
			throw std::invalid_argument("StoredZlibWriter: stored block exceeds 65535 bytes.");
		}
		const auto len = static_cast<std::uint16_t>(block.size());
		const std::array<Byte, 5> header {
			static_cast<Byte>(is_final ? 1 : 0),
			static_cast<Byte>(len & 0xFF),
			static_cast<Byte>(len >> 8),
			static_cast<Byte>(static_cast<std::uint16_t>(~len) & 0xFF),
			static_cast<Byte>(static_cast<std::uint16_t>(~len) >> 8)
		};
		on_chunk_(header);

		if (!block.empty()) {
			on_chunk_(block);
			adler_ = libdeflate_adler32(adler_, block.data(), block.size());
		}
	}

	void finish() {
		// RFC 1950 stores the Adler-32 big-endian, unlike the little-endian block
		// lengths above.
		on_chunk_(bigEndian32(adler_));
	}

private:
	const DeflateChunkHandler& on_chunk_;
	std::uint32_t adler_{1};  // Adler-32 initial value (RFC 1950)
};

// The (offset, length, is_final) split a stored stream of `total` bytes uses.
// Always yields at least one block, so empty input still produces the single
// empty final block libdeflate emits for it.
template <typename Visit>
void forEachStoredBlock(std::size_t total, Visit&& visit) {
	std::size_t offset = 0;
	while (true) {
		const std::size_t remaining = total - offset;
		const std::size_t len = std::min(remaining, STORED_BLOCK_MAX_BYTES);
		const bool is_final = remaining <= STORED_BLOCK_MAX_BYTES;
		visit(offset, len, is_final);
		offset += len;
		if (is_final) return;
	}
}

// ----------------------------- libdeflate fast path -----------------------------
//
// Inputs at or below this size are deflated in a single whole-buffer libdeflate
// call (peak RSS ~= input + compressBound, ~2x input). Larger inputs go to
// parallelDeflateFd(), which holds only a fixed-size window. Both paths emit a standard RFC 1950 zlib stream, so the recover-side zlib inflate
// decodes either one.
constexpr std::size_t LIBDEFLATE_WHOLE_BUFFER_LIMIT = 64uz * 1024 * 1024;

// Whole-buffer zlib-format deflate of `input`, emitted through `on_chunk`.
void libdeflateZlibCompress(std::span<const Byte> input, const DeflateChunkHandler& on_chunk) {
	const LibdeflateCompressor compressor = makeLibdeflateCompressor();

	const std::size_t bound = libdeflate_zlib_compress_bound(compressor.get(), input.size());
	ScratchBuffer out(bound);

	const std::size_t produced = libdeflate_zlib_compress(
		compressor.get(), input.data(), input.size(), out.data(), bound);
	if (produced == 0) {
		throw std::runtime_error("libdeflate: zlib compression failed.");
	}
	on_chunk(std::span<const Byte>(out.data(), produced));
}

void verifyExpectedEof(int fd, std::size_t expected_size) {
	Byte extra{};
	const PreadResult result = preadFill(fd, std::span<Byte>(&extra, 1), expected_size);
	if (result.error != 0) {
		const std::error_code ec(result.error, std::generic_category());
		throw std::runtime_error(std::format("Failed to read input file: {}", ec.message()));
	}
	if (result.filled != 0) {
		throw std::runtime_error("Failed to read file reliably: file grew while being read.");
	}
}

// Read an entire already-open regular file into memory at its validated size.
[[nodiscard]] SecureBytes readWholeFile(int fd, std::size_t size) {
	SecureBytes buffer(size);
	preadExact(fd, buffer.span(), 0);
	verifyExpectedEof(fd, size);
	return buffer;
}

// Stored (level 0) stream for a payload file, read in 2 MiB page-aligned
// chunks and sliced into exact 65535-byte stored blocks so the secret is never
// held whole in memory while avoiding per-block misaligned pread() syscalls.
void storePayloadFd(int fd, std::size_t expected_size, const DeflateChunkHandler& on_chunk) {
	constexpr std::size_t READ_CHUNK_BYTES = 2uz * 1024 * 1024;
	const std::size_t buffer_size =
		std::min(expected_size, READ_CHUNK_BYTES) + STORED_BLOCK_MAX_BYTES;
	ScratchBuffer buffer(buffer_size);
	StoredZlibWriter writer(on_chunk);

	std::size_t file_offset = 0;
	std::size_t carry = 0;
	while (file_offset < expected_size) {
		const std::size_t take = std::min(READ_CHUNK_BYTES, expected_size - file_offset);
		preadExact(fd, buffer.bytes.subspan(carry, take), file_offset);
		file_offset += take;
		const std::size_t available = carry + take;
		const std::size_t remaining_in_file = expected_size - file_offset;

		std::size_t pos = 0;
		while (pos + STORED_BLOCK_MAX_BYTES < available ||
			(remaining_in_file > 0 && pos + STORED_BLOCK_MAX_BYTES == available)) {
			writer.writeBlock(buffer.bytes.subspan(pos, STORED_BLOCK_MAX_BYTES), false);
			pos += STORED_BLOCK_MAX_BYTES;
		}
		carry = available - pos;
		if (carry > 0 && pos > 0) {
			std::memmove(buffer.data(), buffer.data() + pos, carry);
		}
	}

	writer.writeBlock(buffer.bytes.first(carry), true);
	verifyExpectedEof(fd, expected_size);
	writer.finish();
}

// ------------------------------ parallel deflate ------------------------------
//
// One zlib stream manages ~35 MB/s: about a minute for the 2 GiB maximum. So
// above LIBDEFLATE_WHOLE_BUFFER_LIMIT the payload is read a window at a time
// and its fixed 1 MiB slices are deflated in parallel, pigz-style (or in turn,
// at the speed of one stream, on a single core): each slice is primed with the 32 KiB
// before it as its dictionary, so matches still reach back across the seam,
// and ended with a sync flush (an empty stored block), so the slices
// concatenate into one valid deflate stream; their Adler-32s are combined.
// Same level, ~1% larger output, and the bytes depend only on the slice size,
// never on the thread count. Memory stays bounded by the window, and every
// buffer that holds payload bytes -- the window, the slice outputs and zlib's
// own state -- is wiped before it is freed.

constexpr std::size_t PARALLEL_SLICE_BYTES = 1024uz * 1024;
constexpr std::size_t DEFLATE_DICTIONARY_BYTES = 32uz * 1024;

// Up to LIBDEFLATE_WHOLE_BUFFER_LIMIT the alternative is libdeflate, about twice
// as fast per core as zlib. Four threads overtake it near 4 MiB (60 MiB of
// text: 1.10 s against 0.60 s, and 0.31 s on 16 threads); two only draw level.
// The output is usually within 1% but was 8% larger on a CSV file, hence
// `speed_over_size`.
constexpr std::size_t PARALLEL_OVER_LIBDEFLATE_BYTES = 4uz * 1024 * 1024;
constexpr unsigned MIN_THREADS_OVER_LIBDEFLATE = 4;

// RFC 1950 header for a deflate stream at the default level: CMF 0x78
// (deflate, 32 KiB window), FLG 0x9C (FLEVEL 2, no preset dictionary).
constexpr std::array<Byte, 2> ZLIB_DEFAULT_HEADER { 0x78, 0x9C };

void parallelDeflateFd(int fd, std::size_t expected_size, int level, unsigned threads,
	const DeflateChunkHandler& on_chunk) {
	// Two slices per thread per window: as fast as more (measured), and the
	// window plus its outputs stay ~4 MiB per thread. The 32 KiB in front of
	// the window carries the previous window's tail, the first slice's
	// dictionary.
	const std::size_t window_slices = static_cast<std::size_t>(threads) * 2U;
	const std::size_t window_bytes = std::min(expected_size, window_slices * PARALLEL_SLICE_BYTES);
	ScratchBuffer input(DEFLATE_DICTIONARY_BYTES + window_bytes);
	Byte* const window = input.data() + DEFLATE_DICTIONARY_BYTES;
	std::vector<std::unique_ptr<ScratchBuffer>> outputs(window_slices);
	std::vector<std::size_t> produced(window_slices);
	std::vector<uLong> slice_adler(window_slices);

	struct Stream {
		z_stream state{};
		~Stream() { if (state.state) deflateEnd(&state); }
	};
	std::vector<Stream> streams(threads);
	WorkerTeam team;
	on_chunk(ZLIB_DEFAULT_HEADER);
	uLong adler = 1;
	std::size_t dictionary = 0;  // bytes of real data in front of `window`

	for (std::size_t offset = 0; offset < expected_size; offset += window_bytes) {
		const std::size_t length = std::min(window_bytes, expected_size - offset);
		preadExact(fd, std::span<Byte>(window, length), offset);
		const bool last_window = offset + length == expected_size;
		if (last_window) {
			verifyExpectedEof(fd, expected_size);
		}
		const std::size_t slices = (length + PARALLEL_SLICE_BYTES - 1U) / PARALLEL_SLICE_BYTES;

		std::atomic<std::size_t> next{0};
		team.run(std::min<std::size_t>(slices, threads), 1, threads, [&](std::size_t part, std::size_t) {
			auto& strm = streams[part].state;
			if (!strm.state) {
				strm.zalloc = wipingZalloc;
				strm.zfree = wipingZfree;
				if (deflateInit2(&strm, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
					throw std::runtime_error("zlib deflateInit failed.");
				}
			}

			for (std::size_t index; (index = next.fetch_add(1)) < slices;) {
				const std::size_t start = index * PARALLEL_SLICE_BYTES;
				const std::size_t slice_length = std::min(PARALLEL_SLICE_BYTES, length - start);
				const bool final_slice = last_window && index + 1U == slices;
				if (deflateReset(&strm) != Z_OK) {
					throw std::runtime_error("zlib deflateReset failed.");
				}
				const std::size_t primed = index == 0 ? dictionary : DEFLATE_DICTIONARY_BYTES;
				if (primed != 0 &&
					deflateSetDictionary(&strm, window + start - primed, static_cast<uInt>(primed)) != Z_OK) {
					throw std::runtime_error("zlib deflateSetDictionary failed.");
				}
				// deflateBound plus the sync flush's empty stored block.
				const std::size_t bound = deflateBound(&strm, static_cast<uLong>(slice_length)) + 16U;
				if (!outputs[index] || outputs[index]->bytes.size() < bound) {
					outputs[index] = std::make_unique<ScratchBuffer>(bound);
				}
				strm.next_in = window + start;
				strm.avail_in = static_cast<uInt>(slice_length);
				strm.next_out = outputs[index]->data();
				strm.avail_out = static_cast<uInt>(outputs[index]->bytes.size());
				const int ret = deflate(&strm, final_slice ? Z_FINISH : Z_SYNC_FLUSH);
				if ((final_slice ? ret != Z_STREAM_END : ret != Z_OK) || strm.avail_in != 0) {
					throwZlibError("deflate", strm, ret);
				}
				produced[index] = outputs[index]->bytes.size() - strm.avail_out;
				slice_adler[index] = libdeflate_adler32(1, window + start, slice_length);
			}
		});

		for (std::size_t index = 0; index < slices; ++index) {
			on_chunk(std::span<const Byte>(outputs[index]->data(), produced[index]));
			sodium_memzero(outputs[index]->data(), produced[index]);
			const std::size_t slice_length = std::min(PARALLEL_SLICE_BYTES, length - index * PARALLEL_SLICE_BYTES);
			adler = adler32_combine(adler, slice_adler[index], static_cast<z_off_t>(slice_length));
		}

		// The window's tail primes the next window's first slice.
		const std::size_t keep = std::min(DEFLATE_DICTIONARY_BYTES, dictionary + length);
		std::memmove(window - keep, window + length - keep, keep);
		dictionary = keep;
	}

	on_chunk(bigEndian32(static_cast<std::uint32_t>(adler)));
}

} // namespace

void installLibdeflateWipingAllocator() noexcept {
	libdeflate_set_memory_allocator(wipingLibdeflateMalloc, wipingLibdeflateFree);
}

LibdeflateCompressor makeLibdeflateCompressor() {
	LibdeflateCompressor compressor(libdeflate_alloc_compressor(DEFLATE_LEVELS.libdeflate));
	if (!compressor) {
		throw std::runtime_error("libdeflate: failed to allocate compressor.");
	}
	return compressor;
}

void LibdeflateCompressorDeleter::operator()(libdeflate_compressor* compressor) const noexcept {
	libdeflate_free_compressor(compressor);
}

std::size_t zlibStoredStreamSize(std::size_t input_size) {
	constexpr const char* OVERFLOW_ERROR = "Zlib Compression Error: Stored stream size overflow.";
	constexpr std::size_t BLOCK_HEADER_BYTES = 5, ADLER32_BYTES = 4;
	// forEachStoredBlock() always emits at least one block, even for empty input.
	const std::size_t blocks = input_size == 0
		? 1
		: 1 + (input_size - 1) / STORED_BLOCK_MAX_BYTES;
	std::size_t total = checkedMulSize(blocks, BLOCK_HEADER_BYTES, OVERFLOW_ERROR);
	total = checkedAddSize(total, input_size, OVERFLOW_ERROR);
	return checkedAddSize(total, ZLIB_STORED_HEADER.size() + ADLER32_BYTES, OVERFLOW_ERROR);
}

std::size_t zlibPayloadStreamBound(std::size_t input_size, bool is_compressed_file) {
	const std::size_t stored = zlibStoredStreamSize(input_size);
	if (is_compressed_file) return stored;
	constexpr const char* OVERFLOW_ERROR = "Zlib Compression Error: Deflate bound overflow.";
	constexpr std::size_t FIXED_SLACK = 1024uz * 1024;
	return std::max(stored, checkedAddSize(
		checkedAddSize(input_size, input_size / 1024, OVERFLOW_ERROR), FIXED_SLACK, OVERFLOW_ERROR));
}

void zlibStoreSpan(std::span<const Byte> data, const DeflateChunkHandler& on_chunk) {
	if (!on_chunk) {
		throw std::invalid_argument("zlibStoreSpan: output handler is required.");
	}

	StoredZlibWriter writer(on_chunk);
	forEachStoredBlock(data.size(), [&](std::size_t offset, std::size_t len, bool is_final) {
		writer.writeBlock(data.subspan(offset, len), is_final);
	});
	writer.finish();
}

void zlibDeflateFd(int fd, std::size_t expected_size, bool is_compressed_file, const DeflateChunkHandler& on_chunk,
	bool speed_over_size) {
	if (!on_chunk) {
		throw std::invalid_argument("zlibDeflateFd: output handler is required.");
	}
	if (fd < 0) {
		throw std::invalid_argument("zlibDeflateFd: valid input descriptor is required.");
	}

	// An already-compressed payload is stored rather than deflated. Stored output
	// is written directly at every size, so it needs neither back end and never
	// reads the payload whole -- one block at a time is enough.
	if (is_compressed_file) {
		storePayloadFd(fd, expected_size, on_chunk);
		return;
	}

	const unsigned threads = workerCount();
	const bool parallel_beats_libdeflate = speed_over_size &&
		expected_size > PARALLEL_OVER_LIBDEFLATE_BYTES && threads >= MIN_THREADS_OVER_LIBDEFLATE;
	if (expected_size <= LIBDEFLATE_WHOLE_BUFFER_LIMIT && !parallel_beats_libdeflate) {
		const SecureBytes input = readWholeFile(fd, expected_size);
		libdeflateZlibCompress(input.span(), on_chunk);
		return;
	}

	parallelDeflateFd(fd, expected_size, DEFLATE_LEVELS.zlib, threads, on_chunk);
}

vBytes zlibInflatePrefix(std::span<const Byte> data, std::size_t prefix_size) {
	if (prefix_size == 0) return {};
	if (prefix_size > static_cast<std::size_t>(std::numeric_limits<uInt>::max())) {
		throw std::invalid_argument("zlibInflatePrefix: prefix is too large.");
	}

	ZlibInflateGuard guard;
	z_stream& strm = guard.strm;
	vBytes prefix(prefix_size);
	strm.next_out = prefix.data();
	strm.avail_out = static_cast<uInt>(prefix.size());
	setZlibInput(strm, data);

	while (strm.avail_out != 0) {
		const auto total_in_before = strm.total_in;
		const auto total_out_before = strm.total_out;
		const int ret = inflate(&strm, Z_NO_FLUSH);
		const bool made_progress =
			strm.total_in != total_in_before || strm.total_out != total_out_before;

		if (ret == Z_STREAM_END) {
			prefix.resize(static_cast<std::size_t>(strm.total_out));
			return prefix;
		}
		if (ret == Z_OK && made_progress) continue;
		if (ret != Z_OK && ret != Z_BUF_ERROR) {
			throwZlibError("inflate prefix", strm, ret);
		}
		throw std::runtime_error("zlib inflate prefix failed: truncated or stalled stream.");
	}

	return prefix;
}

vBytes zlibInflateSpanBounded(std::span<const Byte> data, std::size_t max_output_size) {
	vBytes result;
	result.reserve(inflateReserveHint(data.size(), max_output_size));
	IncrementalInflater inflater(max_output_size, [&](std::span<const Byte> bytes) {
		appendBytes(result, bytes, "Zlib Compression Error: Inflated output size overflow.");
	});
	inflater.feed(data);
	(void)inflater.finish();
	return result;
}

std::size_t zlibValidateSpanBounded(std::span<const Byte> data, std::size_t max_output_size) {
	IncrementalInflater inflater(max_output_size, [](std::span<const Byte>) static {});
	inflater.feed(data);
	return inflater.finish();
}

std::optional<vBytes> zlibInflateFdBounded(
	int fd,
	std::size_t offset,
	std::size_t length,
	std::size_t max_output_size,
	std::size_t prefix_check_size,
	const std::move_only_function<bool(std::span<const Byte>) const>& accept_prefix) {

	struct PrefixRejected {};
	constexpr std::size_t READ_CHUNK = 64uz * 1024;
	vBytes result;
	vBytes chunk(std::min(length, READ_CHUNK));
	bool prefix_checked = (prefix_check_size == 0);

	IncrementalInflater inflater(max_output_size, [&](std::span<const Byte> bytes) {
		appendBytes(result, bytes, "Zlib Compression Error: Inflated output size overflow.");
		if (!prefix_checked && result.size() >= prefix_check_size) {
			prefix_checked = true;
			if (!accept_prefix(std::span<const Byte>(result).first(prefix_check_size))) {
				throw PrefixRejected{};
			}
		}
	});

	std::size_t remaining = length;
	while (remaining > 0) {
		const std::size_t take = std::min(remaining, chunk.size());
		preadExact(fd, std::span(chunk).first(take), offset);
		offset += take;
		remaining -= take;
		try {
			inflater.feed(std::span<const Byte>(chunk).first(take));
		} catch (const PrefixRejected&) {
			return std::nullopt;
		} catch (const std::runtime_error&) {
			return std::nullopt;
		}
	}

	try {
		(void)inflater.finish();
	} catch (const std::runtime_error&) {
		return std::nullopt;
	}
	if (!prefix_checked) {
		return std::nullopt;
	}
	return result;
}

namespace {

void writevAllToFd(int fd, std::span<iovec> vecs) {
	constexpr std::size_t MAX_IOV = 64;
	std::size_t idx = 0;
	while (idx < vecs.size()) {
		const int count = static_cast<int>(std::min(MAX_IOV, vecs.size() - idx));
		const ssize_t rc = ::writev(fd, vecs.data() + idx, count);
		if (rc < 0) {
			if (errno == EINTR) continue;
			const std::error_code ec(errno, std::generic_category());
			throw std::runtime_error(std::format("Write Error: Failed to write complete output file: {}", ec.message()));
		}
		if (rc == 0) {
			throw std::runtime_error("Write Error: Failed to write complete output file.");
		}
		std::size_t done = static_cast<std::size_t>(rc);
		while (idx < vecs.size() && done >= vecs[idx].iov_len) {
			done -= vecs[idx].iov_len;
			++idx;
		}
		if (idx < vecs.size() && done > 0) {
			vecs[idx].iov_base = static_cast<Byte*>(vecs[idx].iov_base) + done;
			vecs[idx].iov_len -= done;
		}
	}
}

} // namespace

struct ZlibInflateToFd::State {
	int fd;
	std::vector<iovec> pending;
	IncrementalInflater inflater;

	explicit State(int out_fd)
		: fd(out_fd),
		  inflater(MAX_PROGRAM_FILE_SIZE, [this](std::span<const Byte> bytes) {
			  if (bytes.empty()) return;
			  if (!inflater.emitsInputSlices()) {
				  // Deflated / fallback slices live in the inflater's reusable
				  // 2 MiB scratch buffer, so write them immediately in order.
				  flush();
				  writeAllToFd(fd, bytes);
				  return;
			  }
			  pending.push_back(iovec{
				  .iov_base = const_cast<Byte*>(bytes.data()),
				  .iov_len = bytes.size(),
			  });
			  if (pending.size() >= 64U) {
				  flush();
			  }
		  }) {
		pending.reserve(64U);
	}

	void flush() {
		if (!pending.empty()) {
			writevAllToFd(fd, pending);
			pending.clear();
		}
	}
};

ZlibInflateToFd::ZlibInflateToFd(int fd) : state_(std::make_unique<State>(fd)) {}
ZlibInflateToFd::~ZlibInflateToFd() = default;

void ZlibInflateToFd::feed(std::span<const Byte> input) {
	// Always flush before returning: stored-mode slices point into `input`,
	// which the caller wipes immediately after feed() returns.
	try {
		state_->inflater.feed(input);
		state_->flush();
	} catch (...) {
		state_->pending.clear();
		throw;
	}
}

std::size_t ZlibInflateToFd::finish() {
	const std::size_t total_output = state_->inflater.finish();
	if (total_output == 0) {
		throw std::runtime_error("Zlib Compression Error: Output file is empty. Inflating file failed.");
	}
	return total_output;
}

std::size_t zlibInflateToFd(const vBytes& data_vec, int fd) {
	ZlibInflateToFd inflater(fd);
	inflater.feed(data_vec);
	return inflater.finish();
}
