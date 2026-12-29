#pragma once

#include "common.h"

#include <functional>
#include <memory>
#include <optional>
#include <span>

// Install a wiping memory allocator for libdeflate so compressor/decompressor
// internal state (matchfinder tables, sliding windows) is scrubbed with
// sodium_memzero() before free(), matching zlib's wiping zalloc/zfree.
// Call once at startup, after sodium_init(), before any worker threads start.
void installLibdeflateWipingAllocator() noexcept;

// A level-6 libdeflate compressor that frees itself. Making one throws if
// memory runs out.
struct libdeflate_compressor;
struct LibdeflateCompressorDeleter {
	void operator()(libdeflate_compressor* compressor) const noexcept;
};
using LibdeflateCompressor = std::unique_ptr<libdeflate_compressor, LibdeflateCompressorDeleter>;
[[nodiscard]] LibdeflateCompressor makeLibdeflateCompressor();

using DeflateChunkHandler = std::move_only_function<void(std::span<const Byte>) const>;

// Deflate the secret payload read from `fd`. Inputs that are already in a
// compressed container are stored rather than deflated -- see StoredZlibWriter
// in compression.cpp.
//
// `speed_over_size` lets payloads from a few MiB up be deflated in parallel. That
// can cost several percent in size, so only the default mode, whose limit is
// far away, asks for it: in the others a file could stop fitting.
void zlibDeflateFd(int fd, std::size_t expected_size, bool is_compressed_file, const DeflateChunkHandler& on_chunk,
	bool speed_over_size = false);

// RFC 1950 header for a stored stream: CMF 0x78 (deflate, 32 KiB window) and
// FLG 0x01 (FLEVEL 0, no preset dictionary, and 0x7801 % 31 == 0 as required).
inline constexpr std::array<Byte, 2> ZLIB_STORED_HEADER { 0x78, 0x01 };

// Exact size of the stored stream zlibStoreSpan()/zlibDeflateFd() emit for
// `input_size` bytes of stored input.
[[nodiscard]] std::size_t zlibStoredStreamSize(std::size_t input_size);

// Upper bound on what zlibDeflateFd() emits for `input_size` bytes: exact when
// the input is stored, generous when it is deflated. Incompressible input does
// not stay within zlibStoredStreamSize() once deflated -- the streaming back
// ends fall back to stored blocks of ~16 KiB, not 64 KiB, and measure ~0.03%
// over it -- so a buffer reserved to that size would have to grow once more,
// copying the whole payload, at the very end.
[[nodiscard]] std::size_t zlibPayloadStreamBound(std::size_t input_size, bool is_compressed_file);

// Wrap `data` in a *stored* (level 0) RFC 1950 stream. Used for the Mastodon
// iCCP profile, whose contents are ciphertext: deflating it costs real time and
// yields slightly more output than storing it.
void zlibStoreSpan(std::span<const Byte> data, const DeflateChunkHandler& on_chunk);

[[nodiscard]] vBytes zlibInflatePrefix(std::span<const Byte> data, std::size_t prefix_size);
[[nodiscard]] vBytes zlibInflateSpanBounded(std::span<const Byte> data, std::size_t max_output_size);
// Verify that `data` is a complete zlib stream expanding to at most
// `max_output_size` bytes without retaining the inflated bytes. Returns the
// inflated byte count.
[[nodiscard]] std::size_t zlibValidateSpanBounded(std::span<const Byte> data, std::size_t max_output_size);
// Inflate a zlib stream from `fd` at `[offset, offset + length)` under
// `max_output_size`, stopping early and returning nullopt if the stream is
// invalid, exceeds the limit, or fails `accept_prefix` once `prefix_check_size`
// bytes have been produced. Real read I/O errors propagate.
[[nodiscard]] std::optional<vBytes> zlibInflateFdBounded(
	int fd,
	std::size_t offset,
	std::size_t length,
	std::size_t max_output_size,
	std::size_t prefix_check_size,
	const std::move_only_function<bool(std::span<const Byte>) const>& accept_prefix);
[[nodiscard]] std::size_t zlibInflateToFd(const vBytes& data_vec, int fd);

// The streaming form of zlibInflateToFd(): the zlib stream is handed over in
// pieces as it is produced (by recovery's decrypt pass) and inflated straight
// to `fd`, with the same output ceiling and the same errors. finish() reports
// a stream that ended early, and feed() any bytes after its end.
class ZlibInflateToFd {
public:
	explicit ZlibInflateToFd(int fd);
	~ZlibInflateToFd();
	ZlibInflateToFd(const ZlibInflateToFd&) = delete;
	ZlibInflateToFd& operator=(const ZlibInflateToFd&) = delete;

	void feed(std::span<const Byte> input);
	// Bytes written; throws unless the stream ended, or if it produced nothing.
	[[nodiscard]] std::size_t finish();

private:
	struct State;
	std::unique_ptr<State> state_;
};
