// Adapter that bridges LodePNG's custom_zlib decoder callback to libdeflate.
// Used with the trimmed decoder-only LodePNG subset (no built-in zlib).

#pragma once

#include "lodepng.h"
#include <cstdlib>
#include <libdeflate.h>

namespace lodepng_zlib_adapter {

// Ceiling on the inflated size of any zlib stream inside a cover PNG, i.e. the
// decompression-bomb guard.
//
// Sized to clear the largest cover the conceal modes accept. The binding case is
// the Reddit carrier's 8192x8192 limit at 8-bit RGBA, whose filtered scanlines
// come to 8192 * (1 + 8192*4) = 268,443,648 bytes -- 8 KiB past a flat 256 MiB,
// which is why that is not the number here. 272 MiB clears it with a little room
// and stops there: deeper 8192-square covers (16-bit colour, at 384 MiB and up)
// stay rejected, as they were before.
//
// This is the single definition: image.cpp's preflight rejects covers whose
// declared IHDR geometry would exceed it, so that the check the user sees is a
// clear error rather than an opaque decode failure here. Both must be the same
// number for that to hold.
inline constexpr size_t MAX_DECOMPRESS_SIZE = 272ULL * 1024 * 1024;

// Returned instead of the generic zlib failure (52) when the input decodes as a
// complete zlib stream but has bytes left over. lodepng passes custom_zlib codes
// through unchanged, and its own codes stop well below 1000, so the caller can
// recognise this one and explain the actual cause: a PNG whose concatenated IDAT
// data carries an extra chunk appended by another tool. Without it the failure
// surfaces as lodepng's unrelated text for code 52.
inline constexpr unsigned ERROR_TRAILING_DATA = 1052;

// LodePNG's existing error for exceeding a decompression output limit.
inline constexpr unsigned ERROR_OUTPUT_LIMIT = 109;

// RAII wrapper around LodePNG's C LodePNGState (the trimmed LodePNG has no C++
// wrapper).
struct ScopedState : LodePNGState {
	ScopedState() noexcept { lodepng_state_init(this); }
	~ScopedState() { lodepng_state_cleanup(this); }
	ScopedState(const ScopedState&) = delete;
	ScopedState& operator=(const ScopedState&) = delete;
};

inline size_t decompressLimit(const LodePNGDecompressSettings* settings) {
	if (settings != nullptr && settings->max_output_size != 0 &&
		settings->max_output_size < MAX_DECOMPRESS_SIZE) {
		return settings->max_output_size;
	}
	return MAX_DECOMPRESS_SIZE;
}

// Decompress callback for lodepng (zlib format: header + deflate + adler32).
//
// The only live caller is lodepng's IDAT decode, and it always supplies the
// exact filtered-scanline size through max_output_size. So one exactly sized
// libdeflate buffer always suffices, and needing more is an error, never a
// reason to grow it. Without a bound the global ceiling is the buffer size;
// malloc only commits the pages that are written.
inline unsigned decompress(
	unsigned char** out, size_t* outsize,
	const unsigned char* in, size_t insize,
	const LodePNGDecompressSettings* settings) {

	if (out == nullptr || outsize == nullptr || (in == nullptr && insize != 0)) {
		return 52;
	}
	*out = nullptr;
	*outsize = 0;
	if (insize == 0) {
		return 52;
	}

	const size_t cap = decompressLimit(settings);
	libdeflate_decompressor* decompressor = libdeflate_alloc_decompressor();
	if (!decompressor) return 83; // lodepng alloc failure code
	auto* buf = static_cast<unsigned char*>(malloc(cap ? cap : 1));
	if (!buf) {
		libdeflate_free_decompressor(decompressor);
		return 83;
	}

	size_t actual_in = 0;
	size_t actual_out = 0;
	const libdeflate_result result = libdeflate_zlib_decompress_ex(
		decompressor, in, insize, buf, cap, &actual_in, &actual_out);
	libdeflate_free_decompressor(decompressor);

	if (result != LIBDEFLATE_SUCCESS || actual_in != insize) {
		free(buf);
		if (result == LIBDEFLATE_INSUFFICIENT_SPACE) return ERROR_OUTPUT_LIMIT;
		// A complete stream followed by more bytes: see ERROR_TRAILING_DATA.
		return result == LIBDEFLATE_SUCCESS ? ERROR_TRAILING_DATA : 52;
	}
	// Valid PNGs fill the exactly sized buffer; avoid a redundant realloc.
	if (actual_out != cap) {
		auto* shrunk = static_cast<unsigned char*>(realloc(buf, actual_out ? actual_out : 1));
		if (shrunk) buf = shrunk;
	}
	*out = buf;
	*outsize = actual_out;
	return 0;
}

// Configure a lodepng decoder State to use the libdeflate adapter.
inline void configureDecoder(LodePNGState& state) {
	state.decoder.zlibsettings.custom_zlib = decompress;
}

} // namespace lodepng_zlib_adapter
