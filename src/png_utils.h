#pragma once

#include "common.h"
#include "io_utils.h"

#include <array>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string_view>

struct PngChunkView {
	std::size_t offset{};
	std::size_t length{};
	std::size_t total_size{};
	std::uint32_t type{};
	std::span<const Byte> data{};
};

// Structural constants shared by every walker. Chunk types are the big-endian
// 32-bit values readPngChunk() reports in PngChunkView::type.
inline constexpr std::uint32_t
	TYPE_IHDR = 0x49484452u,
	TYPE_IDAT = 0x49444154u,
	TYPE_ICCP = 0x69434350u,
	TYPE_PLTE = 0x504C5445u,
	TYPE_TRNS = 0x74524E53u,
	TYPE_IEND = 0x49454E44u;

inline constexpr std::size_t
	PNG_HEADER_SIZE    = 8,
	PNG_CHUNK_OVERHEAD = 12,  // length + type + CRC
	IHDR_DATA_SIZE     = 13,
	// PNG spec 5.3: a chunk's length "must not exceed 2^31-1", not the 2^32-1 its
	// four-byte field could hold.
	PNG_MAX_CHUNK_DATA_SIZE = 0x7FFFFFFFuz;

inline constexpr std::array<Byte, PNG_HEADER_SIZE> PNG_SIG = {
	0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
};

// Read/write a 32-bit big-endian field at a byte offset. Chunk lengths, chunk
// types, CRCs and the secretstream frame length are all 32-bit big-endian, and
// nothing in either format needs another width.
void updateValue(std::span<Byte> data, std::size_t index, std::uint32_t value);
[[nodiscard]] std::uint32_t getValue(std::span<const Byte> data, std::size_t index);

void requirePngSignature(std::span<const Byte> data, std::string_view message);

// Shared PNG IHDR color-type / bit-depth helpers (0 = unsupported color type).
[[nodiscard]] constexpr unsigned channelsForPngColorTypeNoThrow(Byte color_type) noexcept {
	switch (color_type) {
		case 0: return 1; // greyscale
		case 2: return 3; // RGB
		case 3: return 1; // indexed palette
		case 4: return 2; // greyscale + alpha
		case 6: return 4; // RGBA
		default: return 0;
	}
}

[[nodiscard]] constexpr bool isValidBitDepthForColorType(Byte bit_depth, Byte color_type) noexcept {
	switch (color_type) {
		case 0: return bit_depth == 1 || bit_depth == 2 || bit_depth == 4 || bit_depth == 8 || bit_depth == 16;
		case 2: return bit_depth == 8 || bit_depth == 16;
		case 3: return bit_depth == 1 || bit_depth == 2 || bit_depth == 4 || bit_depth == 8;
		case 4: return bit_depth == 8 || bit_depth == 16;
		case 6: return bit_depth == 8 || bit_depth == 16;
		default: return false;
	}
}

// PNG chunk CRC-32 (IEEE, reflected), used to emit and verify chunk CRCs.
// Defined in lodepng_crc32.cpp on top of libdeflate_crc32().
[[nodiscard]] std::uint32_t pdvrdtCrc32Update(
	std::uint32_t crc,
	std::span<const Byte> data) noexcept;


// Remove image data sitting past the end of the PNG's own zlib stream.
//
// Some tools append a spare IDAT chunk after the real image data. The result is
// still a structurally valid PNG -- every chunk has a good CRC -- but the
// concatenated IDAT payload is one complete zlib stream followed by bytes that
// belong to nothing, which is what the decoder refuses. Those bytes are provably
// not part of the picture (the stream already ended), so they can be dropped and
// the image used as-is. Returns true when something was removed.
[[nodiscard]] bool stripTrailingIdatData(vBytes& png);

// The IHDR chunk, validated as present, correctly sized and CRC-clean.
[[nodiscard]] PngChunkView readRequiredIhdr(std::span<const Byte> png);

// Reject a PNG whose declared IHDR geometry would inflate past the decoder's
// safety ceiling, before lodepng allocates anything for it.
//
// Shared by inspectCover() and decodeRedditRecoveryCarrier(). The recovery-only
// web program does not link the cover optimization code in image.cpp.
//
// Returns the size the IDAT stream inflates to (the filtered scanlines).
std::size_t requirePngGeometryWithinDecodeLimit(std::span<const Byte> png);
// As above, for an IHDR the caller has already read with readRequiredIhdr().
std::size_t requirePngGeometryWithinDecodeLimit(const PngChunkView& ihdr);

// The largest file a PNG whose image data inflates to `inflated_size` bytes can
// reasonably be, once stripped to its pixel data.
[[nodiscard]] std::size_t decodeInputBound(std::size_t inflated_size);

// Reject a PNG that is out of all proportion to the `inflated_size` its
// geometry declares (see above), after first stripping any trailing junk past
// the end of its zlib stream. Call after retainPixelDecodeChunks(): the whole
// remaining file is measured, chunk headers included, because when an image
// splits its stream across several IDATs lodepng sizes its concatenation buffer
// from its whole input while that input stays resident. Counting only IDAT payload would let empty or one-byte IDAT
// chunks, or a large unknown critical chunk (kept so the decoder can refuse
// it), through at any size -- independently of the pixel limit the geometry
// check enforces.
void requireDecodeInputWithinBound(vBytes& png, std::size_t inflated_size);

[[nodiscard]] PngChunkView readPngChunk(
	std::span<const Byte> png,
	std::size_t offset,
	std::string_view header_error,
	std::string_view length_error,
	std::string_view crc_error,
	bool verify_crc = true);

// For metadata lookups only. The full validation walk still checks IDAT,
// the chunks following it and IEND. Avoid hashing image data for each lookup.
template <typename Visit>
void forEachBeforeIdat(std::span<const Byte> png, std::size_t pos, Visit&& visit) {
	while (pos < png.size()) {
		if (png.size() - pos >= 8 && getValue(png, pos + 4) == TYPE_IDAT) return;
		const auto chunk = readPngChunk(png, pos, "PNG Error: Corrupt PNG chunk header.",
			"PNG Error: Corrupt PNG chunk length.", "PNG Error: Corrupt PNG chunk CRC.");
		if (chunk.type == TYPE_IEND) return;
		visit(chunk);
		pos += chunk.total_size;
	}
}

// Walk every chunk from `first_chunk_pos` through IEND, handing each to `visit`.
// Owns the structural rules the walkers below all depend on -- valid header,
// length and CRC, a zero-length IEND, and an IEND that is actually present -- so
// they cannot drift apart. `visit` runs before the chunk is stepped over, and may
// rewrite bytes at or behind the current position (see compactChunksAfterIhdr).
template <typename Visit>
void forEachChunkToIend(
	std::span<const Byte> png,
	std::size_t first_chunk_pos,
	Visit&& visit,
	bool verify_crc = true) {
	std::size_t pos = first_chunk_pos;
	while (pos < png.size()) {
		const PngChunkView chunk = readPngChunk(
			png,
			pos,
			"PNG Error: Corrupt PNG chunk header.",
			"PNG Error: Corrupt PNG chunk length.",
			"PNG Error: Corrupt PNG chunk CRC.",
			verify_crc
		);
		if (chunk.type == TYPE_IEND && chunk.length != 0) {
			throw std::runtime_error("PNG Error: Corrupt PNG structure. Invalid IEND.");
		}
		visit(chunk);
		pos += chunk.total_size;
		if (chunk.type == TYPE_IEND) {
			return;
		}
	}
	throw std::runtime_error("PNG Error: Missing IEND chunk.");
}

// Keep only the chunks `keep_chunk` accepts, compacting `png` in place and
// dropping anything after IEND. Compaction only ever writes behind the read
// position, so the walk is unaffected by it and the vector is truncated once
// at the end.
template <typename KeepChunk>
void compactChunksAfterIhdr(
	vBytes& png,
	std::size_t first_chunk_pos,
	KeepChunk&& keep_chunk,
	bool verify_crc = true) {
	std::size_t write_pos = first_chunk_pos;

	forEachChunkToIend(png, first_chunk_pos, [&](const PngChunkView& chunk) {
		if (!keep_chunk(chunk)) {
			return;
		}
		if (write_pos != chunk.offset) {
			std::memmove(png.data() + write_pos, png.data() + chunk.offset, chunk.total_size);
		}
		write_pos += chunk.total_size;
	}, verify_crc);

	png.resize(write_pos);
}

// Reduce `png`, in place, to the chunks pixel decoding uses: every critical
// chunk (so an unknown critical chunk is still refused by the decoder) plus
// tRNS. The trimmed decoder skips other ancillary chunks anyway, but when an
// image has several IDAT chunks it allocates a concatenation buffer the size of
// its whole input -- so a tiny multi-IDAT image carrying a 64 MiB tEXt chunk
// would cost a second 64 MiB before the decoder ever looked at a pixel.
// Returns whether any retained chunk is tRNS.
[[nodiscard]] bool retainPixelDecodeChunks(vBytes& png, bool verify_crc = true);
