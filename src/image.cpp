#include "image.h"
#include "compression.h"
#include "encryption.h"
#include "io_utils.h"
#include "png_decode.h"
#include "png_utils.h"
#include "reddit_steg.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <libdeflate.h>
#include <memory>
#include <optional>
#include <print>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {

constexpr Byte
	INDEXED_PLTE   = 3,
	TRUECOLOR_RGB  = 2,
	TRUECOLOR_RGBA = 6;

// TYPE_IHDR/IDAT/ICCP/IEND/tRNS and the PNG/IHDR sizes come from png_utils.h.
constexpr std::uint32_t
	TYPE_CHRM = 0x6348524Du,
	TYPE_GAMA = 0x67414D41u,
	TYPE_SRGB = 0x73524742u,
	TYPE_SBIT = 0x73424954u,
	TYPE_CICP = 0x63494350u,
	TYPE_MDCV = 0x6D444356u,
	TYPE_CLLI = 0x634C4C49u,
	TYPE_ACTL = 0x6163544Cu,
	TYPE_FCTL = 0x6663544Cu,
	TYPE_FDAT = 0x66644154u;

[[nodiscard]] constexpr std::uint32_t packRgbaKey(Byte red, Byte green, Byte blue, Byte alpha) {
	return
		(static_cast<std::uint32_t>(red) << 24)   |
		(static_cast<std::uint32_t>(green) << 16) |
		(static_cast<std::uint32_t>(blue) << 8)   |
		 static_cast<std::uint32_t>(alpha);
}

[[nodiscard]] constexpr bool isApngChunk(std::uint32_t type) {
	return type == TYPE_ACTL || type == TYPE_FCTL || type == TYPE_FDAT;
}

constexpr std::array COLOR_CHUNKS{
	TYPE_CHRM, TYPE_GAMA, TYPE_ICCP, TYPE_SRGB, TYPE_SBIT, TYPE_CICP, TYPE_MDCV, TYPE_CLLI
};

// Mastodon replaces the cover profile. Other modes discard only a stale payload.
[[nodiscard]] bool keepColorMetadata(const PngChunkView& chunk, bool mastodon) {
	if (chunk.type == TYPE_ICCP) return !mastodon && !findPdvrdtIccpPayload(chunk.data);
	if (chunk.type == TYPE_SRGB) return !mastodon;
	return std::ranges::contains(COLOR_CHUNKS, chunk.type);
}

[[nodiscard]] bool looksLikePdvrdtIdat(std::span<const Byte> chunk_data) {
	return bytesEqualAt(chunk_data, 0, PDVRDT_IDAT_PREFIX) &&
		hasPdvrdtProfileMarkers(chunk_data.subspan(PDVRDT_IDAT_PREFIX.size()), DEFAULT_OFFSETS);
}

// sBIT's length is fixed by the image's color type (PNG spec 11.3.3). Zero for a
// color type that has no valid sBIT, which readRequiredIhdr()/the geometry
// preflight have already ruled out by the time this runs.
[[nodiscard]] constexpr std::size_t sbitLengthForColorType(Byte color_type) {
	switch (color_type) {
		case 0: return 1;  // greyscale
		case 2: return 3;  // truecolor
		case 3: return 3;  // indexed -- significance of the palette's RGB samples
		case 4: return 2;  // greyscale + alpha
		case 6: return 4;  // truecolor + alpha
		default: return 0;
	}
}

// PNG spec 11.3.3.3 / 11.3.4.2: Latin-1 printable characters (0x20-0x7E,
// 0xA1-0xFF), 1-79 bytes, no leading, trailing, or consecutive spaces.
[[nodiscard]] bool isValidPngProfileName(std::span<const Byte> name) noexcept {
	if (name.empty() || name.size() > 79 || name.front() == ' ' || name.back() == ' ') {
		return false;
	}
	bool previous_space = false;
	for (const Byte b : name) {
		const bool printable = (b >= 0x20 && b <= 0x7E) || b >= 0xA1;
		if (!printable || (b == ' ' && previous_space)) {
			return false;
		}
		previous_space = (b == ' ');
	}
	return true;
}

// Every color-metadata chunk pdvrdt keeps is copied into the output verbatim,
// byte range and all. The trimmed LodePNG decoder omits ancillary chunks and
// readPngChunk() only checks the CRC,
// so without this a cover can hand pdvrdt a malformed chunk that it then
// faithfully re-emits -- producing an image that fails PNG validators through no
// fault of the payload, and giving the cover an unvalidated channel for planting
// arbitrary bytes in whatever gets shared. Each chunk's length (and, where it is
// cheap, its contents) is checked against the spec here, once, in the preflight
// both output paths run.
void requireValidColorMetadataChunk(const PngChunkView& chunk, Byte color_type, Byte bit_depth) {
	const auto reject = [](std::string_view detail) static {
		throw std::runtime_error(std::format("PNG Error: Invalid color metadata. {}", detail));
	};
	const auto requireLength = [&](std::size_t expected, std::string_view name) {
		if (chunk.length != expected) {
			reject(std::format("{} chunk must be {} bytes.", name, expected));
		}
	};

	switch (chunk.type) {
		case TYPE_CHRM: requireLength(32, "cHRM"); break;
		case TYPE_GAMA:
			requireLength(4, "gAMA");
			if (getValue(chunk.data, 0) == 0) {
				reject("gAMA value must be non-zero.");
			}
			break;
		case TYPE_CICP: requireLength(4,  "cICP"); break;
		case TYPE_MDCV: requireLength(24, "mDCV"); break;
		case TYPE_CLLI: requireLength(8,  "cLLI"); break;
		case TYPE_SRGB:
			// Spelt out rather than requireLength() + a read, so the bounds of the
			// data access are visible at the point it happens.
			if (chunk.length != 1) {
				reject("sRGB chunk must be 1 byte.");
			} else if (chunk.data[0] > 3) {
				reject("sRGB rendering intent must be 0-3.");
			}
			break;
		case TYPE_SBIT: {
			const std::size_t expected = sbitLengthForColorType(color_type);
			if (expected == 0 || chunk.length != expected) {
				reject(std::format(
					"sBIT chunk must be {} bytes for color type {}.",
					expected, static_cast<unsigned>(color_type)));
			}
			// A palette's entries are 8-bit samples whatever the image's bit
			// depth, which is only the width of the index.
			const Byte sample_bits = (color_type == INDEXED_PLTE) ? Byte{8} : bit_depth;
			for (const Byte significant_bits : chunk.data) {
				if (significant_bits == 0 || significant_bits > sample_bits) {
					reject(std::format(
						"sBIT significant-bit counts must be 1-{}.",
						static_cast<unsigned>(sample_bits)));
				}
			}
			break;
		}
		case TYPE_ICCP: {
			// Profile name (1-79 bytes), NUL, compression method, deflate stream.
			const auto separator = std::ranges::find(chunk.data, Byte{0});
			const std::size_t name_length =
				static_cast<std::size_t>(separator - chunk.data.begin());
			if (separator == chunk.data.end() || name_length == 0 || name_length > 79) {
				reject("iCCP profile name must be 1-79 bytes followed by a null separator.");
			} else if (!isValidPngProfileName(chunk.data.first(name_length))) {
				reject("iCCP profile name contains invalid characters or spacing.");
			} else if (chunk.length < name_length + 3) {
				reject("iCCP chunk carries no compressed profile.");
			} else if (chunk.data[name_length + 1] != 0) {
				reject("iCCP compression method must be 0 (deflate).");
			}
			try {
				if (zlibValidateSpanBounded(chunk.data.subspan(name_length + 2), MAX_MASTODON_PROFILE_BYTES) == 0) {
					reject("iCCP compressed profile is empty.");
				}
			} catch (const std::runtime_error&) {
				reject("iCCP compressed profile is not a valid zlib stream.");
			}
			break;
		}
		default: break;
	}
}

struct CoverInfo {
	bool old_payload{};
	bool transparency{};
	std::size_t end{};
};

CoverInfo validateStaticPngChunks(
	std::span<const Byte> png,
	std::size_t first_chunk_pos,
	Byte color_type,
	Byte bit_depth) {

	std::array<bool, COLOR_CHUNKS.size()> seen_color{};
	CoverInfo info;
	bool seen_profile = false;
	bool seen_plte = false;
	bool seen_trns = false;
	bool seen_idat = false;

	forEachChunkToIend(png, first_chunk_pos, [&](const PngChunkView& chunk) {
		info.end = chunk.offset + chunk.total_size;
		if (chunk.type == TYPE_IDAT && looksLikePdvrdtIdat(chunk.data)) info.old_payload = true;
		if (isApngChunk(chunk.type)) {
			throw std::runtime_error("PNG Error: APNG covers are not supported.");
		}
		if (chunk.type == TYPE_IHDR) {
			throw std::runtime_error("PNG Error: Corrupt PNG structure. Duplicate IHDR.");
		}
		if (chunk.type == TYPE_IDAT) {
			seen_idat = true;
		} else if (seen_idat && (chunk.type == TYPE_PLTE || chunk.type == TYPE_TRNS)) {
			// PNG spec 5.6: both must precede the image data. Decoders disagree on
			// what a late one means, and keeping it would split the IDAT run the
			// default-mode payload chunk is appended to.
			throw std::runtime_error(
				"PNG Error: Invalid chunk order. PLTE/tRNS chunk found after image data.");
		}
		if (chunk.type == TYPE_PLTE) {
			if (color_type == 0 || color_type == 4) {
				throw std::runtime_error(
					"PNG Error: Invalid PNG structure. PLTE chunk is not allowed for grayscale images.");
			}
			if (seen_plte) {
				throw std::runtime_error("PNG Error: Invalid PNG structure. Duplicate PLTE chunk.");
			}
			seen_plte = true;
		}
		if (chunk.type == TYPE_TRNS) {
			if (seen_trns) {
				throw std::runtime_error("PNG Error: Invalid PNG structure. Duplicate tRNS chunk.");
			}
			if (color_type == INDEXED_PLTE && !seen_plte) {
				throw std::runtime_error(
					"PNG Error: Invalid chunk order. tRNS chunk must appear after PLTE.");
			}
			seen_trns = true;
			info.transparency = true;
		}
		const auto kind = std::ranges::find(COLOR_CHUNKS, chunk.type);
		if (kind == COLOR_CHUNKS.end()) return;
		if (seen_plte || seen_idat) {
			throw std::runtime_error("PNG Error: Color metadata must precede PLTE and IDAT.");
		}
		requireValidColorMetadataChunk(chunk, color_type, bit_depth);
		if (chunk.type == TYPE_ICCP || chunk.type == TYPE_SRGB) {
			if (seen_profile) {
				throw std::runtime_error(chunk.type == TYPE_ICCP
					? "PNG Error: Invalid color metadata. Duplicate iCCP or conflicting sRGB chunk."
					: "PNG Error: Invalid color metadata. Duplicate sRGB or conflicting iCCP chunk.");
			}
			seen_profile = true;
		}
		auto& seen = seen_color[static_cast<std::size_t>(kind - COLOR_CHUNKS.begin())];
		if (seen) {
			throw std::runtime_error("PNG Error: Invalid color metadata. Duplicate color chunk.");
		}
		seen = true;
	});
	return info;
}

CoverInfo inspectCover(std::span<const Byte> png, std::uint32_t max_cover_dimension) {
	requireSpanRange(png, 0, PNG_HEADER_SIZE + PNG_CHUNK_OVERHEAD + IHDR_DATA_SIZE,
		"PNG Error: File too small to contain valid PNG structure.");
	const PngChunkView ihdr = readRequiredIhdr(png);

	// The cover-dimension limit is mode policy and comes first, so an oversized
	// cover is named as such: the same image would otherwise trip the decoder's
	// byte ceiling below and be reported as a generic safety-limit failure,
	// which says nothing about what to do about it.
	const std::uint32_t
		width  = getValue(ihdr.data, 0),
		height = getValue(ihdr.data, 4);
	if (width > max_cover_dimension || height > max_cover_dimension) {
		throw std::runtime_error(std::format(
			"Image File Error: Cover image dimensions of {}x{} exceed the maximum of {}x{} for this conceal mode.",
			width, height, max_cover_dimension, max_cover_dimension));
	}

	// The geometry bound lives in png_utils so the recover-only binary can reach
	// it without linking this file; the chunk policy below is cover-image policy
	// and stays here.
	requirePngGeometryWithinDecodeLimit(ihdr);
	return validateStaticPngChunks(
		png,
		ihdr.offset + ihdr.total_size,
		ihdr.data[9],   // color type
		ihdr.data[8]);  // bit depth
}

void appendPngChunk(vBytes& png, std::uint32_t type, std::span<const Byte> data) {
	if (data.size() > PNG_MAX_CHUNK_DATA_SIZE) {
		throw std::runtime_error("PNG Error: Chunk exceeds PNG size limit.");
	}
	const std::size_t start = png.size();
	png.resize(checkedAddSize(start, checkedAddSize(data.size(), PNG_CHUNK_OVERHEAD,
		"PNG Error: Encoded image size overflow."), "PNG Error: Encoded image size overflow."));
	const std::span<Byte> chunk = std::span(png).subspan(start);
	updateValue(chunk, 0, static_cast<std::uint32_t>(data.size()));
	updateValue(chunk, 4, type);
	if (!data.empty()) {
		std::memcpy(chunk.data() + 8, data.data(), data.size());
	}
	updateValue(chunk, 8 + data.size(), pdvrdtCrc32Update(0, chunk.subspan(4, 4 + data.size())));
}

void appendPaletteSbitFromRgba(
	vBytes& chunks,
	std::span<const Byte> rgba_sbit) {

	constexpr std::size_t
		RGBA_SBIT_SIZE    = 4,
		PALETTE_SBIT_SIZE = 3;

	if (rgba_sbit.size() != RGBA_SBIT_SIZE) {
		throw std::runtime_error("PNG Error: Invalid RGBA sBIT metadata.");
	}
	appendPngChunk(chunks, TYPE_SBIT, rgba_sbit.first(PALETTE_SBIT_SIZE));
}

// The colour metadata chunks to carry over, concatenated whole (header, data,
// CRC) in their original order.
[[nodiscard]] vBytes collectColorMetadata(
	std::span<const Byte> png,
	bool palette_from_rgba, bool mastodon) {

	const PngChunkView ihdr = readRequiredIhdr(png);
	vBytes metadata;
	forEachBeforeIdat(png, ihdr.offset + ihdr.total_size, [&](const PngChunkView& chunk) {
		if (keepColorMetadata(chunk, mastodon)) {
			if (palette_from_rgba && chunk.type == TYPE_SBIT) {
				// Indexed PNG has no alpha field in sBIT. Preserve the RGB
				// significance fields and let tRNS carry the palette alpha values.
				appendPaletteSbitFromRgba(metadata, chunk.data);
			} else {
				appendBytes(
					metadata,
					png.subspan(chunk.offset, chunk.total_size),
					"PNG Error: Color metadata size overflow."
				);
			}
		}
	});
	return metadata;
}

void removeExistingPdvrdtIdatChunks(vBytes& image_file_vec) {
	requireSpanRange(image_file_vec, 0, PNG_HEADER_SIZE, "PNG Error: Invalid PNG signature.");
	const PngChunkView ihdr = readRequiredIhdr(image_file_vec);
	compactChunksAfterIhdr(image_file_vec, ihdr.offset + ihdr.total_size, [](const PngChunkView& chunk) static {
		return chunk.type != TYPE_IDAT || !looksLikePdvrdtIdat(chunk.data);
	});
}

// A full-avalanche 32-bit mixer (lowbias32): every bit of all four RGBA
// components affects every output bit, so any low-bit mask of it makes an even
// bucket choice. A bare multiply would not do: its low bits depend only on the
// key's low bits, i.e. on red and part of green.
[[nodiscard]] constexpr std::uint32_t mixColourKey(std::uint32_t key) noexcept {
	key ^= key >> 16;
	key *= 0x7feb352dU;
	key ^= key >> 15;
	key *= 0x846ca68bU;
	key ^= key >> 16;
	return key;
}

// An 8-bit truecolour image as palette indexes: the distinct colours in order
// of first appearance, and each pixel's index into them.
struct PaletteImage {
	std::array<Byte, 256 * 4> rgba{};
	std::size_t size{0};
	// Not a vector: the first rows of a photograph usually settle that there
	// is no palette, and zeroing a whole image's worth of indexes would cost
	// more than looking at them.
	std::unique_ptr<Byte[]> indexes;
};

// The palette form of `image`, or nullopt as soon as it shows more than 256
// colours. One pass finds the colours and maps the pixels: an open-addressing
// hash holds the colours seen so far, never more than 1/4 full, and runs of one
// colour skip it.
template <std::size_t CHANNELS>
[[nodiscard]] std::optional<PaletteImage> buildPaletteImage(std::span<const Byte> image) {
	constexpr std::size_t SLOTS = 1024;
	constexpr std::size_t SLOT_MASK = SLOTS - 1;
	constexpr std::uint16_t EMPTY = 0xFFFF;
	std::array<std::uint32_t, SLOTS> keys{};
	std::array<std::uint16_t, SLOTS> values;
	values.fill(EMPTY);

	const std::size_t pixels = image.size() / CHANNELS;
	PaletteImage result;
	result.indexes = std::make_unique_for_overwrite<Byte[]>(pixels);
	Byte* const out = result.indexes.get();
	const Byte* in = image.data();
	std::uint32_t previous = 0;
	Byte index = 0;
	for (std::size_t i = 0; i < pixels; ++i, in += CHANNELS) {
		const Byte alpha = CHANNELS == 4 ? in[CHANNELS - 1] : Byte{255};
		const std::uint32_t key = packRgbaKey(in[0], in[1], in[2], alpha);
		if (i == 0 || key != previous) {
			previous = key;
			std::size_t slot = mixColourKey(key) & SLOT_MASK;
			while (values[slot] != EMPTY && keys[slot] != key) {
				slot = (slot + 1U) & SLOT_MASK;
			}
			if (values[slot] == EMPTY) {
				if (result.size == 256) {
					return std::nullopt;
				}
				keys[slot] = key;
				values[slot] = static_cast<std::uint16_t>(result.size);
				const std::array<Byte, 4> colour{in[0], in[1], in[2], alpha};
				std::ranges::copy(colour, result.rgba.begin() + static_cast<std::ptrdiff_t>(result.size * 4U));
				++result.size;
			}
			index = static_cast<Byte>(values[slot]);
		}
		out[i] = index;
	}
	return result;
}

struct DecodedImageForOptimization {
	unsigned width{};
	unsigned height{};
	std::optional<PaletteImage> palette{};  // set if the cover is to be palettized
};

// Encode an indexed candidate for comparison with the stripped original.
// Uses PNG filter type 0 per row (same as LodePNG for LCT_PALETTE), emits
// pre-IDAT color metadata directly after IHDR (before PLTE), and compresses
// the scanlines directly into the IDAT chunk with libdeflate level 6.
[[nodiscard]] vBytes encodePaletteImage(
	const PaletteImage& palette_image,
	unsigned width,
	unsigned height,
	std::span<const Byte> color_metadata) {

	constexpr Byte PALETTE_BIT_DEPTH = 8;
	if (width == 0 || height == 0 || palette_image.size == 0 || palette_image.size > 256) {
		throw std::runtime_error("PNG Error: Invalid palette image dimensions or palette size.");
	}

	const std::size_t stride = checkedAddSize(width, 1U, "Image Size Error: PNG row overflow.");
	const std::size_t filtered_size = checkedMulSize(stride, height, "Image Size Error: PNG data overflow.");
	auto filtered = std::make_unique_for_overwrite<Byte[]>(filtered_size);
	for (std::size_t y = 0; y < height; ++y) {
		Byte* const dst = filtered.get() + y * stride;
		dst[0] = 0; // Filter type 0 (None)
		std::memcpy(dst + 1, palette_image.indexes.get() + y * width, width);
	}

	const LibdeflateCompressor compressor = makeLibdeflateCompressor();
	const std::size_t zlib_bound = libdeflate_zlib_compress_bound(compressor.get(), filtered_size);

	std::array<Byte, 256 * 3> plte_bytes{};
	std::array<Byte, 256> trns_bytes{};
	std::size_t trns_len = palette_image.size;
	for (std::size_t i = 0; i < palette_image.size; ++i) {
		plte_bytes[i * 3U + 0U] = palette_image.rgba[i * 4U + 0U];
		plte_bytes[i * 3U + 1U] = palette_image.rgba[i * 4U + 1U];
		plte_bytes[i * 3U + 2U] = palette_image.rgba[i * 4U + 2U];
		trns_bytes[i] = palette_image.rgba[i * 4U + 3U];
	}
	while (trns_len > 0 && trns_bytes[trns_len - 1U] == 255U) {
		--trns_len;
	}

	std::array<Byte, IHDR_DATA_SIZE> ihdr_data{};
	updateValue(ihdr_data, 0, width);
	updateValue(ihdr_data, 4, height);
	ihdr_data[8]  = PALETTE_BIT_DEPTH;
	ihdr_data[9]  = INDEXED_PLTE;
	ihdr_data[10] = 0;
	ihdr_data[11] = 0;
	ihdr_data[12] = 0;

	vBytes output;
	output.reserve(PNG_HEADER_SIZE + PNG_CHUNK_OVERHEAD + IHDR_DATA_SIZE +
		color_metadata.size() + PNG_CHUNK_OVERHEAD + palette_image.size * 3U +
		(trns_len ? PNG_CHUNK_OVERHEAD + trns_len : 0U) +
		PNG_CHUNK_OVERHEAD + zlib_bound + PNG_CHUNK_OVERHEAD);
	output.insert(output.end(), PNG_SIG.begin(), PNG_SIG.end());
	appendPngChunk(output, TYPE_IHDR, ihdr_data);
	if (!color_metadata.empty()) {
		appendBytes(output, color_metadata, "PNG Error: Encoded image size overflow.");
	}
	appendPngChunk(output, TYPE_PLTE, std::span<const Byte>(plte_bytes).first(palette_image.size * 3U));
	if (trns_len > 0) {
		appendPngChunk(output, TYPE_TRNS, std::span<const Byte>(trns_bytes).first(trns_len));
	}

	const std::size_t idat_offset = output.size();
	output.resize(checkedAddSize(idat_offset, checkedAddSize(zlib_bound,
		PNG_CHUNK_OVERHEAD + PNG_CHUNK_OVERHEAD, "PNG Error: Encoded image size overflow."),
		"PNG Error: Encoded image size overflow."));
	const std::size_t zlib_size = libdeflate_zlib_compress(
		compressor.get(), filtered.get(), filtered_size, output.data() + idat_offset + 8U, zlib_bound);
	filtered.reset();
	if (zlib_size == 0 || zlib_size > PNG_MAX_CHUNK_DATA_SIZE) {
		throw std::runtime_error("Internal Error: Unable to compress indexed PNG image.");
	}
	const std::span<Byte> idat = std::span(output).subspan(idat_offset);
	updateValue(idat, 0, static_cast<std::uint32_t>(zlib_size));
	updateValue(idat, 4, TYPE_IDAT);
	updateValue(idat, 8U + zlib_size, pdvrdtCrc32Update(0, idat.subspan(4, 4U + zlib_size)));
	const std::span<Byte> iend = idat.subspan(zlib_size + PNG_CHUNK_OVERHEAD);
	updateValue(iend, 0, 0);
	updateValue(iend, 4, TYPE_IEND);
	updateValue(iend, 8, pdvrdtCrc32Update(0, iend.subspan(4, 4)));
	output.resize(idat_offset + zlib_size + PNG_CHUNK_OVERHEAD + PNG_CHUNK_OVERHEAD);
	return output;
}

void stripAndCopyChunks(vBytes& image_file_vec, Byte color_type, bool mastodon) {
	constexpr std::size_t MIN_PNG_SIZE = PNG_HEADER_SIZE + PNG_CHUNK_OVERHEAD + IHDR_DATA_SIZE + PNG_CHUNK_OVERHEAD;

	if (image_file_vec.size() < MIN_PNG_SIZE) {
		throw std::runtime_error("PNG Error: File too small to contain valid PNG structure.");
	}
	const PngChunkView ihdr = readRequiredIhdr(image_file_vec);
	// Preflight already verified every chunk CRC and rejects late PLTE, tRNS,
	// and color metadata. Stale IDATs are removed before decoding, so all
	// remaining IDATs belong to the image.
	compactChunksAfterIhdr(image_file_vec, ihdr.offset + ihdr.total_size, [=](const PngChunkView& chunk) {
		return chunk.type == TYPE_IDAT || chunk.type == TYPE_IEND ||
			(chunk.type == TYPE_PLTE && color_type == INDEXED_PLTE) ||
			chunk.type == TYPE_TRNS || keepColorMetadata(chunk, mastodon);
	}, false);
}

[[nodiscard]] DecodedImageForOptimization decodeImageForOptimization(vBytes& image_file_vec, bool transparency) {
	// Only an 8-bit truecolor cover can be palettized (palette entries are 8-bit
	// samples), and only that case reads the decoded pixels. Every other cover is
	// decoded purely to validate it and discards its pixels, so skip colour
	// conversion unless an 8-bit RGB cover's tRNS colour has to become alpha.
	const PngChunkView ihdr = readRequiredIhdr(image_file_vec);
	const Byte ihdr_bit_depth = ihdr.data[8];
	const Byte ihdr_color_type = ihdr.data[9];
	const bool may_palettize = ihdr_bit_depth == 8 &&
		(ihdr_color_type == TRUECOLOR_RGB || ihdr_color_type == TRUECOLOR_RGBA);
	const bool expand_rgb_trns = may_palettize && ihdr_color_type == TRUECOLOR_RGB && transparency;

	DecodedPng png = decodePng(image_file_vec,
		expand_rgb_trns ? std::optional(PngPixelFormat{.type = LCT_RGBA, .bit_depth = 8}) : std::nullopt,
		!may_palettize, true);
	if (png.stray_idat_removed) {
		std::println(" Note: removed a stray IDAT chunk left in the cover image by another tool.");
	}
	DecodedImageForOptimization decoded{.width = png.width, .height = png.height};

	if (may_palettize) {
		const bool rgb = !expand_rgb_trns && ihdr_color_type == TRUECOLOR_RGB;
		const std::size_t expected_size = checkedMulSize(
			checkedMulSize(png.width, png.height, "Image Error: Pixel count overflow."),
			rgb ? 3U : 4U,
			"Image Error: Decoded image size overflow.");
		if (png.pixels.size() != expected_size) {
			throw std::runtime_error("Image Error: Decoded image size does not match PNG dimensions.");
		}
		decoded.palette = rgb ? buildPaletteImage<3>(png.pixels) : buildPaletteImage<4>(png.pixels);
	}
	return decoded;
}

[[nodiscard]] bool hasUnsupportedShareDimensions(unsigned width, unsigned height, uint16_t max_dim) {
	constexpr uint16_t MIN_DIMS = 68;
	return width < MIN_DIMS || height < MIN_DIMS || width > max_dim || height > max_dim;
}

// Mastodon's payload travels in an RGB ICC profile, and PNG does not allow an
// RGB profile on a greyscale image: libpng, for one, drops it -- and the
// payload with it. So a greyscale cover is re-encoded as truecolor, RGB or (with
// an alpha channel) RGBA, at the same sample depth; 1-, 2- and 4-bit greyscale
// become 8-bit, scaled the way every decoder displays them. The pixels look the
// same. tRNS and sBIT are rewritten for the new colour type; every other kept
// colour chunk means the same for either type.
void convertGreyscaleToTruecolor(vBytes& image_file_vec, const PngChunkView& ihdr) {
	const Byte bit_depth = ihdr.data[8];
	const bool has_alpha = ihdr.data[9] == LCT_GREY_ALPHA;
	const unsigned target_depth = bit_depth == 16 ? 16U : 8U;
	const LodePNGColorType target_type = has_alpha ? LCT_RGBA : LCT_RGB;

	// The colour chunks first (they precede the image data), sBIT widened to
	// one entry per colour channel.
	vBytes color_metadata;
	forEachBeforeIdat(image_file_vec, ihdr.offset + ihdr.total_size, [&](const PngChunkView& chunk) {
		if (!keepColorMetadata(chunk, true)) {
			return;
		}
		if (chunk.type == TYPE_SBIT) {
			// Validated: one byte (grey), or two (grey, alpha). A 1/2/4-bit
			// count stays valid once the samples are 8-bit.
			const std::array<Byte, 4> widened{
				chunk.data[0], chunk.data[0], chunk.data[0], has_alpha ? chunk.data[1] : Byte{0}};
			appendPngChunk(color_metadata, TYPE_SBIT,
				std::span<const Byte>(widened).first(has_alpha ? 4 : 3));
		} else {
			appendBytes(
				color_metadata,
				std::span<const Byte>(image_file_vec).subspan(chunk.offset, chunk.total_size),
				"PNG Error: Color metadata size overflow.");
		}
	});

	DecodedPng png = decodePng(
		image_file_vec,
		PngPixelFormat{.type = target_type, .bit_depth = target_depth},
		false,
		true);

	if (png.stray_idat_removed) {
		std::println(" Note: removed a stray IDAT chunk left in the cover image by another tool.");
	}

	// A greyscale tRNS key becomes the equivalent RGB key, scaled with the
	// samples (an 8-bit-or-wider key keeps its value). Unused upper bits are
	// masked to the source bit depth per the PNG specification.
	std::optional<unsigned> rgb_trns_key;
	if (!has_alpha && png.trns_key) {
		const unsigned max_sample = (1U << bit_depth) - 1U;
		const unsigned key = *png.trns_key & max_sample;
		rgb_trns_key = bit_depth < 8
			? key * 255U / max_sample
			: key;
	}

	TruecolorPngOptions options{
		.color_metadata = color_metadata,
		.bit_depth = static_cast<Byte>(target_depth),
	};
	if (rgb_trns_key) {
		const auto k = static_cast<std::uint16_t>(*rgb_trns_key);
		options.trns_rgb = std::array<std::uint16_t, 3>{k, k, k};
	}
	vBytes output = encodeTruecolorPng(png.pixels, png.width, png.height, has_alpha, options);
	png.pixels.reset();
	image_file_vec = std::move(output);
}

CoverInfo prepareCover(vBytes& png, std::uint32_t limit) {
	const auto info = inspectCover(png, limit);
	if (info.old_payload) removeExistingPdvrdtIdatChunks(png);
	else png.resize(info.end);
	return info;
}

} // namespace

bool optimizeImage(vBytes& image_file_vec, bool mastodon) {
	constexpr uint16_t
		MAX_PLTE_DIMS  = 4096,
		MAX_RGB_DIMS   = 900;

	const auto info = prepareCover(image_file_vec, MAX_COVER_DIMENSION);

	const auto ihdr = readRequiredIhdr(image_file_vec);
	const Byte color_type = ihdr.data[9];
	if (mastodon && (color_type == LCT_GREY || color_type == LCT_GREY_ALPHA)) {
		// Convert the original pixels before stripping any chunks. This also validates the image.
		const bool excluded = hasUnsupportedShareDimensions(getValue(ihdr.data, 0), getValue(ihdr.data, 4), MAX_RGB_DIMS);
		convertGreyscaleToTruecolor(image_file_vec, ihdr);
		return excluded;
	}
	const auto decoded = decodeImageForOptimization(image_file_vec, info.transparency);
	if (decoded.palette) {
		const vBytes color_metadata = collectColorMetadata(
			image_file_vec,
			color_type == TRUECOLOR_RGBA, mastodon
		);
		vBytes indexed = encodePaletteImage(*decoded.palette, decoded.width, decoded.height, color_metadata);
		stripAndCopyChunks(image_file_vec, color_type, mastodon);
		const bool rgb_excluded = hasUnsupportedShareDimensions(decoded.width, decoded.height, MAX_RGB_DIMS);
		const bool indexed_excluded = hasUnsupportedShareDimensions(decoded.width, decoded.height, MAX_PLTE_DIMS);
		// Keep the smaller representation unless indexing enables sharing at this resolution.
		if (indexed.size() <= image_file_vec.size() || (rgb_excluded && !indexed_excluded)) {
			image_file_vec = std::move(indexed);
			return indexed_excluded;
		}
		return rgb_excluded;
	}
	const uint16_t max_dim = (color_type == INDEXED_PLTE) ? MAX_PLTE_DIMS : MAX_RGB_DIMS;
	stripAndCopyChunks(image_file_vec, color_type, mastodon);
	return hasUnsupportedShareDimensions(decoded.width, decoded.height, max_dim);
}

bool prepareCoverForRedditCarrier(vBytes& image_file_vec) {
	return prepareCover(image_file_vec, MAX_REDDIT_COVER_DIMENSION).transparency;
}
