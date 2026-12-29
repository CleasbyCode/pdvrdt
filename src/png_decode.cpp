#include "png_decode.h"
#include "lodepng/lodepng_zlib_adapter.h"
#include "png_utils.h"

#include <libdeflate.h>

#include <cstdlib>
#include <cstring>
#include <format>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>

namespace {

struct DecompressorGuard {
	libdeflate_decompressor* ptr{libdeflate_alloc_decompressor()};
	DecompressorGuard() = default;
	~DecompressorGuard() {
		if (ptr != nullptr) libdeflate_free_decompressor(ptr);
	}
	DecompressorGuard(const DecompressorGuard&) = delete;
	DecompressorGuard& operator=(const DecompressorGuard&) = delete;
};

// Fast path return: std::nullopt means "fall back to LodePNG" (for uncommon
// formats or to produce LodePNG's exact error message); 0 means decoded cleanly;
// ERROR_TRAILING_DATA means complete zlib stream followed by trailing IDAT bytes.
[[nodiscard]] std::optional<unsigned> tryFastDecodePng(
	std::span<const Byte> png,
	std::optional<PngPixelFormat> format,
	bool discard,
	bool crc_verified,
	DecodedPng& out) {

	constexpr std::size_t MIN_PNG_HEAD = PNG_HEADER_SIZE + PNG_CHUNK_OVERHEAD + IHDR_DATA_SIZE;
	if (png.size() < MIN_PNG_HEAD || !bytesEqualAt(png, 0, PNG_SIG)) {
		return std::nullopt;
	}

	const auto readChunkNoThrow = [&](std::size_t offset, PngChunkView& chunk) noexcept {
		if (png.size() - offset < 8U) return false;
		const std::size_t length = getValue(png, offset);
		const std::size_t type_index = offset + 4U;
		const std::size_t data_index = offset + 8U;
		if (length > PNG_MAX_CHUNK_DATA_SIZE ||
			length > png.size() - data_index ||
			4U > png.size() - (data_index + length)) {
			return false;
		}
		if (!crc_verified) {
			const std::size_t crc_index = data_index + length;
			if (getValue(png, crc_index) != pdvrdtCrc32Update(0, png.subspan(type_index, length + 4U))) {
				return false;
			}
		}
		chunk = PngChunkView{
			.offset = offset,
			.length = length,
			.total_size = length + PNG_CHUNK_OVERHEAD,
			.type = getValue(png, type_index),
			.data = png.subspan(data_index, length),
		};
		return true;
	};

	PngChunkView ihdr{};
	if (!readChunkNoThrow(PNG_HEADER_SIZE, ihdr) || ihdr.type != TYPE_IHDR || ihdr.length != IHDR_DATA_SIZE) {
		return std::nullopt;
	}
	const std::uint32_t width = getValue(ihdr.data, 0);
	const std::uint32_t height = getValue(ihdr.data, 4);
	const Byte bit_depth = ihdr.data[8];
	const Byte color_type = ihdr.data[9];
	const Byte compression = ihdr.data[10];
	const Byte filter_method = ihdr.data[11];
	const Byte interlace = ihdr.data[12];
	if (width == 0 || height == 0 || compression != 0 || filter_method != 0 || interlace != 0 ||
		color_type == 3 || !isValidBitDepthForColorType(bit_depth, color_type)) {
		return std::nullopt;
	}
	const unsigned channels = channelsForPngColorTypeNoThrow(color_type);
	if (channels == 0) {
		return std::nullopt;
	}

	if (!discard) {
		if (bit_depth != 8 || (color_type != 2 && color_type != 6)) {
			return std::nullopt;
		}
		if (format) {
			const LodePNGColorType native_type = color_type == 6 ? LCT_RGBA : LCT_RGB;
			if (format->bit_depth != 8U || format->type != native_type) {
				return std::nullopt;
			}
		}
	}

	// Walk chunks to IEND, checking structural rules and gathering IDAT bytes.
	std::span<const Byte> single_idat;
	vBytes multi_idat;
	std::size_t idat_count = 0;
	bool idat_ended = false;
	bool seen_iend = false;
	std::size_t pos = ihdr.offset + ihdr.total_size;
	while (pos < png.size()) {
		PngChunkView chunk{};
		if (!readChunkNoThrow(pos, chunk)) return std::nullopt;
		if (chunk.type == TYPE_IHDR || chunk.type == TYPE_PLTE || chunk.type == TYPE_TRNS) {
			return std::nullopt;
		}
		if (chunk.type == TYPE_IDAT) {
			if (idat_ended) return std::nullopt;  // Non-contiguous IDAT (rejected by LodePNG with error 123).
			if (idat_count == 0) {
				single_idat = chunk.data;
			} else {
				if (idat_count == 1) {
					multi_idat.assign(single_idat.begin(), single_idat.end());
				}
				multi_idat.insert(multi_idat.end(), chunk.data.begin(), chunk.data.end());
			}
			++idat_count;
		} else if (chunk.type == TYPE_IEND) {
			if (chunk.length != 0) return std::nullopt;
			seen_iend = true;
			break;
		} else {
			if (idat_count > 0) idat_ended = true;
			// Match LodePNG's chunk-type validation: every chunk type byte must
			// be ASCII [A-Za-z], the reserved bit (byte 2 bit 5) must be 0, and
			// unknown critical chunks (byte 0 bit 5 == 0) must be rejected.
			for (unsigned shift : {24U, 16U, 8U, 0U}) {
				const auto c = static_cast<unsigned char>((chunk.type >> shift) & 0xFFU);
				if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) return std::nullopt;
			}
			if (((chunk.type >> 8U) & 0x20U) != 0U) return std::nullopt;
			if (((chunk.type >> 24U) & 0x20U) == 0U) return std::nullopt;
		}
		pos += chunk.total_size;
	}
	if (!seen_iend || idat_count == 0) {
		return std::nullopt;
	}

	const std::span<const Byte> idat = (idat_count == 1) ? single_idat : std::span<const Byte>(multi_idat);
	if (idat.empty()) {
		return std::nullopt;
	}

	// Exact filtered scanline size, bounded by MAX_DECOMPRESS_SIZE.
	const std::size_t bpp_bits = static_cast<std::size_t>(channels) * static_cast<std::size_t>(bit_depth);
	if (width > (std::numeric_limits<std::size_t>::max() - 7U) / bpp_bits) return std::nullopt;
	const std::size_t row_bits = static_cast<std::size_t>(width) * bpp_bits;
	const std::size_t row_bytes = (row_bits + 7U) / 8U;
	const std::size_t scanline_stride = row_bytes + 1U;
	if (height > lodepng_zlib_adapter::MAX_DECOMPRESS_SIZE / scanline_stride) {
		return std::nullopt;
	}
	const std::size_t filtered_size = static_cast<std::size_t>(height) * scanline_stride;

	DecompressorGuard decompressor;
	if (decompressor.ptr == nullptr) {
		return std::nullopt;
	}

	if (discard) {
		auto scanlines = std::make_unique_for_overwrite<Byte[]>(filtered_size);
		std::size_t actual_in = 0;
		std::size_t actual_out = 0;
		const libdeflate_result res = libdeflate_zlib_decompress_ex(
			decompressor.ptr, idat.data(), idat.size(),
			scanlines.get(), filtered_size, &actual_in, &actual_out);
		if (res == LIBDEFLATE_SUCCESS && actual_in != idat.size()) {
			return lodepng_zlib_adapter::ERROR_TRAILING_DATA;
		}
		if (res != LIBDEFLATE_SUCCESS || actual_out != filtered_size) {
			return std::nullopt;
		}
		const Byte* const raw = scanlines.get();
		for (std::size_t y = 0; y < height; ++y) {
			if (raw[y * scanline_stride] > 4U) {
				return std::nullopt;
			}
		}
		out.width = width;
		out.height = height;
		return 0U;
	}

	// Single-buffer decode + in-place SIMD unfilter (no second full-image buffer).
	vBytes pixels;
	pixels.resize(filtered_size);
	std::size_t actual_in = 0;
	std::size_t actual_out = 0;
	const libdeflate_result res = libdeflate_zlib_decompress_ex(
		decompressor.ptr, idat.data(), idat.size(),
		pixels.data(), filtered_size, &actual_in, &actual_out);
	if (res == LIBDEFLATE_SUCCESS && actual_in != idat.size()) {
		return lodepng_zlib_adapter::ERROR_TRAILING_DATA;
	}
	if (res != LIBDEFLATE_SUCCESS || actual_out != filtered_size) {
		return std::nullopt;
	}
	if (lodepng_unfilter(pixels.data(), pixels.data(), width, height, channels * 8U) != 0U) {
		return std::nullopt;
	}
	pixels.resize(static_cast<std::size_t>(height) * row_bytes);
	out.pixels = DecodedPixels(std::move(pixels));
	out.width = width;
	out.height = height;
	return 0U;
}

} // namespace

DecodedPng decodePng(
	vBytes& png,
	std::optional<PngPixelFormat> format,
	bool discard,
	bool crc_verified) {
	const auto attempt = [&](DecodedPng& out, bool already_verified) {
		if (const auto fast_error = tryFastDecodePng(
				png, format, discard, already_verified, out)) {
			return *fast_error;
		}
		lodepng_zlib_adapter::ScopedState state;
		lodepng_zlib_adapter::configureDecoder(state);
		state.decoder.ignore_crc = already_verified ? 1U : 0U;
		if (format && !discard) {
			state.info_raw.colortype = format->type;
			state.info_raw.bitdepth = format->bit_depth;
		} else {
			state.decoder.color_convert = 0;
		}
		Byte* raw = nullptr;
		const unsigned error = lodepng_decode(
			discard ? nullptr : &raw, &out.width, &out.height, &state, png.data(), png.size());
		std::unique_ptr<Byte, decltype(&std::free)> raw_guard(raw, std::free);
		if (!error) {
			if (state.info_png.color.key_defined) out.trns_key = state.info_png.color.key_r;
			if (!discard && raw != nullptr) {
				const std::size_t raw_size = lodepng_get_raw_size(out.width, out.height, &state.info_raw);
				out.pixels = DecodedPixels(raw_guard.release(), raw_size);
			}
		}
		return error;
	};

	DecodedPng decoded;
	unsigned error = attempt(decoded, crc_verified);
	if ((error == lodepng_zlib_adapter::ERROR_TRAILING_DATA || error == 123U) &&
		stripTrailingIdatData(png)) {
		decoded = DecodedPng{};
		decoded.stray_idat_removed = true;
		error = attempt(decoded, true);
	}
	if (error == lodepng_zlib_adapter::ERROR_TRAILING_DATA) {
		// The IDAT data is not a complete zlib stream followed by junk, so this is
		// a genuinely malformed image rather than one with an appended chunk.
		throw std::runtime_error(
			"PNG Error: The image's compressed image data does not end where the PNG "
			"says it should, and the leftover bytes are not a stray chunk that can be removed. "
			"Re-save the image with a PNG editor and try again.");
	}
	if (error) {
		throw std::runtime_error(std::format("LodePNG decode error {}: {}", error, lodepng_error_text(error)));
	}
	return decoded;
}
