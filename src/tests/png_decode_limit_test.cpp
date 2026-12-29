// Keep the PNG fixtures independent of LodePNG's encoder and size calculations.
// Linker wrappers check which decompressor ran without timing-sensitive assertions.
#include "lodepng/lodepng_zlib_adapter.h"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;
using Decoder = unsigned (*)(unsigned char**, size_t*, const unsigned char*, size_t,
	const LodePNGDecompressSettings*);
constexpr unsigned OUTPUT_LIMIT_ERROR = 109;
constexpr unsigned ALLOC_FAILURE_ERROR = 83;
unsigned streaming_calls = 0;
bool force_alloc_failure = false;

void requireTest(bool condition, std::string_view message) {
	if (!condition) throw std::runtime_error(std::string(message));
}

Bytes zlibStream(const Bytes& raw) {
	uLongf size = compressBound(static_cast<uLong>(raw.size()));
	Bytes compressed(size);
	requireTest(compress2(compressed.data(), &size, raw.data(),
		static_cast<uLong>(raw.size()), Z_BEST_COMPRESSION) == Z_OK,
		"Unable to create zlib fixture.");
	compressed.resize(size);
	return compressed;
}

void append32(Bytes& bytes, std::uint32_t value) {
	for (unsigned shift : {24U, 16U, 8U, 0U}) {
		bytes.push_back(static_cast<unsigned char>((value >> shift) & 0xffU));
	}
}

void appendChunk(Bytes& png, const std::array<unsigned char, 4>& type, const Bytes& data) {
	append32(png, static_cast<std::uint32_t>(data.size()));
	const size_t start = png.size();
	png.insert(png.end(), type.begin(), type.end());
	png.insert(png.end(), data.begin(), data.end());
	append32(png, static_cast<std::uint32_t>(crc32(0, png.data() + start,
		static_cast<uInt>(data.size() + type.size()))));
}

Bytes makePng(unsigned width, unsigned height, unsigned depth, unsigned color,
	unsigned interlace, const Bytes& scanlines) {
	Bytes png{137, 80, 78, 71, 13, 10, 26, 10};
	Bytes ihdr;
	append32(ihdr, width);
	append32(ihdr, height);
	ihdr.insert(ihdr.end(), {static_cast<unsigned char>(depth),
		static_cast<unsigned char>(color), 0, 0, static_cast<unsigned char>(interlace)});
	appendChunk(png, {'I', 'H', 'D', 'R'}, ihdr);
	appendChunk(png, {'I', 'D', 'A', 'T'}, zlibStream(scanlines));
	appendChunk(png, {'I', 'E', 'N', 'D'}, {});
	return png;
}

struct Capture {
	unsigned calls = 0;
	LodePNGDecompressSettings observed{};
};

unsigned captureDecode(unsigned char** out, size_t* outsize,
	const unsigned char* in, size_t insize, const LodePNGDecompressSettings* settings) {
	auto& capture = *static_cast<Capture*>(const_cast<void*>(settings->custom_context));
	++capture.calls;
	capture.observed = *settings;
	return lodepng_zlib_adapter::decompress(out, outsize, in, insize, settings);
}

struct PngResult {
	unsigned error;
	unsigned stream_calls;
	Bytes pixels;
};

unsigned decodeToBytes(Bytes& pixels, unsigned& width, unsigned& height,
	LodePNGState& state, const Bytes& png) {
	unsigned char* raw = nullptr;
	const unsigned error = lodepng_decode(&raw, &width, &height, &state, png.data(), png.size());
	const std::unique_ptr<unsigned char, decltype(&std::free)> guard(raw, std::free);
	if (error == 0 && raw != nullptr) {
		const size_t raw_size = lodepng_get_raw_size(width, height, &state.info_raw);
		pixels.assign(raw, raw + raw_size);
	}
	return error;
}

PngResult decodePng(const Bytes& png, size_t requested_limit, size_t expected_limit) {
	lodepng_zlib_adapter::ScopedState state;
	Capture capture;
	auto& settings = state.decoder.zlibsettings;
	settings.max_output_size = requested_limit;
	settings.custom_zlib = captureDecode;
	settings.custom_context = &capture;
	streaming_calls = 0;
	PngResult result{};
	unsigned width = 0;
	unsigned height = 0;
	result.error = decodeToBytes(result.pixels, width, height, state, png);
	result.stream_calls = streaming_calls;
	requireTest(capture.calls == 1, "PNG decoding did not invoke the custom zlib callback once.");
	requireTest(capture.observed.max_output_size == expected_limit,
		"PNG callback did not receive the expected scanline bound.");
	requireTest(capture.observed.custom_context == &capture &&
		capture.observed.custom_zlib == captureDecode,
		"Narrowing the callback limit changed unrelated custom settings.");
	requireTest(settings.max_output_size == requested_limit &&
		settings.custom_context == &capture && settings.custom_zlib == captureDecode,
		"PNG decoding mutated the caller's decompression settings.");
	return result;
}

void checkGeometryBounds() {
	struct Fixture {
		unsigned width, height, depth, color, interlace;
		size_t filtered_size;
	};
	// Hand-calculated filtered lengths, including filter bytes for nonempty
	// Adam7 passes. For 5x5 grey1 these are 2+2+2+4+2+6+4; for 9x7 RGBA8,
	// 9+5+13+18+42+68+111. Empty passes contribute no filter byte.
	constexpr Fixture fixtures[] = {
		{1, 1, 8, 6, 0, 5},
		{13, 3, 1, 0, 0, 9},
		{1, 1, 1, 0, 1, 2},
		{1, 1, 8, 6, 1, 5},
		{5, 5, 1, 0, 1, 22},
		{9, 7, 8, 6, 1, 266},
		{3, 2, 16, 2, 0, 38}
	};
	for (const auto& fixture : fixtures) {
		const Bytes png = makePng(fixture.width, fixture.height, fixture.depth,
			fixture.color, fixture.interlace, Bytes(fixture.filtered_size, 0));
		const auto result = decodePng(png, 0, fixture.filtered_size);
		requireTest(result.error == 0, "Valid PNG failed at its exact scanline bound.");
		requireTest(result.stream_calls == 0, "Known-size PNG unnecessarily used streaming inflate.");
		Bytes expected(static_cast<size_t>(fixture.width) * fixture.height * 4U, 0);
		if (fixture.color != 6) {
			for (size_t i = 3; i < expected.size(); i += 4) expected[i] = 255;
		}
		requireTest(result.pixels == expected, "Bounded PNG decoding changed the decoded pixels.");
	}
	std::cout << "[PASS] exact IHDR bounds and decoded pixels for packed, 16-bit, and Adam7 PNGs\n";
}

void checkPngRejectionAndSettings() {
	const Bytes valid = makePng(1, 1, 8, 6, 0, Bytes(5, 0));
	requireTest(decodePng(valid, 100, 5).error == 0, "Loose caller bound prevented valid PNG decoding.");
	requireTest(decodePng(valid, 5, 5).error == 0, "Exact caller bound prevented valid PNG decoding.");
	requireTest(decodePng(valid, 4, 4).error == OUTPUT_LIMIT_ERROR,
		"PNG decoding discarded a stricter caller bound.");
	const auto short_output = decodePng(makePng(1, 1, 8, 6, 0, Bytes(4, 0)), 0, 5);
	requireTest(short_output.error == 91, "PNG decoding lost its exact scanline size check.");

	// This stream expands roughly 1,000 times; the declared image needs five
	// bytes. Checking the bound and absence of fallback detects early rejection
	// without a large allocation or a machine-dependent timing threshold.
	const Bytes oversized = makePng(1, 1, 8, 6, 0, Bytes(4U * 1024U * 1024U, 0));
	const auto fast_result = decodePng(oversized, 0, 5);
	requireTest(fast_result.error == OUTPUT_LIMIT_ERROR && fast_result.stream_calls == 0,
		"Oversized IDAT expanded through streaming instead of failing at its PNG bound.");
	// There is no second decoder to fall back to: an allocation failure is
	// reported as one, and never reaches zlib's unbounded inflate.
	force_alloc_failure = true;
	const auto failed_alloc = decodePng(valid, 0, 5);
	force_alloc_failure = false;
	requireTest(failed_alloc.error == ALLOC_FAILURE_ERROR && failed_alloc.stream_calls == 0,
		"Decompressor allocation failure was not reported as an allocation error.");
	std::cout << "[PASS] tiny-IHDR expansion rejected at its bound; allocation failure reported; stricter settings and size checks retained\n";
}

void checkHighCompressionFastPath() {
	constexpr size_t filtered_size = 512U * (1U + 512U * 4U);
	const Bytes scanlines(filtered_size, 0);
	const Bytes png = makePng(512, 512, 8, 6, 0, scanlines);
	requireTest(png.size() * 4U + 1024U < filtered_size,
		"High-compression fixture would fit the old compressed-size estimate.");
	const auto result = decodePng(png, 0, filtered_size);
	requireTest(result.error == 0 && result.stream_calls == 0,
		"Highly compressed valid PNG was not decoded in one libdeflate pass.");
	requireTest(result.pixels == Bytes(512U * 512U * 4U, 0), "High-compression PNG pixels changed.");
	std::cout << "[PASS] highly compressed valid IDAT stays on the libdeflate fast path\n";
}

void checkPaletteValidation() {
	const auto check = [](unsigned depth, unsigned color, size_t palette_bytes, unsigned expected_error) {
		const bool indexed = color == 3;
		const Bytes expected = indexed ? Bytes{0x46, 0x46, 0x46, 255}
			: Bytes{0x29, 0x53, 0x7f, static_cast<unsigned char>(color == 6 ? 0xad : 255)};
		Bytes scanline{0};
		if (indexed) {
			scanline.push_back(0);
		} else {
			for (unsigned channel = 0; channel < (color == 6 ? 4U : 3U); ++channel) {
				scanline.push_back(expected[channel]);
				if (depth == 16) scanline.push_back(0x19);
			}
		}
		Bytes png = makePng(1, 1, depth, color, 0, scanline);
		Bytes chunk;
		appendChunk(chunk, {'P', 'L', 'T', 'E'}, Bytes(palette_bytes, 0x46));
		png.insert(png.begin() + 33, chunk.begin(), chunk.end());
		const std::string label = "PLTE bytes " + std::to_string(palette_bytes) +
			", color " + std::to_string(color) + ", depth " + std::to_string(depth);

		lodepng_zlib_adapter::ScopedState inspection;
		unsigned width = 0, height = 0;
		requireTest(lodepng_inspect(&width, &height, &inspection, png.data(), png.size()) == 0,
			label + ": fixture has an invalid IHDR.");
		lodepng_zlib_adapter::ScopedState decoding;
		lodepng_zlib_adapter::configureDecoder(decoding);
		Bytes pixels;
		requireTest(decodeToBytes(pixels, width, height, decoding, png) == expected_error,
			label + ": full decoding returned the wrong result.");
		if (expected_error == 0) {
			requireTest(decoding.info_png.color.palettesize == palette_bytes / 3,
				label + ": palette entry count changed.");
			requireTest(width == 1 && height == 1 && pixels == expected,
				label + ": decoded pixels changed.");
		} else {
			requireTest(decoding.info_png.color.palette == nullptr &&
				decoding.info_png.color.palettesize == 0 && pixels.empty(),
				label + ": invalid palette was accepted or exposed pixels.");
		}
	};
	for (size_t length : {0U, 1U, 2U, 4U, 5U, 767U, 769U, 770U, 771U}) {
		check(8, 3, length, 38);
	}
	for (unsigned depth : {1U, 2U, 4U, 8U}) {
		const size_t max_entries = size_t{1} << depth;
		check(depth, 3, 3, 0); // Fewer entries than the index range is valid.
		check(depth, 3, max_entries * 3, 0);
		check(depth, 3, (max_entries + 1) * 3, 38);
	}
	for (unsigned depth : {8U, 16U}) {
		for (unsigned color : {2U, 6U}) {
			check(depth, color, 3, 0);
			check(depth, color, 768, 0);
			check(depth, color, 4, 38);
		}
	}
	// Grayscale tRNS must be exactly 2 bytes and report error 40, not 30.
	for (size_t bad_len : {size_t{0}, size_t{1}, size_t{3}}) {
		Bytes png = makePng(1, 1, 8, 0, 0, Bytes{0, 0x7f});
		Bytes trns;
		appendChunk(trns, {'t', 'R', 'N', 'S'}, Bytes(bad_len, 0));
		png.insert(png.begin() + 33, trns.begin(), trns.end());
		lodepng_zlib_adapter::ScopedState decoding;
		lodepng_zlib_adapter::configureDecoder(decoding);
		unsigned w = 0, h = 0;
		Bytes pixels;
		requireTest(decodeToBytes(pixels, w, h, decoding, png) == 40,
			"Malformed grayscale tRNS did not return error 40.");
	}
	std::cout << "[PASS] PLTE length and indexed-depth limits enforced during decode; valid pixels retained\n";
}

void checkDirectResult(Decoder decoder, const Bytes& compressed, size_t bound,
	std::optional<unsigned> expected_error, const Bytes& expected = {}) {
	LodePNGDecompressSettings settings;
	lodepng_decompress_settings_init(&settings);
	settings.max_output_size = bound;
	unsigned char* output = nullptr;
	size_t output_size = 0;
	const unsigned error = decoder(&output, &output_size, compressed.data(), compressed.size(), &settings);
	const std::unique_ptr<unsigned char, decltype(&std::free)> allocation(output, std::free);
	if (expected_error ? error != *expected_error : error == 0) {
		throw std::runtime_error("Decompression with bound " + std::to_string(bound) +
			", input bytes " + std::to_string(compressed.size()) +
			(expected_error ? ": expected error " + std::to_string(*expected_error) : ": expected failure") +
			", got " + std::to_string(error));
	}
	if (error != 0) {
		requireTest(output == nullptr && output_size == 0, "Failed decompression exposed partial output.");
	} else {
		requireTest(output_size == expected.size() &&
			std::equal(expected.begin(), expected.end(), output), "Direct decompression returned wrong bytes.");
	}
	requireTest(settings.max_output_size == bound, "Direct decompression mutated its caller's bound.");
}

void checkDirectAdapters() {
	for (Decoder decoder : {lodepng_zlib_adapter::decompress}) {
		for (size_t bound : {size_t{1}, size_t{4096}}) {
			for (size_t count : {bound - 1, bound, bound + 1}) {
				const Bytes raw(count, 0x63);
				checkDirectResult(decoder, zlibStream(raw), bound,
					count > bound ? OUTPUT_LIMIT_ERROR : 0, raw);
			}
		}
		const Bytes raw(8192, 0x7b);
		const Bytes compressed = zlibStream(raw);
		checkDirectResult(decoder, compressed, 0, 0, raw);
		Bytes bad_checksum = compressed;
		bad_checksum.back() ^= 1U;
		checkDirectResult(decoder, bad_checksum, raw.size(), std::nullopt);
		Bytes truncated = compressed;
		truncated.pop_back();
		// libdeflate can report insufficient space for a truncated stream when
		// the exact-size buffer fills before it can identify the missing trailer.
		// Both backends must reject it without exposing output; the error number
		// need not agree for an invalid stream.
		checkDirectResult(decoder, truncated, raw.size(), std::nullopt);
		Bytes trailing = compressed;
		trailing.push_back(0);
		checkDirectResult(decoder, trailing, raw.size(), lodepng_zlib_adapter::ERROR_TRAILING_DATA);
		Bytes concatenated = compressed;
		concatenated.insert(concatenated.end(), compressed.begin(), compressed.end());
		checkDirectResult(decoder, concatenated, raw.size(), lodepng_zlib_adapter::ERROR_TRAILING_DATA);

		LodePNGDecompressSettings empty_settings;
		lodepng_decompress_settings_init(&empty_settings);
		unsigned char* empty_out = nullptr;
		size_t empty_out_size = 0;
		requireTest(decoder(&empty_out, &empty_out_size, nullptr, 0, &empty_settings) == 52 &&
			empty_out == nullptr && empty_out_size == 0,
			"Empty nullptr input did not fail cleanly.");
	}
	std::cout << "[PASS] adapter handles below/exact/above bounds, empty output, and unknown sizes\n";
	std::cout << "[PASS] adapter rejects bad checksums, truncation, trailing bytes, and concatenated streams\n";
}

void checkColorModeTrnsAndIdatOrdering() {
	// 1. Direct 16-bit RGB/RGBA decoding with suggested PLTE and/or tRNS must
	// take the direct decode path rather than failing with error 56.
	{
		const Bytes rgba16_scanline{0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xFF, 0xFE};
		Bytes png = makePng(1, 1, 16, 6, 0, rgba16_scanline);
		Bytes plte;
		appendChunk(plte, {'P', 'L', 'T', 'E'}, Bytes{1, 2, 3, 4, 5, 6});
		png.insert(png.begin() + 33, plte.begin(), plte.end());
		lodepng_zlib_adapter::ScopedState state;
		lodepng_zlib_adapter::configureDecoder(state);
		state.info_raw.colortype = LCT_RGBA;
		state.info_raw.bitdepth = 16;
		unsigned w = 0, h = 0;
		Bytes pixels;
		requireTest(decodeToBytes(pixels, w, h, state, png) == 0,
			"RGBA16 with suggested PLTE failed direct 16-bit decode.");
		requireTest(pixels == Bytes(rgba16_scanline.begin() + 1, rgba16_scanline.end()),
			"RGBA16 with suggested PLTE altered decoded 16-bit samples.");
	}
	{
		const Bytes rgb16_scanline{0, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC};
		Bytes base = makePng(1, 1, 16, 2, 0, rgb16_scanline);
		Bytes plte, trns;
		appendChunk(plte, {'P', 'L', 'T', 'E'}, Bytes{10, 20, 30});
		appendChunk(trns, {'t', 'R', 'N', 'S'}, Bytes{0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC});
		for (const Bytes& extra : {plte, trns, [&] { Bytes b = plte; b.insert(b.end(), trns.begin(), trns.end()); return b; }()}) {
			Bytes png = base;
			png.insert(png.begin() + 33, extra.begin(), extra.end());
			lodepng_zlib_adapter::ScopedState state;
			lodepng_zlib_adapter::configureDecoder(state);
			state.info_raw.colortype = LCT_RGB;
			state.info_raw.bitdepth = 16;
			unsigned w = 0, h = 0;
			Bytes pixels;
			requireTest(decodeToBytes(pixels, w, h, state, png) == 0,
				"RGB16 with suggested PLTE or tRNS failed direct 16-bit decode.");
			requireTest(pixels == Bytes(rgb16_scanline.begin() + 1, rgb16_scanline.end()),
				"RGB16 with suggested PLTE or tRNS altered decoded 16-bit samples.");
		}
	}

	// 2. tRNS sample values below 16-bit depth must mask unused upper bits.
	{
		// RGB8 with two pixels: (0x34, 0x56, 0x78) matches masked (0x0134, 0x0256, 0xFF78),
		// while (0x35, 0x56, 0x78) remains opaque.
		Bytes png = makePng(2, 1, 8, 2, 0, Bytes{0, 0x34, 0x56, 0x78, 0x35, 0x56, 0x78});
		Bytes trns;
		appendChunk(trns, {'t', 'R', 'N', 'S'}, Bytes{0x01, 0x34, 0x02, 0x56, 0xFF, 0x78});
		png.insert(png.begin() + 33, trns.begin(), trns.end());
		lodepng_zlib_adapter::ScopedState state;
		lodepng_zlib_adapter::configureDecoder(state);
		unsigned w = 0, h = 0;
		Bytes pixels;
		requireTest(decodeToBytes(pixels, w, h, state, png) == 0,
			"RGB8 with upper-bit tRNS key failed to decode.");
		const Bytes expected{0x34, 0x56, 0x78, 0, 0x35, 0x56, 0x78, 255};
		requireTest(pixels == expected, "RGB8 tRNS did not mask unused upper bits.");
		requireTest(state.info_png.color.key_r == 0x34 &&
			state.info_png.color.key_g == 0x56 && state.info_png.color.key_b == 0x78,
			"RGB8 tRNS stored unmasked key values.");
	}
	{
		// 1-bit greyscale with pixels 0 and 1; tRNS key 0xFEFF masks to 1.
		Bytes png = makePng(2, 1, 1, 0, 0, Bytes{0, 0x40});
		Bytes trns;
		appendChunk(trns, {'t', 'R', 'N', 'S'}, Bytes{0xFE, 0xFF});
		png.insert(png.begin() + 33, trns.begin(), trns.end());
		lodepng_zlib_adapter::ScopedState state;
		lodepng_zlib_adapter::configureDecoder(state);
		unsigned w = 0, h = 0;
		Bytes pixels;
		requireTest(decodeToBytes(pixels, w, h, state, png) == 0,
			"1-bit greyscale with upper-bit tRNS key failed to decode.");
		const Bytes expected{0, 0, 0, 255, 255, 255, 255, 0};
		requireTest(pixels == expected, "1-bit greyscale tRNS did not mask unused upper bits.");
		requireTest(state.info_png.color.key_r == 1U, "1-bit greyscale tRNS stored unmasked key.");
	}

	// 3. Non-consecutive IDAT chunks must be rejected with error 123.
	{
		const Bytes stream = zlibStream(Bytes{0, 1, 2, 3, 4});
		const size_t split = stream.size() / 2U;
		Bytes png{137, 80, 78, 71, 13, 10, 26, 10};
		Bytes ihdr;
		append32(ihdr, 1);
		append32(ihdr, 1);
		ihdr.insert(ihdr.end(), {8, 6, 0, 0, 0});
		appendChunk(png, {'I', 'H', 'D', 'R'}, ihdr);
		appendChunk(png, {'I', 'D', 'A', 'T'}, Bytes(stream.begin(), stream.begin() + static_cast<std::ptrdiff_t>(split)));
		appendChunk(png, {'t', 'E', 'X', 't'}, Bytes{'k', 0, 'v'});
		appendChunk(png, {'I', 'D', 'A', 'T'}, Bytes(stream.begin() + static_cast<std::ptrdiff_t>(split), stream.end()));
		appendChunk(png, {'I', 'E', 'N', 'D'}, {});
		lodepng_zlib_adapter::ScopedState state;
		lodepng_zlib_adapter::configureDecoder(state);
		unsigned w = 0, h = 0;
		Bytes pixels;
		requireTest(decodeToBytes(pixels, w, h, state, png) == 123U,
			"Non-consecutive IDAT chunks were not rejected with error 123.");
	}

	// 4. Missing IDAT chunk must report error 35 ("no IDAT chunk"), not generic zlib failure.
	{
		Bytes png{137, 80, 78, 71, 13, 10, 26, 10};
		Bytes ihdr;
		append32(ihdr, 1);
		append32(ihdr, 1);
		ihdr.insert(ihdr.end(), {8, 2, 0, 0, 0});
		appendChunk(png, {'I', 'H', 'D', 'R'}, ihdr);
		appendChunk(png, {'I', 'E', 'N', 'D'}, {});
		lodepng_zlib_adapter::ScopedState state;
		lodepng_zlib_adapter::configureDecoder(state);
		unsigned w = 0, h = 0;
		Bytes pixels;
		requireTest(decodeToBytes(pixels, w, h, state, png) == 35U,
			"PNG without IDAT did not return error 35.");
	}
	std::cout << "[PASS] direct 16-bit PLTE/tRNS decode, tRNS upper-bit masking, consecutive IDAT, and missing-IDAT checks\n";
}

unsigned char refPaeth(int a, int b, int c) {
	const int p = a + b - c;
	const int pa = std::abs(p - a);
	const int pb = std::abs(p - b);
	const int pc = std::abs(p - c);
	if (pa <= pb && pa <= pc) return static_cast<unsigned char>(a);
	if (pb <= pc) return static_cast<unsigned char>(b);
	return static_cast<unsigned char>(c);
}

Bytes refFilterPass(const Bytes& pass_rows, unsigned pw, unsigned ph, unsigned bpp, int filter_mode) {
	if (pw == 0 || ph == 0) return {};
	const size_t row_bytes = (static_cast<size_t>(pw) * bpp + 7U) / 8U;
	const size_t bw = (bpp + 7U) / 8U;
	Bytes out;
	out.reserve(static_cast<size_t>(ph) * (row_bytes + 1U));
	const Bytes zero_row(row_bytes, 0);
	for (unsigned y = 0; y < ph; ++y) {
		const unsigned char ftype = static_cast<unsigned char>(
			filter_mode < 0 ? ((y + pw) % 5U) : static_cast<unsigned>(filter_mode));
		const unsigned char* cur = pass_rows.data() + static_cast<size_t>(y) * row_bytes;
		const unsigned char* prev = y > 0 ? pass_rows.data() + static_cast<size_t>(y - 1U) * row_bytes : zero_row.data();
		out.push_back(ftype);
		for (size_t i = 0; i < row_bytes; ++i) {
			const unsigned char a = i >= bw ? cur[i - bw] : 0U;
			const unsigned char b = prev[i];
			const unsigned char c = i >= bw ? prev[i - bw] : 0U;
			unsigned char pred = 0;
			switch (ftype) {
				case 0: pred = 0; break;
				case 1: pred = a; break;
				case 2: pred = b; break;
				case 3: pred = static_cast<unsigned char>((static_cast<unsigned>(a) + b) >> 1U); break;
				case 4: pred = refPaeth(a, b, c); break;
				default: throw std::runtime_error("Invalid reference filter.");
			}
			out.push_back(static_cast<unsigned char>(cur[i] - pred));
		}
	}
	return out;
}

// Independent non-zero pixel decode verification covering all 5 filters,
// mixed filters, Adam7 interlacing, packed depths, 16-bit samples, PLTE, tRNS,
// and every decode target used by pdvrdt.
void checkNonZeroFiltersAndAdam7() {
	constexpr unsigned ADAM7_IX[7] = {0, 4, 0, 2, 0, 1, 0};
	constexpr unsigned ADAM7_IY[7] = {0, 0, 4, 0, 2, 0, 1};
	constexpr unsigned ADAM7_DX[7] = {8, 8, 4, 4, 2, 2, 1};
	constexpr unsigned ADAM7_DY[7] = {8, 8, 8, 4, 4, 2, 2};

	auto sampleAt = [](unsigned x, unsigned y, unsigned c, unsigned depth, unsigned seed) -> unsigned {
		uint32_t v = (x * 73U + y * 137U + c * 53U + seed * 19U + 11U);
		v ^= v >> 7U;
		v *= 2246822519U;
		v ^= v >> 13U;
		const unsigned mask = (depth == 16U) ? 0xFFFFU : ((1U << depth) - 1U);
		return v & mask;
	};

	auto channelsFor = [](unsigned color) -> unsigned {
		switch (color) {
			case 0: return 1U;
			case 2: return 3U;
			case 3: return 1U;
			case 4: return 2U;
			case 6: return 4U;
			default: return 0U;
		}
	};

	struct Format { unsigned color; unsigned depth; };
	constexpr Format all_formats[] = {
		{0, 1}, {0, 2}, {0, 4}, {0, 8}, {0, 16},
		{2, 8}, {2, 16},
		{3, 1}, {3, 2}, {3, 4}, {3, 8},
		{4, 8}, {4, 16},
		{6, 8}, {6, 16},
	};

	struct Dim { unsigned w; unsigned h; };
	constexpr Dim dims[] = {
		{1, 1}, {3, 2}, {7, 5}, {13, 11}, {19, 17}, {37, 23}
	};

	auto verifyCase = [&](unsigned w, unsigned h, unsigned color, unsigned depth,
			unsigned interlace, int filter_mode, bool with_trns, unsigned seed) {
		const unsigned ch = channelsFor(color);
		const unsigned bpp = ch * depth;
		const unsigned max_sample = (depth == 16U) ? 0xFFFFU : ((1U << depth) - 1U);

		// Build palette for indexed images (and suggested palette on some truecolor cases).
		const size_t pal_entries = (color == 3U) ? (size_t{1} << depth) : 0U;
		Bytes plte_bytes(pal_entries * 3U);
		Bytes pal_rgba(256U * 4U, 0U);
		for (size_t i = 0; i < 256U; ++i) pal_rgba[i * 4U + 3U] = 255U;
		for (size_t i = 0; i < pal_entries; ++i) {
			const unsigned char r = static_cast<unsigned char>((i * 53U + seed * 7U + 17U) & 0xFFU);
			const unsigned char g = static_cast<unsigned char>((i * 97U + seed * 13U + 41U) & 0xFFU);
			const unsigned char b = static_cast<unsigned char>((i * 193U + seed * 29U + 83U) & 0xFFU);
			plte_bytes[i * 3U + 0U] = r;
			plte_bytes[i * 3U + 1U] = g;
			plte_bytes[i * 3U + 2U] = b;
			pal_rgba[i * 4U + 0U] = r;
			pal_rgba[i * 4U + 1U] = g;
			pal_rgba[i * 4U + 2U] = b;
		}
		Bytes trns_bytes;
		unsigned key_r = 0, key_g = 0, key_b = 0;
		if (with_trns) {
			if (color == 3U) {
				trns_bytes.resize(pal_entries);
				for (size_t i = 0; i < pal_entries; ++i) {
					trns_bytes[i] = static_cast<unsigned char>((i * 37U + 19U) & 0xFFU);
					pal_rgba[i * 4U + 3U] = trns_bytes[i];
				}
			} else if (color == 0U) {
				key_r = sampleAt(0, 0, 0, depth, seed);
				trns_bytes = {static_cast<unsigned char>(key_r >> 8U), static_cast<unsigned char>(key_r & 0xFFU)};
			} else if (color == 2U) {
				key_r = sampleAt(0, 0, 0, depth, seed);
				key_g = sampleAt(0, 0, 1, depth, seed);
				key_b = sampleAt(0, 0, 2, depth, seed);
				trns_bytes = {
					static_cast<unsigned char>(key_r >> 8U), static_cast<unsigned char>(key_r & 0xFFU),
					static_cast<unsigned char>(key_g >> 8U), static_cast<unsigned char>(key_g & 0xFFU),
					static_cast<unsigned char>(key_b >> 8U), static_cast<unsigned char>(key_b & 0xFFU),
				};
			}
		}

		// Reference packed native pixels (no per-row padding), RGBA8, and RGB8.
		const size_t total_pixels = static_cast<size_t>(w) * h;
		Bytes expected_native((total_pixels * bpp + 7U) / 8U, 0U);
		Bytes expected_rgba8(total_pixels * 4U);
		Bytes expected_rgb8(total_pixels * 3U);
		Bytes expected_rgba16;
		Bytes expected_rgb16;
		if (depth == 16U && (color == 0U || color == 4U)) {
			expected_rgba16.resize(total_pixels * 8U);
			expected_rgb16.resize(total_pixels * 6U);
		}

		auto packSample = [](Bytes& buf, size_t bit_pos, unsigned val, unsigned bits) {
			for (unsigned b = 0; b < bits; ++b) {
				const unsigned bit = (val >> (bits - 1U - b)) & 1U;
				if (bit) {
					const size_t bp = bit_pos + b;
					buf[bp >> 3U] = static_cast<unsigned char>(buf[bp >> 3U] | (1U << (7U - (bp & 7U))));
				}
			}
		};

		for (unsigned y = 0; y < h; ++y) {
			for (unsigned x = 0; x < w; ++x) {
				const size_t idx = static_cast<size_t>(y) * w + x;
				unsigned s[4] = {};
				for (unsigned c = 0; c < ch; ++c) {
					s[c] = sampleAt(x, y, c, depth, seed);
					if (depth < 8U) {
						packSample(expected_native, idx * bpp + c * depth, s[c], depth);
					} else if (depth == 8U) {
						expected_native[idx * ch + c] = static_cast<unsigned char>(s[c]);
					} else {
						expected_native[(idx * ch + c) * 2U + 0U] = static_cast<unsigned char>(s[c] >> 8U);
						expected_native[(idx * ch + c) * 2U + 1U] = static_cast<unsigned char>(s[c] & 0xFFU);
					}
				}
				unsigned char r = 0, g = 0, b = 0, a = 255;
				if (color == 0U) {
					const unsigned char v8 = (depth == 16U) ? static_cast<unsigned char>(s[0] >> 8U)
						: static_cast<unsigned char>((s[0] * 255U) / max_sample);
					r = g = b = v8;
					a = (with_trns && s[0] == key_r) ? 0U : 255U;
					if (depth == 16U) {
						const unsigned char gh = static_cast<unsigned char>(s[0] >> 8U);
						const unsigned char gl = static_cast<unsigned char>(s[0] & 0xFFU);
						const unsigned char aa = (with_trns && s[0] == key_r) ? 0U : 255U;
						expected_rgba16[idx * 8U + 0U] = expected_rgba16[idx * 8U + 2U] = expected_rgba16[idx * 8U + 4U] = gh;
						expected_rgba16[idx * 8U + 1U] = expected_rgba16[idx * 8U + 3U] = expected_rgba16[idx * 8U + 5U] = gl;
						expected_rgba16[idx * 8U + 6U] = expected_rgba16[idx * 8U + 7U] = aa;
						expected_rgb16[idx * 6U + 0U] = expected_rgb16[idx * 6U + 2U] = expected_rgb16[idx * 6U + 4U] = gh;
						expected_rgb16[idx * 6U + 1U] = expected_rgb16[idx * 6U + 3U] = expected_rgb16[idx * 6U + 5U] = gl;
					}
				} else if (color == 2U) {
					r = static_cast<unsigned char>(depth == 16U ? (s[0] >> 8U) : s[0]);
					g = static_cast<unsigned char>(depth == 16U ? (s[1] >> 8U) : s[1]);
					b = static_cast<unsigned char>(depth == 16U ? (s[2] >> 8U) : s[2]);
					a = (with_trns && s[0] == key_r && s[1] == key_g && s[2] == key_b) ? 0U : 255U;
				} else if (color == 3U) {
					r = pal_rgba[s[0] * 4U + 0U];
					g = pal_rgba[s[0] * 4U + 1U];
					b = pal_rgba[s[0] * 4U + 2U];
					a = pal_rgba[s[0] * 4U + 3U];
				} else if (color == 4U) {
					const unsigned char v8 = static_cast<unsigned char>(depth == 16U ? (s[0] >> 8U) : s[0]);
					r = g = b = v8;
					a = static_cast<unsigned char>(depth == 16U ? (s[1] >> 8U) : s[1]);
					if (depth == 16U) {
						const unsigned char gh = static_cast<unsigned char>(s[0] >> 8U);
						const unsigned char gl = static_cast<unsigned char>(s[0] & 0xFFU);
						const unsigned char ah = static_cast<unsigned char>(s[1] >> 8U);
						const unsigned char al = static_cast<unsigned char>(s[1] & 0xFFU);
						expected_rgba16[idx * 8U + 0U] = expected_rgba16[idx * 8U + 2U] = expected_rgba16[idx * 8U + 4U] = gh;
						expected_rgba16[idx * 8U + 1U] = expected_rgba16[idx * 8U + 3U] = expected_rgba16[idx * 8U + 5U] = gl;
						expected_rgba16[idx * 8U + 6U] = ah;
						expected_rgba16[idx * 8U + 7U] = al;
						expected_rgb16[idx * 6U + 0U] = expected_rgb16[idx * 6U + 2U] = expected_rgb16[idx * 6U + 4U] = gh;
						expected_rgb16[idx * 6U + 1U] = expected_rgb16[idx * 6U + 3U] = expected_rgb16[idx * 6U + 5U] = gl;
					}
				} else if (color == 6U) {
					r = static_cast<unsigned char>(depth == 16U ? (s[0] >> 8U) : s[0]);
					g = static_cast<unsigned char>(depth == 16U ? (s[1] >> 8U) : s[1]);
					b = static_cast<unsigned char>(depth == 16U ? (s[2] >> 8U) : s[2]);
					a = static_cast<unsigned char>(depth == 16U ? (s[3] >> 8U) : s[3]);
				}
				expected_rgba8[idx * 4U + 0U] = r;
				expected_rgba8[idx * 4U + 1U] = g;
				expected_rgba8[idx * 4U + 2U] = b;
				expected_rgba8[idx * 4U + 3U] = a;
				expected_rgb8[idx * 3U + 0U] = r;
				expected_rgb8[idx * 3U + 1U] = g;
				expected_rgb8[idx * 3U + 2U] = b;
			}
		}

		// Encode filtered scanlines (non-interlaced or Adam7).
		Bytes scanlines;
		if (interlace == 0U) {
			const size_t rb = (static_cast<size_t>(w) * bpp + 7U) / 8U;
			Bytes padded(rb * h, 0U);
			for (unsigned y = 0; y < h; ++y) {
				for (unsigned x = 0; x < w; ++x) {
					for (unsigned c = 0; c < ch; ++c) {
						const unsigned sv = sampleAt(x, y, c, depth, seed);
						if (depth < 8U) {
							packSample(padded, (static_cast<size_t>(y) * rb * 8U) + x * bpp + c * depth, sv, depth);
						} else if (depth == 8U) {
							padded[static_cast<size_t>(y) * rb + x * ch + c] = static_cast<unsigned char>(sv);
						} else {
							padded[static_cast<size_t>(y) * rb + (x * ch + c) * 2U + 0U] = static_cast<unsigned char>(sv >> 8U);
							padded[static_cast<size_t>(y) * rb + (x * ch + c) * 2U + 1U] = static_cast<unsigned char>(sv & 0xFFU);
						}
					}
				}
			}
			scanlines = refFilterPass(padded, w, h, bpp, filter_mode);
		} else {
			for (unsigned p = 0; p < 7U; ++p) {
				const unsigned pw = (w + ADAM7_DX[p] - ADAM7_IX[p] - 1U) / ADAM7_DX[p];
				const unsigned ph = (h + ADAM7_DY[p] - ADAM7_IY[p] - 1U) / ADAM7_DY[p];
				if (pw == 0 || ph == 0) continue;
				const size_t rb = (static_cast<size_t>(pw) * bpp + 7U) / 8U;
				Bytes pass_rows(rb * ph, 0U);
				for (unsigned py = 0; py < ph; ++py) {
					const unsigned sy = ADAM7_IY[p] + py * ADAM7_DY[p];
					for (unsigned px = 0; px < pw; ++px) {
						const unsigned sx = ADAM7_IX[p] + px * ADAM7_DX[p];
						for (unsigned c = 0; c < ch; ++c) {
							const unsigned sv = sampleAt(sx, sy, c, depth, seed);
							if (depth < 8U) {
								packSample(pass_rows, (static_cast<size_t>(py) * rb * 8U) + px * bpp + c * depth, sv, depth);
							} else if (depth == 8U) {
								pass_rows[static_cast<size_t>(py) * rb + px * ch + c] = static_cast<unsigned char>(sv);
							} else {
								pass_rows[static_cast<size_t>(py) * rb + (px * ch + c) * 2U + 0U] = static_cast<unsigned char>(sv >> 8U);
								pass_rows[static_cast<size_t>(py) * rb + (px * ch + c) * 2U + 1U] = static_cast<unsigned char>(sv & 0xFFU);
							}
						}
					}
				}
				const Bytes filtered = refFilterPass(pass_rows, pw, ph, bpp, filter_mode);
				scanlines.insert(scanlines.end(), filtered.begin(), filtered.end());
			}
		}

		Bytes png = makePng(w, h, depth, color, interlace, scanlines);
		Bytes extra;
		if (!plte_bytes.empty()) appendChunk(extra, {'P', 'L', 'T', 'E'}, plte_bytes);
		if (!trns_bytes.empty()) appendChunk(extra, {'t', 'R', 'N', 'S'}, trns_bytes);
		if (!extra.empty()) png.insert(png.begin() + 33, extra.begin(), extra.end());

		const std::string tag = "w=" + std::to_string(w) + " h=" + std::to_string(h) +
			" color=" + std::to_string(color) + " depth=" + std::to_string(depth) +
			" interlace=" + std::to_string(interlace) + " filter=" + std::to_string(filter_mode);

		// 1. Native decode (color_convert = 0)
		{
			lodepng_zlib_adapter::ScopedState st;
			lodepng_zlib_adapter::configureDecoder(st);
			st.decoder.color_convert = 0;
			unsigned dw = 0, dh = 0;
			Bytes got;
			requireTest(decodeToBytes(got, dw, dh, st, png) == 0 && dw == w && dh == h,
				tag + ": native decode failed.");
			requireTest(got == expected_native, tag + ": native pixels mismatched.");
		}
		// 2. RGBA8 decode
		{
			lodepng_zlib_adapter::ScopedState st;
			lodepng_zlib_adapter::configureDecoder(st);
			unsigned dw = 0, dh = 0;
			Bytes got;
			requireTest(decodeToBytes(got, dw, dh, st, png) == 0 && dw == w && dh == h,
				tag + ": RGBA8 decode failed.");
			requireTest(got == expected_rgba8, tag + ": RGBA8 pixels mismatched.");
		}
		// 3. RGB8 decode
		{
			lodepng_zlib_adapter::ScopedState st;
			lodepng_zlib_adapter::configureDecoder(st);
			st.info_raw.colortype = LCT_RGB;
			st.info_raw.bitdepth = 8;
			unsigned dw = 0, dh = 0;
			Bytes got;
			requireTest(decodeToBytes(got, dw, dh, st, png) == 0 && dw == w && dh == h,
				tag + ": RGB8 decode failed.");
			requireTest(got == expected_rgb8, tag + ": RGB8 pixels mismatched.");
		}
		// 4. 16-bit greyscale -> RGB16/RGBA16 conversion
		if (!expected_rgba16.empty()) {
			lodepng_zlib_adapter::ScopedState st_a, st_rgb;
			lodepng_zlib_adapter::configureDecoder(st_a);
			lodepng_zlib_adapter::configureDecoder(st_rgb);
			st_a.info_raw.colortype = LCT_RGBA;
			st_a.info_raw.bitdepth = 16;
			st_rgb.info_raw.colortype = LCT_RGB;
			st_rgb.info_raw.bitdepth = 16;
			unsigned dw = 0, dh = 0;
			Bytes got_a, got_rgb;
			requireTest(decodeToBytes(got_a, dw, dh, st_a, png) == 0 && got_a == expected_rgba16,
				tag + ": RGBA16 conversion pixels mismatched.");
			requireTest(decodeToBytes(got_rgb, dw, dh, st_rgb, png) == 0 && got_rgb == expected_rgb16,
				tag + ": RGB16 conversion pixels mismatched.");
		}
		// 5. Validation-only decode (out == nullptr) must succeed with matching dimensions.
		{
			lodepng_zlib_adapter::ScopedState st;
			lodepng_zlib_adapter::configureDecoder(st);
			st.decoder.color_convert = 0;
			unsigned dw = 0, dh = 0;
			requireTest(lodepng_decode(nullptr, &dw, &dh, &st, png.data(), png.size()) == 0 && dw == w && dh == h,
				tag + ": validation-only decode failed.");
		}
	};

	unsigned checked = 0;
	// Full filter sweep (0..4 + mixed) for every format at 19x17 (both non-interlaced and Adam7).
	for (const auto& fmt : all_formats) {
		for (unsigned interlace : {0U, 1U}) {
			for (int filter : {0, 1, 2, 3, 4, -1}) {
				const bool allow_trns = (fmt.color == 0U || fmt.color == 2U || fmt.color == 3U);
				verifyCase(19, 17, fmt.color, fmt.depth, interlace, filter, allow_trns && (filter == 4 || filter == -1), checked);
				++checked;
			}
		}
	}
	// Edge dimensions (empty Adam7 passes, odd packed rows, SIMD vector boundaries & tails)
	// across representative bytewidths (1, 2, 3, 4, 6, 8) and sub-byte depths (1, 2, 4).
	constexpr Format edge_formats[] = {
		{0, 1}, {0, 2}, {0, 4}, {0, 8}, {0, 16}, {2, 8}, {2, 16}, {3, 4}, {3, 8}, {4, 8}, {4, 16}, {6, 8}, {6, 16}
	};
	for (const auto& dim : dims) {
		for (const auto& fmt : edge_formats) {
			for (unsigned interlace : {0U, 1U}) {
				verifyCase(dim.w, dim.h, fmt.color, fmt.depth, interlace, -1, false, checked);
				++checked;
			}
		}
	}
	// Validation-only decode must still reject illegal filter bytes (error 36)
	// in both non-interlaced rows and late Adam7 passes.
	{
		Bytes bad_linear = makePng(5, 3, 8, 2, 0, [] {
			Bytes s(3U * (1U + 15U), 0U);
			s[2U * 16U] = 5U;
			return s;
		}());
		lodepng_zlib_adapter::ScopedState st;
		lodepng_zlib_adapter::configureDecoder(st);
		unsigned dw = 0, dh = 0;
		requireTest(lodepng_decode(nullptr, &dw, &dh, &st, bad_linear.data(), bad_linear.size()) == 36U,
			"Validation-only non-interlaced decode did not reject filter type 5.");

		// 5x5 grey1 Adam7 filtered length is 22 (passes: 2+2+2+4+2+6+4); put bad filter at start of pass 7 (offset 18).
		Bytes bad_adam7 = makePng(5, 5, 1, 0, 1, [] {
			Bytes s(22U, 0U);
			s[18U] = 7U;
			return s;
		}());
		lodepng_zlib_adapter::ScopedState st2;
		lodepng_zlib_adapter::configureDecoder(st2);
		requireTest(lodepng_decode(nullptr, &dw, &dh, &st2, bad_adam7.data(), bad_adam7.size()) == 36U,
			"Validation-only Adam7 decode did not reject illegal filter type in pass 7.");
	}
	std::cout << "[PASS] non-zero pixel decode verified across " << checked
		<< " filter/Adam7/format/dimension cases (including validation-only filter checks)\n";
}

} // namespace

extern "C" int __real_inflateInit_(z_streamp, const char*, int);
extern "C" int __wrap_inflateInit_(z_streamp stream, const char* version, int stream_size) {
	++streaming_calls;
	return __real_inflateInit_(stream, version, stream_size);
}

extern "C" libdeflate_decompressor* __real_libdeflate_alloc_decompressor();
extern "C" libdeflate_decompressor* __wrap_libdeflate_alloc_decompressor() {
	return force_alloc_failure ? nullptr : __real_libdeflate_alloc_decompressor();
}

int main() {
	try {
		checkGeometryBounds();
		checkPngRejectionAndSettings();
		checkHighCompressionFastPath();
		checkPaletteValidation();
		checkDirectAdapters();
		checkColorModeTrnsAndIdatOrdering();
		checkNonZeroFiltersAndAdam7();
		return 0;
	} catch (const std::exception& error) {
		std::cerr << "[FAIL] " << error.what() << '\n';
		return 1;
	}
}
