#pragma once

// Fast direct PNG decode for common non-interlaced covers/carriers with
// LodePNG fallback for all remaining color types, bit depths, Adam7, and errors.

#include "common.h"
#include "lodepng/lodepng.h"

#include <cstdlib>
#include <memory>
#include <optional>
#include <span>
#include <utility>

struct PngPixelFormat {
	LodePNGColorType type{LCT_RGBA};
	unsigned bit_depth{8};
};

// Move-only decoded pixel buffer that owns either a vBytes allocation (from the
// fast path) or a malloc-allocated LodePNG output buffer directly, avoiding a
// second full-image allocation and copy.
class DecodedPixels {
public:
	DecodedPixels() noexcept = default;
	explicit DecodedPixels(vBytes bytes) noexcept : vec_(std::move(bytes)) {}
	DecodedPixels(Byte* raw, std::size_t size) noexcept
		: raw_(raw), raw_size_(raw != nullptr ? size : 0U) {}

	DecodedPixels(const DecodedPixels&) = delete;
	DecodedPixels& operator=(const DecodedPixels&) = delete;

	DecodedPixels(DecodedPixels&& other) noexcept
		: vec_(std::move(other.vec_)),
		  raw_(std::move(other.raw_)),
		  raw_size_(std::exchange(other.raw_size_, 0U)) {}

	DecodedPixels& operator=(DecodedPixels&& other) noexcept {
		if (this != &other) {
			vec_ = std::move(other.vec_);
			raw_ = std::move(other.raw_);
			raw_size_ = std::exchange(other.raw_size_, 0U);
		}
		return *this;
	}

	[[nodiscard]] const Byte* data() const noexcept {
		return raw_ ? raw_.get() : vec_.data();
	}
	[[nodiscard]] std::size_t size() const noexcept {
		return raw_ ? raw_size_ : vec_.size();
	}
	[[nodiscard]] bool empty() const noexcept { return size() == 0U; }
	[[nodiscard]] std::span<const Byte> span() const noexcept { return {data(), size()}; }
	[[nodiscard]] Byte operator[](std::size_t index) const noexcept { return span()[index]; }
	operator std::span<const Byte>() const noexcept { return span(); }

	void reset() noexcept {
		raw_.reset();
		raw_size_ = 0U;
		vBytes{}.swap(vec_);
	}

	[[nodiscard]] vBytes takeVector() {
		if (raw_) {
			vBytes out(raw_.get(), raw_.get() + raw_size_);
			raw_.reset();
			raw_size_ = 0U;
			return out;
		}
		return std::move(vec_);
	}

private:
	struct FreeDeleter {
		void operator()(Byte* p) const noexcept { std::free(p); }
	};
	vBytes vec_{};
	std::unique_ptr<Byte, FreeDeleter> raw_{};
	std::size_t raw_size_{0U};
};

struct DecodedPng {
	DecodedPixels pixels{};
	unsigned width{};
	unsigned height{};
	std::optional<unsigned> trns_key{};  // first sample of a colour-key tRNS chunk
	bool stray_idat_removed{false};
};

// Decode `png` to `format`, or to its own pixel format if that is nullopt.
//
// A spare IDAT appended by another tool leaves bytes past the end of the PNG's
// own zlib stream, which the decoder refuses. They are provably not part of the
// picture, so they are dropped from `png`, in place, and it is decoded again
// rather than making the user re-save the file. That is done on the failure,
// not as a pre-pass: finding the end of the stream costs a full inflate, and a
// clean image should not pay for it.
[[nodiscard]] DecodedPng decodePng(
	vBytes& png,
	std::optional<PngPixelFormat> format,
	bool discard = false,
	bool crc_verified = false);
