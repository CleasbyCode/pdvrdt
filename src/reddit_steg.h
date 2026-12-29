#pragma once

#include "common.h"
#include "encryption.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>

// Decoded, normalized carrier state for Reddit's metadata-free PNG path.
// The RGB samples are retained until encryption has completed so the final
// payload can be embedded without decoding or transcoding the cover twice.
struct RedditPngCarrier {
	vBytes rgb{};
	std::uint32_t width{};
	std::uint32_t height{};
	std::size_t payload_capacity{};
};

// Optional pre-IDAT metadata chunks and sample depth for encodeTruecolorPng().
struct TruecolorPngOptions {
	std::span<const Byte> color_metadata{};
	std::optional<std::array<std::uint16_t, 3>> trns_rgb{};
	Byte bit_depth{8};
};

// Encode a non-interlaced 8-bit or 16-bit RGB/RGBA image as a PNG with parallel
// row filtering and parallel zlib compression (single IDAT chunk), embedding any
// caller-validated pre-IDAT color metadata and optional RGB tRNS key in one pass.
[[nodiscard]] vBytes encodeTruecolorPng(
	std::span<const Byte> pixels,
	std::uint32_t width,
	std::uint32_t height,
	bool has_alpha,
	const TruecolorPngOptions& options = {});

// Decode the already validated pdvrdt cover to opaque RGB8 and calculate the
// exact adaptive (1,15,4) matrix-embedding carrier capacity. A stray IDAT
// appended by another tool is stripped from `png` in place. Pass the tRNS
// result of prepareCoverForRedditCarrier here. Capacity-only
// checks still validate every pixel but return an empty RGB buffer.
[[nodiscard]] RedditPngCarrier prepareRedditPngCarrier(vBytes& png,
	bool transparency, bool capacity_only, bool crc_verified = false);

// Embed a raw payload using the PNGSTEG1 carrier format and encode a
// non-interlaced, metadata-free RGB PNG using carrier version 4, keyed by
// `carrier_key` from deriveCarrierKeyFromRecoveryKey(), which uses Argon2id.
[[nodiscard]] vBytes embedRedditPngPayload(
	RedditPngCarrier& carrier,
	const CarrierKey& carrier_key,
	std::span<const Byte> payload);

// Decode an untrusted image for carrier recovery. Needs no secret, so recover
// runs it before asking for the KEY: nullopt for an image that cannot hold a
// carrier (transparency, too few samples), and decode failures throw. A stray
// trailing IDAT is stripped from `png` in place.
[[nodiscard]] std::optional<RedditPngCarrier> decodeRedditRecoveryCarrier(
	vBytes& png,
	bool crc_verified = false);

// Return nullopt for a carrier that does not decode under `recovery_key` (a
// wrong KEY, no carrier, or a carrier made before pdvrdt 6.0), or for a
// CRC-valid generic PNGSTEG1 carrier that is not a pdvrdt profile. Once a header
// is identified, structural or CRC failures are reported as corruption, and an
// unknown header version as an unsupported format. KDF failures propagate.
[[nodiscard]] std::optional<vBytes> extractRedditPngPayload(
	const RedditPngCarrier& carrier,
	const RecoveryKey& recovery_key);
