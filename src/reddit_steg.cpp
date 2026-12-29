#include "reddit_steg.h"

#include "compression.h"
#include "encryption.h"
#include "io_utils.h"
#include "parallel.h"
#include "png_decode.h"
#include "png_utils.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <libdeflate.h>
#include <zlib.h>

namespace {

// Carrier keying.
//
// Every sample position and whitening bit derives from the carrier key, so
// finding the known header under a candidate key confirms that an image carries
// a payload. Version 4 keys ChaCha20 with a 256-bit key from Argon2id (see
// deriveCarrierKeyFromRecoveryKey): the Feistel round functions are tables of ChaCha20
// output and the whitening bits are ChaCha20 keystream, so there is no cheaper
// way to test a key than the Argon2 derivation itself. Carriers made before
// pdvrdt 6.0 (versions 1-3, keyed by a numeric PIN) are not read.
//
// Payload confidentiality is provided by secretstream with its separate,
// randomly salted Argon2id key.
constexpr auto CARRIER_MAGIC = std::to_array<Byte>({
	'P', 'N', 'G', 'S', 'T', 'E', 'G', '1'
});

constexpr Byte
	CARRIER_VERSION = 4,
	// Scheme 2: KeyedPermutation uses the next power-of-two domain rather than
	// the next even-power one.
	CARRIER_SCHEME  = 2;

// GROUP_SAMPLES = 15 carrier samples per 4-bit nibble, with at most one sample
// changed -- the F5/matrix-embedding reading of "(15,4)" (n samples, k bits),
// not the coding-theory (n,k) for the underlying Hamming code, which would be
// written (15,11). The syndrome is the XOR of the 1-based positions of the odd
// samples, so moving it to any target costs a single flip.
constexpr std::size_t
	HEADER_COPIES = 3,
	HEADER_SIZE   = 24,
	HEADER_BITS   = HEADER_SIZE * 8,
	HEADER_SLOTS  = HEADER_BITS * HEADER_COPIES,
	GROUP_SAMPLES = 15;

struct ChangeChoice {
	double cost{};
	Byte value{};
};

void writeLe32(Byte* data, std::uint32_t value) noexcept {
	data[0] = static_cast<Byte>(value);
	data[1] = static_cast<Byte>(value >> 8U);
	data[2] = static_cast<Byte>(value >> 16U);
	data[3] = static_cast<Byte>(value >> 24U);
}

[[nodiscard]] std::uint32_t readLe32(const Byte* data) noexcept {
	return
		static_cast<std::uint32_t>(data[0]) |
		(static_cast<std::uint32_t>(data[1]) << 8U) |
		(static_cast<std::uint32_t>(data[2]) << 16U) |
		(static_cast<std::uint32_t>(data[3]) << 24U);
}

// Separate ChaCha20 (IETF, RFC 8439) streams under the carrier key, told apart
// by their 96-bit nonce, each starting at block 0. The nonce still reads
// "PDVRDTv3": version 4 changed only the key derivation, and the nonce is part
// of the wire format.
enum class KeyStream : Byte { permutation = 1, header = 2, payload = 3, tie_break = 4 };

void chachaKeystream(
	std::span<const Byte, CarrierKey::BYTES> key,
	KeyStream stream,
	std::span<Byte> out) {
	if (out.empty()) {
		return;  // an empty span may carry a null pointer, which libsodium rejects
	}
	const std::array<Byte, crypto_stream_chacha20_ietf_NONCEBYTES> nonce{
		'P', 'D', 'V', 'R', 'D', 'T', 'v', '3', static_cast<Byte>(stream), 0, 0, 0
	};
	if (crypto_stream_chacha20_ietf(out.data(), out.size(), nonce.data(), key.data()) != 0) {
		throw std::runtime_error("Internal Error: Reddit carrier keystream failed.");
	}
}

// Portable exact unsigned division by a runtime 32-bit divisor for every
// dividend < 2^31 (max Reddit cover has 8192*8192 = 67M < 2^27 pixels).
// Replaces 64-bit runtime divq (35-88 cycles) with a 3-cycle multiply-shift.
struct FastDiv32 {
	std::uint64_t mult{1};
	unsigned shift{0};

	explicit FastDiv32(std::uint32_t d) noexcept {
		if (d > 1U) {
			shift = 31U + static_cast<unsigned>(std::bit_width(d - 1U));
			mult = ((std::uint64_t{1} << shift) + d - 1U) / d;
		}
	}

	[[nodiscard]] std::uint32_t div(std::uint32_t n) const noexcept {
		return static_cast<std::uint32_t>((static_cast<std::uint64_t>(n) * mult) >> shift);
	}
};

// Eight-round Feistel permutation over the smallest power-of-two domain
// containing the sample count. Cycle walking restricts that permutation to the
// exact RGB-sample range without allocating a carrier-index array.
//
// The halves are allowed to differ in width by one bit, so the domain is always
// the next power of two rather than the next *even* power. Rounding the bit
// count up to an even number (scheme 1) doubled the domain again whenever that
// count was odd, and cycle walking then ran ~4 iterations per lookup instead of
// ~2 -- a cliff an image could fall off by being one pixel wider.
//
// An odd bit count makes the two halves unequal, so their widths swap on every
// round: even rounds take the right_bits_-wide half and produce a
// left_bits_-wide one, odd rounds the reverse. The round count is even, which
// puts them back. The round is still invertible (right is carried across
// unchanged, left is recovered by XORing the same round function), so this
// remains a permutation of the whole domain. Where the bit count is even the
// halves are equal and the swap is a no-op.
class KeyedPermutation {
public:
	static constexpr std::size_t ROUNDS = 8;

	// Each round function is a table with one entry per possible input half,
	// filled from ChaCha20 -- a keyed random function rather than a fast mixer
	// of a small key. Round r's table occupies entries
	// [r * 2^right_bits_, (r + 1) * 2^right_bits_) of one keystream, read as
	// little-endian 32-bit words masked to the round's output width; odd rounds,
	// whose input is only left_bits_ wide, use the first 2^left_bits_ of theirs.
	// Stored as uint16_t (entries are at most 14 bits at 8192x8192 RGB, and fit
	// 16 bits up to 2^32 samples): 256 KiB at 8K, 128 KiB at 4K, fitting in L2.
	KeyedPermutation(std::uint64_t size, std::span<const Byte, CarrierKey::BYTES> key)
		: size_(size) {
		initGeometry();
		if (right_bits_ > 16U) {
			throw std::runtime_error("Internal Error: Reddit carrier sample domain exceeds permutation table width.");
		}
		table_stride_ = std::size_t{1} << right_bits_;
		tables_.resize(ROUNDS * table_stride_);
		vBytes keystream(tables_.size() * 4U);
		ScopedWipe keystream_wipe{keystream};
		chachaKeystream(key, KeyStream::permutation, keystream);
		for (std::size_t round = 0; round < ROUNDS; ++round) {
			const auto out_mask = static_cast<std::uint32_t>(roundMask(round));
			for (std::size_t i = 0; i < table_stride_; ++i) {
				const std::size_t entry = round * table_stride_ + i;
				tables_[entry] = static_cast<std::uint16_t>(
					readLe32(keystream.data() + entry * 4U) & out_mask);
			}
		}
	}

	// The tables are as good as the carrier key: they locate the payload.
	~KeyedPermutation() {
		if (!tables_.empty()) {
			sodium_memzero(tables_.data(), tables_.size() * sizeof(tables_[0]));
		}
	}
	KeyedPermutation(const KeyedPermutation&) = delete;
	KeyedPermutation& operator=(const KeyedPermutation&) = delete;

	// out[i] = permutation(first + i). Batched and run round-outer / sample-inner
	// so every round's 16-32 KiB table stays L1d-resident while all independent
	// lookups in the 64-element block overlap across cache misses.
	[[maybe_unused]] void map(std::uint64_t first, std::span<std::size_t> out) const {
		mapInto(first, out);
	}

	template<class Index>
	void mapInto(std::uint64_t first, std::span<Index> out) const {
		if (first > size_ || out.size() > size_ - first) {
			throw std::runtime_error("Internal Error: Reddit carrier index is out of range.");
		}
		constexpr std::size_t BLOCK = 64;
		std::array<std::uint32_t, BLOCK> lefts{};
		std::array<std::uint32_t, BLOCK> rights{};
		ScopedWipe lefts_wipe{lefts};
		ScopedWipe rights_wipe{rights};
		std::array<std::uint32_t, BLOCK> slots{};

		const std::uint16_t* const tbl = tables_.data();
		const std::size_t stride = table_stride_;
		const unsigned rbits = right_bits_;
		const auto lmask = static_cast<std::uint32_t>(left_mask_);
		const auto rmask = static_cast<std::uint32_t>(right_mask_);
		const std::uint64_t sz = size_;
		Index* const dst = out.data();
		const std::size_t count = out.size();

		for (std::size_t base = 0; base < count; base += BLOCK) {
			std::size_t pending = std::min(BLOCK, count - base);
			for (std::size_t i = 0; i < pending; ++i) {
				const std::uint64_t value = first + base + i;
				lefts[i] = static_cast<std::uint32_t>(value >> rbits);
				rights[i] = static_cast<std::uint32_t>(value & rmask);
				slots[i] = static_cast<std::uint32_t>(i);
			}
			while (pending != 0) {
				for (std::size_t round = 0; round < ROUNDS; round += 2) {
					const std::uint16_t* const t0 = tbl + round * stride;
					const std::uint16_t* const t1 = t0 + stride;
					for (std::size_t i = 0; i < pending; ++i) {
						const std::uint32_t r0 = rights[i];
						const std::uint32_t nr0 = (lefts[i] ^ t0[r0]) & lmask;
						const std::uint32_t nr1 = (r0 ^ t1[nr0]) & rmask;
						lefts[i] = nr0;
						rights[i] = nr1;
					}
				}
				// Branch-free compaction: every value is written to its slot, and
				// one still outside the domain is kept for another pass, whose
				// result then overwrites it.
				std::size_t kept = 0;
				for (std::size_t i = 0; i < pending; ++i) {
					const std::uint64_t value =
						(static_cast<std::uint64_t>(lefts[i]) << rbits) | rights[i];
					dst[base + slots[i]] = static_cast<Index>(value);
					lefts[kept] = lefts[i];
					rights[kept] = rights[i];
					slots[kept] = slots[i];
					kept += static_cast<std::size_t>(value >= sz);
				}
				pending = kept;
			}
		}
	}

private:
	void initGeometry() {
		if (size_ < 2) {
			throw std::runtime_error("Internal Error: Reddit carrier sample domain is too small.");
		}
		const auto bits = static_cast<unsigned>(std::bit_width(size_ - 1U));
		left_bits_  = bits / 2U;
		right_bits_ = bits - left_bits_;
		left_mask_  = (std::uint64_t{1} << left_bits_) - 1U;
		right_mask_ = (std::uint64_t{1} << right_bits_) - 1U;
	}

	[[nodiscard]] std::uint64_t roundMask(std::size_t round) const noexcept {
		return (round % 2U == 0U) ? left_mask_ : right_mask_;
	}

	std::vector<std::uint16_t> tables_{};
	std::size_t table_stride_{};
	std::uint64_t size_{};
	std::uint64_t left_mask_{};
	std::uint64_t right_mask_{};
	unsigned left_bits_{};
	unsigned right_bits_{};

	static_assert(ROUNDS % 2 == 0,
		"The half widths swap every round; an even round count is what puts them "
		"back before the halves are recombined.");
};

// Header and payload whitening: the header is XORed with 24 keystream bytes
// (bit i is bit 7 - i % 8 of byte i / 8) and each payload nibble with the
// matching nibble of a keystream as long as the payload.
class CarrierMasks {
public:
	explicit CarrierMasks(std::span<const Byte, CarrierKey::BYTES> key) {
		std::copy(key.begin(), key.end(), key_.begin());
		chachaKeystream(key_, KeyStream::header, header_);
	}

	~CarrierMasks() {
		sodium_memzero(key_.data(), key_.size());
		sodium_memzero(header_.data(), header_.size());
		if (!payload_.empty()) {
			sodium_memzero(payload_.data(), payload_.size());
		}
	}
	CarrierMasks(const CarrierMasks&) = delete;
	CarrierMasks& operator=(const CarrierMasks&) = delete;

	// The payload keystream is sized once the payload length is known.
	void preparePayload(std::size_t payload_size) {
		payload_.resize(payload_size);
		chachaKeystream(key_, KeyStream::payload, payload_);
	}

	[[nodiscard]] unsigned header(std::size_t bit_index) const noexcept {
		return (header_.data()[bit_index / 8U] >> (7U - (bit_index % 8U))) & 1U;
	}

	[[nodiscard]] const Byte* payloadData() const noexcept { return payload_.data(); }

private:
	std::array<Byte, CarrierKey::BYTES> key_{};
	std::array<Byte, HEADER_SIZE> header_{};
	vBytes payload_{};
};

// Conceal's tie-break between equally costly +1 and -1 changes. Recovery never
// reads it, so it only needs to be unbiased; it is indexed by carrier ordinal,
// the order samples are visited, so it is read sequentially rather than missing
// cache on every tie as a per-sample table did.
class TieBreakBits {
public:
	TieBreakBits(std::span<const Byte, CarrierKey::BYTES> key, std::size_t ordinals)
		: bits_((ordinals + 7U) / 8U) {
		chachaKeystream(key, KeyStream::tie_break, bits_);
	}
	~TieBreakBits() {
		if (!bits_.empty()) {
			sodium_memzero(bits_.data(), bits_.size());
		}
	}
	TieBreakBits(const TieBreakBits&) = delete;
	TieBreakBits& operator=(const TieBreakBits&) = delete;

	[[nodiscard]] bool takeHigher(std::size_t ordinal) const noexcept {
		return ((bits_.data()[ordinal / 8U] >> (ordinal % 8U)) & 1U) != 0U;
	}

private:
	vBytes bits_;
};

[[nodiscard]] std::size_t theoreticalCapacity(std::size_t rgb_samples) noexcept {
	if (rgb_samples <= HEADER_SLOTS) {
		return 0;
	}
	const std::size_t groups = (rgb_samples - HEADER_SLOTS) / GROUP_SAMPLES;
	return groups / 2U;
}

[[nodiscard]] std::array<Byte, HEADER_SIZE> makeHeader(std::span<const Byte> payload) {
	if (payload.size() > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
		throw std::runtime_error("Data File Size Error: Reddit carrier payload exceeds its format limit.");
	}

	std::array<Byte, HEADER_SIZE> header{};
	std::copy(CARRIER_MAGIC.begin(), CARRIER_MAGIC.end(), header.begin());
	header[8] = CARRIER_VERSION;
	header[9] = CARRIER_SCHEME;
	header[10] = static_cast<Byte>(HEADER_COPIES);
	header[11] = 0;
	writeLe32(header.data() + 12, static_cast<std::uint32_t>(payload.size()));
	writeLe32(header.data() + 16, pdvrdtCrc32Update(0, payload));
	writeLe32(
		header.data() + 20,
		pdvrdtCrc32Update(0, std::span<const Byte>(header).first(20)));
	return header;
}

[[nodiscard]] unsigned headerBit(
	const std::array<Byte, HEADER_SIZE>& header,
	std::size_t bit_index) noexcept {

	return (header[bit_index / 8U] >> (7U - (bit_index % 8U))) & 1U;
}

void setHeaderBit(
	std::array<Byte, HEADER_SIZE>& header,
	std::size_t bit_index,
	unsigned bit) noexcept {

	const Byte mask = static_cast<Byte>(1U << (7U - (bit_index % 8U)));
	if (bit != 0U) {
		header[bit_index / 8U] |= mask;
	} else {
		header[bit_index / 8U] &= static_cast<Byte>(~mask);
	}
}

// Per-pixel 3x3 sums of the activity map (edges replicated): the input to every
// sample's base cost. At most 9 * 255, so 16 bits hold it.
using ActivitySums = std::vector<std::uint16_t>;
constexpr std::size_t MAX_ACTIVITY_SUM = 9U * 255U;

[[gnu::noinline]] void computeActHsumRow(
	std::size_t width,
	const Byte* __restrict up,
	const Byte* __restrict mid,
	const Byte* __restrict down,
	Byte* __restrict act_row,
	std::uint16_t* __restrict hsum) noexcept {
	Byte* __restrict act = act_row + 1U;
	const auto score = [](int center, int first, int second) static noexcept {
		return (std::abs(center - first) + std::abs(center - second) + std::abs(first - second)) / 3;
	};
	for (std::size_t x = 0; x < width; ++x) {
		const std::size_t p = x + 1U;
		const int center = mid[p];
		const int horizontal = score(center, mid[p - 1U], mid[p + 1U]);
		const int vertical = score(center, up[p], down[p]);
		const int diagonal_down = score(center, up[p - 1U], down[p + 1U]);
		const int diagonal_up = score(center, up[p + 1U], down[p - 1U]);
		int lowest = horizontal < vertical ? horizontal : vertical;
		const int diag = diagonal_down < diagonal_up ? diagonal_down : diagonal_up;
		if (diag < lowest) lowest = diag;
		act[x] = static_cast<Byte>(lowest < 255 ? lowest : 255);
	}
	act_row[0] = act_row[1];
	act_row[width + 1U] = act_row[width];
	const Byte* __restrict padded = act_row;
	for (std::size_t x = 0; x < width; ++x) {
		hsum[x] = static_cast<std::uint16_t>(padded[x] + padded[x + 1U] + padded[x + 2U]);
	}
}

// Activity is the smallest of four directional luminance differences around a
// pixel (edges replicated); its 3x3 sum is what the cost needs, so only the
// sums are kept. Fused into one strip pass per worker using 3-row rolling
// luma and horizontal-summed activity ring buffers (~40 KiB/thread, L1/L2
// resident), eliminating full-frame luma and activity allocations (-32 MiB at
// 4K, -128 MiB at 8K).
[[nodiscard]] ActivitySums buildActivitySums(
	const RedditPngCarrier& carrier,
	WorkerTeam& team,
	unsigned threads) {
	if (carrier.width > static_cast<std::uint32_t>(std::numeric_limits<int>::max()) ||
		carrier.height > static_cast<std::uint32_t>(std::numeric_limits<int>::max())) {
		throw std::runtime_error("Image Size Error: Reddit carrier dimensions are too large.");
	}
	const std::size_t width = carrier.width;
	const std::size_t height = carrier.height;
	const std::size_t pixels = checkedMulSize(
		width, height, "Image Size Error: Reddit carrier pixel count overflow.");
	if (pixels == 0 || carrier.rgb.size() != pixels * 3U) {
		throw std::runtime_error("Internal Error: Reddit carrier geometry mismatch.");
	}
	constexpr std::size_t MIN_ROWS = 64;

	ActivitySums sums(pixels);
	const Byte* const rgb_all = carrier.rgb.data();
	std::uint16_t* const sums_all = sums.data();

	team.run(height, MIN_ROWS, threads, [&](std::size_t first_row, std::size_t end_row) {
		// Each luma/activity row has 1 replicated pixel on the left and right so
		// the inner loops are completely branch-free and auto-vectorize cleanly.
		std::vector<Byte> luma_ring(3U * (width + 2U));
		std::vector<std::uint16_t> hsum_ring(3U * width);
		std::vector<Byte> act_row(width + 2U);

		const auto lumaSlot = [&](std::size_t slot) noexcept {
			return luma_ring.data() + (slot % 3U) * (width + 2U);
		};
		const auto hsumSlot = [&](std::size_t slot) noexcept {
			return hsum_ring.data() + (slot % 3U) * width;
		};
		const auto clampY = [&](std::ptrdiff_t row) noexcept -> std::size_t {
			if (row < 0) return 0;
			if (static_cast<std::size_t>(row) >= height) return height - 1U;
			return static_cast<std::size_t>(row);
		};
		const auto computeLuma = [&](std::size_t sy, Byte* __restrict dst) noexcept {
			const Byte* __restrict rgb = rgb_all + sy * width * 3U;
			for (std::size_t x = 0; x < width; ++x, rgb += 3) {
				dst[x + 1U] = static_cast<Byte>((77U * rgb[0] + 150U * rgb[1] + 29U * rgb[2] + 128U) >> 8U);
			}
			dst[0] = dst[1];
			dst[width + 1U] = dst[width];
		};

		const std::size_t ay_first = first_row > 0 ? first_row - 1U : 0;
		computeLuma(clampY(static_cast<std::ptrdiff_t>(ay_first) - 1), lumaSlot(0));
		computeLuma(ay_first, lumaSlot(1));
		computeLuma(clampY(static_cast<std::ptrdiff_t>(ay_first) + 1), lumaSlot(2));

		std::size_t luma_base = 0;
		const auto advanceAct = [&](std::size_t ay, std::uint16_t* dst) noexcept {
			if (ay > ay_first) {
				computeLuma(clampY(static_cast<std::ptrdiff_t>(ay) + 1), lumaSlot(luma_base));
				luma_base = (luma_base + 1U) % 3U;
			}
			computeActHsumRow(width, lumaSlot(luma_base), lumaSlot(luma_base + 1U),
				lumaSlot(luma_base + 2U), act_row.data(), dst);
		};

		std::size_t last_ay = static_cast<std::size_t>(-1);
		for (std::size_t s = 0; s < 3U; ++s) {
			const std::size_t ay = clampY(
				static_cast<std::ptrdiff_t>(first_row) + static_cast<std::ptrdiff_t>(s) - 1);
			if (ay == last_ay) {
				std::memcpy(hsumSlot(s), hsumSlot(s - 1U), width * sizeof(std::uint16_t));
			} else {
				advanceAct(ay, hsumSlot(s));
				last_ay = ay;
			}
		}

		std::size_t hbase = 0;
		for (std::size_t y = first_row; y < end_row; ++y) {
			if (y > first_row) {
				if (y + 1U < height) {
					advanceAct(y + 1U, hsumSlot(hbase));
				} else {
					std::memcpy(hsumSlot(hbase), hsumSlot(hbase + 2U), width * sizeof(std::uint16_t));
				}
				hbase = (hbase + 1U) % 3U;
			}
			const std::uint16_t* __restrict r0 = hsumSlot(hbase);
			const std::uint16_t* __restrict r1 = hsumSlot(hbase + 1U);
			const std::uint16_t* __restrict r2 = hsumSlot(hbase + 2U);
			std::uint16_t* __restrict out = sums_all + y * width;
			for (std::size_t x = 0; x < width; ++x) {
				out[x] = static_cast<std::uint16_t>(r0[x] + r1[x] + r2[x]);
			}
		}
	});
	return sums;
}

[[maybe_unused]] [[nodiscard]] ActivitySums buildActivitySums(const RedditPngCarrier& carrier, unsigned threads = workerCount()) {
	WorkerTeam team;
	return buildActivitySums(carrier, team, threads);
}

constexpr std::array<double, 3> CHANNEL_WEIGHT = {1.05, 1.25, 0.90};

// 1 + 256 / (mean activity + 4) for every possible 3x3 sum, built lazily once
// so the binary carries zero static lookup-table .rodata (saving 55 KiB) while
// keeping the 18 KiB table L1d-resident during embedding. Multiplying by
// CHANNEL_WEIGHT[channel] at lookup is bit-for-bit identical to storing all 3
// scaled tables.
[[nodiscard]] const std::vector<double>& baseCostTable() {
	static const std::vector<double> table = [] {
		std::vector<double> values(MAX_ACTIVITY_SUM + 1U);
		for (std::size_t sum = 0; sum <= MAX_ACTIVITY_SUM; ++sum) {
			const double local_activity = static_cast<double>(sum) / 9.0;
			values[sum] = 1.0 + 256.0 / (local_activity + 4.0);
		}
		return values;
	}();
	return table;
}

// The cost of changing one carrier sample by -1 or +1: a base cost from local
// image activity and channel sensitivity, plus how far the new value would sit
// from the same channel of its eight neighbours (edges replicated). Reads the
// carrier as it is being changed, so earlier changes count.
class SampleCoster {
public:
	SampleCoster(const RedditPngCarrier& carrier, const ActivitySums& sums)
		: rgb_(carrier.rgb.data()),
		  sums_(sums.data()),
		  base_(baseCostTable().data()),
		  width_(carrier.width),
		  height_(carrier.height),
		  row_bytes_(static_cast<std::size_t>(carrier.width) * 3U),
		  rgb_size_(carrier.rgb.size()),
		  div_width_(carrier.width) {
		if (sums.size() * 3U != carrier.rgb.size() || sums.size() >= (std::size_t{1} << 31)) {
			throw std::runtime_error("Internal Error: Reddit carrier cost map mismatch.");
		}
	}

	[[nodiscard]] ChangeChoice choose(std::size_t sample, bool tie_takes_higher) const noexcept {
		const std::size_t pixel = sample / 3U;
		const std::size_t channel = sample - pixel * 3U;
		const std::size_t y = static_cast<std::size_t>(div_width_.div(static_cast<std::uint32_t>(pixel)));
		const std::size_t x = pixel - y * width_;
		const double base_cost = base_[sums_[pixel]] * CHANNEL_WEIGHT[channel];

		const Byte* const mid_c = rgb_ + sample;
		const int original = *mid_c;
		int neighbours[8];
		if (x > 0 && x + 1U < width_ && y > 0 && y + 1U < height_) [[likely]] {
			const Byte* const up_c = mid_c - row_bytes_;
			const Byte* const down_c = mid_c + row_bytes_;
			neighbours[0] = up_c[-3];   neighbours[1] = up_c[0];   neighbours[2] = up_c[3];
			neighbours[3] = mid_c[-3];                             neighbours[4] = mid_c[3];
			neighbours[5] = down_c[-3]; neighbours[6] = down_c[0]; neighbours[7] = down_c[3];
		} else {
			const std::size_t left = (x > 0 ? x - 1U : 0) * 3U;
			const std::size_t centre = x * 3U;
			const std::size_t right = (x + 1U < width_ ? x + 1U : x) * 3U;
			const Byte* const up = rgb_ + (y > 0 ? y - 1U : 0) * row_bytes_ + channel;
			const Byte* const mid = rgb_ + y * row_bytes_ + channel;
			const Byte* const down = rgb_ + (y + 1U < height_ ? y + 1U : y) * row_bytes_ + channel;
			neighbours[0] = up[left];   neighbours[1] = up[centre];   neighbours[2] = up[right];
			neighbours[3] = mid[left];                                neighbours[4] = mid[right];
			neighbours[5] = down[left]; neighbours[6] = down[centre]; neighbours[7] = down[right];
		}

		// Exact identity for every neighbour n:
		//   |orig - 1 - n| = |orig - n| + 1 - 2*(n < orig)
		//   |orig + 1 - n| = |orig - n| + 1 - 2*(n > orig)
		// Because base_cost <= 81.25 and 1/512 = 2^-9 is exact in IEEE-754
		// double, base_cost + total/512 preserves the strict ordering of total.
		unsigned sum_abs = 0;
		unsigned less_count = 0;
		unsigned greater_count = 0;
		for (const int neighbour : neighbours) {
			const int diff = original - neighbour;
			sum_abs += static_cast<unsigned>(diff < 0 ? -diff : diff);
			less_count += static_cast<unsigned>(neighbour < original);
			greater_count += static_cast<unsigned>(neighbour > original);
		}
		const unsigned lower_total = sum_abs + 8U - 2U * less_count;
		const unsigned higher_total = sum_abs + 8U - 2U * greater_count;

		// -1 is considered first and +1 replaces it only when cheaper, or when
		// equally cheap and the tie-break says so.
		if (original == 0) {
			return {.cost = base_cost + static_cast<double>(higher_total) / 512.0, .value = Byte{1}};
		}
		if (original < 255 &&
			(higher_total < lower_total || (higher_total == lower_total && tie_takes_higher))) {
			return {
				.cost = base_cost + static_cast<double>(higher_total) / 512.0,
				.value = static_cast<Byte>(original + 1)
			};
		}
		return {
			.cost = base_cost + static_cast<double>(lower_total) / 512.0,
			.value = static_cast<Byte>(original - 1)
		};
	}

	// Issues the cache misses a sample's costing will take (excluding rgb[sample]
	// itself when already read for syndrome calculation).
	void prefetchNeighboursAndSum(std::size_t sample) const noexcept {
		const Byte* const base = rgb_ + sample;
		if (sample >= row_bytes_) {
			__builtin_prefetch(base - row_bytes_, 0, 1);
		}
		if (sample + row_bytes_ < rgb_size_) {
			__builtin_prefetch(base + row_bytes_, 0, 1);
		}
		__builtin_prefetch(sums_ + sample / 3U, 0, 1);
	}

	// Issues the cache misses a group's costing will take, so they overlap.
	void prefetch(std::span<const std::uint32_t> samples) const noexcept {
		for (const std::size_t sample : samples) {
			__builtin_prefetch(rgb_ + sample, 0, 1);
			prefetchNeighboursAndSum(sample);
		}
	}

private:
	const Byte* rgb_;
	const std::uint16_t* sums_;
	const double* base_;
	std::size_t width_;
	std::size_t height_;
	std::size_t row_bytes_;
	std::size_t rgb_size_;
	FastDiv32 div_width_;
};

void embedHeader(
	RedditPngCarrier& carrier,
	const SampleCoster& coster,
	const KeyedPermutation& permutation,
	const CarrierMasks& masks,
	const TieBreakBits& ties,
	const std::array<Byte, HEADER_SIZE>& header) {

	std::array<std::uint32_t, HEADER_SLOTS> samples{};
	ScopedWipe samples_wipe{samples};
	permutation.mapInto(0, std::span<std::uint32_t>(samples));
	for (std::size_t bit = 0; bit < HEADER_BITS; ++bit) {
		const unsigned target = headerBit(header, bit) ^ masks.header(bit);
		for (std::size_t copy = 0; copy < HEADER_COPIES; ++copy) {
			const std::size_t ordinal = bit * HEADER_COPIES + copy;
			const std::size_t sample = samples[ordinal];
			if ((carrier.rgb[sample] & 1U) != target) {
				carrier.rgb[sample] = coster.choose(sample, ties.takeHigher(ordinal)).value;
			}
		}
	}
}

// Groups whose sample positions are resolved per batched permutation call.
constexpr std::size_t GROUPS_PER_BATCH = 256;

// The samples to change so that a group's syndrome moves by `delta`: the one
// sample `delta` names, or two whose positions XOR to `delta` if together they
// cost less (the cheapest such pair; the earlier pair on a tie). GROUP_SAMPLES
// marks "none": both are none when delta is zero.
struct ChangePair {
	std::uint8_t first{static_cast<std::uint8_t>(GROUP_SAMPLES)};
	std::uint8_t second{static_cast<std::uint8_t>(GROUP_SAMPLES)};
};

// Every non-zero delta in 1..15 has exactly 7 unordered 1-based pairs (a, b)
// with a < b and (a ^ b) == delta. Precomputed in ascending `a` order so ties
// match the original loop identically without branches.
constexpr auto DELTA_PAIRS = [] {
	std::array<std::array<std::pair<std::uint8_t, std::uint8_t>, 7>, 16> table{};
	for (unsigned delta = 1; delta < 16U; ++delta) {
		std::size_t slot = 0;
		for (unsigned first_index = 1; first_index <= 15U; ++first_index) {
			const unsigned second_index = first_index ^ delta;
			if (second_index >= 1U && second_index <= 15U && first_index < second_index) {
				table[delta][slot++] = {
					static_cast<std::uint8_t>(first_index - 1U),
					static_cast<std::uint8_t>(second_index - 1U),
				};
			}
		}
	}
	return table;
}();

[[nodiscard]] ChangePair cheapestChangeFromCosts(const double* __restrict costs, unsigned delta) noexcept {
	if (delta == 0U) {
		return {};
	}
	const auto single = static_cast<std::uint8_t>(delta - 1U);
	double best_cost = costs[single];
	ChangePair pair{.first = single};
	const auto* const pairs = DELTA_PAIRS[delta].data();
	for (std::size_t i = 0; i < 7U; ++i) {
		const auto [a, b] = pairs[i];
		const double pair_cost = costs[a] + costs[b];
		if (pair_cost < best_cost) {
			best_cost = pair_cost;
			pair = {.first = a, .second = b};
		}
	}
	return pair;
}

// The one-thread form of embedPayload(): each group is costed and committed in
// turn, with no speculation to check. Same decisions, same output.
void embedPayloadSerial(
	RedditPngCarrier& carrier,
	const SampleCoster& coster,
	const KeyedPermutation& permutation,
	const CarrierMasks& masks,
	const TieBreakBits& ties,
	std::span<const Byte> payload) {

	const std::size_t nibble_count = payload.size() * 2U;
	// The positions locate the payload, as the permutation's tables do.
	std::vector<std::uint32_t> positions(std::min(nibble_count, GROUPS_PER_BATCH) * GROUP_SAMPLES);
	ScopedWipe positions_wipe{positions};
	Byte* const rgb = carrier.rgb.data();
	const Byte* const pay_ptr = payload.data();
	const Byte* const mask_ptr = masks.payloadData();

	for (std::size_t batch_start = 0; batch_start < nibble_count; batch_start += GROUPS_PER_BATCH) {
		const std::size_t batch_groups = std::min(GROUPS_PER_BATCH, nibble_count - batch_start);
		const std::span<std::uint32_t> batch = std::span(positions).first(batch_groups * GROUP_SAMPLES);
		permutation.mapInto(HEADER_SLOTS + batch_start * GROUP_SAMPLES, batch);
		coster.prefetch(batch.first(GROUP_SAMPLES));

		for (std::size_t in_batch = 0; in_batch < batch_groups; ++in_batch) {
			const std::size_t group = batch_start + in_batch;
			const std::size_t first_ordinal = HEADER_SLOTS + group * GROUP_SAMPLES;
			// Raw pointers: the permutation only yields indices inside the carrier.
			const std::uint32_t* const samples = batch.data() + in_batch * GROUP_SAMPLES;
			if (in_batch + 1U < batch_groups) {
				coster.prefetch(batch.subspan((in_batch + 1U) * GROUP_SAMPLES, GROUP_SAMPLES));
			}
			unsigned syndrome = 0;
			for (std::size_t position = 0; position < GROUP_SAMPLES; ++position) {
				syndrome ^= (rgb[samples[position]] & 1U) * static_cast<unsigned>(position + 1U);
			}
			const unsigned nibble = (group & 1U) == 0U
				? static_cast<unsigned>(pay_ptr[group / 2U] >> 4U)
				: static_cast<unsigned>(pay_ptr[group / 2U] & 0x0fU);
			const unsigned mask = (group & 1U) == 0U
				? static_cast<unsigned>(mask_ptr[group / 2U] >> 4U)
				: static_cast<unsigned>(mask_ptr[group / 2U] & 0x0fU);
			const unsigned delta = syndrome ^ nibble ^ mask;
			if (delta == 0U) {
				continue;
			}
			double costs[GROUP_SAMPLES];
			Byte values[GROUP_SAMPLES];
			for (std::size_t position = 0; position < GROUP_SAMPLES; ++position) {
				const ChangeChoice choice = coster.choose(
					samples[position], ties.takeHigher(first_ordinal + position));
				costs[position] = choice.cost;
				values[position] = choice.value;
			}
			const ChangePair pair = cheapestChangeFromCosts(costs, delta);
			if (pair.first != GROUP_SAMPLES) {
				rgb[samples[pair.first]] = values[pair.first];
			}
			if (pair.second != GROUP_SAMPLES) {
				rgb[samples[pair.second]] = values[pair.second];
			}
		}
	}
}

// Marks of carrier samples whose costing may have changed since a speculative
// pass read them. Changing sample s can alter the costing of s itself and of
// the same channel in the eight pixels around it -- the only carrier values a
// costing reads -- so a change marks that 3x3 block for its channel. One bit
// per sample.
class StaleSamples {
public:
	StaleSamples(std::size_t samples, std::size_t width, std::size_t height)
		: bits_((samples + 63U) / 64U),
		  width_(width),
		  height_(height),
		  div_width_(static_cast<std::uint32_t>(width)) {}

	[[nodiscard]] bool test(std::size_t sample) const noexcept {
		return ((bits_.data()[sample >> 6U] >> (sample & 63U)) & 1U) != 0U;
	}

	void prefetch(std::size_t sample) const noexcept {
		__builtin_prefetch(bits_.data() + (sample >> 6U), 0, 1);
	}

	void clear() noexcept { sodium_memzero(bits_.data(), bits_.size() * sizeof(bits_[0])); }
	~StaleSamples() { clear(); }

	void markAround(std::size_t sample) noexcept {
		const std::size_t pixel = sample / 3U;
		const std::size_t channel = sample - pixel * 3U;
		const std::size_t y = static_cast<std::size_t>(div_width_.div(static_cast<std::uint32_t>(pixel)));
		const std::size_t x = pixel - y * width_;
		const std::size_t y_end = std::min(y + 1U, height_ - 1U);
		const std::size_t x_end = std::min(x + 1U, width_ - 1U);
		std::uint64_t* const bits = bits_.data();
		for (std::size_t ny = y > 0 ? y - 1U : 0; ny <= y_end; ++ny) {
			const std::size_t row = ny * width_;
			for (std::size_t nx = x > 0 ? x - 1U : 0; nx <= x_end; ++nx) {
				const std::size_t target = (row + nx) * 3U + channel;
				bits[target >> 6U] |= std::uint64_t{1} << (target & 63U);
			}
		}
	}

private:
	std::vector<std::uint64_t> bits_;
	std::size_t width_;
	std::size_t height_;
	FastDiv32 div_width_;
};

// Embed the payload nibbles, a group of 15 samples per nibble, changing at
// most two samples a group.
//
// The work is memory-bound: the permutation deliberately scatters a group's
// samples across the whole image, so each costing stalls on cold cache lines.
// The groups are therefore taken a chunk at a time, and for every group in the
// chunk the sample positions, the 15 costings and the current syndrome are
// worked out in parallel against the carrier as it stands. The decisions are
// then committed strictly in group order on this thread. A group whose samples
// were marked stale by a change committed earlier in the same chunk has those
// costings redone first, so every decision is made on
// exactly the carrier the one-group-at-a-time algorithm would see, and the
// output does not depend on the thread count. Marks are rare -- a chunk's
// changes touch a small fraction of a large carrier -- so most groups commit
// as costed from a compact 5-byte HotGroup record without touching the 136-byte
// ColdGroup cost/value table.
void embedPayload(
	RedditPngCarrier& carrier,
	const SampleCoster& coster,
	const KeyedPermutation& permutation,
	const CarrierMasks& masks,
	const TieBreakBits& ties,
	std::span<const Byte> payload,
	WorkerTeam& team,
	unsigned threads) {

	const std::size_t nibble_count = checkedMulSize(
		payload.size(), 2, "Data File Size Error: Reddit payload size overflow.");
	if (nibble_count == 0) {
		return;
	}
	if (threads <= 1) {
		embedPayloadSerial(carrier, coster, permutation, masks, ties, payload);
		return;
	}

	// A chunk is sized against the carrier so that the share of stale samples
	// stays near 1%: each committed change marks up to nine.
	constexpr std::size_t MAX_CHUNK_GROUPS = 32768;
	const std::size_t chunk_groups = std::min(nibble_count,
		std::clamp(carrier.rgb.size() / 1024U, GROUPS_PER_BATCH, MAX_CHUNK_GROUPS));

	// Hot/cold split: ~96.6% of groups commit with no stale samples and only
	// read the 5-byte HotGroup (~160 KiB/chunk, L2-resident). ColdGroup is
	// touched during commit only on the rare stale groups.
	struct HotGroup {
		Byte delta;
		std::uint8_t first;
		std::uint8_t second;
		Byte val_first;
		Byte val_second;
	};
	struct ColdGroup {
		double costs[GROUP_SAMPLES];
		Byte values[GROUP_SAMPLES];
	};

	std::vector<std::uint32_t> positions(chunk_groups * GROUP_SAMPLES);
	ScopedWipe positions_wipe{positions};
	auto hot_storage = std::make_unique_for_overwrite<HotGroup[]>(chunk_groups);
	auto cold_storage = std::make_unique_for_overwrite<ColdGroup[]>(chunk_groups);
	StaleSamples stale(carrier.rgb.size(), carrier.width, carrier.height);
	Byte* const rgb = carrier.rgb.data();
	const Byte* const pay_ptr = payload.data();
	const Byte* const mask_ptr = masks.payloadData();
	HotGroup* const hot_ptr = hot_storage.get();
	ColdGroup* const cold_ptr = cold_storage.get();
	std::uint32_t* const pos_ptr = positions.data();

	for (std::size_t chunk_start = 0; chunk_start < nibble_count; chunk_start += chunk_groups) {
		const std::size_t groups = std::min(chunk_groups, nibble_count - chunk_start);

		// Speculate: positions, syndromes and costings, reading the carrier only.
		team.run(groups, GROUPS_PER_BATCH, threads, [&](std::size_t begin, std::size_t end) {
			for (std::size_t batch_start = begin; batch_start < end; batch_start += GROUPS_PER_BATCH) {
				const std::size_t batch_groups = std::min(GROUPS_PER_BATCH, end - batch_start);
				const std::span<std::uint32_t> batch =
					std::span(positions).subspan(batch_start * GROUP_SAMPLES, batch_groups * GROUP_SAMPLES);
				permutation.mapInto(HEADER_SLOTS + (chunk_start + batch_start) * GROUP_SAMPLES, batch);
				coster.prefetch(batch.first(GROUP_SAMPLES));

				for (std::size_t in_batch = 0; in_batch < batch_groups; ++in_batch) {
					const std::size_t index = batch_start + in_batch;
					const std::size_t group = chunk_start + index;
					const std::size_t first_ordinal = HEADER_SLOTS + group * GROUP_SAMPLES;
					// Raw pointers: the permutation only yields indices inside the carrier.
					const std::uint32_t* const samples = pos_ptr + index * GROUP_SAMPLES;
					if (in_batch + 1U < batch_groups) {
						coster.prefetch(batch.subspan((in_batch + 1U) * GROUP_SAMPLES, GROUP_SAMPLES));
					}

					unsigned syndrome = 0;
					for (std::size_t position = 0; position < GROUP_SAMPLES; ++position) {
						syndrome ^= (rgb[samples[position]] & 1U) * static_cast<unsigned>(position + 1U);
					}
					const unsigned nibble = (group & 1U) == 0U
						? static_cast<unsigned>(pay_ptr[group >> 1U] >> 4U)
						: static_cast<unsigned>(pay_ptr[group >> 1U] & 15U);
					const unsigned mask = (group & 1U) == 0U
						? static_cast<unsigned>(mask_ptr[group >> 1U] >> 4U)
						: static_cast<unsigned>(mask_ptr[group >> 1U] & 15U);
					const unsigned delta = syndrome ^ nibble ^ mask;
					if (delta == 0U) {
						hot_ptr[index] = {
							0,
							static_cast<std::uint8_t>(GROUP_SAMPLES),
							static_cast<std::uint8_t>(GROUP_SAMPLES),
							0,
							0,
						};
						continue;
					}

					ColdGroup& group_cold = cold_ptr[index];
					for (std::size_t position = 0; position < GROUP_SAMPLES; ++position) {
						const ChangeChoice choice = coster.choose(
							samples[position], ties.takeHigher(first_ordinal + position));
						group_cold.costs[position] = choice.cost;
						group_cold.values[position] = choice.value;
					}
					const ChangePair pair = cheapestChangeFromCosts(group_cold.costs, delta);
					hot_ptr[index] = {
						static_cast<Byte>(delta),
						pair.first,
						pair.second,
						group_cold.values[pair.first],
						pair.second != GROUP_SAMPLES ? group_cold.values[pair.second] : Byte{0},
					};
				}
			}
		});

		// Commit, in group order, prefetching the stale bitset and target pixels
		// ahead to overlap random DRAM/L3 misses.
		constexpr std::size_t COMMIT_PREFETCH = 6;
		for (std::size_t index = 0; index < groups; ++index) {
			if (index + COMMIT_PREFETCH < groups) {
				const HotGroup& ahead = hot_ptr[index + COMMIT_PREFETCH];
				if (ahead.delta != 0U) {
					const std::uint32_t* const ahead_samples =
						pos_ptr + (index + COMMIT_PREFETCH) * GROUP_SAMPLES;
					for (std::size_t position = 0; position < GROUP_SAMPLES; ++position) {
						stale.prefetch(ahead_samples[position]);
					}
					__builtin_prefetch(rgb + ahead_samples[ahead.first], 1, 1);
					if (ahead.second != GROUP_SAMPLES) {
						__builtin_prefetch(rgb + ahead_samples[ahead.second], 1, 1);
					}
				}
			}

			// The permutation never repeats a sample. Earlier groups can
			// change neighbouring costs, but never this group's syndrome.
			const HotGroup hg = hot_ptr[index];
			if (hg.delta == 0U) {
				continue;
			}
			const std::uint32_t* const samples = pos_ptr + index * GROUP_SAMPLES;

			unsigned stale_mask = 0;
			for (std::size_t position = 0; position < GROUP_SAMPLES; ++position) {
				stale_mask |= static_cast<unsigned>(stale.test(samples[position])) << position;
			}
			if (stale_mask == 0U) [[likely]] {
				rgb[samples[hg.first]] = hg.val_first;
				stale.markAround(samples[hg.first]);
				if (hg.second != GROUP_SAMPLES) {
					rgb[samples[hg.second]] = hg.val_second;
					stale.markAround(samples[hg.second]);
				}
			} else {
				const std::size_t first_ordinal = HEADER_SLOTS + (chunk_start + index) * GROUP_SAMPLES;
				ColdGroup& group_cold = cold_ptr[index];
				unsigned bits = stale_mask;
				while (bits != 0U) {
					const auto position = static_cast<unsigned>(std::countr_zero(bits));
					bits &= bits - 1U;
					const ChangeChoice choice = coster.choose(
						samples[position], ties.takeHigher(first_ordinal + position));
					group_cold.costs[position] = choice.cost;
					group_cold.values[position] = choice.value;
				}
				const ChangePair pair = cheapestChangeFromCosts(group_cold.costs, hg.delta);
				rgb[samples[pair.first]] = group_cold.values[pair.first];
				stale.markAround(samples[pair.first]);
				if (pair.second != GROUP_SAMPLES) {
					rgb[samples[pair.second]] = group_cold.values[pair.second];
					stale.markAround(samples[pair.second]);
				}
			}
		}
		if (chunk_start + groups < nibble_count) stale.clear();
	}
}

[[maybe_unused]] void embedPayload(
	RedditPngCarrier& carrier,
	const SampleCoster& coster,
	const KeyedPermutation& permutation,
	const CarrierMasks& masks,
	const TieBreakBits& ties,
	std::span<const Byte> payload,
	unsigned threads = workerCount()) {
	WorkerTeam team;
	embedPayload(carrier, coster, permutation, masks, ties, payload, team, threads);
}

[[nodiscard]] std::array<Byte, HEADER_SIZE> extractHeader(
	const RedditPngCarrier& carrier,
	const KeyedPermutation& permutation,
	const CarrierMasks& masks) {

	std::array<std::uint32_t, HEADER_SLOTS> samples{};
	ScopedWipe samples_wipe{samples};
	permutation.mapInto(0, std::span<std::uint32_t>(samples));
	std::array<Byte, HEADER_SIZE> header{};
	for (std::size_t bit = 0; bit < HEADER_BITS; ++bit) {
		unsigned ones = 0;
		for (std::size_t copy = 0; copy < HEADER_COPIES; ++copy) {
			ones += carrier.rgb[samples[bit * HEADER_COPIES + copy]] & 1U;
		}
		const unsigned whitened = ones > HEADER_COPIES / 2U ? 1U : 0U;
		setHeaderBit(header, bit, whitened ^ masks.header(bit));
	}
	return header;
}

void validateCarrierHeader(
	const std::array<Byte, HEADER_SIZE>& header,
	std::size_t payload_capacity) {

	constexpr std::string_view CORRUPT_HEADER =
		"File Recovery Error: Reddit carrier header is corrupt.";
	if (header[8] != CARRIER_VERSION ||
		header[9] != CARRIER_SCHEME ||
		header[10] != static_cast<Byte>(HEADER_COPIES) ||
		header[11] != 0) {
		throw std::runtime_error(
			"File Recovery Error: Unsupported Reddit carrier format.");
	}

	const std::uint32_t expected_crc = readLe32(header.data() + 20);
	const std::uint32_t actual_crc =
		pdvrdtCrc32Update(0, std::span<const Byte>(header).first(20));
	if (expected_crc != actual_crc) {
		throw std::runtime_error(std::string(CORRUPT_HEADER));
	}
	// A zero-length payload is never produced (embedRedditPngPayload refuses an
	// empty one), so reject it here rather than leaving it to be caught further
	// downstream by the profile check: crc32 of nothing is a value an attacker
	// can put in the header, and this is the cheapest place to say no.
	const std::uint32_t declared_size = readLe32(header.data() + 12);
	if (declared_size == 0 || declared_size > payload_capacity) {
		throw std::runtime_error(std::string(CORRUPT_HEADER));
	}
}

// Read the payload back, a nibble per group. Groups only read the carrier, so
// they are split across threads by payload byte (two nibbles each), and no two
// threads write the same byte.
[[nodiscard]] vBytes extractPayload(
	const RedditPngCarrier& carrier,
	const KeyedPermutation& permutation,
	const CarrierMasks& masks,
	std::size_t payload_size,
	unsigned threads) {

	if (carrier.rgb.size() > UINT32_MAX) {
		throw std::runtime_error("Internal Error: Reddit carrier exceeds 32-bit sample domain.");
	}
	constexpr std::size_t PREFETCH_GROUPS = 4;
	vBytes payload(payload_size, 0);
	const Byte* const rgb = carrier.rgb.data();
	const Byte* const mask_ptr = masks.payloadData();
	Byte* const out = payload.data();

	parallelFor(payload_size, GROUPS_PER_BATCH, threads, [&](std::size_t first_byte, std::size_t end_byte) {
		const std::size_t group_begin = first_byte * 2U;
		const std::size_t group_end = end_byte * 2U;
		std::vector<std::uint32_t> positions(
			std::min(group_end - group_begin, GROUPS_PER_BATCH) * GROUP_SAMPLES);
		ScopedWipe positions_wipe{positions};  // they locate the payload
		for (std::size_t batch_start = group_begin; batch_start < group_end; batch_start += GROUPS_PER_BATCH) {
			const std::size_t batch_groups = std::min(GROUPS_PER_BATCH, group_end - batch_start);
			const auto batch = std::span(positions).first(batch_groups * GROUP_SAMPLES);
			permutation.mapInto(HEADER_SLOTS + batch_start * GROUP_SAMPLES, batch);
			// Rolling prefetch window: keeps L1d line-fill buffers saturated
			// without overflowing them as a full-batch burst would.
			const std::uint32_t* const samples = batch.data();
			const std::size_t prime = std::min(batch_groups, PREFETCH_GROUPS) * GROUP_SAMPLES;
			for (std::size_t i = 0; i < prime; ++i) {
				__builtin_prefetch(rgb + samples[i], 0, 0);
			}

			// Raw pointers: the permutation only yields indices inside the carrier.
			for (std::size_t in_batch = 0; in_batch < batch_groups; ++in_batch) {
				if (in_batch + PREFETCH_GROUPS < batch_groups) {
					const std::uint32_t* const ahead = samples + (in_batch + PREFETCH_GROUPS) * GROUP_SAMPLES;
					for (std::size_t position = 0; position < GROUP_SAMPLES; ++position) {
						__builtin_prefetch(rgb + ahead[position], 0, 0);
					}
				}
				const std::size_t group = batch_start + in_batch;
				const std::uint32_t* const group_samples = samples + in_batch * GROUP_SAMPLES;
				unsigned syndrome = 0;
				for (std::size_t position = 0; position < GROUP_SAMPLES; ++position) {
					syndrome ^= (rgb[group_samples[position]] & 1U) * static_cast<unsigned>(position + 1U);
				}

				const unsigned mask = (group & 1U) == 0U
					? static_cast<unsigned>(mask_ptr[group >> 1U] >> 4U)
					: static_cast<unsigned>(mask_ptr[group >> 1U] & 0x0fU);
				const unsigned nibble = syndrome ^ mask;
				if ((group & 1U) == 0U) {
					out[group >> 1U] = static_cast<Byte>(nibble << 4U);
				} else {
					out[group >> 1U] |= static_cast<Byte>(nibble);
				}
			}
		}
	});
	return payload;
}

[[nodiscard]] bool isPdvrdtRedditProfile(std::span<const Byte> profile) {
	if (!hasPdvrdtProfileMarkers(profile, DEFAULT_OFFSETS)) {
		return false;
	}
	if (!spanHasRange(
			profile,
			DEFAULT_OFFSETS.encrypted_file,
			minimumStreamCipherSize())) {
		throw std::runtime_error(
			"File Recovery Error: Reddit embedded pdvrdt profile is truncated.");
	}
	return true;
}

// PNG filtering of one truecolor row with lodepng's "minimum sum" choice:
// each of the five filters is tried, scored as the sum of its bytes (filter 0)
// or of their magnitudes read as signed (the rest, with lodepng's 255 - s for
// negatives), and the lowest score wins, the earlier filter on a tie. `prev` is
// a zero row for the first scanline, which gives the same bytes as the filters'
// no-previous-line forms. Outlined so 8-bit and 16-bit RGB/RGBA share one body.
[[gnu::noinline]] void filterTruecolorRow(
	std::size_t bpp,
	const Byte* __restrict row,
	const Byte* __restrict prev,
	std::size_t length,
	std::array<Byte*, 5> attempt,
	Byte* __restrict out) noexcept {
	const auto paeth = [](int a, int b, int c) static noexcept {
		const int pa = std::abs(b - c);
		const int pb = std::abs(a - c);
		const int pc = std::abs(a + b - c - c);
		const int near = pb < pa ? b : a;
		const int near_distance = pb < pa ? pb : pa;
		return pc < near_distance ? c : near;
	};
	Byte* __restrict const sub = attempt[1];
	Byte* __restrict const up = attempt[2];
	Byte* __restrict const average = attempt[3];
	Byte* __restrict const predicted = attempt[4];
	for (std::size_t i = 0; i < std::min(bpp, length); ++i) {
		const int x = row[i];
		const int b = prev[i];
		sub[i] = static_cast<Byte>(x);
		up[i] = static_cast<Byte>(x - b);
		average[i] = static_cast<Byte>(x - (b >> 1));
		predicted[i] = static_cast<Byte>(x - paeth(0, b, 0));
	}
	for (std::size_t i = bpp; i < length; ++i) {
		const int x = row[i];
		const int a = row[i - bpp];
		const int b = prev[i];
		const int c = prev[i - bpp];
		sub[i] = static_cast<Byte>(x - a);
		up[i] = static_cast<Byte>(x - b);
		average[i] = static_cast<Byte>(x - ((a + b) >> 1));
		predicted[i] = static_cast<Byte>(x - paeth(a, b, c));
	}

	std::size_t smallest = 0;
	for (std::size_t i = 0; i < length; ++i) {
		smallest += row[i];
	}
	std::size_t best = 0;
	for (std::size_t type = 1; type < 5; ++type) {
		std::size_t sum = 0;
		const Byte* values = attempt[type];
		for (std::size_t i = 0; i < length; ++i) {
			const unsigned value = values[i];
			sum += value < 128U ? value : 255U - value;
		}
		if (sum < smallest) {
			smallest = sum;
			best = type;
		}
	}
	out[0] = static_cast<Byte>(best);
	std::memcpy(out + 1, best == 0 ? row : attempt[best], length);
}

// The zlib stream as consecutive pieces, so the encoder can copy each into
// the PNG and free it at once, never holding the whole stream twice.
using ZlibPieces = std::vector<vBytes>;

constexpr std::size_t DEFLATE_SLICE_BYTES = 1uz << 20;

// Whether the PNG stream is worth compressing in slices. The sliced pass ends
// when its busiest thread does, and per byte that thread spends up to 1.26x
// what one pass over the whole stream does, because it also decodes each slice
// to join it (measured on photographs and drawings, i9-9900K; 1.0x on noise).
// So slicing pays once the stream is more than 1.3 times the busiest thread's
// share. That share is whole slices dealt round the threads, plus the short
// tail slice when every thread already has the same number of full ones. Two
// threads are enough, from 1.3 MiB up (a 680x680 cover).
[[nodiscard]] bool useSlicedDeflate(std::size_t size, unsigned threads) noexcept {
	if (threads < 2 || size <= DEFLATE_SLICE_BYTES) return false;
	const std::size_t full_slices = size / DEFLATE_SLICE_BYTES;
	const std::size_t tail = size % DEFLATE_SLICE_BYTES;
	const std::size_t rounds = (full_slices + threads - 1U) / threads;
	const std::size_t busiest = rounds * DEFLATE_SLICE_BYTES + (full_slices % threads == 0 ? tail : 0);
	// size > 1.3 * busiest, in integers.
	return size * 10U > busiest * 13U;
}

// Rewrites `deflated`, a complete raw deflate stream of `length` bytes of data,
// so that another can follow it: its last block loses the "final" bit, and an
// empty stored block, which is what zlib's sync flush writes, takes the stream
// to a byte boundary. libdeflate offers neither, and only decoding finds where
// a block starts, so the stream is inflated into `scratch` (longer than
// `length`), stopping at every block. That also proves the slice is sound.
void continueDeflateStream(vBytes& deflated, std::size_t length, std::span<Byte> scratch) {
	const auto fail = [] {
		throw std::runtime_error("Internal Error: Unable to join the Reddit carrier PNG stream.");
	};
	z_stream stream{};
	if (inflateInit2(&stream, -15) != Z_OK) {
		throw std::bad_alloc();
	}
	struct StreamEnd {
		z_stream& stream;
		~StreamEnd() { inflateEnd(&stream); }
	} stream_end{stream};
	stream.next_in = deflated.data();
	stream.avail_in = static_cast<uInt>(deflated.size());
	stream.next_out = scratch.data();
	stream.avail_out = static_cast<uInt>(scratch.size());

	// data_type after a Z_BLOCK stop: the low bits count the unused bits of the
	// last byte read; 64 marks the last block, 128 the end of a block.
	constexpr int UNUSED_BITS = 7, LAST_BLOCK = 64, BLOCK_END = 128;
	std::size_t last_block_bit = 0;
	for (;;) {
		if (inflate(&stream, Z_BLOCK) != Z_OK || (stream.data_type & BLOCK_END) == 0) fail();
		if ((stream.data_type & LAST_BLOCK) != 0) break;
		last_block_bit = std::size_t{stream.total_in} * 8U - static_cast<unsigned>(stream.data_type & UNUSED_BITS);
	}
	if (stream.avail_in != 0 || stream.total_out != length) fail();

	const unsigned unused = static_cast<unsigned>(stream.data_type & UNUSED_BITS);
	deflated[last_block_bit / 8U] &= static_cast<Byte>(~(1U << (last_block_bit % 8U)));
	// The empty block: three zero bits (not final, stored), zeros up to the byte
	// boundary, then its length and the length's complement.
	deflated.back() &= static_cast<Byte>(0xFFU >> unused);
	if (unused < 3) deflated.push_back(0);
	deflated.insert(deflated.end(), {0x00, 0x00, 0xFF, 0xFF});
}

// zlib-compress `data` at level 6 in parallel: fixed 1 MiB slices are deflated
// independently by libdeflate and joined into one valid stream
// (continueDeflateStream), and their Adler-32 checksums are combined. A single
// deflate pass is the encode's whole cost on one core; this spreads it.
// Matches do not reach back across a seam, which costs far less than zlib's
// weaker level 6 would. The slice size, not the thread count, decides the bytes.
[[nodiscard]] ZlibPieces zlibCompressParallel(
	std::span<const Byte> data,
	WorkerTeam& team,
	unsigned threads) {
	constexpr std::size_t SLICE = DEFLATE_SLICE_BYTES;

	const std::size_t slice_count = std::max<std::size_t>(1, (data.size() + SLICE - 1U) / SLICE);
	struct Slice {
		vBytes deflated;
		uLong adler{};
		std::size_t length{};
	};
	std::vector<Slice> slices(slice_count);
	std::atomic<std::size_t> next{0};
	team.run(std::min<std::size_t>(slice_count, std::max(1U, threads)), 1, threads,
		[&](std::size_t, std::size_t) {
			const LibdeflateCompressor compressor = makeLibdeflateCompressor();
			const std::size_t bound = libdeflate_deflate_compress_bound(compressor.get(), SLICE);
			vBytes output(bound);
			vBytes scratch(SLICE + 1U);
			for (std::size_t index; (index = next.fetch_add(1)) < slice_count;) {
				const std::size_t start = index * SLICE;
				Slice& slice = slices[index];
				slice.length = std::min(SLICE, data.size() - start);
				const std::size_t size = libdeflate_deflate_compress(
					compressor.get(), data.data() + start, slice.length, output.data(), bound);
				if (size == 0) {
					throw std::runtime_error("Internal Error: Unable to compress the PNG image.");
				}
				slice.deflated.reserve(size + 5U);
				slice.deflated.assign(output.begin(), output.begin() + static_cast<std::ptrdiff_t>(size));
				if (index + 1U < slice_count) {
					continueDeflateStream(slice.deflated, slice.length, scratch);
				}
				slice.adler = libdeflate_adler32(1, data.data() + start, slice.length);
			}
		});

	uLong adler = 1;
	ZlibPieces pieces;
	pieces.reserve(slices.size() + 2U);
	pieces.push_back(vBytes{0x78, 0x9C});  // deflate, 32 KiB window, default level
	for (Slice& slice : slices) {
		adler = adler32_combine(adler, slice.adler, static_cast<z_off_t>(slice.length));
		pieces.push_back(std::move(slice.deflated));
	}
	vBytes checksum(4);
	updateValue(checksum, 0, static_cast<std::uint32_t>(adler));
	pieces.push_back(std::move(checksum));
	return pieces;
}

constexpr std::size_t IHDR_END_OFFSET = PNG_HEADER_SIZE + PNG_CHUNK_OVERHEAD + IHDR_DATA_SIZE;
constexpr std::size_t RGB_TRNS_DATA_SIZE = 6;

[[nodiscard]] std::size_t preIdatMetadataBytes(const TruecolorPngOptions& options, bool has_alpha) {
	const std::size_t trns_bytes = (!has_alpha && options.trns_rgb)
		? PNG_CHUNK_OVERHEAD + RGB_TRNS_DATA_SIZE
		: 0;
	return checkedAddSize(options.color_metadata.size(), trns_bytes, "PNG Error: Encoded image size overflow.");
}

// Signature, IHDR, optional pre-IDAT color metadata, and optional RGB tRNS key.
// Returns the byte offset where IDAT's payload begins (right after length+type).
[[nodiscard]] std::size_t writePngHead(
	std::span<Byte> png,
	std::uint32_t width,
	std::uint32_t height,
	bool has_alpha,
	const TruecolorPngOptions& options) {
	std::ranges::copy(PNG_SIG, png.begin());
	const std::span<Byte> ihdr = png.subspan(PNG_HEADER_SIZE, PNG_CHUNK_OVERHEAD + IHDR_DATA_SIZE);
	updateValue(ihdr, 0, IHDR_DATA_SIZE);
	updateValue(ihdr, 4, TYPE_IHDR);
	updateValue(ihdr, 8, width);
	updateValue(ihdr, 12, height);
	ihdr[16] = options.bit_depth;      // bit depth (8 or 16)
	ihdr[17] = has_alpha ? 6 : 2;      // colour type: RGBA or RGB
	ihdr[18] = 0;                      // compression
	ihdr[19] = 0;                      // filter method
	ihdr[20] = 0;                      // no interlace
	updateValue(ihdr, 21, pdvrdtCrc32Update(0, ihdr.subspan(4, 4 + IHDR_DATA_SIZE)));

	std::size_t at = IHDR_END_OFFSET;
	if (!options.color_metadata.empty()) {
		std::memcpy(png.data() + at, options.color_metadata.data(), options.color_metadata.size());
		at += options.color_metadata.size();
	}
	if (!has_alpha && options.trns_rgb) {
		const std::span<Byte> trns = png.subspan(at, PNG_CHUNK_OVERHEAD + RGB_TRNS_DATA_SIZE);
		updateValue(trns, 0, RGB_TRNS_DATA_SIZE);
		updateValue(trns, 4, TYPE_TRNS);
		for (std::size_t ch = 0; ch < 3U; ++ch) {
			const std::uint16_t sample = (*options.trns_rgb)[ch];
			trns[8 + ch * 2U] = static_cast<Byte>(sample >> 8U);
			trns[8 + ch * 2U + 1U] = static_cast<Byte>(sample & 0xFFU);
		}
		updateValue(trns, 8 + RGB_TRNS_DATA_SIZE, pdvrdtCrc32Update(0, trns.subspan(4, 4 + RGB_TRNS_DATA_SIZE)));
		at += PNG_CHUNK_OVERHEAD + RGB_TRNS_DATA_SIZE;
	}
	return at + 8U;
}

[[nodiscard]] std::size_t pngSizeAround(std::size_t idat_data_offset, std::size_t zlib_size) {
	const std::size_t with_zlib = checkedAddSize(
		idat_data_offset, zlib_size, "PNG Error: Encoded image size overflow.");
	return checkedAddSize(with_zlib, 4U + PNG_CHUNK_OVERHEAD, "PNG Error: Encoded image size overflow.");
}

// Completes a PNG whose head is written and whose `zlib_size`-byte stream sits
// at `idat_data_offset`: the IDAT's length and CRC, then IEND, trimming `png`.
void closePng(vBytes& png, std::size_t idat_data_offset, std::size_t zlib_size) {
	const std::size_t final_size = pngSizeAround(idat_data_offset, zlib_size);
	if (zlib_size > PNG_MAX_CHUNK_DATA_SIZE || png.size() < final_size) {
		throw std::runtime_error("Internal Error: Encoded PNG stream exceeds one IDAT chunk.");
	}
	const std::span<Byte> idat = std::span(png).subspan(idat_data_offset - 8U);
	updateValue(idat, 0, static_cast<std::uint32_t>(zlib_size));
	updateValue(idat, 4, TYPE_IDAT);
	updateValue(idat, 8 + zlib_size, pdvrdtCrc32Update(0, idat.subspan(4, 4 + zlib_size)));
	const std::span<Byte> iend = idat.subspan(zlib_size + PNG_CHUNK_OVERHEAD);
	updateValue(iend, 0, 0);
	updateValue(iend, 4, TYPE_IEND);
	updateValue(iend, 8, pdvrdtCrc32Update(0, iend.subspan(4, 4)));
	png.resize(final_size);
}

// The unsliced encode: one libdeflate pass compressed straight into the PNG
// buffer, after the IDAT header, so the stream is never held twice.
[[nodiscard]] vBytes encodeTruecolorPngSingle(
	std::uint32_t width,
	std::uint32_t height,
	bool has_alpha,
	const TruecolorPngOptions& options,
	std::span<const Byte> filtered) {
	const LibdeflateCompressor compressor = makeLibdeflateCompressor();
	const std::size_t bound = libdeflate_zlib_compress_bound(compressor.get(), filtered.size());
	const std::size_t idat_data_offset = checkedAddSize(
		IHDR_END_OFFSET + 8U,
		preIdatMetadataBytes(options, has_alpha),
		"PNG Error: Encoded image size overflow.");
	vBytes png(pngSizeAround(idat_data_offset, bound));
	const std::size_t written_offset = writePngHead(png, width, height, has_alpha, options);

	const std::size_t zlib_size = libdeflate_zlib_compress(
		compressor.get(), filtered.data(), filtered.size(), png.data() + written_offset, bound);
	if (zlib_size == 0) {
		throw std::runtime_error("Internal Error: Unable to compress the PNG image.");
	}
	closePng(png, written_offset, zlib_size);
	return png;
}

// Encode a non-interlaced 8-bit or 16-bit RGB/RGBA image as a PNG: signature,
// IHDR, optional pre-IDAT metadata/tRNS, one IDAT and IEND, with lodepng's
// per-row filter choice. Rows are filtered in parallel and the zlib stream is
// compressed in parallel (see zlibCompressParallel).
[[nodiscard]] vBytes encodeTruecolorPngWithTeam(
	std::span<const Byte> pixels,
	std::uint32_t width,
	std::uint32_t height,
	bool has_alpha,
	const TruecolorPngOptions& options,
	WorkerTeam& team,
	unsigned threads) {
	constexpr std::string_view ENCODE_ERROR = "Internal Error: Unable to encode the PNG image.";
	if (options.bit_depth != 8 && options.bit_depth != 16) {
		throw std::runtime_error(std::string(ENCODE_ERROR));
	}
	const std::size_t sample_bytes = options.bit_depth / 8U;
	const std::size_t bpp = (has_alpha ? 4U : 3U) * sample_bytes;
	const std::size_t line = checkedMulSize(width, bpp, "Image Size Error: PNG row overflow.");
	const std::size_t filtered_size = checkedMulSize(
		line + 1U, height, "Image Size Error: PNG data overflow.");
	if (width == 0 || height == 0 || pixels.size() != line * height) {
		throw std::runtime_error(std::string(ENCODE_ERROR));
	}

	auto storage = std::make_unique_for_overwrite<Byte[]>(filtered_size);
	const std::span<Byte> filtered(storage.get(), filtered_size);
	const vBytes zero_row(line, 0);
	team.run(height, 64, threads, [&](std::size_t first_row, std::size_t end_row) {
		vBytes scratch(line * 4U);
		const std::array<Byte*, 5> attempt = {
			nullptr, scratch.data(), scratch.data() + line,
			scratch.data() + line * 2U, scratch.data() + line * 3U};
		for (std::size_t y = first_row; y < end_row; ++y) {
			// The zero row stands in for the line above the first scanline.
			const Byte* prev = y == 0 ? zero_row.data() : pixels.data() + (y - 1U) * line;
			const Byte* row = pixels.data() + y * line;
			Byte* out = filtered.data() + y * (line + 1U);
			filterTruecolorRow(bpp, row, prev, line, attempt, out);
		}
	});

	if (!useSlicedDeflate(filtered.size(), threads)) {
		return encodeTruecolorPngSingle(width, height, has_alpha, options, filtered);
	}
	ZlibPieces zlib = zlibCompressParallel(filtered, team, threads);
	storage.reset();
	std::size_t zlib_size = 0;
	for (const vBytes& piece : zlib) {
		zlib_size += piece.size();
	}

	const std::size_t idat_data_offset = checkedAddSize(
		IHDR_END_OFFSET + 8U,
		preIdatMetadataBytes(options, has_alpha),
		"PNG Error: Encoded image size overflow.");
	vBytes png(pngSizeAround(idat_data_offset, zlib_size));
	const std::size_t written_offset = writePngHead(png, width, height, has_alpha, options);
	// Copy the stream's pieces into the IDAT, freeing each once it is in place.
	std::size_t at = written_offset;
	for (vBytes& piece : zlib) {
		std::memcpy(png.data() + at, piece.data(), piece.size());
		at += piece.size();
		vBytes{}.swap(piece);
	}
	closePng(png, written_offset, zlib_size);
	return png;
}

[[maybe_unused]] [[nodiscard]] vBytes encodeRgbPng(const RedditPngCarrier& carrier, unsigned threads = workerCount()) {
	WorkerTeam team;
	return encodeTruecolorPngWithTeam(carrier.rgb, carrier.width, carrier.height, false, {}, team, threads);
}

struct DecodedCarrier {
	RedditPngCarrier carrier{};
	bool fully_opaque{true};
};

// The format to decode a cover in. No pixel of a greyscale, RGB or palette image
// without a tRNS chunk can be transparent, so it goes straight to RGB8, skipping
// an RGBA buffer a third larger and the pass that copies out of it. An alpha
// channel with 16-bit samples keeps its native format: an 8-bit decode takes
// only each sample's high byte, so alpha 0xFF00-0xFFFE would pass as opaque.
// Anything else is decoded to RGBA8 and every pixel's alpha checked.
[[nodiscard]] PngPixelFormat carrierDecodeFormat(std::span<const Byte> png, bool transparency) {
	const PngChunkView ihdr = readRequiredIhdr(png);
	const Byte colour_type = ihdr.data[9];
	const bool has_alpha_channel = colour_type == 4 || colour_type == 6;
	if (has_alpha_channel && ihdr.data[8] == 16) {
		return {.type = colour_type == 4 ? LCT_GREY_ALPHA : LCT_RGBA, .bit_depth = 16};
	}
	return {.type = has_alpha_channel || transparency ? LCT_RGBA : LCT_RGB, .bit_depth = 8};
}

[[nodiscard]] DecodedCarrier decodeCarrier(
	vBytes& png,
	bool transparency,
	bool capacity_only = false,
	bool crc_verified = false) {
	const PngPixelFormat format = carrierDecodeFormat(png, transparency);
	const bool alpha16 = format.bit_depth == 16;
	const bool grey = format.type == LCT_GREY_ALPHA;
	// Bytes per pixel as decoded.
	const std::size_t decoded_channels = format.type == LCT_RGB ? 3U : alpha16 && !grey ? 8U : 4U;
	const bool discard = capacity_only && format.type == LCT_RGB;
	DecodedPng source = decodePng(
		png,
		discard ? std::nullopt : std::optional(format),
		discard,
		crc_verified);

	const std::size_t pixels = checkedMulSize(
		static_cast<std::size_t>(source.width),
		static_cast<std::size_t>(source.height),
		"Image Size Error: Reddit carrier pixel count overflow.");
	const std::size_t expected_size = checkedMulSize(
		pixels, decoded_channels, "Image Size Error: Reddit carrier buffer size overflow.");
	if (!discard && source.pixels.size() != expected_size) {
		throw std::runtime_error(
			"Image Decode Error: Reddit carrier has an unexpected pixel buffer size.");
	}

	DecodedCarrier decoded{
		.carrier = RedditPngCarrier{
			.width = source.width,
			.height = source.height
		}
	};
	if (capacity_only) {
		decoded.carrier.payload_capacity = theoreticalCapacity(checkedMulSize(
			pixels, 3, "Image Size Error: Reddit RGB buffer size overflow."));
		decoded.fully_opaque = true;
		if (!discard) {
			for (std::size_t i = decoded_channels - 1; i < expected_size; i += decoded_channels) {
				if (source.pixels[i] != 255 || (alpha16 && source.pixels[i - 1] != 255)) {
					decoded.fully_opaque = false;
					break;
				}
			}
		}
		return decoded;
	}
	if (alpha16) {
		// Big-endian 16-bit samples. Opaque means alpha 0xFFFF exactly; the RGB
		// is each sample's high byte, the same reduction lodepng's 8-bit
		// decode applies, so an opaque cover gets exactly the pixels it did.
		decoded.carrier.rgb.resize(checkedMulSize(
			pixels, 3, "Image Size Error: Reddit RGB buffer size overflow."));
		const Byte* in = source.pixels.data();
		Byte* rgb = decoded.carrier.rgb.data();
		unsigned alpha_and = 0xFFFFU;
		for (std::size_t pixel = 0; pixel < pixels; ++pixel, in += decoded_channels, rgb += 3) {
			rgb[0] = in[0];
			rgb[1] = grey ? in[0] : in[2];
			rgb[2] = grey ? in[0] : in[4];
			const std::size_t alpha_at = grey ? 2 : 6;
			alpha_and &= (static_cast<unsigned>(in[alpha_at]) << 8U) | in[alpha_at + 1];
		}
		decoded.fully_opaque = alpha_and == 0xFFFFU;
	} else if (format.type == LCT_RGB) {
		decoded.carrier.rgb = source.pixels.takeVector();
	} else {
		decoded.carrier.rgb.resize(checkedMulSize(
			pixels, 3, "Image Size Error: Reddit RGB buffer size overflow."));
		const Byte* rgba = source.pixels.data();
		Byte* rgb = decoded.carrier.rgb.data();
		unsigned alpha_and = 255U;
		for (std::size_t pixel = 0; pixel < pixels; ++pixel, rgba += 4, rgb += 3) {
			rgb[0] = rgba[0];
			rgb[1] = rgba[1];
			rgb[2] = rgba[2];
			alpha_and &= rgba[3];
		}
		decoded.fully_opaque = alpha_and == 255U;
	}

	decoded.carrier.payload_capacity =
		theoreticalCapacity(decoded.carrier.rgb.size());
	return decoded;
}

// A missing magic means the KEY does not locate a carrier here. Once the header
// is identified, bad versions, lengths and CRCs propagate as errors. Returns the
// raw payload; the pdvrdt profile check is the caller's.
[[nodiscard]] std::optional<vBytes> tryExtractPayload(
	const RedditPngCarrier& carrier,
	std::span<const Byte, CarrierKey::BYTES> carrier_key,
	unsigned threads = workerCount()) {

	const KeyedPermutation permutation(carrier.rgb.size(), carrier_key);
	CarrierMasks masks(carrier_key);
	const std::array<Byte, HEADER_SIZE> header = extractHeader(carrier, permutation, masks);
	if (!std::equal(CARRIER_MAGIC.begin(), CARRIER_MAGIC.end(), header.begin())) {
		return std::nullopt;
	}

	validateCarrierHeader(header, carrier.payload_capacity);
	const std::size_t payload_size = readLe32(header.data() + 12);
	masks.preparePayload(payload_size);
	vBytes payload = extractPayload(carrier, permutation, masks, payload_size, threads);
	if (pdvrdtCrc32Update(0, payload) != readLe32(header.data() + 16)) {
		throw std::runtime_error("File Recovery Error: Reddit embedded data is corrupt.");
	}
	return payload;
}

} // namespace

vBytes encodeTruecolorPng(
	std::span<const Byte> pixels,
	std::uint32_t width,
	std::uint32_t height,
	bool has_alpha,
	const TruecolorPngOptions& options) {
	WorkerTeam team;
	return encodeTruecolorPngWithTeam(pixels, width, height, has_alpha, options, team, workerCount());
}

RedditPngCarrier prepareRedditPngCarrier(vBytes& png, bool transparency, bool capacity_only, bool crc_verified) {
	DecodedCarrier decoded = decodeCarrier(png, transparency, capacity_only, crc_verified);
	if (!decoded.fully_opaque) {
		throw std::runtime_error(
			"Image Format Error: Reddit cover contains transparency; flatten it first.");
	}
	return std::move(decoded.carrier);
}

namespace {

// embedRedditPngPayload() on an explicit number of threads; the embedded pixels
// do not depend on it (the PNG stream may switch between single and sliced
// deflate), which the tests check.
[[nodiscard]] vBytes embedRedditPngPayloadOn(
	RedditPngCarrier& carrier,
	const CarrierKey& carrier_key,
	std::span<const Byte> payload,
	unsigned threads) {

	if (payload.empty()) {
		throw std::runtime_error("Data File Size Error: Reddit carrier payload is empty.");
	}
	if (payload.size() > carrier.payload_capacity) {
		throw std::runtime_error(
			"Data File Size Error: Encrypted Reddit payload exceeds the cover image's theoretical adaptive capacity.");
	}

	const std::array<Byte, HEADER_SIZE> header = makeHeader(payload);
	const KeyedPermutation permutation(carrier.rgb.size(), carrier_key.bytes);
	CarrierMasks masks(carrier_key.bytes);
	masks.preparePayload(payload.size());
	const TieBreakBits ties(carrier_key.bytes, HEADER_SLOTS + payload.size() * 2U * GROUP_SAMPLES);
	WorkerTeam team;
	{
		// Scoped so the cost map is freed before encoding, the peak.
		const ActivitySums sums = buildActivitySums(carrier, team, threads);
		const SampleCoster coster(carrier, sums);
		embedHeader(carrier, coster, permutation, masks, ties, header);
		embedPayload(carrier, coster, permutation, masks, ties, payload, team, threads);
	}
	return encodeTruecolorPngWithTeam(carrier.rgb, carrier.width, carrier.height, false, {}, team, threads);
}

} // namespace

vBytes embedRedditPngPayload(
	RedditPngCarrier& carrier,
	const CarrierKey& carrier_key,
	std::span<const Byte> payload) {
	return embedRedditPngPayloadOn(carrier, carrier_key, payload, workerCount());
}

std::optional<RedditPngCarrier> decodeRedditRecoveryCarrier(vBytes& png, bool crc_verified) {
	// Recovery is the one path that hands fully untrusted bytes to the PNG
	// decoder -- conceal has already run this check inside its cover preflight,
	// but nothing on the way here has. Without it a few hundred KB of crafted PNG
	// can declare a geometry that drives a multi-gigabyte decode.
	// Only the geometry bound is needed here -- and only it is available to the
	// recover-only web binary, which does not link image.cpp.
	//
	// For multi-IDAT images the decoder sizes its concatenation buffer from its
	// whole input, so everything it would skip is dropped first, in place, and
	// what remains is held proportionate to that geometry. Recovery's 3 GiB input
	// allowance exists for metadata-mode payloads, not for pixel carriers.
	const std::size_t inflated_size = requirePngGeometryWithinDecodeLimit(png);
	const bool transparency = retainPixelDecodeChunks(png, !crc_verified);
	requireDecodeInputWithinBound(png, inflated_size);

	DecodedCarrier decoded = decodeCarrier(png, transparency, false, true);
	if (!decoded.fully_opaque || decoded.carrier.rgb.size() <= HEADER_SLOTS) {
		return std::nullopt;
	}
	return std::move(decoded.carrier);
}

std::optional<vBytes> extractRedditPngPayload(
	const RedditPngCarrier& carrier,
	const RecoveryKey& recovery_key) {

	// Derivation failures propagate: an Argon2 allocation error is an
	// operational failure, not a missing carrier.
	CarrierKey carrier_key;
	deriveCarrierKeyFromRecoveryKey(recovery_key, carrier_key);
	auto payload = tryExtractPayload(carrier, carrier_key.bytes);
	if (!payload || !isPdvrdtRedditProfile(*payload)) {
		return std::nullopt;
	}
	return payload;
}
