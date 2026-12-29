#pragma once

#include "common.h"
#include "io_utils.h"
#include "parallel.h"

#include <array>
#include <cstddef>
#include <cstring>
#include <functional>
#include <optional>
#include <span>
#include <string>

struct ProfileOffsets {
	std::size_t
		kdf_metadata,   // 56-byte metadata region (magic/alg/salt/nonce/random padding)
		encrypted_file,
		pdv_signature;  // PDVRDT_SIG, the second half of the payload fingerprint
};

inline constexpr ProfileOffsets
	MASTODON_OFFSETS = { 0x1BE, 0x1FE, 502 },
	DEFAULT_OFFSETS  = { 0x02D, 0x06E, 101 };

inline constexpr std::size_t
	KDF_METADATA_REGION_BYTES = 56,
	KDF_MAGIC_OFFSET          = 0,
	KDF_ALG_OFFSET            = 4,
	KDF_SENTINEL_OFFSET       = 5,
	KDF_SALT_OFFSET           = 8,
	KDF_NONCE_OFFSET          = 24;

inline constexpr Byte
	KDF_ALG_ARGON2ID13 = 1,
	KDF_SENTINEL       = 0xA5;

// Wire format: each crypto_secretstream frame is preceded by its big-endian
// length in this many bytes. Part of the on-disk layout, so it lives here beside
// the offset tables rather than inside encryption.cpp.
inline constexpr std::size_t STREAM_FRAME_LEN_BYTES = 4;

// Smallest ciphertext a well-formed payload can have: the stream header plus one
// framed TAG_FINAL frame. Used by conceal/recover to reject truncated payloads.
[[nodiscard]] inline constexpr std::size_t minimumStreamCipherSize() {
	return crypto_secretstream_xchacha20poly1305_HEADERBYTES +
		STREAM_FRAME_LEN_BYTES +
		crypto_secretstream_xchacha20poly1305_ABYTES;
}

// KDF3: the key is Argon2id of the 16 raw bytes of the 128-bit recovery KEY.
// It is the only format conceal writes and recover decrypts. KDF2 (a numeric
// PIN, before pdvrdt 6.0) is still recognised, but only so that such an image
// is reported as too old instead of being asked for a KEY, and so that conceal
// still strips its payload from a reused cover.
inline constexpr auto KDF_METADATA_MAGIC_V2 =
	std::to_array<Byte>({'K', 'D', 'F', '2'});
inline constexpr auto KDF_METADATA_MAGIC_V3 =
	std::to_array<Byte>({'K', 'D', 'F', '3'});

enum class KdfVersion : Byte { pre_v6_pin, key_v3 };

inline constexpr auto PDVRDT_SIG =
	std::to_array<Byte>({0xC6, 0x50, 0x3C, 0xEA, 0x5E, 0x9D, 0xF9});

// Recovery never inflates an iCCP profile beyond this size. Conceal's
// Mastodon output limit is well below it, so it can
// never emit an image that its own recovery path refuses to process.
inline constexpr std::size_t MAX_MASTODON_PROFILE_BYTES = 64uz * 1024 * 1024;

[[nodiscard]] inline std::optional<KdfVersion> kdfMetadataVersionAt(std::span<const Byte> data, std::size_t base_index) {
	if (base_index > data.size() || KDF_METADATA_REGION_BYTES > data.size() - base_index) {
		return std::nullopt;
	}
	if (data[base_index + KDF_ALG_OFFSET] != KDF_ALG_ARGON2ID13 ||
		data[base_index + KDF_SENTINEL_OFFSET] != KDF_SENTINEL) {
		return std::nullopt;
	}
	const Byte* const magic = data.data() + base_index + KDF_MAGIC_OFFSET;
	if (std::memcmp(magic, KDF_METADATA_MAGIC_V3.data(), KDF_METADATA_MAGIC_V3.size()) == 0) {
		return KdfVersion::key_v3;
	}
	if (std::memcmp(magic, KDF_METADATA_MAGIC_V2.data(), KDF_METADATA_MAGIC_V2.size()) == 0) {
		return KdfVersion::pre_v6_pin;
	}
	return std::nullopt;
}

// Reported for a payload this build recognises but does not decrypt.
inline constexpr const char* UNSUPPORTED_FORMAT_ERROR =
	"File Decryption Error: Unsupported encrypted file format. "
	"Images made before pdvrdt 6.0 need the legacy pdvrdt release.";

// The two fixed byte strings that introduce an embedded payload: a fake zlib
// header for the default IDAT layout, and "icc\0" + compression method 0 for the
// Mastodon iCCP layout.
inline constexpr auto PDVRDT_IDAT_PREFIX = std::to_array<Byte>({ 0x78, 0x5E, 0x5C });
inline constexpr auto PDVRDT_ICCP_PREFIX = std::to_array<Byte>({ 0x69, 0x63, 0x63, 0x00, 0x00 });

// True if `profile` carries pdvrdt's KDF metadata and signature at the offsets
// for this layout -- the payload fingerprint.
//
// Deliberately liberal: conceal uses it to strip a stale payload out of a reused
// cover, so it must still match one too truncated for recovery to accept. The
// recover side adds its own length requirement on top.
[[nodiscard]] inline bool hasPdvrdtProfileMarkers(std::span<const Byte> profile, const ProfileOffsets& offsets) {
	return kdfMetadataVersionAt(profile, offsets.kdf_metadata).has_value() &&
		bytesEqualAt(profile, offsets.pdv_signature, PDVRDT_SIG);
}

// The zlib-compressed profile inside an iCCP chunk if that chunk is a pdvrdt
// Mastodon payload, or nullopt if it is an ordinary ICC profile.
//
// Inflates only the fixed metadata/signature prefix, so a genuine profile or a
// decompression bomb is rejected without expanding it. Single source of truth:
// conceal must strip such a payload when its image is reused as a cover and
// recover must extract it, and the two can never be allowed to disagree about
// which chunks count.
[[nodiscard]] std::optional<std::span<const Byte>> findPdvrdtIccpPayload(std::span<const Byte> iccp_data);

// The key for the Reddit carrier's sample permutation and whitening (carrier
// version 4), written into `out_key` (like the KEY, never returned by value):
//
//   D = Argon2id13(the 16 KEY bytes, salt "pdvrdtcarrier-v4",
//                  two passes, 64 MiB, 32-byte output)
//   key = keyed BLAKE2b-256 of "pdvrdt carrier v4" under D.
//
// The fixed salt is available before the encrypted payload's random salt can
// be located; it lets derivation work be reused across images, but every
// candidate still costs an Argon2 evaluation, and a 128-bit KEY cannot be
// searched. These parameters are part of the carrier wire format and must not
// change without a new carrier version. Payload confidentiality comes from
// secretstream under its own salted Argon2 key, not from this.
struct CarrierKey {
	static constexpr std::size_t BYTES = 32;

	LockedSecret<std::array<Byte, BYTES>> storage_{};
	std::array<Byte, BYTES>& bytes{storage_.get()};

	CarrierKey() = default;
	CarrierKey(const CarrierKey&) = delete;
	CarrierKey& operator=(const CarrierKey&) = delete;
	~CarrierKey() { storage_.clear(); }
};

void deriveCarrierKeyFromRecoveryKey(const RecoveryKey& recovery_key, CarrierKey& out_key);

// The secrets of one conceal: a fresh 128-bit recovery KEY and salt, the payload
// key and, for Reddit, the carrier key. Each Argon2id run takes longer than the
// rest of a small conceal and depends on neither cover nor payload, so they
// start in the background as soon as the inputs are accepted. With Reddit's two
// at once, Argon2id's memory peaks at 128 MiB. One set encrypts one payload.
class ConcealKeys {
public:
	explicit ConcealKeys(bool with_carrier_key);
	~ConcealKeys();
	ConcealKeys(const ConcealKeys&) = delete;
	ConcealKeys& operator=(const ConcealKeys&) = delete;

	// Waits for the derivations; throws if one failed. The two derived keys may
	// be read once this has returned.
	void finish();

	[[nodiscard]] const RecoveryKey& recoveryKey() const noexcept { return recovery_key_; }
	[[nodiscard]] const Salt& salt() const noexcept { return salt_; }
	[[nodiscard]] const Key& payloadKey() const noexcept { return payload_key_.get(); }
	[[nodiscard]] const CarrierKey& carrierKey() const noexcept { return carrier_key_; }

	void wipePayloadKey() noexcept { payload_key_.clear(); }

private:
	RecoveryKey recovery_key_;
	Salt salt_{};
	LockedSecret<Key> payload_key_{};
	CarrierKey carrier_key_;
	// After the values their threads use, so they are joined first.
	std::optional<BackgroundTask> payload_derivation_;
	std::optional<BackgroundTask> carrier_derivation_;
};

// Receives an encrypted profile piece by piece, in order.
using ProfileSink = std::move_only_function<void(std::span<const Byte>) const>;

// Encrypts the data file under `keys`, waiting for them first; the payload key
// is wiped before this returns. `profile_template` (the mode's; its KDF metadata
// is filled in) and then the ciphertext go to `sink` as they are produced, so
// memory stays bounded however large the payload. The profile's size is the
// total handed to the sink, never over `max_profile_size`. Returns the size of
// the zlib stream encrypted (deflated, or stored for compressed input).
[[nodiscard]] std::size_t encryptCompressedFile(
	ConcealKeys& keys,
	vBytes profile_template,
	bool is_mastodon,
	int data_fd,
	std::size_t data_file_size,
	const std::string& data_filename,
	bool is_compressed_file,
	std::size_t max_profile_size,
	const ProfileSink& sink);

// Reddit has already compressed and capacity-checked its payload. Encrypt those
// prepared zlib bytes into the default profile layout without running the
// compressor a second time.
void encryptPreparedData(
	ConcealKeys& keys,
	vBytes profile_template,
	std::span<const Byte> prepared_data,
	const std::string& data_filename,
	std::size_t max_profile_size,
	const ProfileSink& sink);

// Exact size produced by encryptPreparedData() for Reddit's default
// profile layout, including the fixed profile prefix, stream header, filename
// frame, payload frames and final frame. Used to reject/calculate capacity
// before spending an Argon2 pass.
[[nodiscard]] std::size_t computeRedditEncryptedProfileSize(
	std::size_t prepared_data_size,
	std::size_t filename_length);

// Prompt for the recovery KEY. Exposed because the Reddit carrier needs the
// KEY *before* it can locate anything (see deriveCarrierKeyFromRecoveryKey), so recover
// has to obtain it once and hand it to both steps rather than prompt a second
// time. Malformed entries and KEYs whose check characters do not match are
// rejected here, before any Argon2id.
void getRecoveryKey(RecoveryKey& out_recovery_key);

// Decrypt the embedded profile in place with a secret the caller has collected
// (see getRecoveryKey). nullopt on a wrong KEY or failed authentication; a payload
// made before pdvrdt 6.0 throws UNSUPPORTED_FORMAT_ERROR. `on_key_derived` runs
// once the Argon2id key is ready, before anything is decrypted, so recover can
// report the two steps apart; the streaming form below takes it too.
[[nodiscard]] std::optional<std::string> decryptDataFileWithKey(
	vBytes& png_vec,
	const RecoveryKey& recovery_key,
	bool is_mastodon_file,
	const std::move_only_function<void() const>& on_key_derived);

// The streaming form of decryptDataFileWithKey() for a default-layout profile
// held in a file, so a payload of any size is never in memory whole.
// `profile_head` is the profile's first DEFAULT_OFFSETS.encrypted_file bytes
// (KDF metadata and signature); the `ciphertext_length` bytes after them are
// fetched strictly in order through `fetch_ciphertext(n)`, which returns a view
// of the next `n` ciphertext bytes valid until the next call.
//
// The entire stream is authenticated through TAG_FINAL first (without delivering
// any plaintext). Only once every frame and TAG_FINAL pass does
// `on_stream_verified` run (to verify the outer chunk CRC, rewind the reader,
// and open the output file), followed by a second authenticated pass handing
// each frame's plaintext to `on_plaintext`. Returns false on a wrong KEY or a
// failed authentication, and throws UNSUPPORTED_FORMAT_ERROR or a corruption
// error as the in-memory form does.
[[nodiscard]] bool decryptStreamWithKey(
	std::span<const Byte> profile_head,
	std::size_t ciphertext_length,
	const RecoveryKey& recovery_key,
	const std::move_only_function<void() const>& on_key_derived,
	const std::move_only_function<std::span<const Byte>(std::size_t) const>& fetch_ciphertext,
	const std::move_only_function<void() const>& on_stream_verified,
	const std::move_only_function<void(std::span<const Byte>) const>& on_plaintext);
