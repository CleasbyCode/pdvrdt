#include "encryption.h"
#include "compression.h"
#include "io_utils.h"
#include "key_codec.h"
#include "png_utils.h"

#include <poll.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <format>
#include <limits>
#include <memory>
#include <print>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace {
struct TermiosGuard {
	termios old{};
	termios secure{};
	sigset_t guarded_signals{};
	sigset_t old_signal_mask{};
	int signal_fd{-1};
	bool terminal_active{false};
	bool signals_blocked{false};

	TermiosGuard(const TermiosGuard&) = delete;
	TermiosGuard& operator=(const TermiosGuard&) = delete;

	// Discards unread input, as TCSAFLUSH would, but without its wait for
	// pending output to drain: that never ends while output is paused (Ctrl-S),
	// and the terminating signals are blocked here.
	[[nodiscard]] static int setTerminalAttributes(const termios& attributes) noexcept {
		int rc;
		do {
			rc = tcsetattr(STDIN_FILENO, TCSANOW, &attributes);
		} while (rc != 0 && errno == EINTR);
		if (rc == 0) {
			(void)tcflush(STDIN_FILENO, TCIFLUSH);
		}
		return rc;
	}

	// False once a shell has taken the terminal back (this job was stopped or
	// put in the background). Its settings are then the shell's own, and trying
	// to change them would stop this process instead (SIGTTOU).
	[[nodiscard]] static bool inForeground() noexcept {
		const pid_t foreground = tcgetpgrp(STDIN_FILENO);
		return foreground < 0 || foreground == getpgrp();
	}

	void closeSignalFd() noexcept {
		if (signal_fd < 0) return;
		::close(signal_fd);
		signal_fd = -1;
	}

	struct RestoreErrors {
		int terminal{};
		int signal_mask{};
	};

	// Restore the terminal before unblocking signals: a pending terminating
	// signal must never be able to strand the terminal in noncanonical/no-echo
	// mode. Each step that fails stays pending, so a later call retries it.
	[[nodiscard]] RestoreErrors restore() noexcept {
		RestoreErrors errors;
		if (terminal_active) {
			if (!inForeground() || setTerminalAttributes(old) == 0) {
				terminal_active = false;
			} else {
				errors.terminal = errno;
			}
		}
		closeSignalFd();
		if (signals_blocked) {
			if (sigprocmask(SIG_SETMASK, &old_signal_mask, nullptr) == 0) {
				signals_blocked = false;
			} else {
				errors.signal_mask = errno;
			}
		}
		return errors;
	}

	void restoreNoThrow() noexcept {
		static_cast<void>(restore());
	}

	explicit TermiosGuard(bool is_tty) {
		if (!is_tty) {
			return;
		}

		if (sigemptyset(&guarded_signals) != 0 ||
			sigaddset(&guarded_signals, SIGINT) != 0 ||
			sigaddset(&guarded_signals, SIGTERM) != 0 ||
			sigaddset(&guarded_signals, SIGHUP) != 0 ||
			sigaddset(&guarded_signals, SIGQUIT) != 0 ||
			// Prompt and masking writes can raise SIGPIPE when stdout is a closed
			// pipe. Keep it blocked until terminal restoration, including on errors.
			sigaddset(&guarded_signals, SIGPIPE) != 0 ||
			sigaddset(&guarded_signals, SIGTSTP) != 0 ||
			// Reports a resume after an unblockable SIGSTOP: the shell has put
			// echo back by then (see resume()).
			sigaddset(&guarded_signals, SIGCONT) != 0) {
			throw std::runtime_error("Terminal Error: Unable to prepare signal protection for KEY entry.");
		}
		if (sigprocmask(SIG_BLOCK, &guarded_signals, &old_signal_mask) != 0) {
			const std::error_code ec(errno, std::generic_category());
			throw std::runtime_error(std::format(
				"Terminal Error: Unable to protect KEY entry from signals: {}", ec.message()));
		}
		signals_blocked = true;

		signal_fd = signalfd(-1, &guarded_signals, SFD_CLOEXEC | SFD_NONBLOCK);
		if (signal_fd < 0) {
			const std::error_code ec(errno, std::generic_category());
			restoreNoThrow();
			throw std::runtime_error(std::format(
				"Terminal Error: Unable to monitor signals during KEY entry: {}", ec.message()));
		}

		if (tcgetattr(STDIN_FILENO, &old) != 0) {
			const std::error_code ec(errno, std::generic_category());
			restoreNoThrow();
			throw std::runtime_error(std::format(
				"Terminal Error: Unable to read terminal settings for secure KEY entry: {}", ec.message()));
		}
		secure = old;
		const auto mask = static_cast<tcflag_t>(ICANON | ECHO);
		secure.c_lflag &= static_cast<tcflag_t>(~mask);
		secure.c_cc[VMIN] = 1;
		secure.c_cc[VTIME] = 0;
		if (setTerminalAttributes(secure) != 0) {
			const std::error_code ec(errno, std::generic_category());
			restoreNoThrow();
			throw std::runtime_error(std::format(
				"Terminal Error: Unable to disable terminal echo for secure KEY entry: {}", ec.message()));
		}
		terminal_active = true;
	}

	~TermiosGuard() {
		restoreNoThrow();
	}

	[[nodiscard]] bool masksInput() const noexcept {
		return terminal_active;
	}

	// Turn echo off again after a stop and resume (SIGCONT). In the background
	// this stops the process until it is brought to the foreground, like any
	// other terminal access.
	void resume() const {
		if (terminal_active && setTerminalAttributes(secure) != 0) {
			const std::error_code ec(errno, std::generic_category());
			throw std::runtime_error(std::format(
				"Terminal Error: Unable to disable terminal echo for secure KEY entry: {}", ec.message()));
		}
	}

	// Wait until stdout takes output, so that a write cannot block on a paused
	// terminal with the signals held back. Returns a signal that arrives first,
	// else 0; an error is left for the write itself to report.
	[[nodiscard]] int waitForOutput() const noexcept {
		if (!terminal_active) return 0;
		std::array<pollfd, 2> fds{{
			pollfd{ .fd = signal_fd, .events = POLLIN, .revents = 0 },
			pollfd{ .fd = STDOUT_FILENO, .events = POLLOUT, .revents = 0 }
		}};
		while (true) {
			if (::poll(fds.data(), static_cast<nfds_t>(fds.size()), -1) < 0) {
				if (errno == EINTR) continue;
				return 0;
			}
			if (fds[1].revents != 0) return 0;
			if ((fds[0].revents & POLLIN) != 0) {
				signalfd_siginfo info{};
				if (::read(signal_fd, &info, sizeof(info)) == static_cast<ssize_t>(sizeof(info))) {
					return static_cast<int>(info.ssi_signo);
				}
				if (errno == EINTR || errno == EAGAIN) continue;
				return 0;
			}
			if ((fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return 0;
		}
	}

	struct ReadResult {
		ssize_t count{};
		int signal_number{};
	};

	[[nodiscard]] ReadResult readByte(char& ch) const noexcept {
		if (!terminal_active) {
			return ReadResult{ .count = ::read(STDIN_FILENO, &ch, 1) };
		}

		std::array<pollfd, 2> fds{{
			pollfd{ .fd = signal_fd, .events = POLLIN, .revents = 0 },
			pollfd{ .fd = STDIN_FILENO, .events = POLLIN, .revents = 0 }
		}};

		while (true) {
			const int poll_result = ::poll(fds.data(), static_cast<nfds_t>(fds.size()), -1);
			if (poll_result < 0) {
				if (errno == EINTR) continue;
				return ReadResult{ .count = -1 };
			}

			if ((fds[0].revents & POLLIN) != 0) {
				signalfd_siginfo info{};
				const ssize_t signal_bytes = ::read(signal_fd, &info, sizeof(info));
				if (signal_bytes == static_cast<ssize_t>(sizeof(info))) {
					return ReadResult{
						.count = 0,
						.signal_number = static_cast<int>(info.ssi_signo)
					};
				}
				if (signal_bytes < 0 && errno == EINTR) continue;
				if (signal_bytes < 0 && errno == EAGAIN) continue;
				return ReadResult{ .count = -1 };
			}

			if ((fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
				errno = EIO;
				return ReadResult{ .count = -1 };
			}
			if ((fds[1].revents & (POLLIN | POLLHUP)) != 0) {
				return ReadResult{ .count = ::read(STDIN_FILENO, &ch, 1) };
			}
			if ((fds[1].revents & (POLLERR | POLLNVAL)) != 0) {
				errno = EIO;
				return ReadResult{ .count = -1 };
			}
		}
	}

	void finish() {
		const RestoreErrors errors = restore();
		if (errors.terminal != 0) {
			const std::error_code ec(errors.terminal, std::generic_category());
			throw std::runtime_error(std::format(
				"Terminal Error: Unable to restore terminal settings after KEY entry: {}", ec.message()));
		}
		if (errors.signal_mask != 0) {
			const std::error_code ec(errors.signal_mask, std::generic_category());
			throw std::runtime_error(std::format(
				"Terminal Error: Unable to restore the signal mask after KEY entry: {}", ec.message()));
		}
	}

	[[noreturn]] void forwardSignal(int signal_number) {
		// Use the checked restoration path. If restoration itself fails, report that
		// error and let the destructor retry instead of terminating with a damaged
		// terminal configuration.
		finish();
		// The signal was consumed from signalfd.  Re-deliver it only after the
		// terminal and original signal mask have been restored.  With the normal
		// disposition this does not return; if a caller-supplied handler returns
		// (or the signal was originally blocked), fail KEY entry.
		if (::raise(signal_number) != 0) {
			const std::error_code ec(errno, std::generic_category());
			throw std::runtime_error(std::format(
				"KEY Entry Error: Unable to re-deliver interrupt signal: {}", ec.message()));
		}
		// Suspending (Ctrl-Z) deliberately cancels KEY entry rather than resuming
		// it; say so, since the user did not ask for the operation to stop.
		if (signal_number == SIGTSTP) {
			throw std::runtime_error(
				"KEY Entry Error: KEY entry was cancelled by suspend (Ctrl-Z). Run the command again to enter your KEY.");
		}
		throw std::runtime_error("KEY Entry Error: KEY entry interrupted by signal.");
	}
};

constexpr std::size_t STREAM_CHUNK_SIZE = 1 * 1024 * 1024;
constexpr const char* PROFILE_TOO_LARGE_ERROR =
	"File Size Error: Compressed and encrypted payload exceeds the selected output size limit.";

using StreamHeader = std::array<Byte, crypto_secretstream_xchacha20poly1305_HEADERBYTES>;

static_assert(STREAM_FRAME_LEN_BYTES == sizeof(std::uint32_t),
	"The frame length is written by updateValue(), which encodes exactly 32 bits.");

void initializeSecretStreamPush(
	crypto_secretstream_xchacha20poly1305_state& state,
	StreamHeader& stream_header,
	const Key& key) {

	if (crypto_secretstream_xchacha20poly1305_init_push(&state, stream_header.data(), key.data()) != 0) {
		throw std::runtime_error("crypto_secretstream init_push failed.");
	}
}

// Encrypts everything written to it as one run of plaintext, cut into frames of
// exactly STREAM_CHUNK_SIZE bytes however the writes were divided; only the last
// data frame can be shorter, and finish() closes the stream with an empty
// TAG_FINAL frame. Frame lengths are stored in the clear, so a frame of its own
// for the filename, or a short one where a write happened to end, would show
// anyone the length of what it holds. At most `max_output_size` bytes go to `sink`.
class FrameWriter {
public:
	FrameWriter(
		const ProfileSink& sink,
		crypto_secretstream_xchacha20poly1305_state& state,
		std::size_t max_output_size)
		: sink_(sink), state_(state), room_(max_output_size) {}
	FrameWriter(const FrameWriter&) = delete;
	FrameWriter& operator=(const FrameWriter&) = delete;

	void write(std::span<const Byte> plaintext) {
		while (!plaintext.empty()) {
			const std::size_t take = std::min(plaintext.size(), pending_->size() - filled_);
			std::memcpy(pending_->data() + filled_, plaintext.data(), take);
			filled_ += take;
			plaintext = plaintext.subspan(take);
			if (filled_ == pending_->size()) {
				push(0);
			}
		}
	}

	void finish() {
		if (filled_ != 0) {
			push(0);
		}
		push(crypto_secretstream_xchacha20poly1305_TAG_FINAL);
	}

private:
	// Encrypt and emit what is pending (possibly nothing) as one framed piece
	// [4-byte length | ciphertext], avoiding a separate 4-byte sink call and
	// letting ChunkWriter write full frames directly with zero copy.
	void push(unsigned char tag) {
		unsigned long long cipher_len = 0;
		if (crypto_secretstream_xchacha20poly1305_push(
				&state_, cipher_->data() + STREAM_FRAME_LEN_BYTES, &cipher_len,
				pending_->data(), filled_, nullptr, 0, tag) != 0) {
			throw std::runtime_error("crypto_secretstream push failed.");
		}
		filled_ = 0;

		const std::size_t frame_bytes = static_cast<std::size_t>(cipher_len);
		const std::size_t framed_size = STREAM_FRAME_LEN_BYTES + frame_bytes;
		if (framed_size > room_) {
			throw std::runtime_error(PROFILE_TOO_LARGE_ERROR);
		}
		room_ -= framed_size;
		updateValue(*cipher_, 0, static_cast<std::uint32_t>(frame_bytes));
		sink_(std::span<const Byte>(cipher_->data(), framed_size));
	}

	static_assert(STREAM_CHUNK_SIZE + crypto_secretstream_xchacha20poly1305_ABYTES <=
		std::numeric_limits<std::uint32_t>::max(), "A frame's length must fit its 32-bit field.");

	const ProfileSink& sink_;
	crypto_secretstream_xchacha20poly1305_state& state_;
	std::size_t room_;
	// Both buffers are filled before use. Only the initialized prefix is emitted.
	using Cipher = std::array<Byte,
		STREAM_FRAME_LEN_BYTES + STREAM_CHUNK_SIZE + crypto_secretstream_xchacha20poly1305_ABYTES>;
	using Plain = std::array<Byte, STREAM_CHUNK_SIZE>;
	std::unique_ptr<Cipher> cipher_ = std::make_unique_for_overwrite<Cipher>();
	std::unique_ptr<Plain> pending_ = std::make_unique_for_overwrite<Plain>();
	ScopedWipe<Plain> pending_wipe_{*pending_};
	std::size_t filled_{};
};

// The secretstream rules every decryption shares, whatever holds the
// ciphertext: it opens with a copy of the stream header that must match the
// KDF metadata's; then each frame is a 4-byte length and at least an auth tag,
// at most one plaintext chunk, and must authenticate; the stream must end with
// a TAG_FINAL frame, and nothing may follow it.
//
// `fetch(n)` returns the next `n` ciphertext bytes (never more than one frame),
// valid until the next call: a view into memory or a buffer just read into.
// `deliver` receives each frame's plaintext, which is wiped once it returns.
// Returns false on any rule broken.
template <typename Fetch, typename Deliver>
[[nodiscard]] bool pullSecretStream(
	std::size_t cipher_len,
	const Key& key,
	const StreamHeader& header,
	Fetch&& fetch,
	Deliver&& deliver) {

	constexpr std::size_t ABYTES = crypto_secretstream_xchacha20poly1305_ABYTES;
	if (cipher_len < header.size() || !std::ranges::equal(fetch(header.size()), header)) {
		return false;
	}
	std::size_t remaining = cipher_len - header.size();

	crypto_secretstream_xchacha20poly1305_state stream_state{};
	ScopedWipe stream_state_wipe{stream_state};
	if (crypto_secretstream_xchacha20poly1305_init_pull(&stream_state, header.data(), key.data()) != 0) {
		return false;
	}

	auto storage = std::make_unique_for_overwrite<Byte[]>(STREAM_CHUNK_SIZE);
	std::span<Byte> plain_chunk(storage.get(), STREAM_CHUNK_SIZE);
	ScopedWipe plain_chunk_wipe{plain_chunk};

	while (remaining > 0) {
		if (remaining < STREAM_FRAME_LEN_BYTES) {
			return false;
		}
		const std::uint32_t frame_len = getValue(fetch(STREAM_FRAME_LEN_BYTES), 0);
		remaining -= STREAM_FRAME_LEN_BYTES;
		if (frame_len < ABYTES || frame_len > remaining || frame_len - ABYTES > plain_chunk.size()) {
			return false;
		}
		const std::span<const Byte> frame = fetch(frame_len);
		remaining -= frame_len;

		unsigned long long mlen = 0;
		unsigned char tag = 0;
		if (crypto_secretstream_xchacha20poly1305_pull(
				&stream_state, plain_chunk.data(), &mlen, &tag,
				frame.data(), frame.size(), nullptr, 0) != 0 ||
			mlen > frame_len - ABYTES) {
			return false;
		}
		if (mlen > 0) {
			deliver(std::span<const Byte>(plain_chunk.data(), static_cast<std::size_t>(mlen)));
			sodium_memzero(plain_chunk.data(), static_cast<std::size_t>(mlen));
		}
		if (tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
			return remaining == 0;
		}
	}
	return false;
}

// Decrypt in place: cipher at storage[cipher_start..cipher_start+cipher_len),
// plaintext written to storage[0..]. Plaintext write trails unread cipher by at least
// (cipher_start + header.size() + 21*N) bytes after frame N — always safe.
// On success, storage is resized to plaintext size. On failure, any partial plaintext is wiped.
[[nodiscard]] bool decryptWithSecretStreamInPlace(
	vBytes& storage,
	std::size_t cipher_start,
	std::size_t cipher_len,
	const Key& key,
	const StreamHeader& header) {

	if (!spanHasRange(storage, cipher_start, cipher_len)) {
		return false;
	}

	std::size_t cipher_pos = cipher_start;
	std::size_t plain_pos = 0;
	const bool ok = pullSecretStream(cipher_len, key, header,
		[&](std::size_t n) {
			const std::span<const Byte> bytes(storage.data() + cipher_pos, n);
			cipher_pos += n;
			return bytes;
		},
		[&](std::span<const Byte> plain) {
			std::memcpy(storage.data() + plain_pos, plain.data(), plain.size());
			plain_pos += plain.size();
		});
	if (!ok) {
		sodium_memzero(storage.data(), plain_pos);
		return false;
	}

	// Wipe trailing ciphertext bytes before truncating.
	if (plain_pos < storage.size()) {
		sodium_memzero(storage.data() + plain_pos, storage.size() - plain_pos);
	}
	storage.resize(plain_pos);
	return true;
}

// libsodium leaves key material in its dead stack frames, and nothing may run
// over a finished thread's stack again, so this much is cleared after Argon2id:
// several times what it uses.
constexpr std::size_t KDF_STACK_WIPE_BYTES = 16 * 1024;

// Argon2id of the 16 raw KEY bytes, for both the payload key and the Reddit
// carrier key. False if it could not run (memory refused).
//
// Wire-format parameters: they are recorded nowhere in an image, so every image
// ever made depends on these exact values. Pinned here rather than taken from
// libsodium's INTERACTIVE presets, which are free to change between releases.
//
// Takes the caller's RecoveryKey by reference: a by-value parameter would make
// a second copy of the secret, and scrubbing a parameter only reaches its stack
// slot, never a register the compiler chose to keep it in.
[[nodiscard]] bool argon2idOfKey(std::span<Byte> out, const RecoveryKey& recovery_key, const Salt& salt) {
	constexpr unsigned long long OPSLIMIT = 2;
	constexpr std::size_t MEMLIMIT = 64uz * 1024 * 1024;

	if (!recovery_key.is_set) {
		throw std::runtime_error("KDF Error: Missing recovery KEY.");
	}
	const int rc = crypto_pwhash(
		out.data(), out.size(),
		reinterpret_cast<const char*>(recovery_key.key.data()), recovery_key.key.size(),
		salt.data(), OPSLIMIT, MEMLIMIT, crypto_pwhash_ALG_ARGON2ID13);
	sodium_stackzero(KDF_STACK_WIPE_BYTES);
	return rc == 0;
}

// The payload key (KDF3).
void deriveKeyFromRecoveryKey(Key& out_key, const RecoveryKey& recovery_key, const Salt& salt) {
	if (!argon2idOfKey(out_key, recovery_key, salt)) {
		throw std::runtime_error("KDF Error: Unable to derive encryption key.");
	}
}

// Fills `out_recovery_key` in place with a fresh 128-bit KEY (never all zero); see
// RecoveryKey for why no secret is returned by value anywhere in this file.
void generateRecoveryKey(RecoveryKey& out_recovery_key) {
	out_recovery_key.clear();
	Byte any = 0;
	while (any == 0) {
		randombytes_buf(out_recovery_key.key.data(), out_recovery_key.key.size());
		any = 0;
		for (const Byte b : out_recovery_key.key) any |= b;
	}
	out_recovery_key.is_set = true;
}

static_assert(KDF_SALT_OFFSET + std::tuple_size_v<Salt> <= KDF_NONCE_OFFSET &&
	KDF_NONCE_OFFSET + std::tuple_size_v<StreamHeader> <= KDF_METADATA_REGION_BYTES,
	"The salt and stream header must fit the KDF metadata region.");

// The caller has checked that the whole metadata region is in range.
void writeKdfMetadata(
	vBytes& profile_vec,
	const ProfileOffsets& offsets,
	const Salt& salt,
	const StreamHeader& stream_header) {

	// The whole region is randomised first, so the bytes around the fields below
	// stay indistinguishable padding.
	Byte* const region = profile_vec.data() + offsets.kdf_metadata;
	randombytes_buf(region, KDF_METADATA_REGION_BYTES);
	std::memcpy(region + KDF_MAGIC_OFFSET, KDF_METADATA_MAGIC_V3.data(), KDF_METADATA_MAGIC_V3.size());
	region[KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
	region[KDF_SENTINEL_OFFSET] = KDF_SENTINEL;

	std::memcpy(region + KDF_SALT_OFFSET, salt.data(), salt.size());
	std::memcpy(region + KDF_NONCE_OFFSET, stream_header.data(), stream_header.size());
}

constexpr const char* CORRUPT_PROFILE_ERROR = "File Recovery Error: Embedded profile is corrupt.";

// The start of every decryption: reads the KDF metadata of a profile whose
// first bytes are `profile_head` and which holds `ciphertext_length` bytes of
// ciphertext, then derives the payload key from it and reports that.
void openProfile(
	std::span<const Byte> profile_head,
	const ProfileOffsets& offsets,
	std::size_t ciphertext_length,
	const RecoveryKey& recovery_key,
	const std::move_only_function<void() const>& on_key_derived,
	Key& out_key,
	StreamHeader& out_stream_header) {

	requireSpanRange(profile_head, offsets.kdf_metadata, KDF_METADATA_REGION_BYTES, CORRUPT_PROFILE_ERROR);
	if (kdfMetadataVersionAt(profile_head, offsets.kdf_metadata) != KdfVersion::key_v3) {
		throw std::runtime_error(UNSUPPORTED_FORMAT_ERROR);
	}

	const Byte* const region = profile_head.data() + offsets.kdf_metadata;
	Salt salt{};
	std::memcpy(salt.data(), region + KDF_SALT_OFFSET, salt.size());
	std::memcpy(out_stream_header.data(), region + KDF_NONCE_OFFSET, out_stream_header.size());
	deriveKeyFromRecoveryKey(out_key, recovery_key, salt);
	on_key_derived();

	if (ciphertext_length < minimumStreamCipherSize()) {
		throw std::runtime_error(CORRUPT_PROFILE_ERROR);
	}
}

[[nodiscard]] std::string extractFilenamePrefix(vBytes& payload) {
	if (payload.empty()) {
		throw std::runtime_error(CORRUPT_PROFILE_ERROR);
	}

	const std::size_t filename_len = payload[0];
	if (filename_len == 0) {
		throw std::runtime_error(CORRUPT_PROFILE_ERROR);
	}
	const std::size_t prefix_len = 1 + filename_len;
	requireSpanRange(payload, 0, prefix_len, CORRUPT_PROFILE_ERROR);

	std::string decrypted_filename(
		reinterpret_cast<const char*>(payload.data() + 1),
		filename_len
	);

	const std::size_t old_payload_size = payload.size();
	const std::size_t compressed_payload_size = old_payload_size - prefix_len;
	if (compressed_payload_size > 0) {
		std::memmove(
			payload.data(),
			payload.data() + static_cast<std::ptrdiff_t>(prefix_len),
			compressed_payload_size
		);
		sodium_memzero(
			payload.data() + static_cast<std::ptrdiff_t>(compressed_payload_size),
			prefix_len
		);
	} else {
		sodium_memzero(payload.data(), old_payload_size);
	}
	payload.resize(compressed_payload_size);
	return decrypted_filename;
}

// Deliberately says nothing about which rule the input broke: the shape of a
// recovery KEY is public, but how far a given attempt got is not worth echoing.
constexpr const char* KEY_FORMAT_ERROR =
	"KEY Entry Error: That is not a well-formed recovery KEY.\n\n"
	"A pdvrdt KEY is 24 letters and digits, printed in groups of four "
	"(XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).\n\n"
	"Enter it exactly as it was printed when the file was concealed.";

// A KEY whose check pair does not match its body: a typo the user can find,
// reported before any key derivation.
constexpr const char* KEY_CHECK_ERROR =
	"KEY Entry Error: That KEY has a typo: its last two characters do not "
	"match the rest. Check each character, including upper and lower case.";

} // namespace

void getRecoveryKey(RecoveryKey& out_recovery_key) {
	// Dashes are counted separately so they never consume KEY storage.
	constexpr std::size_t MAX_KEY_KEYSTROKES = KEY_TEXT_CHARS;
	out_recovery_key.clear();

	const bool is_tty = (isatty(STDIN_FILENO) != 0);
	TermiosGuard termios_guard{is_tty};

	const auto displayError = [] {
		return std::runtime_error("KEY Entry Error: Failed to display masked KEY input.");
	};

	// Isolated, swap-locked storage for typed KEY bytes, wiped on every exit path.
	LockedSecret<std::array<char, MAX_KEY_KEYSTROKES>> input_storage{};
	auto& input = input_storage.get();
	std::size_t input_len = 0;
	// One counter per gap. Echo each run once, but undo every keystroke.
	std::array<std::size_t, MAX_KEY_KEYSTROKES + 1> dashes{};
	char ch{};
	ScopedWipe ch_wiper{ch};
	// Keystrokes typed past the limit are not stored, but they are counted, so
	// a backspace undoes the keystroke the user actually made last. Without
	// this, backspacing back under the limit would hand out a secret built
	// from the first characters entered.
	std::size_t dropped_keys = 0;
	bool read_error = false;

	auto wipe_input = [&]() {
		sodium_memzero(input.data(), input.size());
		input_len = 0;
	};

	// Set after a stop and resume: the shell has written over the prompt.
	bool redraw = false;
	const auto handle_signal = [&](int signal_number) {
		if (signal_number == SIGCONT) {
			termios_guard.resume();
			redraw = true;
			return;
		}
		wipe_input();
		termios_guard.forwardSignal(signal_number);
	};
	const auto show = [&](std::string_view text) {
		while (const int signal_number = termios_guard.waitForOutput()) {
			handle_signal(signal_number);
		}
		std::print("{}", text);
		return std::fflush(stdout) == 0 && std::ferror(stdout) == 0;
	};

	if (!show("\nKEY: ")) {
		throw std::runtime_error(
			"KEY Entry Error: Failed to display the recovery KEY prompt.");
	}

	while (true) {
		if (redraw) {
			redraw = false;
			std::string shown = "\nKEY: ";
			for (std::size_t i = 0; i <= input_len; ++i) {
				if (dashes[i]) shown += '-';
				if (i < input_len) shown += '*';
			}
			if (!show(shown)) {
				throw displayError();
			}
			continue;
		}
		const auto read_result = termios_guard.readByte(ch);
		if (read_result.signal_number != 0) {
			handle_signal(read_result.signal_number);
			continue;
		}
		const ssize_t bytes_read = read_result.count;
		if (bytes_read == 0) break;
		if (bytes_read < 0) {
			if (errno == EINTR) continue;
			read_error = true;
			break;
		}
		if (ch == '\n' || ch == '\r') break;
		// Spaces and tabs are ignored, so a KEY pasted with stray whitespace
		// still works.
		if (ch == ' ' || ch == '\t') continue;
		if (ch == '\b' || ch == 127) {
			if (dropped_keys > 0) {
				// Undo an over-limit keystroke; nothing was echoed for it.
				--dropped_keys;
			} else if (dashes[input_len] > 0) {
				if (--dashes[input_len] == 0 && termios_guard.masksInput() && !show("\b \b")) {
					throw displayError();
				}
			} else if (input_len > 0) {
				if (termios_guard.masksInput() && !show("\b \b")) {
					throw displayError();
				}
				input[--input_len] = '\0';
			}
			continue;
		}
		if (ch == '-' && dropped_keys == 0) {
			if (++dashes[input_len] == 1 && termios_guard.masksInput() && !show("-")) {
				throw displayError();
			}
			continue;
		}
		if (input_len >= input.size()) {
			++dropped_keys;
			continue;
		}
		input[input_len++] = ch;
		if (termios_guard.masksInput() && !show("*")) {
			throw displayError();
		}
	}

	if (!show("\n")) {
		throw displayError();
	}
	termios_guard.finish();

	if (read_error) {
		throw std::runtime_error("KEY Entry Error: Failed to read recovery KEY.");
	}

	// Knowable mistakes are reported now, before an Argon2id run that could
	// only end in the ambiguous "invalid KEY or file is corrupt". The codec owns
	// the grammar (24 characters with a check pair).
	if (dropped_keys > 0) {
		throw std::runtime_error(KEY_FORMAT_ERROR);
	}
	const auto parsed = parseRecoveryKeyText(std::string_view(input.data(), input_len), out_recovery_key);
	wipe_input();
	if (!parsed) {
		throw std::runtime_error(
			parsed.error() == KeyParseError::checksum ? KEY_CHECK_ERROR : KEY_FORMAT_ERROR);
	}
}

namespace {

constexpr const char* ENCRYPTED_OVERFLOW_ERROR = "File Size Error: Encrypted output overflow.";
constexpr std::size_t STREAM_FRAME_OVERHEAD =
	STREAM_FRAME_LEN_BYTES + crypto_secretstream_xchacha20poly1305_ABYTES;

// Bytes FrameWriter emits for `plaintext_size` bytes of plaintext, before the
// final frame: the data plus a length field and auth tag per frame.
[[nodiscard]] std::size_t framedCipherSize(std::size_t plaintext_size) {
	if (plaintext_size == 0) return 0;
	const std::size_t frame_count = 1 + ((plaintext_size - 1) / STREAM_CHUNK_SIZE);
	return checkedAddSize(
		plaintext_size,
		checkedMulSize(frame_count, STREAM_FRAME_OVERHEAD, ENCRYPTED_OVERFLOW_ERROR),
		ENCRYPTED_OVERFLOW_ERROR);
}

// Exact size of the profile encryptPayload() builds from a template of
// `template_size` bytes, a `payload_size`-byte payload and a filename of
// `filename_length` bytes: stream header, the frames holding the filename and
// then the payload as one run, and the empty final frame.
[[nodiscard]] std::size_t encryptedProfileSize(
	std::size_t template_size,
	std::size_t payload_size,
	std::size_t filename_length) {

	std::size_t profile_size = checkedAddSize(
		template_size, crypto_secretstream_xchacha20poly1305_HEADERBYTES, ENCRYPTED_OVERFLOW_ERROR);
	const std::size_t plaintext_size = checkedAddSize(1 + filename_length, payload_size, ENCRYPTED_OVERFLOW_ERROR);
	profile_size = checkedAddSize(profile_size, framedCipherSize(plaintext_size), ENCRYPTED_OVERFLOW_ERROR);
	return checkedAddSize(profile_size, STREAM_FRAME_OVERHEAD, ENCRYPTED_OVERFLOW_ERROR);
}

// Encrypts a payload into the profile whose template is `profile_template`: the
// template, with its KDF metadata filled in, and then the ciphertext are handed
// to `sink` in order. `produce_payload` feeds the payload to the handler it is
// given; `exact_size` is present for stored or prepared payloads.
// Returns the number of payload bytes encrypted.
std::size_t encryptPayload(
	ConcealKeys& keys,
	vBytes profile_template,
	const ProfileOffsets& offsets,
	const std::string& data_filename,
	std::size_t max_profile_size,
	std::optional<std::size_t> exact_size,
	const ProfileSink& sink,
	const std::move_only_function<void(const DeflateChunkHandler&) const>& produce_payload) {

	constexpr const char* CORRUPT_TEMPLATE_ERROR = "Internal Error: Corrupt profile template.";

	requireSpanRange(profile_template, offsets.kdf_metadata, KDF_METADATA_REGION_BYTES, CORRUPT_TEMPLATE_ERROR);
	if (offsets.encrypted_file != profile_template.size()) {
		throw std::runtime_error(CORRUPT_TEMPLATE_ERROR);
	}
	if (profile_template.size() > max_profile_size) {
		throw std::runtime_error(
			"File Size Error: Cover image leaves no room for an embedded payload.");
	}
	// A stored or prepared payload's size is known exactly, and so is its
	// profile's, so one that cannot fit is refused here, before any of it is
	// encrypted. Deflated payloads are checked as they stream.
	if (exact_size &&
		encryptedProfileSize(profile_template.size(), *exact_size, data_filename.size()) > max_profile_size) {
		throw std::runtime_error(PROFILE_TOO_LARGE_ERROR);
	}
	if (data_filename.empty() || data_filename.size() > std::numeric_limits<Byte>::max()) {
		throw std::runtime_error("Data File Error: Invalid data filename length.");
	}

	keys.finish();
	StreamHeader stream_header{};
	crypto_secretstream_xchacha20poly1305_state stream_state{};
	ScopedWipe stream_state_wipe{stream_state};
	initializeSecretStreamPush(stream_state, stream_header, keys.payloadKey());
	keys.wipePayloadKey();

	const std::size_t room = max_profile_size - profile_template.size();
	if (stream_header.size() > room) {
		throw std::runtime_error(PROFILE_TOO_LARGE_ERROR);
	}
	// The salt and stream header are all the head needs, so it is complete
	// before the first frame and can be streamed out ahead of the ciphertext.
	writeKdfMetadata(profile_template, offsets, keys.salt(), stream_header);
	sink(profile_template);
	sink(stream_header);

	FrameWriter frames(sink, stream_state, room - stream_header.size());
	const std::array<Byte, 1> filename_length{static_cast<Byte>(data_filename.size())};
	frames.write(filename_length);
	frames.write(std::span(reinterpret_cast<const Byte*>(data_filename.data()), data_filename.size()));

	std::size_t payload_size = 0;
	produce_payload([&](std::span<const Byte> chunk) {
		payload_size += chunk.size();
		frames.write(chunk);
	});
	if (payload_size == 0) {
		throw std::runtime_error("File Size Error: File is zero bytes. Probable compression failure.");
	}
	frames.finish();
	return payload_size;
}

} // namespace

ConcealKeys::ConcealKeys(bool with_carrier_key) {
	generateRecoveryKey(recovery_key_);
	randombytes_buf(salt_.data(), salt_.size());
	payload_derivation_.emplace([this] {
		deriveKeyFromRecoveryKey(payload_key_.get(), recovery_key_, salt_);
	});
	if (with_carrier_key) {
		carrier_derivation_.emplace([this] {
			deriveCarrierKeyFromRecoveryKey(recovery_key_, carrier_key_);
		});
	}
}

ConcealKeys::~ConcealKeys() {
	// Join both worker threads before clearing/destroying the keys they write.
	payload_derivation_.reset();
	carrier_derivation_.reset();
	wipePayloadKey();
}

void ConcealKeys::finish() {
	// Both end before either is retried: if memory ran out for two Argon2id
	// runs at once, there may be enough for one after the other.
	payload_derivation_->join();
	if (carrier_derivation_) carrier_derivation_->join();
	payload_derivation_->finish();
	if (carrier_derivation_) carrier_derivation_->finish();
}

std::size_t encryptCompressedFile(
	ConcealKeys& keys,
	vBytes profile_template,
	bool is_mastodon,
	int data_fd,
	std::size_t data_file_size,
	const std::string& data_filename,
	bool is_compressed_file,
	std::size_t max_profile_size,
	const ProfileSink& sink) {

	return encryptPayload(
		keys,
		std::move(profile_template),
		is_mastodon ? MASTODON_OFFSETS : DEFAULT_OFFSETS,
		data_filename,
		max_profile_size,
		is_compressed_file ? std::optional(zlibStoredStreamSize(data_file_size)) : std::nullopt,
		sink,
		[&](const DeflateChunkHandler& consume_payload) {
			zlibDeflateFd(data_fd, data_file_size, is_compressed_file, consume_payload, !is_mastodon);
		});
}

void encryptPreparedData(
	ConcealKeys& keys,
	vBytes profile_template,
	std::span<const Byte> prepared_data,
	const std::string& data_filename,
	std::size_t max_profile_size,
	const ProfileSink& sink) {

	(void)encryptPayload(
		keys, std::move(profile_template), DEFAULT_OFFSETS, data_filename, max_profile_size,
		prepared_data.size(), sink,
		[prepared_data](const DeflateChunkHandler& consume_payload) { consume_payload(prepared_data); });
}

std::size_t computeRedditEncryptedProfileSize(
	std::size_t prepared_data_size,
	std::size_t filename_length) {

	if (filename_length == 0 ||
		filename_length > static_cast<std::size_t>(std::numeric_limits<Byte>::max())) {
		throw std::runtime_error("Data File Error: Invalid data filename length.");
	}
	return encryptedProfileSize(DEFAULT_OFFSETS.encrypted_file, prepared_data_size, filename_length);
}

std::optional<std::span<const Byte>> findPdvrdtIccpPayload(std::span<const Byte> iccp_data) {
	constexpr std::size_t PROFILE_PREFIX_SIZE = MASTODON_OFFSETS.pdv_signature + PDVRDT_SIG.size();

	if (!bytesEqualAt(iccp_data, 0, PDVRDT_ICCP_PREFIX)) {
		return std::nullopt;
	}
	const std::span<const Byte> compressed = iccp_data.subspan(PDVRDT_ICCP_PREFIX.size());
	if (compressed.empty()) {
		return std::nullopt;
	}

	vBytes profile_prefix;
	try {
		profile_prefix = zlibInflatePrefix(compressed, PROFILE_PREFIX_SIZE);
	} catch (const std::runtime_error&) {
		return std::nullopt;
	}
	if (profile_prefix.size() != PROFILE_PREFIX_SIZE ||
		!hasPdvrdtProfileMarkers(profile_prefix, MASTODON_OFFSETS)) {
		return std::nullopt;
	}
	return compressed;
}

void deriveCarrierKeyFromRecoveryKey(const RecoveryKey& recovery_key, CarrierKey& out_key) {
	// The salt cannot be read from the encrypted payload until the carrier has
	// been located, so use a separate, fixed domain salt. That permits
	// cross-image amortization, but every candidate still requires an Argon2id
	// evaluation, and a 128-bit KEY cannot be searched at all.
	static constexpr Salt DOMAIN_SALT = {
		'p','d','v','r','d','t','c','a','r','r','i','e','r','-','v','4'
	};
	constexpr std::string_view DOMAIN = "pdvrdt carrier v4";

	// Then keyed BLAKE2b-256 of the domain under the whole Argon2 output.
	std::array<Byte, 32> digest{};
	ScopedWipe digest_wipe{digest};
	if (!argon2idOfKey(digest, recovery_key, DOMAIN_SALT)) {
		throw std::runtime_error("KDF Error: Unable to derive Reddit carrier key.");
	}
	if (crypto_generichash(
			out_key.bytes.data(), out_key.bytes.size(),
			reinterpret_cast<const unsigned char*>(DOMAIN.data()), DOMAIN.size(),
			digest.data(), digest.size()) != 0) {
		throw std::runtime_error("KDF Error: Unable to derive Reddit carrier key.");
	}
}

std::optional<std::string> decryptDataFileWithKey(
	vBytes& png_vec,
	const RecoveryKey& recovery_key,
	bool is_mastodon_file,
	const std::move_only_function<void() const>& on_key_derived) {
	const auto& offsets = is_mastodon_file ? MASTODON_OFFSETS : DEFAULT_OFFSETS;

	if (offsets.encrypted_file > png_vec.size()) {
		throw std::runtime_error(CORRUPT_PROFILE_ERROR);
	}
	const std::size_t ciphertext_length = png_vec.size() - offsets.encrypted_file;
	LockedSecret<Key> key{};
	StreamHeader stream_header{};
	openProfile(png_vec, offsets, ciphertext_length, recovery_key, on_key_derived, key.get(), stream_header);

	if (!decryptWithSecretStreamInPlace(png_vec, offsets.encrypted_file, ciphertext_length, key.get(), stream_header)) {
		return std::nullopt;
	}

	return extractFilenamePrefix(png_vec);
}

bool decryptStreamWithKey(
	std::span<const Byte> profile_head,
	std::size_t ciphertext_length,
	const RecoveryKey& recovery_key,
	const std::move_only_function<void() const>& on_key_derived,
	const std::move_only_function<std::span<const Byte>(std::size_t) const>& fetch_ciphertext,
	const std::move_only_function<void() const>& on_stream_verified,
	const std::move_only_function<void(std::span<const Byte>) const>& on_plaintext) {

	LockedSecret<Key> key{};
	StreamHeader stream_header{};
	openProfile(profile_head, DEFAULT_OFFSETS, ciphertext_length, recovery_key, on_key_derived, key.get(), stream_header);

	if (!pullSecretStream(ciphertext_length, key.get(), stream_header, fetch_ciphertext,
			[](std::span<const Byte>) static {})) {
		return false;
	}
	on_stream_verified();
	return pullSecretStream(ciphertext_length, key.get(), stream_header, fetch_ciphertext, on_plaintext);
}

