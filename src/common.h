// PNG Data Vehicle (pdvrdt). Created by Nicholas Cleasby (@CleasbyCode) 24/01/2023

#pragma once

// ---------------------------------------------------------------------------
// Platform + toolchain floor. pdvrdt is distributed as source and built by
// each user, so fail early with a clear message rather than a wall of errors
// when the environment is unsupported.
//
// Platform: Linux only (renameat2(RENAME_NOREPLACE), termios KEY entry, etc.).
// Toolchain: features that set this floor:
//   - std::print / std::println          (GCC 14, Clang 18 + libc++ 18)
//   - std::format, std::ranges (GCC 13+ / Clang 19)
//   - std::move_only_function (libstdc++ 13)
//   - std::views::zip / chunk (libstdc++ 13; not in libc++ 18)
//   - static lambdas, uz literals         (GCC 13, Clang 16)
// A matching C++23 standard library is required. Clang builds must therefore
// use libstdc++ 14+.
// ---------------------------------------------------------------------------
#if !defined(__linux__)
#  error "pdvrdt requires Linux."
#endif
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 14
#  error "pdvrdt requires GCC >= 14 (for std::print/std::format). Please upgrade your compiler."
#elif defined(__clang__) && __clang_major__ < 18
#  error "pdvrdt requires Clang >= 18 with libstdc++ 14+. Please upgrade your compiler."
#endif

// External library dependencies (included only where needed):
//   lodepng — PNG encoding/decoding (vendored in lodepng/)
//   zlib    — compression           (https://zlib.net)
//   libsodium — cryptography       (https://libsodium.org)

#include <sodium.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

// Single source of truth for the release version. Reported by `--info`; bump
// here only. Deliberately not duplicated in CMakeLists.txt or file banners.
inline constexpr std::string_view PDVRDT_VERSION = "6.0";

inline constexpr std::size_t MAX_PROGRAM_FILE_SIZE = 3uz * 1024 * 1024 * 1024;

using Byte    = std::uint8_t;
using vBytes  = std::vector<Byte>;

using Key   = std::array<Byte, crypto_secretstream_xchacha20poly1305_KEYBYTES>;
using Salt  = std::array<Byte, crypto_pwhash_SALTBYTES>;

// Scrub a secret on scope exit.
//
// Construct from any container or byte range (vector, array, string, span) to
// wipe what it holds, or from a plain object to wipe its bytes. The range is
// re-read at destruction rather than captured up front, so a resize -- or a move
// that leaves the source empty -- is honoured instead of scribbling over memory
// the object no longer owns.
//
// sodium_memzero() is specifically guaranteed not to be optimized away, unlike
// an ordinary assignment to a dying object.
template <typename T>
class ScopedWipe {
public:
	explicit ScopedWipe(T& target) noexcept : target_(&target) {}
	ScopedWipe(const ScopedWipe&) = delete;
	ScopedWipe& operator=(const ScopedWipe&) = delete;

	~ScopedWipe() {
		if constexpr (requires { target_->data(); target_->size(); }) {
			if (target_->size() != 0) {
				sodium_memzero(target_->data(), target_->size() * sizeof(*target_->data()));
			}
		} else {
			sodium_memzero(target_, sizeof(T));
		}
	}

private:
	T* target_;
};

template <typename T> ScopedWipe(T&) -> ScopedWipe<T>;

// Isolated, swap-locked storage for small fixed-size secrets (keys, keystrokes).
//
// Uses sodium_malloc(), which places the secret on its own guard-paged,
// mlock'd, MADV_DONTDUMP allocation so sodium_free() wipes and unlocks only
// this secret's page without ever unlocking sibling secrets on a shared stack
// page. Falls back gracefully to inline storage wiped with sodium_memzero() if
// sodium_malloc() is refused (e.g. tight resource limits).
template <typename T>
class LockedSecret {
public:
	LockedSecret() noexcept {
		if (sodium_init() >= 0) {
			if (void* p = sodium_malloc(sizeof(T))) {
				ptr_ = static_cast<T*>(p);
				sodium_memzero(ptr_, sizeof(T));
			}
		}
	}
	LockedSecret(const LockedSecret&) = delete;
	LockedSecret& operator=(const LockedSecret&) = delete;
	LockedSecret(LockedSecret&&) = delete;
	LockedSecret& operator=(LockedSecret&&) = delete;
	~LockedSecret() {
		if (ptr_ != nullptr) {
			sodium_free(ptr_);
		} else {
			sodium_memzero(&fallback_, sizeof(T));
		}
	}

	[[nodiscard]] T& get() noexcept { return ptr_ != nullptr ? *ptr_ : fallback_; }
	[[nodiscard]] const T& get() const noexcept { return ptr_ != nullptr ? *ptr_ : fallback_; }

	void clear() noexcept {
		sodium_memzero(&get(), sizeof(T));
	}

private:
	T* ptr_{nullptr};
	T fallback_{};
};

// The secret a payload is recovered with: the 128-bit recovery KEY.
//
// Producers of the KEY (generation, entry) fill one of these through a
// reference rather than returning it by value: a by-value return leaves an
// unwiped copy of the secret in the return slot that nothing owns. For the same
// reason it is neither copyable nor movable -- the secret has exactly one home,
// backed by LockedSecret (guard-paged/mlock'd when permitted, and scrubbed on
// scope exit).
struct RecoveryKey {
	static constexpr std::size_t KEY_BYTES = 16;

	bool is_set{false};
	LockedSecret<std::array<Byte, KEY_BYTES>> storage_{};
	std::array<Byte, KEY_BYTES>& key{storage_.get()};

	RecoveryKey() = default;
	RecoveryKey(const RecoveryKey&) = delete;
	RecoveryKey& operator=(const RecoveryKey&) = delete;
	RecoveryKey(RecoveryKey&&) = delete;
	RecoveryKey& operator=(RecoveryKey&&) = delete;
	~RecoveryKey() { clear(); }

	void clear() noexcept {
		is_set = false;
		storage_.clear();
	}
};

enum class Mode   : Byte { conceal, recover, capsize };
enum class Option : Byte { None, Mastodon, Reddit };
