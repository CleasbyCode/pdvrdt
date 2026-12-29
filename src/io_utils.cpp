#include "io_utils.h"

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <format>
#include <ranges>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <unistd.h>

namespace {
void closeFdNoThrow(int& fd) noexcept {
	if (fd < 0) return;
	// On Linux, close() always releases the fd even on EINTR.
	// Retrying would risk double-closing a recycled fd.
	::close(fd);
	fd = -1;
}

void closeFdOrThrow(int& fd) {
	if (fd < 0) return;
	// On Linux, close() releases the descriptor even when it reports EINTR.
	// Mark it closed before checking the result: report every finalization error,
	// but never retry and risk closing a recycled descriptor.
	const int saved_fd = fd;
	fd = -1;
	if (::close(saved_fd) < 0) {
		const std::error_code ec(errno, std::generic_category());
		throw std::runtime_error(std::format("Write Error: Failed to finalize output file: {}", ec.message()));
	}
}

[[nodiscard]] std::size_t safeFileSize(const struct stat& st) {
	if (st.st_size < 0 ||
		static_cast<std::uintmax_t>(st.st_size) > static_cast<std::uintmax_t>(std::numeric_limits<std::size_t>::max())) {
		throw std::runtime_error("Error: File is too large for this build.");
	}
	return static_cast<std::size_t>(st.st_size);
}

// Reject separators, Windows-reserved characters, control bytes and DEL.
[[nodiscard]] bool isValidFilenameChar(unsigned char c) {
	switch (c) {
		case '/': case '\\': case ':': case '*': case '?':
		case '"': case '<': case '>': case '|':
			return false;
		default:
			return c >= 0x20 && c != 0x7F;
	}
}

bool hasFileExtension(const fs::path& p, std::string_view ext) {
	auto e = p.extension().string();
	std::ranges::transform(e, e.begin(), [](unsigned char c) static {
		return static_cast<char>(std::tolower(c));
	});
	return e == ext;
}

void requireValidFilenameArgument(const fs::path& path) {
	const auto filename = path.filename().string();
	if (filename.empty() || !std::ranges::all_of(filename, isValidFilenameChar)) {
		throw std::runtime_error("Invalid Input Error: Unsupported characters in filename arguments.");
	}
}

void requireNonEmptyFile(std::size_t file_size) {
	if (!file_size) {
		throw std::runtime_error("Error: File is empty.");
	}
}

void requirePngFileExtension(const fs::path& path) {
	if (!hasFileExtension(path, ".png")) {
		throw std::runtime_error("File Type Error: Invalid image extension. Only expecting \".png\".");
	}
}

void requireCoverImageSize(std::size_t file_size) {
	if (file_size > MAX_COVER_IMAGE_SIZE) {
		throw std::runtime_error(std::format(
			"Image File Error: Cover image file exceeds the maximum size limit of {} MiB (image is {} bytes).",
			MAX_COVER_IMAGE_SIZE / (1024 * 1024), file_size));
	}
}

void requireRedditCoverImageSize(std::size_t file_size) {
	if (file_size > MAX_REDDIT_COVER_IMAGE_SIZE) {
		throw std::runtime_error(std::format(
			"Image File Size Error: Cover image file exceeds the maximum size limit of {} MiB for Reddit mode (image is {} bytes).",
			MAX_REDDIT_COVER_IMAGE_SIZE / (1024 * 1024), file_size));
	}
}

void requireFileWithinProgramLimit(std::size_t file_size) {
	if (file_size > MAX_PROGRAM_FILE_SIZE) {
		throw std::runtime_error("Error: File exceeds program size limit.");
	}
}

void requireFileTypeSizeConstraints(std::size_t file_size, FileTypeCheck file_type) {
	if (file_type == FileTypeCheck::cover_image) {
		requireCoverImageSize(file_size);
	} else if (file_type == FileTypeCheck::reddit_cover_image) {
		requireRedditCoverImageSize(file_size);
	}
}

// Filename validation covers only the final component, so a directory in the
// path can still carry escape sequences or newlines. Escape the whole path for
// display; the path used to open the file is never altered.
[[nodiscard]] std::string displayPath(const fs::path& path) {
	return printableFilename(path.string());
}

[[nodiscard]] std::runtime_error openError(const fs::path& path, int error_number) {
	const std::error_code ec(error_number, std::generic_category());
	return std::runtime_error(std::format(
		"Error: Unable to open file \"{}\": {}.", displayPath(path), ec.message()));
}

// One well-formed UTF-8 sequence starting at `index`: its code point and byte
// length. Length 0 for an invalid, overlong, surrogate or truncated sequence.
struct Utf8Sequence {
	char32_t code_point{};
	std::size_t length{};
};

[[nodiscard]] Utf8Sequence decodeUtf8At(std::string_view text, std::size_t index) {
	const auto byte_at = [&](std::size_t i) { return static_cast<unsigned char>(text[i]); };
	const unsigned char lead = byte_at(index);
	if (lead < 0x80) {
		return { lead, 1 };
	}

	std::size_t length = 0;
	char32_t code_point = 0;
	char32_t minimum = 0;
	if ((lead & 0xE0) == 0xC0) {
		length = 2; code_point = lead & 0x1F; minimum = 0x80;
	} else if ((lead & 0xF0) == 0xE0) {
		length = 3; code_point = lead & 0x0F; minimum = 0x800;
	} else if ((lead & 0xF8) == 0xF0) {
		length = 4; code_point = lead & 0x07; minimum = 0x10000;
	} else {
		return {};
	}
	if (length > text.size() - index) {
		return {};
	}
	for (std::size_t i = 1; i < length; ++i) {
		const unsigned char next = byte_at(index + i);
		if ((next & 0xC0) != 0x80) {
			return {};
		}
		code_point = (code_point << 6) | (next & 0x3F);
	}
	if (code_point < minimum || code_point > 0x10FFFF ||
		(code_point >= 0xD800 && code_point <= 0xDFFF)) {
		return {};
	}
	return { code_point, length };
}

[[nodiscard]] bool isUnsafeCodePoint(char32_t cp) {
	return
		(cp >= 0x80 && cp <= 0x9F) ||      // C1 controls (e.g. U+009B CSI)
		cp == 0x061C ||                     // arabic letter mark
		(cp >= 0x200B && cp <= 0x200F) ||   // ZWSP, ZWNJ, ZWJ, LRM, RLM
		(cp >= 0x2028 && cp <= 0x202E) ||   // line/para sep, LRE, RLE, PDF, LRO, RLO
		cp == 0x2060 ||                     // word joiner
		(cp >= 0x2066 && cp <= 0x2069) ||   // LRI, RLI, FSI, PDI
		cp == 0xFEFF ||                     // BOM / ZWNBSP
		(cp >= 0xE0000 && cp <= 0xE007F);   // Unicode Tag characters
}

[[nodiscard]] bool hasUnsafeCodePoint(std::string_view name) {
	for (std::size_t i = 0; i < name.size();) {
		const Utf8Sequence seq = decodeUtf8At(name, i);
		if (seq.length == 0) {
			++i;
			continue;
		}
		if (isUnsafeCodePoint(seq.code_point)) {
			return true;
		}
		i += seq.length;
	}
	return false;
}

} // namespace

std::string neutralizeUnsafeCodePoints(std::string_view name) {
	std::string result;
	result.reserve(name.size());
	for (std::size_t i = 0; i < name.size();) {
		const Utf8Sequence seq = decodeUtf8At(name, i);
		if (seq.length == 0) {
			result.push_back(name[i]);
			++i;
			continue;
		}
		if (isUnsafeCodePoint(seq.code_point)) {
			result.push_back('_');
		} else {
			result.append(name.substr(i, seq.length));
		}
		i += seq.length;
	}
	return result;
}

std::string printableFilename(std::string_view name) {
	std::string result;
	result.reserve(name.size());
	const auto escape = [&](unsigned char byte) {
		result += std::format("\\x{:02X}", static_cast<unsigned>(byte));
	};
	for (std::size_t i = 0; i < name.size();) {
		const Utf8Sequence seq = decodeUtf8At(name, i);
		if (seq.length == 0) {
			escape(static_cast<unsigned char>(name[i]));
			++i;
			continue;
		}
		const bool is_control = seq.code_point < 0x20 || seq.code_point == 0x7F;
		if (is_control || isUnsafeCodePoint(seq.code_point) || seq.code_point == '\\') {
			for (std::size_t j = 0; j < seq.length; ++j) {
				escape(static_cast<unsigned char>(name[i + j]));
			}
		} else {
			result.append(name.substr(i, seq.length));
		}
		i += seq.length;
	}
	return result;
}

std::string_view bareFilenameProblem(std::string_view filename) {
	if (filename.empty()) {
		return "the filename is empty";
	}
	if (!std::ranges::all_of(filename, isValidFilenameChar)) {
		return "the filename contains a path separator, a control character, "
			"or one of the reserved characters : * ? \" < > |";
	}
	if (hasUnsafeCodePoint(filename)) {
		return "the filename contains a Unicode control or bidirectional-formatting character";
	}
	if (filename == "." || filename == "..") {
		return "\".\" and \"..\" are reserved names";
	}
	if (filename.front() == '.' || filename.front() == '-') {
		return "the filename may not begin with '.' or '-'";
	}
	if (filename.back() == ' ' || filename.back() == '.') {
		return "the filename may not end with a space or a '.'";
	}
	return {};
}

std::string_view embeddedFilenameProblem(const fs::path& p) {
	if (p.empty()) {
		return "the filename is empty";
	}
	return bareFilenameProblem(p.filename().string());
}

OpenInputFile::OpenInputFile(OpenInputFile&& other) noexcept
	: fd_(std::exchange(other.fd_, -1)), size_(std::exchange(other.size_, 0)) {}

OpenInputFile::~OpenInputFile() {
	closeFdNoThrow(fd_);
}

OpenInputFile openInputFile(const fs::path& path, FileTypeCheck file_type) {
	requireValidFilenameArgument(path);
	if (file_type != FileTypeCheck::data_file) {
		requirePngFileExtension(path);
	}

	// Opening a path nonblocking prevents a pathname swap to a FIFO from hanging
	// before fstat() can reject it. O_NONBLOCK has no effect on regular files.
	const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) {
		throw openError(path, errno);
	}

	OpenInputFile file(fd, 0);
	struct stat st{};
	if (::fstat(fd, &st) != 0) {
		throw openError(path, errno);
	}
	if (!S_ISREG(st.st_mode)) {
		throw std::runtime_error(std::format(
			"Error: File \"{}\" not found or not a regular file.", displayPath(path)));
	}

	const std::size_t file_size = safeFileSize(st);
	requireNonEmptyFile(file_size);
	requireFileTypeSizeConstraints(file_size, file_type);
	requireFileWithinProgramLimit(file_size);
	file.size_ = file_size;
	return file;
}

vBytes readOpenedFile(OpenInputFile& file, const fs::path& path) {
	vBytes vec(file.size());
	const PreadResult read = preadFill(file.fd(), vec, 0);
	if (read.error != 0) throw openError(path, read.error);
	if (read.filled < vec.size()) {
		throw std::runtime_error("Failed to read full file: partial read");
	}
	Byte extra{};
	const PreadResult more = preadFill(file.fd(), std::span<Byte>(&extra, 1), vec.size());
	if (more.error != 0) throw openError(path, more.error);
	if (more.filled != 0) {
		throw std::runtime_error("Failed to read file reliably: file grew while being read.");
	}
	return vec;
}

vBytes readFile(const fs::path& path, FileTypeCheck file_type) {
	OpenInputFile file = openInputFile(path, file_type);
	return readOpenedFile(file, path);
}

PreadResult preadFill(int fd, std::span<Byte> out, std::size_t offset) noexcept {
	PreadResult result;
	constexpr auto MAX_OFFSET = static_cast<std::size_t>(std::numeric_limits<off_t>::max());
	if (offset > MAX_OFFSET || out.size() > MAX_OFFSET - offset) {
		result.error = EOVERFLOW;
		return result;
	}
	while (result.filled < out.size()) {
		const std::size_t request = std::min<std::size_t>(
			out.size() - result.filled, static_cast<std::size_t>(std::numeric_limits<ssize_t>::max()));
		const ssize_t rc = ::pread(fd, out.data() + result.filled, request,
			static_cast<off_t>(offset + result.filled));
		if (rc < 0) {
			if (errno == EINTR) continue;
			result.error = errno;
			break;
		}
		if (rc == 0) break;
		result.filled += static_cast<std::size_t>(rc);
	}
	return result;
}

void preadExact(int fd, std::span<Byte> out, std::size_t offset) {
	const PreadResult result = preadFill(fd, out, offset);
	if (result.error != 0) {
		const std::error_code ec(result.error, std::generic_category());
		throw std::runtime_error(std::format("Failed to read input file: {}", ec.message()));
	}
	if (result.filled < out.size()) {
		throw std::runtime_error("Failed to read full file: partial read");
	}
}

void fsyncFdOrThrow(int fd) {
	if (fd < 0) {
		throw std::invalid_argument("fsyncFdOrThrow: valid descriptor is required.");
	}
	while (::fsync(fd) != 0) {
		// POSIX permits fsync() to fail with EINTR without having flushed anything,
		// so this one is genuinely worth retrying (unlike close()).
		if (errno == EINTR) continue;
		const std::error_code ec(errno, std::generic_category());
		throw std::runtime_error(std::format(
			"Write Error: Failed to flush output file to disk: {}", ec.message()));
	}
}

void fsyncParentDirectoryNoThrow(const fs::path& path) noexcept {
	try {
		const fs::path parent = path.has_parent_path() ? path.parent_path() : fs::path(".");
		const int dir_fd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (dir_fd < 0) return;
		while (::fsync(dir_fd) != 0 && errno == EINTR) {
		}
		::close(dir_fd);
	} catch (...) {
	}
}

void writeAllToFd(int fd, std::span<const Byte> data) {
	std::size_t written = 0;
	while (written < data.size()) {
		const std::size_t remaining = data.size() - written;
		const std::size_t chunk_size = std::min<std::size_t>(remaining, static_cast<std::size_t>(std::numeric_limits<ssize_t>::max()));
		const ssize_t rc = ::write(fd, data.data() + static_cast<std::ptrdiff_t>(written), chunk_size);
		if (rc < 0) {
			if (errno == EINTR) continue;
			const std::error_code ec(errno, std::generic_category());
			throw std::runtime_error(std::format("Write Error: Failed to write complete output file: {}", ec.message()));
		}
		if (rc == 0) {
			throw std::runtime_error("Write Error: Failed to write complete output file.");
		}
		written += static_cast<std::size_t>(rc);
	}
}

namespace {
// Give `staged` the name `name`, never replacing an existing entry, where
// renameat2(RENAME_NOREPLACE) is unavailable. Returns 0, or -1 with errno set
// (EEXIST if the name is taken).
[[nodiscard]] int publishStagedWithoutRenameat2(const fs::path& staged, const fs::path& name) noexcept {
	// link() refuses an existing name just as atomically.
	if (::linkat(AT_FDCWD, staged.c_str(), AT_FDCWD, name.c_str(), 0) == 0) {
		cleanupPathNoThrow(staged);
		return 0;
	}
	return -1;
}
} // namespace

OutputFile::OutputFile(OutputFile&& other) noexcept
	: fd_(std::exchange(other.fd_, -1)),
	  staged_path_(std::move(other.staged_path_)),
	  published_(std::exchange(other.published_, true)) {}

OutputFile OutputFile::createInCurrentDirectory() {
	constexpr mode_t OWNER_ONLY = S_IRUSR | S_IWUSR;
	// Publishing an unnamed O_TMPFILE unprivileged relies on /proc/self/fd.
	// In a /proc-less container, skip straight to the staged fallback rather
	// than failing later at publish() time.
	if (::access("/proc/self/fd", F_OK) == 0) {
		const int fd = ::open(".", O_TMPFILE | O_WRONLY | O_CLOEXEC, OWNER_ONLY);
		if (fd >= 0) {
			return OutputFile(fd, {});
		}
		// EOPNOTSUPP: this filesystem has no O_TMPFILE. EISDIR: a pre-3.11 kernel
		// that does not know the flag and saw only its O_DIRECTORY bit. EINVAL /
		// ENOSYS: some FUSE/virtual filesystems or syscall filters refuse the flag.
		if (errno != EOPNOTSUPP && errno != EISDIR && errno != EINVAL && errno != ENOSYS) {
			const std::error_code ec(errno, std::generic_category());
			throw std::runtime_error(std::format("Write Error: Unable to create output file: {}", ec.message()));
		}
	}

	constexpr std::size_t MAX_ATTEMPTS = 1024;
	for (std::size_t i = 0; i < MAX_ATTEMPTS; ++i) {
		fs::path candidate = std::format(".pdvrdt_tmp_{}", 100000 + randombytes_uniform(900000));
		const int staged_fd = ::open(candidate.c_str(),
			O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, OWNER_ONLY);
		if (staged_fd >= 0) {
			return OutputFile(staged_fd, std::move(candidate));
		}
		if (errno != EEXIST) {
			const std::error_code ec(errno, std::generic_category());
			throw std::runtime_error(std::format("Write Error: Unable to create output file: {}", ec.message()));
		}
	}
	throw std::runtime_error("Write Error: Unable to allocate a temporary output filename.");
}

OutputFile::~OutputFile() {
	closeFdNoThrow(fd_);
	if (!published_) {
		cleanupPathNoThrow(staged_path_);
	}
}

bool OutputFile::publish(const fs::path& name) {
	int rc = 0;
	if (staged_path_.empty()) {
		// Give the unnamed inode its first name. link() never replaces an entry,
		// so this is as race-free as RENAME_NOREPLACE. The /proc route needs no
		// privilege; AT_EMPTY_PATH covers a system without /proc mounted.
		const std::string proc_path = std::format("/proc/self/fd/{}", fd_);
		rc = ::linkat(AT_FDCWD, proc_path.c_str(), AT_FDCWD, name.c_str(), AT_SYMLINK_FOLLOW);
		if (rc != 0 && errno == ENOENT) {
			rc = ::linkat(fd_, "", AT_FDCWD, name.c_str(), AT_EMPTY_PATH);
		}
	} else {
		// Linux-only atomic publish: renameat2(RENAME_NOREPLACE) avoids the
		// classic exists-then-rename TOCTOU.
		rc = static_cast<int>(::syscall(SYS_renameat2,
			AT_FDCWD, staged_path_.c_str(), AT_FDCWD, name.c_str(), RENAME_NOREPLACE));
		// EINVAL: the filesystem does not support the flag (NFS, some FUSE ones).
		// ENOSYS: a pre-3.15 kernel, or a filter that refuses the call.
		if (rc != 0 && (errno == EINVAL || errno == ENOSYS || errno == EOPNOTSUPP)) {
			rc = publishStagedWithoutRenameat2(staged_path_, name);
			if (rc != 0 && errno != EEXIST) {
				const std::error_code ec(errno, std::generic_category());
				throw std::runtime_error(std::format(
					"Write Error: Cannot publish without replacing existing files. Hard link failed: {}", ec.message()));
			}
		}
	}
	if (rc == 0) {
		published_ = true;
		return true;
	}
	if (errno == EEXIST) {
		return false;
	}
	const std::error_code ec(errno, std::generic_category());
	throw std::runtime_error(std::format("Write Error: Failed to publish output file: {}", ec.message()));
}

void OutputFile::close() {
	closeFdOrThrow(fd_);
}

void cleanupPathNoThrow(const fs::path& path) noexcept {
	if (path.empty()) return;
	std::error_code ec;
	fs::remove(path, ec);
}

void appendBytes(vBytes& out, std::span<const Byte> bytes, std::string_view message) {
	if (bytes.empty()) return;

	const std::size_t base = out.size();
	const std::size_t final_size = checkedAddSize(base, bytes.size(), message);
	out.resize(final_size);
	std::memcpy(out.data() + static_cast<std::ptrdiff_t>(base), bytes.data(), bytes.size());
}

void SecureBytes::append(std::span<const Byte> bytes, std::string_view message) {
	if (bytes.empty()) return;

	const std::size_t final_size = checkedAddSize(bytes_.size(), bytes.size(), message);
	if (final_size > bytes_.capacity()) {
		// Geometric growth, as vector itself would, but through regrow().
		const std::size_t capacity = bytes_.capacity();
		const std::size_t doubled = capacity > std::numeric_limits<std::size_t>::max() / 2
			? final_size
			: capacity * 2;
		regrow(std::max(final_size, doubled));
	}
	bytes_.insert(bytes_.end(), bytes.begin(), bytes.end());
}

void SecureBytes::regrow(std::size_t capacity) {
	vBytes grown;
	grown.reserve(capacity);
	grown.assign(bytes_.begin(), bytes_.end());
	wipe();
	bytes_.swap(grown);
}
