// LD_PRELOAD shim: refuse the system features named in $PDVRDT_DEGRADED, as a
// filesystem or a resource limit would.
//   tmpfile  open(O_TMPFILE)              EOPNOTSUPP  (NFS, FUSE)
//   rename   renameat2(RENAME_NOREPLACE)  EINVAL      (NFS, some FUSE)
//   link     link()/linkat()              EPERM       (no hard links)
//   threads  pthread_create()             EAGAIN      (RLIMIT_NPROC)
// Each refusal appends the feature's name to $PDVRDT_DEGRADED_LOG, so a test
// can tell that it really exercised the fallback.
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {
template <typename Function>
Function next(const char* name) {
	return reinterpret_cast<Function>(dlsym(RTLD_NEXT, name));
}

bool refuse(const char* feature) {
	const char* features = std::getenv("PDVRDT_DEGRADED");
	if (features == nullptr || std::strstr(features, feature) == nullptr) return false;
	if (const char* log = std::getenv("PDVRDT_DEGRADED_LOG")) {
		if (std::FILE* out = std::fopen(log, "a")) {
			std::fprintf(out, "%s\n", feature);
			std::fclose(out);
		}
	}
	return true;
}

int openWith(const char* name, const char* path, int flags, mode_t mode) {
	if ((flags & O_TMPFILE) == O_TMPFILE && refuse("tmpfile")) {
		errno = EOPNOTSUPP;
		return -1;
	}
	return next<int (*)(const char*, int, ...)>(name)(path, flags, mode);
}
} // namespace

#define OPEN_SHIM(name) \
	extern "C" int name(const char* path, int flags, ...) { \
		mode_t mode = 0; \
		if ((flags & (O_CREAT | __O_TMPFILE)) != 0) { \
			va_list args; \
			va_start(args, flags); \
			mode = va_arg(args, mode_t); \
			va_end(args); \
		} \
		return openWith(#name, path, flags, mode); \
	}
OPEN_SHIM(open)
#undef open64
OPEN_SHIM(open64)

extern "C" int link(const char* from, const char* to) noexcept {
	if (refuse("link")) {
		errno = EPERM;
		return -1;
	}
	return next<int (*)(const char*, const char*)>("link")(from, to);
}

extern "C" int linkat(int from_fd, const char* from, int to_fd, const char* to, int flags) noexcept {
	if (refuse("link")) {
		errno = EPERM;
		return -1;
	}
	return next<int (*)(int, const char*, int, const char*, int)>("linkat")(from_fd, from, to_fd, to, flags);
}

extern "C" long syscall(long number, ...) noexcept {
	long a[6];
	va_list args;
	va_start(args, number);
	for (long& value : a) value = va_arg(args, long);
	va_end(args);
	if (number == SYS_renameat2 && (static_cast<unsigned>(a[4]) & RENAME_NOREPLACE) != 0 && refuse("rename")) {
		errno = EINVAL;
		return -1;
	}
	return next<long (*)(long, ...)>("syscall")(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}

extern "C" int pthread_create(pthread_t* thread, const pthread_attr_t* attributes,
	void* (*start)(void*), void* argument) noexcept {
	if (refuse("threads")) return EAGAIN;
	return next<int (*)(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*)>("pthread_create")(
		thread, attributes, start, argument);
}
