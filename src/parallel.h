#pragma once

// Worker threads for the stages that split cleanly: the Reddit carrier's
// embed, extract and PNG encode, and the deflate of large payloads; and for
// conceal's key derivations, which run alongside everything else.

#include <sched.h>
#include <sys/resource.h>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <functional>
#include <mutex>
#include <memory>
#include <semaphore>
#include <new>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

// Threads the parallel stages use: the CPUs this process may run on
// (its affinity mask, not the machine's total), capped where the memory-bound
// stages stop gaining.
[[nodiscard]] inline unsigned workerCount() noexcept {
	constexpr unsigned MAX_WORKERS = 16;
	cpu_set_t set;
	CPU_ZERO(&set);
	unsigned count = 0;
	if (sched_getaffinity(0, sizeof(set), &set) == 0) {
		count = static_cast<unsigned>(CPU_COUNT(&set));
	}
	if (count == 0) {
		count = std::thread::hardware_concurrency();
	}
	return std::clamp(count, 1U, MAX_WORKERS);
}

// True under an address-space limit (ulimit -v) that background work's memory,
// held while the caller allocates its own, could push the process past.
[[nodiscard]] inline bool memoryIsTight() noexcept {
	constexpr rlim_t ENOUGH = rlim_t{1024} * 1024 * 1024;
	rlimit limit{};
	return getrlimit(RLIMIT_AS, &limit) == 0 && limit.rlim_cur != RLIM_INFINITY && limit.rlim_cur < ENOUGH;
}

// One piece of work on a thread of its own while the caller gets on with
// something else. finish() returns once it is done. If it never got a thread
// (one CPU, tight memory, or the system refused) or failed there, finish() runs it on the
// calling thread, where an error reaches the caller. Destruction waits for a
// running thread, so declare what the work refers to before the task.
class BackgroundTask {
public:
	explicit BackgroundTask(std::move_only_function<void()> work) : work_(std::move(work)) {
		if (workerCount() < 2 || memoryIsTight()) return;
		try {
			thread_ = std::jthread([this]() noexcept {
				try {
					work_();
					done_ = true;
				} catch (...) {
					// finish() tries again and reports what goes wrong.
				}
			});
		} catch (const std::system_error&) {
		} catch (const std::bad_alloc&) {
		}
	}
	BackgroundTask(const BackgroundTask&) = delete;
	BackgroundTask& operator=(const BackgroundTask&) = delete;
	BackgroundTask(BackgroundTask&&) = delete;
	BackgroundTask& operator=(BackgroundTask&&) = delete;

	void join() {
		if (thread_.joinable()) thread_.join();
	}

	void finish() {
		join();
		if (!done_) {
			work_();
			done_ = true;
		}
	}

private:
	std::move_only_function<void()> work_;
	bool done_{false};  // written by the thread, read only once it is joined
	std::jthread thread_;
};

// A stage may submit many rounds. Each worker borrows the round's callback
// until it signals completion. Destruction wakes and joins idle workers.
class WorkerTeam {
	struct Job {
		const void* ctx{};
		void (*invoke)(const void*, std::size_t) noexcept {};
		void operator()(std::size_t part) const noexcept { invoke(ctx, part); }
	};
	struct Worker {
		std::binary_semaphore start{0}, done{0};
		const Job* job{};
		std::jthread thread;

		explicit Worker(std::size_t part) : thread([this, part] {
			for (;;) {
				start.acquire();
				if (!job) return;
				(*job)(part);
				done.release();
			}
		}) {}

		~Worker() {
			job = nullptr;
			start.release();
		}
	};

	std::vector<std::unique_ptr<Worker>> workers_;
	bool limited_ = memoryIsTight();

public:
	// Runs body(begin, end) over [0, count) split into contiguous ranges, one per
	// thread, on at most `threads` threads (the caller is one of them). Ranges are
	// at least `min_per_thread` long, so small jobs stay on the calling thread.
	// The first exception any range throws is rethrown here after all have
	// finished. A thread the system refuses to create is not an error: the ranges
	// left without one run on the calling thread.
	template <typename Body>
	void run(std::size_t count, std::size_t min_per_thread, unsigned threads, Body&& body) {
		if (count == 0) {
			return;
		}
		const std::size_t by_size = std::max<std::size_t>(1, count / std::max<std::size_t>(1, min_per_thread));
		const std::size_t parts = std::min<std::size_t>(std::max(1U, threads), by_size);
		if (parts <= 1) {
			body(std::size_t{0}, count);
			return;
		}
		std::exception_ptr failure;
		std::mutex failure_mutex;
		const std::size_t base = count / parts;
		const std::size_t extra = count % parts;
		auto thunk = [&](std::size_t part) noexcept {
			const std::size_t begin = base * part + std::min(part, extra);
			const std::size_t end = base * (part + 1) + std::min(part + 1, extra);
			try {
				body(begin, end);
			} catch (...) {
				const std::scoped_lock lock(failure_mutex);
				if (!failure) {
					failure = std::current_exception();
				}
			}
		};
		const Job job{
			&thunk,
			[](const void* ctx, std::size_t part) noexcept {
				(*static_cast<const decltype(thunk)*>(ctx))(part);
			}
		};
		if (!limited_) {
			try {
				while (workers_.size() < parts - 1) {
					workers_.push_back(std::make_unique<Worker>(workers_.size() + 1));
				}
			} catch (const std::system_error&) {
				limited_ = true;
			} catch (const std::bad_alloc&) {
				limited_ = true;
			}
		}
		const auto active = std::min(parts - 1, workers_.size());
		for (std::size_t i = 0; i < active; ++i) {
			workers_[i]->job = &job;
			workers_[i]->start.release();
		}
		job(0);
		for (std::size_t part = active + 1; part < parts; ++part) job(part);
		for (std::size_t i = 0; i < active; ++i) workers_[i]->done.acquire();
		if (failure) std::rethrow_exception(failure);
	}
};

template <typename Body>
void parallelFor(std::size_t count, std::size_t min_per_thread, unsigned threads, Body&& body) {
	WorkerTeam{}.run(count, min_per_thread, threads, std::forward<Body>(body));
}
