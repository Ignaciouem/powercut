#include "pool.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <new>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "block.hpp"

namespace powercut {

namespace {

constexpr std::uint64_t kChunk = 4;
constexpr milliseconds kStopGrace{5000};

// --- wire format: u64 body length, then the body -------------------------------------------

class Writer {
public:
    void number(std::uint64_t v) { buffer_.append(reinterpret_cast<const char*>(&v), sizeof v); }
    void text(std::string_view s) {
        number(s.size());
        buffer_ += s;
    }
    void send(int fd) const {
        const std::uint64_t n = buffer_.size();
        write_all(fd, &n, sizeof n);
        write_all(fd, buffer_.data(), n);
    }

private:
    std::string buffer_;
};

class Reader {
public:
    explicit Reader(std::string_view body) : rest_(body) {}
    std::uint64_t number() {
        std::uint64_t v;
        std::memcpy(&v, take(sizeof v).data(), sizeof v);
        return v;
    }
    std::string text() { return std::string(take(number())); }

private:
    std::string_view take(std::size_t n) {
        if (rest_.size() < n) throw Error("truncated message from worker");
        const auto part = rest_.substr(0, n);
        rest_.remove_prefix(n);
        return part;
    }
    std::string_view rest_;
};

enum class Message : std::uint64_t { result, failed };

void send_result(int fd, std::uint64_t index, const Result& r) {
    Writer w;
    w.number(static_cast<std::uint64_t>(Message::result));
    w.number(index);
    w.number(r.k_checked);
    w.number(r.violations.size());
    for (const Violation& v : r.violations) {
        w.text(v.cls);
        w.number(v.id.has_value() ? 1 : 0);
        w.number(v.id.value_or(0));
        w.text(v.text);
    }
    w.number(r.info.size());
    for (const auto& [key, value] : r.info) {
        w.text(key);
        w.number(value);
    }
    w.text(r.sha256);
    w.text(r.error);
    for (const auto t : {r.timings.write, r.timings.attach, r.timings.mount, r.timings.check, r.timings.unmount})
        w.number(t);
    w.send(fd);
}

Result receive_result(Reader& in) {
    Result r;
    r.k_checked = static_cast<std::uint32_t>(in.number());
    for (auto n = in.number(); n > 0; --n) {
        Violation v;
        v.cls = in.text();
        const bool has_id = in.number() != 0;
        const auto id = in.number();
        if (has_id) v.id = id;
        v.text = in.text();
        r.violations.push_back(std::move(v));
    }
    for (auto n = in.number(); n > 0; --n) {
        auto key = in.text();
        const auto value = in.number();
        r.info.emplace_back(std::move(key), value);
    }
    r.sha256 = in.text();
    r.error = in.text();
    for (auto* t : {&r.timings.write, &r.timings.attach, &r.timings.mount, &r.timings.check, &r.timings.unmount})
        *t = in.number();
    return r;
}

// --- workers -------------------------------------------------------------------------------

class SharedCounter {  // visible to all forked workers
public:
    SharedCounter() {
        void* p = ::mmap(nullptr, sizeof(Counter), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) fail_errno("mmap counter");
        counter_ = new (p) Counter(0);
    }
    ~SharedCounter() { ::munmap(counter_, sizeof(Counter)); }
    SharedCounter(const SharedCounter&) = delete;
    SharedCounter& operator=(const SharedCounter&) = delete;
    std::uint64_t claim(std::uint64_t n) { return counter_->fetch_add(n, std::memory_order_relaxed); }

private:
    using Counter = std::atomic<std::uint64_t>;
    static_assert(Counter::is_always_lock_free);
    Counter* counter_;
};

int work(const Log& log, const Target& target, const fs::path& workdir, const std::vector<State>& states,
         SharedCounter& next, const std::string& tag, int out) {
    try {
        enter_private_mount_namespace();  // our own, so our mounts die with us
        Replayer replayer(log, target, workdir, tag);
        for (std::uint64_t i; (i = next.claim(kChunk)) < states.size();)
            for (const auto end = std::min<std::uint64_t>(i + kChunk, states.size()); i < end; ++i)
                send_result(out, i, replayer.replay(states[i]));
        return 0;
    } catch (const Interrupted& s) {
        return 128 + s.signal;
    } catch (const std::exception& e) {
        try {
            Writer w;
            w.number(static_cast<std::uint64_t>(Message::failed));
            w.text(e.what());
            w.send(out);
        } catch (const std::exception&) {  // the controller is gone; the exit status remains
        }
        return kExitError;
    }
}

struct Worker {
    pid_t pid = -1;
    Fd pidfd;
    Fd in;
    std::string pending;
};

class Workers {
public:
    explicit Workers(fs::path workdir) : workdir_(std::move(workdir)) {}
    ~Workers() { stop(); }
    Workers(const Workers&) = delete;
    Workers& operator=(const Workers&) = delete;

    template <typename Main>  // int main(int out_fd), run in the child
    void spawn(Main&& main) {
        int fds[2];
        if (::pipe2(fds, O_CLOEXEC) != 0) fail_errno("pipe2");
        Fd in(fds[0]);
        const Fd out(fds[1]);
        const pid_t self = ::getpid();
        const pid_t pid = ::fork();
        if (pid < 0) fail_errno("fork");
        if (pid == 0) {
            enter_child(self);
            forget_signals();
            ::_exit(main(out.get()));
        }
        ::setpgid(pid, pid);
        all.push_back({pid, {}, std::move(in), {}});  // owned before anything can throw
        all.back().pidfd = open_pidfd(pid);
    }

    // SIGTERM lets each worker kill its check, unmount and detach. SIGKILL is the fallback:
    // the check dies by PDEATHSIG, the mount with the namespace, the loop by AUTOCLEAR.
    void stop() noexcept {
        if (all.empty()) return;
        try {
            for (const Worker& w : all) ::kill(w.pid, SIGTERM);
            const auto deadline = Clock::now() + kStopGrace;
            for (Worker& w : all) {
                pollfd fd{w.pidfd.get(), POLLIN, 0};
                while (w.pidfd && fd.revents == 0 && Clock::now() < deadline)
                    wait_fds({&fd, 1}, std::chrono::duration_cast<milliseconds>(deadline - Clock::now()), Wait::teardown);
                ::kill(w.pid, SIGKILL);
            }
            all.clear();
            while (::waitpid(-1, nullptr, 0) > 0 || errno == EINTR) {  // includes orphaned grandchildren
            }
            wait_until_no_loops_under(workdir_);
        } catch (const std::exception& e) {
            std::fprintf(stderr, "powercut: stopping workers: %s\n", e.what());
        }
    }

    std::vector<Worker> all;

private:
    fs::path workdir_;
};

}  // namespace

std::vector<Result> replay_all(const Log& log, const Target& target, const fs::path& workdir,
                               const std::vector<State>& states, std::uint32_t jobs) {
    std::vector<Result> results(states.size());
    if (states.empty()) return results;
    // If a worker has to be killed, its check becomes our child and can be reaped.
    if (::prctl(PR_SET_CHILD_SUBREAPER, 1) != 0) fail_errno("PR_SET_CHILD_SUBREAPER");

    SharedCounter next;
    Workers workers(workdir);
    for (std::uint32_t i = 0; i < jobs; ++i)
        workers.spawn([&](int out) {
            return work(log, target, workdir, states, next, "worker" + std::to_string(i), out);
        });

    std::size_t received = 0;
    std::size_t running = workers.all.size();
    std::vector<pollfd> fds;
    for (const Worker& w : workers.all) fds.push_back({w.in.get(), POLLIN, 0});
    while (running > 0) {
        wait_fds(fds, milliseconds{1000}, Wait::interruptible);
        for (std::size_t i = 0; i < fds.size(); ++i) {
            if (fds[i].fd < 0 || fds[i].revents == 0) continue;
            Worker& w = workers.all[i];
            std::array<char, 65536> buffer;
            const ssize_t n = ::read(fds[i].fd, buffer.data(), buffer.size());
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) fail_errno("read from worker");
            if (n == 0) {
                if (!w.pending.empty()) throw Error("a worker died in the middle of a message");
                fds[i].fd = -1;
                --running;
                continue;
            }
            w.pending.append(buffer.data(), static_cast<std::size_t>(n));
            std::uint64_t length = 0;
            std::size_t used = 0;
            while (w.pending.size() - used >= sizeof length) {
                std::memcpy(&length, w.pending.data() + used, sizeof length);
                if (w.pending.size() - used - sizeof length < length) break;
                Reader message(std::string_view(w.pending).substr(used + sizeof length, length));
                used += sizeof length + length;
                if (static_cast<Message>(message.number()) == Message::failed) throw Error("worker: " + message.text());
                const auto index = message.number();
                results.at(index) = receive_result(message);
                ++received;
            }
            w.pending.erase(0, used);
        }
    }
    if (received != states.size())
        throw Error("workers exited after " + std::to_string(received) + " of " + std::to_string(states.size()) + " states");
    return results;
}

}  // namespace powercut
