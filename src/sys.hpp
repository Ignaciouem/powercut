// Errors, signals, descriptors and child processes (SPEC §2.2).
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <poll.h>
#include <sys/types.h>

namespace powercut {

namespace fs = std::filesystem;
using std::chrono::milliseconds;
using Clock = std::chrono::steady_clock;

inline constexpr const char* kScratch = "/tmp/powercut";

inline constexpr int kExitClean = 0;
inline constexpr int kExitViolations = 1;
inline constexpr int kExitError = 2;

struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};
[[noreturn]] void fail_errno(const std::string& what);

// Thrown from interruptible waits once SIGINT, SIGTERM or SIGHUP has arrived.
struct Interrupted {
    int signal;
};

// Teardown must finish even after a signal, so its waits are uninterruptible.
enum class Wait { interruptible, teardown };

// Blocks the three signals for the life of the process; only ppoll() lets them in.
void install_signal_handling();
void poll_signals();
void forget_signals();  // in a forked worker: a signal seen by the parent is not ours
int wait_fds(std::span<pollfd> fds, milliseconds timeout, Wait mode);
void sleep_for(milliseconds duration, Wait mode);

class Fd {
public:
    Fd() = default;
    explicit Fd(int fd) : fd_(fd) {}
    ~Fd() { reset(); }
    Fd(Fd&& o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
    Fd& operator=(Fd&& o) noexcept {
        if (this != &o) {
            reset();
            fd_ = std::exchange(o.fd_, -1);
        }
        return *this;
    }
    int get() const { return fd_; }
    explicit operator bool() const { return fd_ >= 0; }
    void reset();

private:
    int fd_ = -1;
};

Fd open_or_throw(const fs::path& path, int flags, mode_t mode = 0);
Fd create_sparse(const fs::path& path, std::uint64_t size);  // all zero; replaces an existing file
void write_all(int fd, const void* data, std::size_t len);
void pwrite_all(int fd, const void* data, std::size_t len, std::uint64_t offset);
void write_file(const fs::path& path, std::string_view content);
std::string read_small_file(const fs::path& path);  // empty if it does not exist
std::uint64_t parse_u64(std::string_view text, const std::string& what);
using Fields = std::map<std::string, std::string>;
Fields parse_fields(std::string_view text, const std::string& what);  // key=value lines, no key twice

struct Outcome {
    int code = -1;          // exit status, or the signal number if signaled
    bool signaled = false;
    bool timed_out = false;
    std::string output;     // stdout and stderr
    bool ok() const { return !signaled && !timed_out && code == 0; }
    std::string describe() const;
};

struct RunOptions {
    milliseconds timeout{60'000};
    Wait wait = Wait::interruptible;
    // If set, the child gets POWERCUT_ACK_FD, and each line it sends is passed here before
    // it is confirmed.
    std::function<void(std::string_view)> on_ack = {};
};

// Runs a program in its own process group. However this returns, the whole group has been
// killed and the child reaped.
Outcome run(const std::vector<std::string>& argv, const RunOptions& options = {});
std::string run_tool(const std::vector<std::string>& argv, Wait wait);  // throws unless it exits 0

// First thing in any forked child: own process group, and die with the parent.
void enter_child(pid_t parent);

Fd open_pidfd(pid_t pid);

}  // namespace powercut
