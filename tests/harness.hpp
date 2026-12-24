// Process runner and assertions shared by the self-tests and calibration gates.
#pragma once

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <source_location>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace harness {

namespace fs = std::filesystem;

// All runtime files live here: tmpfs inside the VM, never the VirtioFS source share (SPEC §9).
inline constexpr const char* kScratch = "/tmp/powercut";

[[noreturn]] inline void fail(const std::string& why) {
    std::fflush(stdout);
    std::fprintf(stderr, "FAIL: %s\n", why.c_str());
    throw 1;  // caught in main, so workdirs are cleaned up
}

inline void require(bool ok, const std::string& what,
                    std::source_location at = std::source_location::current()) {
    if (!ok) fail(what + " (" + fs::path(at.file_name()).filename().string() + ":" +
                  std::to_string(at.line()) + ")");
}

struct Result {
    int code = -1;          // exit status, or 128+N if killed by signal N
    bool signaled = false;  // true only if killed by a signal; a normal exit(128+N) is not
    std::string out;  // stdout and stderr
    std::vector<std::uint64_t> acks;
};

struct Options {
    bool serve_acks = false;
    std::chrono::seconds timeout{60};
    std::function<bool()> signal_when = {};  // send `signal` once, when this first returns true
    int signal = 0;
};

inline Result run(const std::vector<std::string>& argv, const Options& opt = {}) {
    int out[2];
    int ack[2] = {-1, -1};
    if (::pipe2(out, O_CLOEXEC) != 0) fail("pipe2");
    if (opt.serve_acks && ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ack) != 0) fail("socketpair");

    const pid_t self = ::getpid();
    const pid_t pid = ::fork();
    if (pid < 0) fail("fork");
    if (pid == 0) {
        // If this test is killed (e.g. by a ctest timeout), let powercut clean up after itself.
        ::prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (::getppid() != self) ::_exit(127);
        ::dup2(out[1], STDOUT_FILENO);
        ::dup2(out[1], STDERR_FILENO);
        if (opt.serve_acks) {
            const int fd = ::dup(ack[1]);  // dup() clears CLOEXEC
            ::setenv("POWERCUT_ACK_FD", std::to_string(fd).c_str(), 1);
        }
        std::vector<char*> args;
        for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
        args.push_back(nullptr);
        ::execvp(args[0], args.data());
        std::fprintf(stderr, "exec %s: %s\n", args[0], std::strerror(errno));
        ::_exit(127);
    }
    ::close(out[1]);
    if (ack[1] >= 0) ::close(ack[1]);

    Result r;
    std::string pending;
    bool signalled = false;
    bool timed_out = false;
    constexpr std::chrono::seconds kGrace{15};  // SIGTERM at the deadline, SIGKILL after this
    const auto deadline = std::chrono::steady_clock::now() + opt.timeout;
    pollfd fds[2] = {{out[0], POLLIN, 0}, {ack[0], POLLIN, 0}};
    while (fds[0].fd >= 0) {
        const auto now = std::chrono::steady_clock::now();
        if (!timed_out && now > deadline) {
            timed_out = true;
            ::kill(pid, SIGTERM);
        }
        if (now > deadline + kGrace) {
            ::kill(pid, SIGKILL);
            break;  // a surviving grandchild could hold the pipe open forever
        }
        if (!signalled && opt.signal_when && opt.signal_when()) {
            signalled = true;
            ::kill(pid, opt.signal);
        }
        if (::poll(fds, 2, 20) <= 0) continue;
        char buf[4096];
        if (fds[0].revents != 0) {
            const ssize_t n = ::read(fds[0].fd, buf, sizeof buf);
            if (n > 0) r.out.append(buf, static_cast<std::size_t>(n));
            else if (n == 0 || errno != EINTR) fds[0].fd = -1;
        }
        if (fds[1].fd >= 0 && fds[1].revents != 0) {
            const ssize_t n = ::read(fds[1].fd, buf, sizeof buf);
            if (n > 0) pending.append(buf, static_cast<std::size_t>(n));
            else if (n == 0 || errno != EINTR) fds[1].fd = -1;
            for (std::size_t nl; (nl = pending.find('\n')) != std::string::npos; pending.erase(0, nl + 1)) {
                if (!pending.starts_with("ack_")) fail("bad ack message: " + pending.substr(0, nl));
                r.acks.push_back(std::strtoull(pending.c_str() + 4, nullptr, 10));
                if (::send(fds[1].fd, "+", 1, MSG_NOSIGNAL) != 1) fds[1].fd = -1;
            }
        }
    }
    ::close(out[0]);
    if (ack[0] >= 0) ::close(ack[0]);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (timed_out) fail(argv[0] + " timed out\n" + r.out);
    r.signaled = WIFSIGNALED(status);
    r.code = r.signaled ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
    return r;
}

// Unique directory under kScratch, removed on scope exit.
class TempDir {
public:
    TempDir() {
        fs::create_directories(kScratch);
        std::string tmpl = std::string(kScratch) + "/test.XXXXXX";
        if (::mkdtemp(tmpl.data()) == nullptr) fail("mkdtemp " + tmpl + ": " + std::strerror(errno));
        path_ = tmpl;
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    const fs::path& path() const { return path_; }

private:
    fs::path path_;
};

template <typename Body>
int guarded_main(Body&& body) {
    try {
        body();
    } catch (int code) {
        return code;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "FAIL: %s\n", e.what());
        return 1;
    }
    return 0;
}

}  // namespace harness
