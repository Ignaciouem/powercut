#include "sys.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <climits>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace powercut {

namespace {

volatile std::sig_atomic_t g_signal = 0;
extern "C" void on_signal(int sig) { g_signal = sig; }

constexpr std::array kSignals{SIGINT, SIGTERM, SIGHUP};
constexpr std::size_t kMaxOutput = 1 << 20;

sigset_t mask_without_ours() {
    sigset_t mask;
    ::sigprocmask(SIG_BLOCK, nullptr, &mask);
    for (const int s : kSignals) ::sigdelset(&mask, s);
    return mask;
}

void read_available(int fd, std::string& into) {
    std::array<char, 16384> buf;
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return;
        const auto room = kMaxOutput - std::min(kMaxOutput, into.size());
        into.append(buf.data(), std::min(static_cast<std::size_t>(n), room));
    }
}

void set_nonblocking(int fd) {
    if (::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK) != 0) fail_errno("fcntl");
}

[[noreturn]] void exec_child(const std::vector<std::string>& argv, int out, int ack) {
    const int null = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    ::dup2(null, STDIN_FILENO);
    ::dup2(out, STDOUT_FILENO);
    ::dup2(out, STDERR_FILENO);
    if (ack >= 0) {
        ::fcntl(ack, F_SETFD, 0);  // the one descriptor meant to survive exec
        ::setenv("POWERCUT_ACK_FD", std::to_string(ack).c_str(), 1);
    }
    for (const int s : kSignals) ::signal(s, SIG_DFL);
    const sigset_t mask = mask_without_ours();
    ::sigprocmask(SIG_SETMASK, &mask, nullptr);
    std::vector<char*> args;
    for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
    args.push_back(nullptr);
    ::execvp(args[0], args.data());
    ::dprintf(STDERR_FILENO, "cannot execute %s: %s\n", args[0], std::strerror(errno));
    ::_exit(127);
}

// Kills the group and reaps its leader. The leader stays a zombie until waitpid(), so the
// group id cannot be reused before the kill.
class ProcessGroup {
public:
    explicit ProcessGroup(pid_t pid) : pid_(pid) {}
    ~ProcessGroup() { kill_and_reap(); }
    ProcessGroup(const ProcessGroup&) = delete;
    ProcessGroup& operator=(const ProcessGroup&) = delete;
    int kill_and_reap() {
        if (pid_ < 0) return status_;
        ::kill(-pid_, SIGKILL);
        ::kill(pid_, SIGKILL);
        while (::waitpid(pid_, &status_, 0) < 0 && errno == EINTR) {
        }
        pid_ = -1;
        return status_;
    }

private:
    pid_t pid_;
    int status_ = 0;
};

}  // namespace

void fail_errno(const std::string& what) {
    const int e = errno;
    throw Error(what + ": " + std::strerror(e));
}

void install_signal_handling() {
    struct sigaction sa {};
    sa.sa_handler = on_signal;  // sa_flags stays 0: no SA_RESTART
    ::sigemptyset(&sa.sa_mask);
    sigset_t block;
    ::sigemptyset(&block);
    for (const int s : kSignals) {
        if (::sigaction(s, &sa, nullptr) != 0) fail_errno("sigaction");
        ::sigaddset(&block, s);
    }
    if (::sigprocmask(SIG_BLOCK, &block, nullptr) != 0) fail_errno("sigprocmask");
    ::signal(SIGPIPE, SIG_IGN);
}

void forget_signals() { g_signal = 0; }

int wait_fds(std::span<pollfd> fds, milliseconds timeout, Wait mode) {
    const auto ms = std::max<std::int64_t>(0, timeout.count());
    const timespec ts{static_cast<time_t>(ms / 1000), static_cast<long>(ms % 1000) * 1'000'000};
    const sigset_t open_mask = mask_without_ours();
    if (mode == Wait::interruptible && g_signal != 0) throw Interrupted{g_signal};
    const int n = ::ppoll(fds.data(), fds.size(), &ts, mode == Wait::interruptible ? &open_mask : nullptr);
    if (mode == Wait::interruptible && g_signal != 0) throw Interrupted{g_signal};
    if (n < 0 && errno != EINTR) fail_errno("ppoll");
    return std::max(n, 0);
}

void poll_signals() { wait_fds({}, milliseconds{0}, Wait::interruptible); }
void sleep_for(milliseconds duration, Wait mode) { wait_fds({}, duration, mode); }

void Fd::reset() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
}

Fd open_or_throw(const fs::path& path, int flags, mode_t mode) {
    Fd fd(::open(path.c_str(), flags | O_CLOEXEC, mode));
    if (!fd) fail_errno("open " + path.string());
    return fd;
}

Fd create_sparse(const fs::path& path, std::uint64_t size) {
    Fd fd = open_or_throw(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (::ftruncate(fd.get(), static_cast<off_t>(size)) != 0) fail_errno("ftruncate " + path.string());
    return fd;
}

void write_all(int fd, const void* data, std::size_t len) {
    const auto* p = static_cast<const char*>(data);
    while (len > 0) {
        const ssize_t n = ::write(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) fail_errno("write");
        p += n;
        len -= static_cast<std::size_t>(n);
    }
}

void pwrite_all(int fd, const void* data, std::size_t len, std::uint64_t offset) {
    const auto* p = static_cast<const char*>(data);
    while (len > 0) {
        const ssize_t n = ::pwrite(fd, p, len, static_cast<off_t>(offset));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) fail_errno("pwrite");
        p += n;
        offset += static_cast<std::uint64_t>(n);
        len -= static_cast<std::size_t>(n);
    }
}

void write_file(const fs::path& path, std::string_view content) {
    const Fd fd = open_or_throw(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    write_all(fd.get(), content.data(), content.size());
}

std::string read_small_file(const fs::path& path) {
    const Fd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    std::string out;
    if (fd) read_available(fd.get(), out);
    return out;
}

std::uint64_t parse_u64(std::string_view text, const std::string& what) {
    std::uint64_t v = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (text.empty() || ec != std::errc{} || end != text.data() + text.size())
        throw Error("bad " + what + ": '" + std::string(text) + "'");
    return v;
}

Fields parse_fields(std::string_view text, const std::string& what) {
    Fields fields;
    while (!text.empty()) {
        const auto line = text.substr(0, text.find('\n'));
        text.remove_prefix(std::min(text.size(), line.size() + 1));
        const auto eq = line.find('=');
        if (eq == std::string_view::npos || !fields.emplace(line.substr(0, eq), line.substr(eq + 1)).second)
            throw Error(what + ": malformed or duplicate line: " + std::string(line));
    }
    return fields;
}

std::string Outcome::describe() const {
    if (timed_out) return "timed out";
    return (signaled ? "killed by signal " : "exited ") + std::to_string(code);
}

void enter_child(pid_t parent) {
    ::prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (::getppid() != parent) ::_exit(127);  // the parent died before prctl took effect
    ::setpgid(0, 0);
}

Fd open_pidfd(pid_t pid) {
    Fd fd(static_cast<int>(::syscall(SYS_pidfd_open, pid, 0)));  // always close-on-exec
    if (!fd) fail_errno("pidfd_open");
    return fd;
}

Outcome run(const std::vector<std::string>& argv, const RunOptions& options) {
    int pipe_fds[2];
    if (::pipe2(pipe_fds, O_CLOEXEC) != 0) fail_errno("pipe2");
    const Fd out_read(pipe_fds[0]);
    Fd out_write(pipe_fds[1]);
    Fd ack_ours;
    Fd ack_theirs;
    if (options.on_ack) {
        int pair[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) fail_errno("socketpair");
        ack_ours = Fd(pair[0]);
        ack_theirs = Fd(pair[1]);
        set_nonblocking(ack_ours.get());
    }
    set_nonblocking(out_read.get());

    const pid_t self = ::getpid();
    const pid_t pid = ::fork();
    if (pid < 0) fail_errno("fork");
    if (pid == 0) {
        enter_child(self);
        exec_child(argv, out_write.get(), ack_theirs.get());
    }
    ::setpgid(pid, pid);  // also done by the child; whichever runs first wins
    ProcessGroup group(pid);
    out_write.reset();
    ack_theirs.reset();
    const Fd pidfd = open_pidfd(pid);

    Outcome result;
    std::string pending;
    const auto deadline = Clock::now() + options.timeout;
    std::array<pollfd, 3> fds{{{pidfd.get(), POLLIN, 0}, {out_read.get(), POLLIN, 0}, {ack_ours.get(), POLLIN, 0}}};
    while (true) {
        const auto left = std::chrono::duration_cast<milliseconds>(deadline - Clock::now());
        if (left.count() <= 0) {
            result.timed_out = true;
            break;
        }
        wait_fds(fds, left, options.wait);
        if (fds[1].revents != 0) {
            read_available(out_read.get(), result.output);
            if ((fds[1].revents & POLLIN) == 0) fds[1].fd = -1;  // hung up and drained
        }
        if (fds[2].fd >= 0 && fds[2].revents != 0) {
            read_available(ack_ours.get(), pending);
            for (std::size_t nl; (nl = pending.find('\n')) != std::string::npos; pending.erase(0, nl + 1)) {
                options.on_ack(std::string_view(pending).substr(0, nl));
                write_all(ack_ours.get(), "+", 1);
            }
            if ((fds[2].revents & POLLIN) == 0) fds[2].fd = -1;
        }
        if (fds[0].revents != 0) break;
    }
    const int status = group.kill_and_reap();
    read_available(out_read.get(), result.output);
    result.signaled = WIFSIGNALED(status);
    result.code = result.signaled ? WTERMSIG(status) : WEXITSTATUS(status);
    return result;
}

std::string run_tool(const std::vector<std::string>& argv, Wait wait) {
    auto r = run(argv, {.wait = wait});
    if (!r.ok()) {
        std::string line;
        for (const auto& a : argv) line += (line.empty() ? "" : " ") + a;
        throw Error("`" + line + "` " + r.describe() + "\n" + r.output);
    }
    return std::move(r.output);
}

}  // namespace powercut
