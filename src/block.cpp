#include "block.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <random>
#include <sstream>

#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <linux/fs.h>
#include <linux/loop.h>
#include <linux/magic.h>
#include <linux/mman.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <unistd.h>

#include "log.hpp"

namespace powercut {

namespace {

constexpr int kAttachTries = 100;
constexpr milliseconds kDetachTimeout{5000};
constexpr milliseconds kUnmountTimeout{1000};
constexpr milliseconds kDropCacheTimeout{1000};
constexpr const char* kDevicePrefix = "powercut-";

template <typename Action>
void in_destructor(Action&& action) {
    try {
        action();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "powercut: cleanup: %s\n", e.what());
    }
}

}  // namespace

void enter_private_mount_namespace() {
    if (::unshare(CLONE_NEWNS) != 0) fail_errno("unshare(CLONE_NEWNS)");
    if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) fail_errno("make / private");
}

void require_tmpfs(const fs::path& path) {
    struct statfs st {};
    if (::statfs(path.c_str(), &st) != 0) fail_errno("statfs " + path.string());
    if (static_cast<unsigned long>(st.f_type) != TMPFS_MAGIC)
        throw Error(path.string() + " is not on tmpfs; use a directory under " + kScratch);
}

std::uint64_t free_bytes(const fs::path& path) {
    struct statvfs st {};
    if (::statvfs(path.c_str(), &st) != 0) fail_errno("statvfs " + path.string());
    return static_cast<std::uint64_t>(st.f_bavail) * st.f_frsize;
}

// --- Loop ----------------------------------------------------------------------------------

Loop Loop::attach(const fs::path& backing, std::uint32_t block_size) {
    static const Fd control = open_or_throw("/dev/loop-control", O_RDWR);
    static thread_local std::minstd_rand jitter(static_cast<unsigned>(::getpid()));
    const Fd file = open_or_throw(backing, O_RDWR);

    loop_config config{};
    config.fd = static_cast<__u32>(file.get());
    config.block_size = block_size;
    config.info.lo_flags = LO_FLAGS_AUTOCLEAR;
    std::snprintf(reinterpret_cast<char*>(config.info.lo_file_name), LO_NAME_SIZE, "%s", backing.c_str());

    // Another process can take the free device before we configure it; then start over.
    for (int i = 0; i < kAttachTries; ++i) {
        const int n = ::ioctl(control.get(), LOOP_CTL_GET_FREE);
        if (n < 0) fail_errno("LOOP_CTL_GET_FREE");
        Loop loop;
        loop.device_ = "/dev/loop" + std::to_string(n);
        loop.fd_ = Fd(::open(loop.device_.c_str(), O_RDWR | O_CLOEXEC));
        if (loop.fd_ && ::ioctl(loop.fd_.get(), LOOP_CONFIGURE, &config) == 0) {
            loop.backing_ = backing.string();
            return loop;
        }
        if (errno != EBUSY && errno != ENXIO && errno != ENOENT) fail_errno("attach " + loop.device_);
        sleep_for(milliseconds(1 + jitter() % 10), Wait::interruptible);
    }
    throw Error("no loop device became available for " + backing.string());
}

Loop::Loop(Loop&& o) noexcept
    : fd_(std::move(o.fd_)), device_(std::move(o.device_)), backing_(std::exchange(o.backing_, {})) {}

Loop::~Loop() {
    in_destructor([&] { detach(); });
}

void Loop::drop_cache() const {
    const auto deadline = Clock::now() + kDropCacheTimeout;
    while (true) {
        if (::ioctl(fd_.get(), BLKFLSBUF, 0) != 0) fail_errno("BLKFLSBUF " + device_);
        // The ioctl succeeds even if it had to skip a page that is in use, e.g. by udev reading it.
        cachestat_range whole{0, 0};
        struct cachestat cached {};
        if (::syscall(SYS_cachestat, fd_.get(), &whole, &cached, 0) != 0) fail_errno("cachestat " + device_);
        if (cached.nr_cache == 0) return;
        if (Clock::now() > deadline)
            throw Error(device_ + " still has " + std::to_string(cached.nr_cache) + " cached pages after BLKFLSBUF");
        sleep_for(milliseconds(1), Wait::interruptible);
    }
}

void Loop::detach() {
    fd_.reset();
    if (backing_.empty()) return;
    const std::string backing = std::exchange(backing_, {});
    // If udev has the device open, the kernel defers the detach to udev's close.
    const std::string attribute = "/sys/block/" + name() + "/loop/backing_file";
    const auto deadline = Clock::now() + kDetachTimeout;
    while (read_small_file(attribute).starts_with(backing)) {
        if (Clock::now() > deadline) throw Error(device_ + " did not detach from " + backing);
        sleep_for(milliseconds(1), Wait::teardown);
    }
}

void wait_until_no_loops_under(const fs::path& dir) {
    const std::string prefix = dir.string() + "/";
    const auto deadline = Clock::now() + kDetachTimeout;
    for (const auto& device : fs::directory_iterator("/sys/block")) {
        while (read_small_file(device.path() / "loop/backing_file").starts_with(prefix)) {
            if (Clock::now() > deadline) throw Error(device.path().filename().string() + " did not detach");
            sleep_for(milliseconds(5), Wait::teardown);
        }
    }
}

// --- Mount ---------------------------------------------------------------------------------

int Mount::try_mount(const std::string& device, const fs::path& target, const std::string& type, const char* options) {
    if (::mount(device.c_str(), target.c_str(), type.c_str(), MS_NOATIME | MS_NOSUID | MS_NODEV, options) != 0) return errno;
    target_ = target;
    mounted_ = true;
    return 0;
}

Mount::~Mount() {
    in_destructor([&] { unmount(); });
}

void Mount::unmount() {
    if (!mounted_) return;
    const auto deadline = Clock::now() + kUnmountTimeout;
    while (::umount2(target_.c_str(), 0) != 0) {
        if (errno != EBUSY || Clock::now() > deadline) {
            mounted_ = false;
            fail_errno("umount " + target_.string());
        }
        sleep_for(milliseconds(5), Wait::teardown);
    }
    mounted_ = false;
}

// --- Workdir -------------------------------------------------------------------------------

Workdir::Workdir(fs::path path) : path_(std::move(path)) {
    fs::create_directories(path_.parent_path());
    require_tmpfs(path_.parent_path());
    if (!fs::create_directory(path_)) throw Error(path_.string() + " already exists");
}

Workdir::~Workdir() {
    std::error_code error;
    if (!keep_) fs::remove_all(path_, error);
    if (error) std::fprintf(stderr, "powercut: cannot remove %s: %s\n", path_.c_str(), error.message().c_str());
}

// --- dm-log-writes -------------------------------------------------------------------------

LogWritesDevice::LogWritesDevice(const std::string& name, std::uint64_t bytes, const Loop& data, const Loop& log)
    : name_(name) {
    // Not interruptible: killing dmsetup halfway could leave a device we do not know about.
    run_tool({"dmsetup", "create", name_, "--table",
              "0 " + std::to_string(bytes / 512) + " log-writes " + data.device() + " " + log.device()},
             Wait::teardown);
    active_ = true;
    try {
        require_flush_support();
    } catch (...) {
        in_destructor([&] { remove(); });
        throw;
    }
}

LogWritesDevice::~LogWritesDevice() {
    in_destructor([&] { remove(); });
}

void LogWritesDevice::require_flush_support() const {
    struct stat st {};
    if (::stat(path().c_str(), &st) != 0) fail_errno("stat " + path());
    const fs::path queue = "/sys/block/dm-" + std::to_string(minor(st.st_rdev)) + "/queue";
    // Without these the block layer strips flushes and FUA before dm-log-writes sees them.
    if (read_small_file(queue / "write_cache") != "write back\n") throw Error(path() + " has no write-back cache");
    if (read_small_file(queue / "fua") != "1\n") throw Error(path() + " does not support FUA");
}

void LogWritesDevice::mark(std::string_view label) const { send_mark(name_, label); }

void LogWritesDevice::require_still_logging() const {
    const auto status = run_tool({"dmsetup", "status", name_}, Wait::teardown);
    if (status.find("logging_disabled") != std::string::npos)
        throw Error("dm-log-writes stopped logging (log device full or I/O error)");
}

void LogWritesDevice::flush() const {
    // Read-only, because closing a writable descriptor makes udev probe the device.
    if (::fsync(open_or_throw(path(), O_RDONLY).get()) != 0) fail_errno("flush " + path());
}

void LogWritesDevice::remove() {
    if (!std::exchange(active_, false)) return;
    run_tool({"dmsetup", "remove", "--retry", name_}, Wait::teardown);
}

void send_mark(std::string_view device, std::string_view label) {
    constexpr std::string_view kMapper = "/dev/mapper/";
    if (device.starts_with(kMapper)) device.remove_prefix(kMapper.size());
    if (!valid_label(label)) throw Error("bad mark label: '" + std::string(label) + "'");
    if (device.empty() || device.size() >= DM_NAME_LEN) throw Error("bad device name");

    // The kernel path behind `dmsetup message <device> 0 mark <label>`.
    const std::string message = "mark " + std::string(label);
    constexpr std::size_t kHeader = sizeof(dm_ioctl) + sizeof(dm_target_msg);
    std::vector<char> buffer(std::max<std::size_t>(kHeader + message.size() + 1, 4096));
    dm_ioctl header{};
    header.version[0] = DM_VERSION_MAJOR;
    header.data_size = static_cast<__u32>(buffer.size());
    header.data_start = sizeof(dm_ioctl);
    device.copy(header.name, DM_NAME_LEN - 1);
    std::memcpy(buffer.data(), &header, sizeof header);
    std::memcpy(buffer.data() + kHeader, message.c_str(), message.size() + 1);

    static const Fd control = open_or_throw("/dev/mapper/control", O_RDWR);
    if (::ioctl(control.get(), DM_TARGET_MSG, buffer.data()) != 0)
        fail_errno("mark " + std::string(label) + " on " + std::string(device));
}

void remove_stale_devices() {
    std::istringstream in(run_tool({"dmsetup", "ls"}, Wait::teardown));
    for (std::string line; std::getline(in, line);) {
        const std::string name = line.substr(0, line.find('\t'));
        if (!name.starts_with(kDevicePrefix)) continue;
        const std::string pid = name.substr(std::strlen(kDevicePrefix));
        if (pid.empty() || pid.find_first_not_of("0123456789") != std::string::npos) continue;
        if (fs::exists("/proc/" + pid)) continue;
        std::fprintf(stderr, "powercut: removing stale device %s\n", name.c_str());
        run_tool({"dmsetup", "remove", "--retry", name}, Wait::teardown);
    }
}

}  // namespace powercut
