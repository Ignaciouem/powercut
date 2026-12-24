// Loop devices, the dm-log-writes device, mounts and namespaces (SPEC §2, §2.1).
// Destructors undo whatever is still active, in reverse order, and never throw.
#pragma once

#include <cstdint>
#include <string>

#include "sys.hpp"

namespace powercut {

// New mount namespace with private propagation, so no mount is ever visible to the host.
void enter_private_mount_namespace();

void require_tmpfs(const fs::path& path);
std::uint64_t free_bytes(const fs::path& path);

class Loop {
public:
    Loop() = default;
    // The backing file path must be absolute.
    static Loop attach(const fs::path& backing, std::uint32_t block_size);
    ~Loop();
    Loop(Loop&&) noexcept;
    Loop& operator=(Loop&&) = delete;

    const std::string& device() const { return device_; }  // /dev/loopN
    std::string name() const { return device_.substr(5); }
    // AUTOCLEAR detaches on last close. Call this once a dm table holds the device.
    void release_fd() { fd_.reset(); }
    // Writes back and drops every cached page, and proves it. Needed between two uses of a device
    // that stays open, because only its last close would drop them (SPEC §2.1).
    void drop_cache() const;
    void detach();  // drops our reference and waits for the kernel to detach

private:
    Fd fd_;
    std::string device_;
    std::string backing_;
};

// Waits for loops backed by files under dir to detach, whoever attached them.
void wait_until_no_loops_under(const fs::path& dir);

class Mount {
public:
    // Returns errno if mount(2) fails, 0 on success.
    int try_mount(const std::string& device, const fs::path& target, const std::string& type, const char* options);
    ~Mount();
    void unmount();

private:
    fs::path target_;
    bool mounted_ = false;
};

// A directory we created, removed again unless it is meant to outlive us.
class Workdir {
public:
    explicit Workdir(fs::path path);
    ~Workdir();
    Workdir(const Workdir&) = delete;
    Workdir& operator=(const Workdir&) = delete;
    const fs::path& path() const { return path_; }
    void keep() { keep_ = true; }

private:
    fs::path path_;
    bool keep_ = false;
};

class LogWritesDevice {
public:
    LogWritesDevice(const std::string& name, std::uint64_t bytes, const Loop& data, const Loop& log);
    ~LogWritesDevice();
    LogWritesDevice(const LogWritesDevice&) = delete;
    LogWritesDevice& operator=(const LogWritesDevice&) = delete;

    std::string path() const { return "/dev/mapper/" + name_; }
    void mark(std::string_view label) const;
    void require_still_logging() const;
    // Flushes the device, so that no write is left for the target's destructor to log. It would put
    // such writes in front of whatever its thread has not logged yet (SPEC §2).
    void flush() const;
    void remove();

private:
    void require_flush_support() const;
    std::string name_;
    bool active_ = false;
};

// device: "powercut-<pid>" or "/dev/mapper/powercut-<pid>"
void send_mark(std::string_view device, std::string_view label);

// Removes powercut-<pid> devices whose process no longer exists (after a SIGKILL).
void remove_stale_devices();

}  // namespace powercut
