// Everything that depends on the filesystem under test (SPEC §10.1).
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "sys.hpp"

namespace powercut {

struct Filesystem {
    std::string name;  // as in mount(2)
    std::uint64_t default_data_size;
    std::vector<std::string> mkfs;  // the device is appended, here and in fsck
    std::vector<std::string> mkfs_version;
    const char* capture_options;
    const char* replay_options;
    // The longest a mount may last before a kernel thread flushes on its own (A1).
    milliseconds (*flusher_interval)();
    // Errors the kernel has noticed since mount; empty if none. `root` is the open mount point.
    std::string (*kernel_errors)(int root, const std::string& loop_name);
    std::vector<std::string> fsck;  // read-only check of the unmounted device
    bool (*fsck_found_damage)(int exit_code);
    std::vector<std::string> fsck_noise;  // prefixes of output lines that say nothing
};

const Filesystem& filesystem(std::string_view name);  // throws Error if unknown

// What the kernel returns for an image it judges damaged. Anything else is our environment.
bool means_damaged(int mount_errno);

}  // namespace powercut
