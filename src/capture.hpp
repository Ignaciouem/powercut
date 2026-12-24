// Records a target's workload through dm-log-writes (SPEC §2).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "sys.hpp"

namespace powercut {

struct Target {
    std::string program;
    std::vector<std::string> args;
    std::vector<std::string> command(const std::string& phase, const fs::path& dir,
                                     const std::vector<std::string>& extra = {}) const;
};

inline constexpr std::uint64_t kMaxDataSize = 1ULL << 30;

struct CaptureOptions {
    std::uint32_t sector_size = 512;
    std::string fs = "ext4";
    std::uint64_t data_size = 0;  // 0: the filesystem's default
};

// Leaves data.img, log.img and capture.meta in workdir, which must already exist.
void capture(const fs::path& workdir, const CaptureOptions& options, const Target& target);

}  // namespace powercut
