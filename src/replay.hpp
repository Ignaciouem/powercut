// Puts one crash state on a device, lets the filesystem and the target recover it, and judges
// it (SPEC §6, §10.5).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "block.hpp"
#include "capture.hpp"
#include "filesystem.hpp"
#include "image.hpp"

namespace powercut {

struct Checker {
    Target target;
    bool fsck = true;  // also run the filesystem's own offline check
};

struct Violation {
    std::string cls;  // durability, atomicity, integrity, fs
    std::optional<std::uint64_t> id;
    std::string text;
};

enum class Phase : std::size_t { flush, write, mount, check, umount, fsck, hash };
inline constexpr std::array<const char*, 7> kPhaseNames{"flush", "write", "mount", "check", "umount", "fsck", "hash"};

struct Timings {  // microseconds
    std::array<std::uint64_t, kPhaseNames.size()> us{};
    std::uint64_t& operator[](Phase p) { return us[static_cast<std::size_t>(p)]; }
    Timings& operator+=(const Timings& o) {
        for (std::size_t i = 0; i < us.size(); ++i) us[i] += o.us[i];
        return *this;
    }
};

struct Result {
    std::uint32_t k_checked = 0;
    std::vector<Violation> violations;
    std::vector<std::pair<std::string, std::uint64_t>> info;
    DurableImage::Sum sum;  // of the image, only if there are violations
    std::string error;   // non-empty: the check itself failed, so there is no verdict
    Timings timings;

    // What the state is reported as: the class of the first violation, and its lowest id.
    Violation verdict() const;
};

std::string acked_file(const std::vector<std::uint64_t>& ids);

// Tmpfs that must stay free, so that running out is never mistaken for filesystem damage.
inline constexpr std::uint64_t kHeadroom = 32ULL << 20;

// One loop device, reused for every image put on it (SPEC §2.1).
class Sandbox {
public:
    // Files are named after `tag` inside workdir. The caller is in a private mount namespace.
    Sandbox(const Filesystem& type, std::uint64_t data_size, std::uint32_t sector_size, const Checker& checker,
            const fs::path& workdir, const std::string& tag);
    Sandbox(const Sandbox&) = delete;
    Sandbox& operator=(const Sandbox&) = delete;

    // `fill` writes the image to a file that is all zero. `acked` is the content of the acked file.
    Result judge(const std::string& acked, const std::function<void(int)>& fill);

private:
    // A path removed on destruction. Not recursive: never deletes inside a mounted image.
    struct Scratch {
        fs::path path;
        ~Scratch() {
            std::error_code ignored;
            fs::remove(path, ignored);
        }
    };

    std::string recover(Result& result);  // returns what is wrong with the filesystem, if anything
    void run_target_check(Result& result);
    std::string run_fsck();

    const Filesystem& type_;
    std::uint64_t data_size_;
    const Checker& checker_;
    fs::path workdir_;
    Scratch backing_, mountpoint_, acked_;
    std::optional<std::string> acked_content_;
    Fd file_;    // the backing file
    Loop loop_;  // declared last: detached before the files go
};

// Replays the crash states of one log.
class Replayer {
public:
    Replayer(const Log& log, const Checker& checker, const fs::path& workdir, const std::string& tag);
    Result replay(const State& state);

private:
    const Log& log_;
    DurableImage image_;
    Sandbox sandbox_;
};

}  // namespace powercut
