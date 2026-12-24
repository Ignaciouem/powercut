// Materializes one crash state, lets ext4 and the target recover it, and judges it (SPEC §6).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "capture.hpp"
#include "image.hpp"

namespace powercut {

struct Violation {
    std::string cls;  // durability, atomicity, integrity, fs
    std::optional<std::uint64_t> id;
    std::string text;
};

enum class Phase : std::size_t { write, attach, mount, check, umount, detach, free, hash };
inline constexpr std::array<const char*, 8> kPhaseNames{"write",  "attach", "mount", "check",
                                                        "umount", "detach", "free",  "hash"};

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
};

class Replayer {
public:
    // Files are named after `tag` inside workdir. The caller is in a private mount namespace.
    Replayer(const Log& log, const Target& target, const fs::path& workdir, const std::string& tag);
    ~Replayer();
    Replayer(const Replayer&) = delete;
    Replayer& operator=(const Replayer&) = delete;

    Result replay(const State& state);

private:
    void judge(Result& result);
    void run_check(Result& result);

    const Log& log_;
    const Target& target_;
    fs::path workdir_, backing_, mountpoint_, acked_;
    DurableImage image_;
    std::optional<std::uint32_t> acked_k_;
};

}  // namespace powercut
