// Materializes one crash state, lets ext4 and the target recover it, and judges it (SPEC §6).
#pragma once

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

struct Timings {  // microseconds
    std::uint64_t write = 0, attach = 0, mount = 0, check = 0, unmount = 0;
    Timings& operator+=(const Timings& o) {
        write += o.write;
        attach += o.attach;
        mount += o.mount;
        check += o.check;
        unmount += o.unmount;
        return *this;
    }
};

struct Result {
    std::uint32_t k_checked = 0;
    std::vector<Violation> violations;
    std::vector<std::pair<std::string, std::uint64_t>> info;
    std::string sha256;  // of the image, only if there are violations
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
