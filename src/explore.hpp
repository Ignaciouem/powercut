// Generates, deduplicates, replays and explains crash states (SPEC §4-§7).
#pragma once

#include <cstdint>
#include <optional>

#include "capture.hpp"
#include "generate.hpp"
#include "replay.hpp"

namespace powercut {

struct ExploreOptions {
    fs::path report;  // empty: standard output
    std::uint64_t seed = 1;
    StrategySet strategies{true, true, true, true, true};
    std::uint32_t jobs = 0;  // 0: min(nproc, 8)
    std::optional<std::uint64_t> max_states;
};

struct Explanation {  // SPEC §6, Attribution
    std::string dropped = "-", torn = "-", late = "-";
};

// Needs only log.img and capture.meta in workdir. Returns the process exit status.
int explore(const fs::path& workdir, const ExploreOptions& options, const Checker& checker);

// Explains one violating state on its own.
Explanation explain(const Log& log, const Checker& checker, const fs::path& workdir, const State& state);

}  // namespace powercut
