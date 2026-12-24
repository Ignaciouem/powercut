// Self-contained reproducers: one failing image and the verdict it leads to (SPEC §10.8).
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "replay.hpp"

namespace powercut {

inline constexpr int kExitDifferent = 3;  // repro-run: a violation, but not the recorded one

struct ExportOptions {
    std::optional<std::string> state;  // either a descriptor
    std::optional<fs::path> report;    // or the n-th violation of a report, from 1
    std::uint64_t violation = 1;
    fs::path out;  // must not exist
};

// Writes a bundle, but only for a state that violates right now.
void export_bundle(const fs::path& workdir, const ExportOptions& options, const Checker& checker);

// Replays a bundle and prints the result. The bundle is untrusted input and is only read.
int run_bundle(const fs::path& bundle, const Checker& checker);

}  // namespace powercut
