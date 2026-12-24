// Forked replay workers (SPEC §2.2, §6).
//
// Workers inherit the job list and the parsed log copy-on-write and share the mapped log, so
// nothing is sent to them: they claim jobs from a shared counter and stream back results.
#pragma once

#include <vector>

#include "replay.hpp"

namespace powercut {

// Replays every state, in parallel. results[i] belongs to states[i]. Whether it returns or
// throws, all workers and their children are gone and their devices detached.
std::vector<Result> replay_all(const Log& log, const Checker& checker, const fs::path& workdir,
                               const std::vector<State>& states, std::uint32_t jobs);

}  // namespace powercut
