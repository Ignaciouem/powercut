// Deterministic pruning strategies over V(k) (SPEC §4).
#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <string_view>
#include <vector>

#include "image.hpp"

namespace powercut {

// Declaration order breaks ties when strategies produce the same image at the same k.
enum class Strategy : std::uint8_t { prefix, drop_one, keep_one, subset_reorder, torn_tail };
inline constexpr std::array<std::string_view, 5> kStrategyNames{"prefix", "drop-one", "keep-one", "subset-reorder",
                                                                "torn-tail"};
inline std::string_view name(Strategy s) { return kStrategyNames[static_cast<std::size_t>(s)]; }

using StrategySet = std::array<bool, kStrategyNames.size()>;
using Emit = std::function<void(Strategy, std::vector<Piece>&&)>;

void generate(Window& window, std::uint32_t k, std::uint64_t seed, const StrategySet& enabled, const Emit& emit);

}  // namespace powercut
