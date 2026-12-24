#include "generate.hpp"

#include <algorithm>
#include <set>

namespace powercut {

namespace {

constexpr std::uint32_t kExhaustiveMax = 6;
constexpr int kRandomSubsets = 64;
constexpr int kPermutations = 8;

class Rng {  // splitmix64
public:
    Rng(std::uint64_t seed, std::uint32_t k, Strategy s) : state_(seed) {
        state_ = next() ^ k;
        state_ = next() ^ static_cast<std::uint64_t>(s);
    }
    std::uint64_t next() {
        std::uint64_t z = (state_ += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }

private:
    std::uint64_t state_;
};

}  // namespace

void generate(Window& window, std::uint32_t k, std::uint64_t seed, const StrategySet& enabled, const Emit& emit) {
    const std::uint32_t m = window.size();
    const auto on = [&](Strategy s) { return enabled[static_cast<std::size_t>(s)]; };
    const auto whole = [&](std::uint32_t w) { return Piece{window.first() + w, {}}; };
    const auto select = [&](auto&& keep) {
        std::vector<Piece> pieces;
        for (std::uint32_t w = 0; w < m; ++w)
            if (keep(w)) pieces.push_back(whole(w));
        return pieces;
    };

    if (on(Strategy::prefix))
        for (std::uint32_t j = 0; j <= m; ++j) emit(Strategy::prefix, select([&](auto w) { return w < j; }));
    if (m == 0) return;

    if (on(Strategy::drop_one))
        for (std::uint32_t j = 0; j < m; ++j) emit(Strategy::drop_one, select([&](auto w) { return w != j; }));
    if (on(Strategy::keep_one))
        for (std::uint32_t j = 0; j < m; ++j) emit(Strategy::keep_one, select([&](auto w) { return w == j; }));

    if (on(Strategy::subset_reorder)) {
        Rng rng(seed, k, Strategy::subset_reorder);
        const auto with_permutations = [&](std::vector<Piece> pieces) {
            const bool reorder = window.overlapping(pieces);
            emit(Strategy::subset_reorder, std::vector<Piece>(pieces));
            for (int p = 0; reorder && p < kPermutations; ++p) {
                for (std::size_t i = pieces.size(); i > 1; --i) std::swap(pieces[i - 1], pieces[rng.next() % i]);
                emit(Strategy::subset_reorder, std::vector<Piece>(pieces));
            }
        };
        if (m <= kExhaustiveMax) {
            for (std::uint32_t mask = 0; mask < (1U << m); ++mask)
                with_permutations(select([&](auto w) { return ((mask >> w) & 1U) != 0; }));
        } else {
            for (int i = 0; i < kRandomSubsets; ++i)
                with_permutations(select([&](auto) { return (rng.next() >> 63) != 0; }));
        }
    }

    if (on(Strategy::torn_tail)) {
        for (std::uint32_t j = 0; j < m; ++j) {
            const std::uint32_t n = window.sectors(j);
            if (n < 2) continue;
            const auto torn = [&](std::vector<Range> ranges) {
                auto pieces = select([&](auto w) { return w < j; });
                pieces.push_back({window.first() + j, std::move(ranges)});
                emit(Strategy::torn_tail, std::move(pieces));
            };
            for (const std::uint32_t t : std::set<std::uint32_t>{1, n / 2, n - 1}) {
                torn({{0, t - 1}});
                torn({{n - t, n - 1}});
            }
            std::vector<Range> even;
            for (std::uint32_t s = 0; s < n; s += 2) even.push_back({s, s});
            torn(std::move(even));
        }
    }
}

}  // namespace powercut
