#include "explore.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <sstream>
#include <unordered_map>

#include <sched.h>
#include <unistd.h>

#include "block.hpp"
#include "pool.hpp"

namespace powercut {

namespace {

constexpr std::uint32_t kMaxJobs = 8;

struct Job {
    Digest128 hash;
    Strategy strategy;
};

// Every unique image, at the largest k that produces it (SPEC §5).
struct Plan {
    std::vector<Job> jobs;      // sorted by k
    std::vector<State> states;  // parallel to jobs
    std::vector<Digest128> durable;  // durable[k] = H(D(k)), for every k up to the end of the log
    std::uint64_t image_bytes = 0;   // in blocks that any state can make non-zero
    std::uint64_t crash_points = 0, candidates = 0, torn = 0, capped = 0;
};

Plan make_plan(const Log& log, const ExploreOptions& options) {
    Plan plan;
    struct Candidate {
        Strategy strategy;
        State state;
    };
    std::unordered_map<Digest128, Candidate, Digest128Hash> unique;
    DurableImage image(log);
    Digest128 durable;
    const auto events = static_cast<std::uint32_t>(log.events().size());
    const std::uint32_t last = log.end_event() + 1;  // D(end): the state once `end` is logged
    for (std::uint32_t k = 0; k <= events; ++k) {
        poll_signals();
        image.move_to(k);
        plan.durable.push_back(durable);
        if (k == events) break;
        Window window(log, image);
        if (k >= log.begin_event() && k <= last) {
            ++plan.crash_points;
            const auto emit = [&](Strategy strategy, std::vector<Piece>&& pieces) {
                ++plan.candidates;
                if (strategy == Strategy::torn_tail) ++plan.torn;
                const auto [it, added] = unique.try_emplace(window.hash(durable, pieces));
                // k only grows, so the last k wins; within one k the first strategy does.
                if (added || it->second.state.k < k) it->second = {strategy, {k, std::move(pieces)}};
            };
            if (k < last) generate(window, k, options.seed, options.strategies, emit);
            else emit(Strategy::prefix, {});
        }
        durable = window.hash(durable, window.all_except({}));
    }
    plan.image_bytes = image.touched_bytes();

    std::vector<std::pair<Digest128, Candidate>> sorted(std::make_move_iterator(unique.begin()),
                                                        std::make_move_iterator(unique.end()));
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
        return a.second.state.k != b.second.state.k ? a.second.state.k < b.second.state.k : a.first < b.first;
    });
    if (options.max_states && sorted.size() > *options.max_states) {
        plan.capped = sorted.size() - *options.max_states;
        sorted.resize(*options.max_states);
    }
    for (auto& [hash, candidate] : sorted) {
        plan.jobs.push_back({hash, candidate.strategy});
        plan.states.push_back(std::move(candidate.state));
    }
    return plan;
}

// Explains why a state violates (SPEC §6, Attribution), reusing every result already known.
class Attribution {
public:
    Attribution(const Log& log, const Checker& checker, const fs::path& workdir, const Plan& plan,
                const std::vector<Result>& results)
        : log_(log), checker_(checker), workdir_(workdir), plan_(plan), image_(log) {
        for (std::size_t i = 0; i < results.size(); ++i) memo_.emplace(plan.jobs[i].hash, results[i]);
    }

    std::uint64_t lookups() const { return lookups_; }  // verdicts needed
    std::uint64_t replays() const { return replays_; }  // of those, not already known

    Explanation explain(const State& state) {
        if (!window_ || image_.k() != state.k) {
            image_.move_to(state.k);
            window_.emplace(log_, image_);
            acked_ = log_.acks_before(state.k);
        }
        const bool in_progress = state.k < log_.events().size();
        if (in_progress && window_->size() > 0 && !fails(plan_.durable[state.k + 1], {state.k + 1, {}}))
            return culprits(state);
        return {.late = late(state.k)};
    }

private:
    // Does this image violate anything, judged by the acks known at the violation's k?
    bool fails(const Digest128& hash, const State& state) {
        ++lookups_;
        auto it = memo_.find(hash);
        if (it == memo_.end() || it->second.k_checked < state.k) {
            if (!replayer_) replayer_.emplace(log_, checker_, workdir_, "attribution");
            ++replays_;
            it = memo_.insert_or_assign(hash, replayer_->replay(state)).first;
            if (!it->second.error.empty()) throw Error("during attribution: " + it->second.error);
        }
        return std::any_of(it->second.violations.begin(), it->second.violations.end(), [&](const Violation& v) {
            return v.cls != "durability" || std::binary_search(acked_.begin(), acked_.end(), v.id.value_or(0));
        });
    }

    std::string late(std::uint32_t k) {
        std::optional<std::uint32_t> first;
        for (std::uint32_t e = k; e < log_.events().size(); ++e) {
            const Event& event = log_.events()[e];
            if (event.kind == Event::Kind::mark) continue;
            if (!first) first = event.first;
            if (!fails(plan_.durable[e + 1], {e + 1, {}}))
                return std::to_string(*first) + '-' + std::to_string(event.last);
        }
        return "never";
    }

    // Restores missing sectors in ever smaller groups; whatever cannot be restored without
    // curing the violation is the culprit.
    Explanation culprits(const State& state) {
        using Missing = Window::Missing;
        const std::vector<Missing> all = window_->missing(state.pieces);
        std::vector<Missing> current = all;
        const auto still_fails_without = [&](std::span<const Missing> restored) {
            std::vector<Missing> rest;
            std::set_difference(current.begin(), current.end(), restored.begin(), restored.end(), std::back_inserter(rest));
            auto pieces = window_->all_except(rest);
            const auto hash = window_->hash(plan_.durable[state.k], pieces);
            if (!fails(hash, {state.k, std::move(pieces)})) return false;
            current = std::move(rest);
            return true;
        };
        const auto restore = [&](auto&& self, std::span<const Missing> group) -> void {
            if (still_fails_without(group) || group.size() == 1) return;
            self(self, group.first(group.size() / 2));
            self(self, group.subspan(group.size() / 2));
        };
        for_each_write(all, [&](std::uint32_t, std::span<const Missing> group) { restore(restore, group); });

        Explanation out{.dropped = "", .torn = ""};
        for_each_write(current, [&](std::uint32_t write, std::span<const Missing> group) {
            Piece piece{window_->first() + write, {}};
            const bool absent = std::none_of(state.pieces.begin(), state.pieces.end(),
                                             [&](const Piece& p) { return p.entry == piece.entry; });
            std::string& field = absent ? out.dropped : out.torn;
            for (const Missing& m : group) {
                if (!piece.ranges.empty() && piece.ranges.back().hi + 1 == m.sector) piece.ranges.back().hi = m.sector;
                else piece.ranges.push_back({m.sector, m.sector});
            }
            field += (field.empty() ? "" : ",") + describe(std::span<const Piece>(&piece, 1)) + '@' +
                     std::to_string(log_.entries()[piece.entry].sector);
        });
        if (out.dropped.empty()) out.dropped = "-";
        if (out.torn.empty()) out.torn = "-";
        return out;
    }

    template <typename Visit>
    static void for_each_write(std::span<const Window::Missing> missing, Visit&& visit) {
        for (std::size_t i = 0; i < missing.size();) {
            std::size_t end = i;
            while (end < missing.size() && missing[end].write == missing[i].write) ++end;
            visit(missing[i].write, missing.subspan(i, end - i));
            i = end;
        }
    }

    const Log& log_;
    const Checker& checker_;
    const fs::path& workdir_;
    const Plan& plan_;
    DurableImage image_;
    std::optional<Replayer> replayer_;  // attached only if a verdict is missing
    std::unordered_map<Digest128, Result, Digest128Hash> memo_;
    std::optional<Window> window_;
    std::vector<std::uint64_t> acked_;
    std::uint64_t lookups_ = 0;
    std::uint64_t replays_ = 0;
};

std::string state_digest(const Plan& plan) {
    std::vector<std::pair<Digest128, std::uint32_t>> all;
    for (std::size_t i = 0; i < plan.jobs.size(); ++i) all.emplace_back(plan.jobs[i].hash, plan.states[i].k);
    std::sort(all.begin(), all.end());
    Sha256 sha;
    for (const auto& [hash, k] : all) {
        sha.update(&hash.a, sizeof hash.a);
        sha.update(&hash.b, sizeof hash.b);
        sha.update(&k, sizeof k);
    }
    return sha.hex();
}

void write_report(const fs::path& path, const std::string& text) {
    if (path.empty()) {
        std::fputs(text.c_str(), stdout);
        return;
    }
    const fs::path temporary = path.string() + ".tmp";
    write_file(temporary, text);
    fs::rename(temporary, path);
}

std::uint32_t default_jobs() {
    cpu_set_t cpus;
    if (::sched_getaffinity(0, sizeof cpus, &cpus) != 0) fail_errno("sched_getaffinity");
    return std::min(static_cast<std::uint32_t>(CPU_COUNT(&cpus)), kMaxJobs);
}

}  // namespace

Explanation explain(const Log& log, const Checker& checker, const fs::path& workdir, const State& state) {
    ExploreOptions none;
    none.strategies = {};
    const Plan plan = make_plan(log, none);  // only for the hashes of every D(k)
    return Attribution(log, checker, workdir, plan, {}).explain(state);
}

int explore(const fs::path& workdir, const ExploreOptions& options, const Checker& checker) {
    const Log log(workdir);
    const Plan plan = make_plan(log, options);

    std::uint32_t jobs = options.jobs != 0 ? options.jobs : default_jobs();
    jobs = static_cast<std::uint32_t>(std::clamp<std::uint64_t>(plan.states.size(), 1, jobs));
    if (const auto need = (jobs + 1) * (plan.image_bytes + kHeadroom); free_bytes(workdir) < need)
        throw Error("exploring with " + std::to_string(jobs) + " jobs needs " + std::to_string(need >> 20) +
                    " MiB free in " + workdir.string());

    const auto started = Clock::now();
    const std::vector<Result> results = replay_all(log, checker, workdir, plan.states, jobs);
    const auto elapsed = std::chrono::duration_cast<milliseconds>(Clock::now() - started).count();

    std::map<std::string, std::uint64_t> by_class{{"durability", 0}, {"atomicity", 0}, {"integrity", 0}, {"fs", 0}};
    std::map<std::string, std::uint64_t> info;
    std::uint64_t violating = 0;
    std::uint64_t errors = 0;
    Timings timings;
    std::ostringstream lines;
    std::optional<Attribution> attribution;
    const auto attributing = Clock::now();
    for (std::size_t i = 0; i < results.size(); ++i) {
        const Result& r = results[i];
        const State& state = plan.states[i];
        timings += r.timings;
        for (const auto& [key, value] : r.info) info[key] = std::max(info[key], value);
        if (!r.error.empty()) {
            if (++errors <= 3) std::fprintf(stderr, "powercut: state %s: %s\n", describe(state).c_str(), r.error.c_str());
            continue;
        }
        if (r.violations.empty()) continue;
        ++violating;
        const Violation v = r.verdict();
        ++by_class.at(v.cls);
        if (!attribution) attribution.emplace(log, checker, workdir, plan, results);
        const Explanation why = attribution->explain(state);
        lines << "violation class=" << v.cls << " id=" << (v.id ? std::to_string(*v.id) : "-") << " k=" << state.k
              << " mark=" << log.last_mark_before(state.k) << " strategy=" << name(plan.jobs[i].strategy)
              << " state=" << describe(state) << " dropped=" << why.dropped << " torn=" << why.torn
              << " late=" << why.late << " sha256=" << r.sum.sha256 << " bytes=" << r.sum.bytes
              << " detail=" << v.text << '\n';
    }

    const auto attribution_ms = std::chrono::duration_cast<milliseconds>(Clock::now() - attributing).count();

    std::uint64_t flushes = 0;
    for (std::uint32_t k = log.begin_event(); k < log.end_event(); ++k)
        if (log.events()[k].kind == Event::Kind::flush_group) ++flushes;

    std::ostringstream out;
    out << "powercut_report=1\nfs=" << log.meta().fs << "\nfsck=" << (checker.fsck ? 1 : 0) << "\nsector_size=" << log.sector_size() << "\nentries=" << log.entries().size()
        << "\nflushes=" << flushes << "\nacks=" << log.acks_before(log.end_event()).size()
        << "\ncrash_points=" << plan.crash_points << "\ncandidates=" << plan.candidates
        << "\ncandidates.torn=" << plan.torn << "\nunique_images=" << plan.jobs.size()
        << "\nreplayed=" << results.size() << "\nattribution_lookups=" << (attribution ? attribution->lookups() : 0)
        << "\nattribution_replays=" << (attribution ? attribution->replays() : 0)
        << "\nattribution_ms=" << attribution_ms
        << "\ncapped=" << plan.capped << "\nstate_digest=" << state_digest(plan) << "\njobs=" << jobs
        << "\nexplore_ms=" << elapsed;
    for (std::size_t i = 0; i < kPhaseNames.size(); ++i)
        out << "\navg_us." << kPhaseNames[i] << '=' << timings.us[i] / std::max<std::size_t>(results.size(), 1);
    out << "\nviolations.total=" << violating;
    for (const char* cls : {"durability", "atomicity", "integrity", "fs"})
        out << "\nviolations." << cls << '=' << by_class.at(cls);
    out << "\nerrors.checker=" << errors;
    for (const auto& [key, value] : info) out << "\ninfo." << key << ".max=" << value;
    out << '\n' << lines.str() << "complete=1\n";
    write_report(options.report, out.str());

    if (errors > 0) return kExitError;
    return violating > 0 ? kExitViolations : kExitClean;
}

}  // namespace powercut
