// powercut: explores the crash states a real block-level write log permits. See SPEC.md.

#include <algorithm>
#include <cstdio>
#include <optional>

#include <unistd.h>

#include "block.hpp"
#include "bundle.hpp"
#include "capture.hpp"
#include "explore.hpp"
#include "image.hpp"

namespace powercut {

namespace {

constexpr const char* kUsage =
    "usage:\n"
    "  powercut run         [--workdir W] [--keep] [capture options] [explore options] -- <target> [args]\n"
    "  powercut capture     --workdir W [capture options] -- <target> [args]\n"
    "  powercut explore     --workdir W [explore options] -- <target> [args]\n"
    "  powercut materialize --workdir W (--full | --state <descriptor>) --out <image>\n"
    "  powercut repro       --workdir W (--state <descriptor> | --from-report R [--violation N]) --out B\n"
    "                       [--no-fsck] -- <target> [args]\n"
    "  powercut repro-run   B [--no-fsck] -- <target> [args]\n"
    "  powercut mark        <dm-device> <label>\n"
    "capture options:\n"
    "  --fs ext4|xfs|btrfs  --sector-size 512|4096  --data-size <MiB>\n"
    "explore options:\n"
    "  --report R  --seed N  --jobs N  --max-states N  --no-fsck\n"
    "  --strategies prefix,drop-one,keep-one,subset-reorder,torn-tail\n";

struct Options {
    std::optional<fs::path> workdir;
    std::optional<fs::path> bundle;
    CaptureOptions capture;
    bool keep = false;
    bool full = false;
    std::optional<std::string> state;
    std::optional<fs::path> from_report;
    std::optional<std::uint64_t> violation;
    std::optional<fs::path> out;
    ExploreOptions explore;
    bool fsck = true;
    std::optional<Target> target;

    Checker checker() const { return {*target, fsck}; }
};

StrategySet parse_strategies(std::string_view list) {
    StrategySet set{};
    while (true) {
        const auto comma = list.find(',');
        const auto it = std::find(kStrategyNames.begin(), kStrategyNames.end(), list.substr(0, comma));
        if (it == kStrategyNames.end()) throw Error("unknown strategy: " + std::string(list.substr(0, comma)));
        set[static_cast<std::size_t>(it - kStrategyNames.begin())] = true;
        if (comma == std::string_view::npos) return set;
        list.remove_prefix(comma + 1);
    }
}

std::uint64_t parse_mib(const std::string& text, const std::string& option) {
    const std::uint64_t mib = parse_u64(text, option);
    if (mib == 0 || mib > kMaxDataSize >> 20) throw Error(option + " must be 1 to " + std::to_string(kMaxDataSize >> 20));
    return mib << 20;
}

Options parse_options(const std::string& verb, std::span<char*> args) {
    Options o;
    const bool captures = verb == "run" || verb == "capture";
    const bool explores = verb == "run" || verb == "explore";
    const bool materializes = verb == "materialize";
    const bool exports = verb == "repro";
    const bool replays = verb == "repro-run";
    const bool targets = captures || explores || exports || replays;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string key = args[i];
        const auto is = [&](const char* option, bool allowed) { return allowed && key == option; };
        const auto value = [&]() -> std::string {
            if (i + 1 >= args.size()) throw Error("missing value for " + key);
            return args[++i];
        };
        if (is("--", targets)) {
            if (i + 1 >= args.size()) throw Error("missing target after --");
            o.target = Target{args[i + 1], {args.begin() + static_cast<std::ptrdiff_t>(i) + 2, args.end()}};
            break;
        }
        if (replays && !o.bundle && !key.starts_with("--")) o.bundle = key;
        else if (is("--workdir", !replays)) o.workdir = fs::absolute(value()).lexically_normal();
        else if (is("--keep", verb == "run")) o.keep = true;
        else if (is("--sector-size", captures)) o.capture.sector_size = static_cast<std::uint32_t>(parse_u64(value(), key));
        else if (is("--fs", captures)) o.capture.fs = filesystem(value()).name;
        else if (is("--data-size", captures)) o.capture.data_size = parse_mib(value(), key);
        else if (is("--no-fsck", explores || exports || replays)) o.fsck = false;
        else if (is("--from-report", exports)) o.from_report = value();
        else if (is("--violation", exports)) o.violation = parse_u64(value(), key);
        else if (is("--report", explores)) o.explore.report = value();
        else if (is("--seed", explores)) o.explore.seed = parse_u64(value(), key);
        else if (is("--jobs", explores)) o.explore.jobs = static_cast<std::uint32_t>(parse_u64(value(), key));
        else if (is("--max-states", explores)) o.explore.max_states = parse_u64(value(), key);
        else if (is("--strategies", explores)) o.explore.strategies = parse_strategies(value());
        else if (is("--full", materializes)) o.full = true;
        else if (is("--state", materializes || exports)) o.state = value();
        else if (is("--out", materializes || exports)) o.out = value();
        else throw Error("unknown option for " + verb + ": " + key);
    }
    if (o.capture.sector_size != 512 && o.capture.sector_size != 4096)
        throw Error("--sector-size must be 512 or 4096");
    if (replays && !o.bundle) throw Error("missing bundle directory");
    if (!o.workdir && !replays) {
        if (verb != "run") throw Error("--workdir is required");
        o.workdir = fs::path(kScratch) / ("run-" + std::to_string(::getpid()));
    }
    if (targets && !o.target) throw Error("missing -- <target>");
    if (materializes && (o.full == o.state.has_value() || !o.out)) throw Error("need --out and one of --full, --state");
    if (exports && (o.state.has_value() == o.from_report.has_value() || !o.out || (o.violation && !o.from_report)))
        throw Error("need --out and one of --state, --from-report");
    return o;
}

int materialize(const Options& o) {
    const Log log(*o.workdir);
    const State state = o.full ? State{static_cast<std::uint32_t>(log.events().size()), {}} : parse_state(log, *o.state);
    require_tmpfs(fs::absolute(*o.out).parent_path());
    DurableImage image(log);
    image.move_to(state.k);
    const DurableImage::Overlay overlay(image, state);
    image.write_to(create_sparse(*o.out, log.data_size()).get());
    return kExitClean;
}

int dispatch(const std::string& verb, std::span<char*> args) {
    if (verb == "mark") {
        if (args.size() != 2) throw Error("usage: powercut mark <dm-device> <label>");
        send_mark(args[0], args[1]);
        return kExitClean;
    }
    if (verb != "run" && verb != "capture" && verb != "explore" && verb != "materialize" && verb != "repro" &&
        verb != "repro-run")
        throw Error("unknown command: " + verb + "\n" + kUsage);

    const Options o = parse_options(verb, args);
    if (verb == "materialize") return materialize(o);
    if (::geteuid() != 0) throw Error("must run as root");
    enter_private_mount_namespace();
    if (verb == "explore") {
        require_tmpfs(*o.workdir);
        return explore(*o.workdir, o.explore, o.checker());
    }
    if (verb == "repro") {
        require_tmpfs(*o.workdir);
        export_bundle(*o.workdir, {.state = o.state, .report = o.from_report, .violation = o.violation.value_or(1), .out = *o.out},
                      o.checker());
        return kExitClean;
    }
    if (verb == "repro-run") return run_bundle(*o.bundle, o.checker());
    Workdir workdir(*o.workdir);
    capture(*o.workdir, o.capture, *o.target);
    const int status = verb == "run" ? explore(*o.workdir, o.explore, o.checker()) : kExitClean;
    if (status != kExitError && (verb == "capture" || o.keep)) workdir.keep();
    return status;
}

int guarded_main(int argc, char** argv) {
    if (argc < 2) {
        std::fputs(kUsage, stderr);
        return kExitError;
    }
    try {
        install_signal_handling();
        return dispatch(argv[1], std::span(argv, static_cast<std::size_t>(argc)).subspan(2));
    } catch (const Interrupted& s) {
        std::fprintf(stderr, "powercut: stopped by signal %d\n", s.signal);
        return 128 + s.signal;  // a normal exit: everything has been cleaned up (SPEC §7)
    } catch (const std::exception& e) {
        std::fprintf(stderr, "powercut: error: %s\n", e.what());
        return kExitError;
    }
}

}  // namespace

}  // namespace powercut

int main(int argc, char** argv) { return powercut::guarded_main(argc, argv); }
