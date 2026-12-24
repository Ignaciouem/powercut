// Calibration gates G0-G12 (INVARIANTS.md). Black box: drives the powercut binary against
// the real kernel and judges only its exit status, report and images.
//
//   calibrate <gate> <powercut> <mini_wal> <sqlite_wal> <sector-size>

#include "harness.hpp"

#include <algorithm>
#include <array>
#include <cinttypes>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

#include <sys/vfs.h>

namespace {

using harness::fail;
using harness::require;
namespace fs = std::filesystem;
using Fields = std::map<std::string, std::string>;

constexpr long kTmpfsMagic = 0x01021994;
constexpr std::uint64_t kMiniOps = 48;
constexpr std::uint64_t kSegmentRecords = 8;
constexpr std::uint64_t kSqliteOps = 40;
constexpr std::chrono::seconds kRunTimeout{1500};

struct Context {
    std::string powercut, mini_wal, sqlite_wal, sector;
};

struct Workload {
    std::vector<std::string> argv;
    std::uint64_t ops;
};

Workload mini(const Context& c, const std::string& mutant) {
    return {{c.mini_wal, "--ops", std::to_string(kMiniOps), "--seed", "1", "--segment-records",
             std::to_string(kSegmentRecords), "--mutant", mutant},
            kMiniOps};
}

Workload sqlite(const Context& c, const std::string& sync) {
    return {{c.sqlite_wal, "--ops", std::to_string(kSqliteOps), "--seed", "1", "--sync", sync}, kSqliteOps};
}

bool is_rotation(std::uint64_t id) { return (id - 1) % kSegmentRecords == 0; }

// --- environment ---------------------------------------------------------------------------

void preflight() {
    require(::geteuid() == 0, "calibration needs root: sudo make verify");
    for (const char* tool : {"dmsetup", "losetup", "mkfs.ext4", "sha256sum", "modprobe"})
        require(harness::run({"sh", "-c", std::string("command -v ") + tool}).code == 0,
                std::string("missing tool: ") + tool);
    (void)harness::run({"modprobe", "loop"});  // may be built in; the checks below decide
    (void)harness::run({"modprobe", "dm-log-writes"});
    require(fs::exists("/dev/loop-control"), "loop driver is unavailable");
    const auto targets = harness::run({"dmsetup", "targets"});
    require(targets.code == 0 && targets.out.find("log-writes") != std::string::npos,
            "device-mapper target 'log-writes' is unavailable (CONFIG_DM_LOG_WRITES)\n" + targets.out);
    struct statfs st {};
    fs::create_directories(harness::kScratch);
    require(::statfs(harness::kScratch, &st) == 0 && static_cast<long>(st.f_type) == kTmpfsMagic,
            std::string(harness::kScratch) + " is not on tmpfs");
}

void require_powercut(const Context& c) {
    require(::access(c.powercut.c_str(), X_OK) == 0,
            "RED: powercut is not implemented (no binary at " + c.powercut + ")");
    preflight();
}

// --- running powercut ----------------------------------------------------------------------

std::vector<std::string> command(const Context& c, const std::string& verb, const fs::path& workdir,
                                 const std::vector<std::string>& options, const Workload* w) {
    std::vector<std::string> argv{c.powercut, verb, "--workdir", workdir.string()};
    argv.insert(argv.end(), options.begin(), options.end());
    if (w != nullptr) {
        argv.emplace_back("--");
        argv.insert(argv.end(), w->argv.begin(), w->argv.end());
    }
    return argv;
}

harness::Result powercut(const Context& c, const std::string& verb, const fs::path& workdir,
                         const std::vector<std::string>& options, const Workload* w = nullptr) {
    return harness::run(command(c, verb, workdir, options, w), {.timeout = kRunTimeout});
}

void capture(const Context& c, const fs::path& workdir, const Workload& w) {
    const auto r = powercut(c, "capture", workdir, {"--sector-size", c.sector}, &w);
    require(r.code == 0, "capture exited " + std::to_string(r.code) + "\n" + r.out);
}

// Reads capture.meta (SPEC §2) and checks it against the requested sector size.
std::uint64_t captured_size(const Context& c, const fs::path& workdir) {
    std::ifstream in(workdir / "capture.meta");
    require(in.good(), "capture did not write capture.meta");
    Fields meta;
    for (std::string line; std::getline(in, line);) {
        const auto eq = line.find('=');
        require(eq != std::string::npos, "malformed capture.meta line: " + line);
        meta[line.substr(0, eq)] = line.substr(eq + 1);
    }
    require(meta["capture_meta"] == "1", "unknown capture.meta version");
    require(meta["sector_size"] == c.sector, "capture.meta has sector_size=" + meta["sector_size"]);
    return std::strtoull(meta["data_size_bytes"].c_str(), nullptr, 10);
}

struct Report {
    Fields values;
    std::vector<Fields> violations;

    std::uint64_t num(const std::string& key) const {
        const auto it = values.find(key);
        if (it == values.end()) fail("report has no '" + key + "'");
        require(!it->second.empty() && it->second.find_first_not_of("0123456789") == std::string::npos,
                "report value is not a number: " + key + "=" + it->second);
        return std::strtoull(it->second.c_str(), nullptr, 10);
    }
};

Report parse_report(const fs::path& path) {
    std::ifstream in(path);
    require(in.good(), "no report at " + path.string());
    Report rep;
    std::string last;
    const auto add = [](Fields& into, const std::string& token) {
        const auto eq = token.find('=');
        require(eq != std::string::npos, "malformed report token: " + token);
        require(into.emplace(token.substr(0, eq), token.substr(eq + 1)).second, "duplicate key: " + token);
    };
    for (std::string line; std::getline(in, line); last = line) {
        if (!line.starts_with("violation ")) {
            add(rep.values, line);
            continue;
        }
        Fields v;
        const auto detail = line.find(" detail=");
        require(detail != std::string::npos, "violation has no detail: " + line);
        std::istringstream tokens(line.substr(10, detail - 10));
        for (std::string t; tokens >> t;) add(v, t);
        v["detail"] = line.substr(detail + 8);
        for (const char* key : {"class", "id", "k", "mark", "strategy", "state", "dropped", "torn", "late", "sha256", "bytes"})
            require(v.contains(key), std::string("violation has no ") + key + ": " + line);
        rep.violations.push_back(std::move(v));
    }
    require(last == "complete=1", "report is truncated");
    require(rep.num("powercut_report") == 1, "unknown report version");
    return rep;
}

void print_summary(const Report& r) {
    for (const auto& [k, v] : r.values) std::printf("  %s=%s\n", k.c_str(), v.c_str());
    for (std::size_t i = 0; i < std::min<std::size_t>(r.violations.size(), 5); ++i) {
        const auto& v = r.violations[i];
        std::printf("  violation %s id=%s mark=%s strategy=%s state=%s: %s\n", v.at("class").c_str(),
                    v.at("id").c_str(), v.at("mark").c_str(), v.at("strategy").c_str(),
                    v.at("state").c_str(), v.at("detail").c_str());
    }
}

// Runs capture + explore and applies the non-vacuity gate (G11).
Report explore_all(const Context& c, const fs::path& workdir, const Workload& w,
                   std::vector<std::string> options = {}) {
    const fs::path report = workdir.string() + ".report";
    options.insert(options.end(), {"--sector-size", c.sector, "--seed", "1", "--report", report.string()});
    const auto r = powercut(c, "run", workdir, options, &w);
    require(r.code == 0 || r.code == 1, "powercut run exited " + std::to_string(r.code) + "\n" + r.out);
    const Report rep = parse_report(report);
    print_summary(rep);

    require(rep.values.at("sector_size") == c.sector, "wrong sector size in report");
    require(rep.num("errors.checker") == 0, "the checker failed on some states");
    require(rep.num("capped") == 0, "states were dropped by a cap");
    require(rep.num("acks") == w.ops, "log does not contain one ack mark per operation");
    require(rep.num("flushes") > 0, "no flushes were captured");
    require(rep.num("crash_points") >= rep.num("acks"), "fewer crash points than acks");
    require(rep.num("candidates.torn") > 0, "no torn states were generated");
    require(rep.num("replayed") == rep.num("unique_images"), "not every unique image was replayed once");
    require(rep.num("unique_images") < rep.num("candidates"), "deduplication had no effect");
    require(rep.num("violations.total") == rep.violations.size(), "violation count does not match the list");
    require((r.code == 1) == (rep.num("violations.total") > 0), "exit code disagrees with the report");
    return rep;
}

// --- gates ---------------------------------------------------------------------------------

void expect_clean(const Report& rep) {
    require(rep.num("violations.total") == 0, "clean control reported violations");
    require(rep.num("attribution_replays") == 0, "attribution ran without a violation");
}

// A mutant must be caught, and for the right reason: the lowest missing id identifies the
// code path (append or rotation) that lost data.
void expect_caught(const Report& rep, bool at_rotation) {
    std::size_t durability = 0;
    for (const auto& v : rep.violations) {
        if (v.at("class") != "durability") continue;
        ++durability;
        const bool in_window = v.at("dropped") != "-" || v.at("torn") != "-";
        require(in_window != (v.at("late") != "-"),
                "state " + v.at("state") + " must be explained by dropped/torn or by late, not both or neither");
        const auto id = std::strtoull(v.at("id").c_str(), nullptr, 10);
        require(id >= 1 && id <= kMiniOps, "violation names an impossible id: " + v.at("id"));
        require(is_rotation(id) == at_rotation,
                "lost id " + v.at("id") + " is on the code path that has no fault");
    }
    require(durability > 0, "MUTANT SURVIVED: no lost acknowledged record was reported");
    require(durability == rep.num("violations.durability"), "durability count does not match the list");
}

void replay_identity(const Context& c, const fs::path& tmp) {
    const fs::path work = tmp / "w";
    capture(c, work, mini(c, "none"));
    require(captured_size(c, work) == fs::file_size(work / "data.img"), "capture.meta has the wrong device size");
    const fs::path truth = tmp / "truth.img";
    fs::rename(work / "data.img", truth);  // powercut must rebuild it from the log alone
    const fs::path rebuilt = tmp / "rebuilt.img";
    const auto r = powercut(c, "materialize", work, {"--full", "--out", rebuilt.string()});
    require(r.code == 0, "materialize --full exited " + std::to_string(r.code) + "\n" + r.out);
    require(fs::file_size(truth) == fs::file_size(rebuilt), "rebuilt image has the wrong size");

    std::ifstream a(truth, std::ios::binary);
    std::ifstream b(rebuilt, std::ios::binary);
    std::vector<char> x(4096);
    std::vector<char> y(4096);
    bool nonzero = false;
    for (std::uint64_t off = 0; off < fs::file_size(truth); off += x.size()) {
        const auto want = static_cast<std::streamsize>(std::min<std::uint64_t>(x.size(), fs::file_size(truth) - off));
        require(a.read(x.data(), want).good() && b.read(y.data(), want).good(), "cannot read images");
        require(std::equal(x.begin(), x.begin() + want, y.begin()),
                "rebuilt image differs from the device in the block at byte " + std::to_string(off));
        nonzero = nonzero || std::any_of(x.begin(), x.begin() + want, [](char ch) { return ch != 0; });
    }
    require(nonzero, "device image is empty");
}

void log_reject(const Context& c, const fs::path& tmp) {
    const fs::path work = tmp / "w";
    capture(c, work, mini(c, "none"));
    const fs::path log = work / "log.img";

    const auto peek = [&](std::uint64_t off, std::size_t n) {
        std::ifstream f(log, std::ios::binary);
        std::uint64_t v = 0;
        f.seekg(static_cast<std::streamoff>(off));
        for (std::size_t i = 0; i < n; ++i) v |= static_cast<std::uint64_t>(static_cast<unsigned char>(f.get())) << (8 * i);
        require(f.good(), "cannot read log");
        return v;
    };
    const auto poke = [&](std::uint64_t off, std::size_t n, std::uint64_t v) {
        std::fstream f(log, std::ios::in | std::ios::out | std::ios::binary);
        f.seekp(static_cast<std::streamoff>(off));
        for (std::size_t i = 0; i < n; ++i) f.put(static_cast<char>(v >> (8 * i)));
        f.close();
        require(!f.fail(), "cannot patch log");
    };
    const auto materialize = [&] {
        return powercut(c, "materialize", work, {"--full", "--out", (tmp / "out.img").string()});
    };

    const std::uint64_t ss = peek(24, 4);
    require(std::to_string(ss) == c.sector, "captured log has sector size " + std::to_string(ss));
    const std::uint64_t device_sectors = captured_size(c, work) / ss;
    std::uint64_t write = ss;  // header of the first entry that carries data
    while (peek(write + 8, 8) == 0) write += ss;  // flushes and marks are a header only
    struct Patch {
        const char* name;
        std::uint64_t off;
        std::size_t len;
        std::function<std::uint64_t(std::uint64_t)> change;
    };
    const std::vector<Patch> patches{
        {"bad magic", 0, 8, [](std::uint64_t v) { return v ^ 1; }},
        {"unknown version", 8, 8, [](std::uint64_t) { return 2; }},
        {"bad sector size", 24, 4, [](std::uint64_t) { return 1000; }},
        {"end mark missing", 16, 8, [](std::uint64_t v) { return v - 1; }},
        {"more entries than logged", 16, 8, [](std::uint64_t v) { return v + 1; }},
        {"unknown entry flag", ss + 16, 8, [](std::uint64_t v) { return v | (1ULL << 40); }},
        {"write past end of device", write, 8, [=](std::uint64_t) { return device_sectors; }},
    };
    for (const auto& p : patches) {
        const std::uint64_t original = peek(p.off, p.len);
        poke(p.off, p.len, p.change(original));
        const auto r = materialize();
        poke(p.off, p.len, original);
        require(r.code == 2, std::string(p.name) + ": expected exit 2, got " + std::to_string(r.code) + "\n" + r.out);
        std::printf("ok   rejected: %s\n", p.name);
    }

    const fs::path meta = work / "capture.meta";
    const fs::path saved = tmp / "capture.meta.saved";
    fs::rename(meta, saved);
    require(materialize().code == 2, "missing capture.meta must exit 2");
    std::ofstream(meta) << "capture_meta=1\ndata_size_bytes=" << device_sectors * ss
                        << "\nsector_size=" << (ss == 512 ? 4096 : 512) << '\n';
    require(materialize().code == 2, "capture.meta that disagrees with the log must exit 2");
    std::printf("ok   rejected: missing and mismatched capture.meta\n");
    fs::rename(saved, meta);
    require(materialize().code == 0, "the restored capture must be accepted");
}

void determinism(const Context& c, const fs::path& tmp) {
    const fs::path work = tmp / "w";
    const Workload w = mini(c, "none");
    capture(c, work, w);
    fs::remove(work / "data.img");  // explore may use only the log and capture.meta
    std::array<std::string, 2> digest;
    for (std::size_t i = 0; i < digest.size(); ++i) {
        const fs::path report = tmp / ("report" + std::to_string(i));
        const auto r = powercut(c, "explore", work, {"--seed", "1", "--report", report.string()}, &w);
        require(r.code == 0, "explore exited " + std::to_string(r.code) + "\n" + r.out);
        const Report rep = parse_report(report);
        require(rep.num("replayed") > 0, "nothing was replayed");
        digest[i] = rep.values.at("state_digest");
    }
    require(!digest[0].empty() && digest[0] == digest[1], "state_digest differs between identical runs");
}

void repro(const Context& c, const fs::path& tmp) {
    const fs::path work = tmp / "w";
    const Report rep = explore_all(c, work, mini(c, "no_dir_fsync"), {"--keep"});
    require(!rep.violations.empty(), "no violation to reproduce");
    fs::remove(work / "data.img");  // materialize may use only the log and capture.meta
    constexpr std::size_t kSamples = 10;  // spread over the whole list
    for (std::size_t i = 0; i < kSamples; ++i) {
        const auto& v = rep.violations[i * rep.violations.size() / kSamples];
        const fs::path img = tmp / "state.img";
        const auto r = powercut(c, "materialize", work, {"--state", v.at("state"), "--out", img.string()});
        require(r.code == 0, "materialize " + v.at("state") + " exited " + std::to_string(r.code) + "\n" + r.out);
        // The report hashes the first `bytes` bytes and states that the rest is zero. Check both.
        const auto bytes = std::strtoull(v.at("bytes").c_str(), nullptr, 10);
        require(bytes > 0 && bytes <= fs::file_size(img), "impossible bytes=" + v.at("bytes"));
        require(harness::run({"cmp", "-n", std::to_string(fs::file_size(img) - bytes), "-i",
                              std::to_string(bytes) + ":0", img.string(), "/dev/zero"}).code == 0,
                "state " + v.at("state") + " is not zero after byte " + v.at("bytes"));
        fs::resize_file(img, bytes);
        const auto sum = harness::run({"sha256sum", img.string()});
        require(sum.code == 0 && v.at("sha256").size() == 64 && sum.out.starts_with(v.at("sha256")),
                "state " + v.at("state") + " does not rebuild the reported image");
        fs::remove(img);
    }
}

std::set<std::string> dm_devices() {
    std::istringstream in(harness::run({"dmsetup", "ls"}).out);
    std::set<std::string> names;
    for (std::string line; std::getline(in, line);)
        if (line.starts_with("powercut-")) names.insert(line.substr(0, line.find('\t')));
    return names;
}

bool has_loops(const fs::path& workdir) {
    return harness::run({"losetup", "--list", "--noheadings", "--output", "BACK-FILE"})
               .out.find(workdir.string()) != std::string::npos;
}

// True if a mount below workdir is visible here, outside powercut's private namespace.
bool mount_leaked(const fs::path& workdir) {
    std::ifstream in("/proc/self/mountinfo");
    for (std::string line; std::getline(in, line);)
        if (line.find(workdir.string()) != std::string::npos) return true;
    return false;
}

// Targets carry the workdir in --dir, so any survivor is visible in its command line.
bool has_processes(const fs::path& workdir) {
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator("/proc", ec)) {
        std::ifstream in(entry.path() / "cmdline", std::ios::binary);
        const std::string cmdline{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
        if (cmdline.find(workdir.string()) != std::string::npos) return true;
    }
    return false;
}

void teardown(const Context& c, const fs::path& tmp) {
    const Workload w = sqlite(c, "full");
    const auto before = dm_devices();
    const std::map<int, std::string> signals{{SIGINT, "SIGINT"}, {SIGTERM, "SIGTERM"}, {SIGHUP, "SIGHUP"}};
    for (const auto& [sig, signame] : signals) {
        for (const bool during_capture : {true, false}) {
            const std::string name = signame + (during_capture ? " during capture" : " during exploration");
            const fs::path work = tmp / "w";
            bool captured = false;  // the dm device has existed
            bool leaked = false;
            const auto when = [&] {
                leaked = leaked || mount_leaked(work);
                const bool dm = dm_devices() != before;
                captured = captured || dm;
                return during_capture ? dm : captured && !dm && has_loops(work);
            };
            const auto argv = command(c, "run", work, {"--sector-size", c.sector, "--report", (tmp / "r").string()}, &w);
            const auto r = harness::run(argv, {.timeout = kRunTimeout, .signal_when = when, .signal = sig});
            require(!r.signaled, name + ": powercut was killed by the signal instead of cleaning up\n" + r.out);
            require(r.code == 128 + sig, name + ": exited " + std::to_string(r.code) + "\n" + r.out);
            require(!has_processes(work), name + ": left a child process running");
            require(!leaked && !mount_leaked(work), name + ": a mount was visible outside its namespace");
            require(dm_devices() == before, name + ": left a dm device behind");
            require(!has_loops(work), name + ": left a loop device behind");
            require(!fs::exists(work), name + ": left its workdir behind");
            std::printf("ok   %s\n", name.c_str());
        }
    }
}

void run_gate(const std::string& gate, const Context& c) {
    if (gate == "preflight") return preflight();
    require_powercut(c);

    const harness::TempDir tmp;
    const fs::path work = tmp.path() / "w";
    if (gate == "replay_identity") return replay_identity(c, tmp.path());
    if (gate == "log_reject") return log_reject(c, tmp.path());
    if (gate == "determinism") return determinism(c, tmp.path());
    if (gate == "repro") return repro(c, tmp.path());
    if (gate == "teardown") return teardown(c, tmp.path());
    if (gate == "mini_wal_clean") return expect_clean(explore_all(c, work, mini(c, "none")));
    if (gate == "mutant_no_fdatasync") return expect_caught(explore_all(c, work, mini(c, "no_fdatasync")), false);
    if (gate == "mutant_no_dir_fsync") return expect_caught(explore_all(c, work, mini(c, "no_dir_fsync")), true);
    if (gate == "mutant_ack_before_sync") return expect_caught(explore_all(c, work, mini(c, "ack_before_sync")), false);
    if (gate == "sqlite_full") return expect_clean(explore_all(c, work, sqlite(c, "full")));
    if (gate == "sqlite_normal") {
        const Report rep = explore_all(c, work, sqlite(c, "normal"));
        expect_clean(rep);
        require(rep.num("info.lost_acked.max") >= 1,
                "BLIND: synchronous=NORMAL never lost a commit, so unsynced states are not being explored");
        return;
    }
    fail("unknown gate " + gate);
}

}  // namespace

int main(int argc, char** argv) {
    return harness::guarded_main([&] {
        require(argc == 6, "usage: calibrate <gate> <powercut> <mini_wal> <sqlite_wal> <sector-size>");
        run_gate(argv[1], {argv[2], argv[3], argv[4], argv[5]});
        std::printf("PASS %s\n", argv[1]);
    });
}
