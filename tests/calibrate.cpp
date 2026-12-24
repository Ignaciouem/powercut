// Calibration gates G0-G19 (INVARIANTS.md). Black box: drives the powercut binary against
// the real kernel and judges only its exit status, report and images.
//
//   calibrate <gate> <powercut> <mini_wal> <sqlite_wal> <sector-size> [<fs>]
//
// <fs> marks a Phase 2A gate (SPEC §10): --fs is passed and the filesystem checks apply.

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
    std::string fs = {};  // empty in Phase 1 gates
};

struct Workload {
    std::vector<std::string> argv;
    std::uint64_t ops;
};

Workload mini(const Context& c, const std::string& mutant, std::uint64_t ops = kMiniOps) {
    return {{c.mini_wal, "--ops", std::to_string(ops), "--seed", "1", "--segment-records",
             std::to_string(kSegmentRecords), "--mutant", mutant},
            ops};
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

// Phase 2A tools and kernel support (G13).
void fs_preflight() {
    preflight();
    for (const char* tool : {"mkfs.xfs", "xfs_repair", "xfs_db", "mkfs.btrfs", "btrfs", "e2fsck", "debugfs", "dumpe2fs"})
        require(harness::run({"sh", "-c", std::string("command -v ") + tool}).code == 0,
                std::string("missing tool: ") + tool);
    for (const char* module : {"xfs", "btrfs"}) (void)harness::run({"modprobe", module});
    std::ifstream in("/proc/filesystems");
    std::set<std::string> known;
    for (std::string word; in >> word;) known.insert(word);
    for (const char* name : {"ext4", "xfs", "btrfs"})
        require(known.contains(name), std::string("the kernel does not support ") + name);
    require(fs::exists("/sys/fs/btrfs/features/temp_fsid"),
            "btrfs cannot mount two copies of one filesystem (needs Linux 6.7)");
}

void require_powercut(const Context& c) {
    require(::access(c.powercut.c_str(), X_OK) == 0,
            "RED: powercut is not implemented (no binary at " + c.powercut + ")");
    if (c.fs.empty()) return preflight();
    const std::string usage = harness::run({c.powercut}).out;
    for (const char* feature : {"--fs", "repro-run"})
        require(usage.find(feature) != std::string::npos,
                std::string("RED: not implemented: powercut has no ") + feature);
    fs_preflight();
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

// Options of `capture` and `run`: the device, and the filesystem in Phase 2A gates.
std::vector<std::string> device_options(const Context& c) {
    std::vector<std::string> options{"--sector-size", c.sector};
    if (!c.fs.empty()) options.insert(options.end(), {"--fs", c.fs});
    return options;
}

void capture(const Context& c, const fs::path& workdir, const Workload& w) {
    const auto r = powercut(c, "capture", workdir, device_options(c), &w);
    require(r.code == 0, "capture exited " + std::to_string(r.code) + "\n" + r.out);
}

Fields read_meta(const fs::path& path) {
    std::ifstream in(path);
    require(in.good(), "cannot read " + path.string());
    Fields meta;
    for (std::string line; std::getline(in, line);) {
        const auto eq = line.find('=');
        require(eq != std::string::npos, "malformed line in " + path.string() + ": " + line);
        require(meta.emplace(line.substr(0, eq), line.substr(eq + 1)).second, "duplicate key: " + line);
    }
    return meta;
}

// Reads capture.meta (SPEC §2) and checks it against the requested sector size.
std::uint64_t captured_size(const Context& c, const fs::path& workdir) {
    Fields meta = read_meta(workdir / "capture.meta");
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
    const auto device = device_options(c);
    options.insert(options.end(), device.begin(), device.end());
    options.insert(options.end(), {"--seed", "1", "--report", report.string()});
    const auto r = powercut(c, "run", workdir, options, &w);
    require(r.code == 0 || r.code == 1, "powercut run exited " + std::to_string(r.code) + "\n" + r.out);
    const Report rep = parse_report(report);
    print_summary(rep);

    require(rep.values.at("sector_size") == c.sector, "wrong sector size in report");
    if (!c.fs.empty()) {
        require(rep.values.contains("fs") && rep.values.at("fs") == c.fs, "wrong filesystem in report");
        require(rep.num("fsck") == 1, "the offline filesystem check did not run");
    }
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

// --- images and files ----------------------------------------------------------------------

std::uint64_t number(const std::string& s) {
    require(!s.empty() && s.find_first_not_of("0123456789") == std::string::npos, "not a number: '" + s + "'");
    return std::strtoull(s.c_str(), nullptr, 10);
}

std::string slurp(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    require(in.good(), "cannot read " + path.string());
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void spill(const fs::path& path, const std::string& bytes) {
    std::ofstream out(path, std::ios::binary);
    out << bytes;
    out.close();
    require(!out.fail(), "cannot write " + path.string());
}

struct Bundle {
    Fields meta;
    std::uint64_t device = 0;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> extents;  // offset, length
    std::string data, acked;
};

std::string extent_text(const Bundle& b) {
    std::string text = std::to_string(b.device) + ' ' + std::to_string(b.extents.size()) + '\n';
    for (const auto& [off, len] : b.extents) text += std::to_string(off) + ' ' + std::to_string(len) + '\n';
    return text;
}

std::string sha256_of(const std::vector<fs::path>& files) {
    std::vector<std::string> argv{"sh", "-c", "cat -- \"$@\" | sha256sum", "sh"};
    for (const auto& f : files) argv.push_back(f.string());
    const auto r = harness::run(argv);
    require(r.code == 0 && r.out.size() >= 64, "sha256sum failed: " + r.out);
    return r.out.substr(0, 64);
}

// The image format of SPEC §10.7, derived here independently of powercut.
void read_image(const fs::path& img, Bundle& b) {
    std::ifstream in(img, std::ios::binary);
    std::string block(4096, '\0');
    const std::string zero(4096, '\0');
    b.device = fs::file_size(img);
    b.extents.clear();
    b.data.clear();
    for (std::uint64_t off = 0; in.read(block.data(), static_cast<std::streamsize>(block.size())); off += block.size()) {
        if (block == zero) continue;
        if (!b.extents.empty() && b.extents.back().first + b.extents.back().second == off) b.extents.back().second += block.size();
        else b.extents.emplace_back(off, block.size());
        b.data += block;
    }
    require(in.eof() && in.gcount() == 0 && !b.extents.empty(), "cannot read image " + img.string());
}

// Visits every entry of a real log. `phase` is the last of the marks mkfs, begin and end, or
// empty; read(offset, n) returns payload bytes.
constexpr std::uint64_t kLogFlush = 1;
constexpr std::uint64_t kLogDiscard = 4;
constexpr std::uint64_t kLogMark = 8;
struct LogEntry {
    std::string phase;
    std::uint64_t sector, count, flags;
};
template <typename Visit>
void walk_log(const fs::path& log, Visit&& visit) {
    std::ifstream f(log, std::ios::binary);
    const auto read = [&](std::uint64_t off, std::size_t n) {
        std::string out(n, '\0');
        f.seekg(static_cast<std::streamoff>(off));
        require(f.read(out.data(), static_cast<std::streamsize>(n)).good(), "cannot read log");
        return out;
    };
    const auto u64 = [&](std::uint64_t off) {
        const std::string b = read(off, 8);
        std::uint64_t v = 0;
        for (std::size_t i = b.size(); i-- > 0;) v = v << 8 | static_cast<unsigned char>(b[i]);
        return v;
    };
    const std::uint64_t entries = u64(16);
    const std::uint64_t ss = u64(24) & 0xffffffffU;
    std::uint64_t off = ss;
    std::string phase;  // the last of the marks mkfs, begin, end
    for (std::uint64_t i = 0; i < entries; ++i) {
        const std::uint64_t sector = u64(off);
        const std::uint64_t count = u64(off + 8);
        const std::uint64_t flags = u64(off + 16);
        if ((flags & kLogMark) != 0) {
            const std::string label = read(off + 32, u64(off + 24));
            if (label == "mkfs" || label == "begin" || label == "end") phase = label;
            visit(LogEntry{phase, sector, count, flags}, read);
            off += ss;
            continue;
        }
        const bool has_data = (flags & kLogDiscard) == 0 && count > 0;
        visit(LogEntry{phase, sector, count, flags}, [&](std::uint64_t from, std::size_t n) { return read(off + ss + from, n); });
        off += ss + (has_data ? count * ss : 0);
    }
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
    // Nothing may be left unflushed when the device is removed, or the kernel can log it out of order.
    std::vector<std::uint64_t> flags;
    walk_log(work / "log.img", [&](const LogEntry& e, auto&&) { flags.push_back(e.flags); });
    require(flags.size() > 2 && flags.back() == kLogMark && (flags[flags.size() - 2] & kLogFlush) != 0,
            "the capture was removed with unflushed writes");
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
        Bundle truth;
        read_image(img, truth);
        spill(tmp / "image.extents", extent_text(truth));
        spill(tmp / "image.data", truth.data);
        require(v.at("bytes") == std::to_string(truth.data.size()), "wrong bytes=" + v.at("bytes"));
        require(sha256_of({tmp / "image.extents", tmp / "image.data"}) == v.at("sha256"),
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
            auto options = device_options(c);
            options.insert(options.end(), {"--report", (tmp / "r").string()});
            const auto argv = command(c, "run", work, options, &w);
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

// --- Phase 2A: filesystems (SPEC §10) --------------------------------------------------------

// The violations of a report without what differs between runs.
std::vector<Fields> explored(const Context& c, const fs::path& work, const Workload& w, const char* jobs) {
    const fs::path report = work.string() + ".jobs";
    const auto r = powercut(c, "explore", work, {"--strategies", "prefix,torn-tail", "--jobs", jobs, "--report", report.string()}, &w);
    require(r.code == 1, "explore exited " + std::to_string(r.code) + "\n" + r.out);
    const Report rep = parse_report(report);
    require(rep.values.at("jobs") == jobs, "wrong number of workers");
    return rep.violations;
}

void fs_replay_identity(const Context& c, const fs::path& tmp) {
    // Four workers mount copies of one filesystem at the same time. They must judge every state
    // exactly as a single worker does, which never has two copies mounted.
    const Workload mutant = mini(c, "no_dir_fsync");
    capture(c, tmp / "mutant", mutant);
    require(explored(c, tmp / "mutant", mutant, "1") == explored(c, tmp / "mutant", mutant, "4"),
            "one worker and four workers disagree");

    replay_identity(c, tmp);
    const fs::path work = tmp / "w";
    const fs::path path = work / "capture.meta";
    Fields meta = read_meta(path);
    require(meta["fs"] == c.fs, "capture.meta has fs=" + meta["fs"]);
    require(number(meta["mounted_ms"]) < number(meta["flusher_ms"]), "a background flusher may have run (A1)");
    const std::map<std::string, std::uint64_t> default_mib{{"ext4", 64}, {"xfs", 300}, {"btrfs", 128}};
    require(captured_size(c, work) == default_mib.at(c.fs) << 20, "wrong default device size");

    std::string text = slurp(path);
    const std::string label = "\nfs=" + c.fs + "\n";
    text.replace(text.find(label), label.size(), "\nfs=vfat\n");
    spill(path, text);
    const auto r = powercut(c, "materialize", work, {"--full", "--out", (tmp / "x.img").string()});
    require(r.code == 2, "a capture with an unknown fs must exit 2, got " + std::to_string(r.code));
}

// xfs and btrfs extend a file only once its data is written. A lost append is therefore a
// missing tail, or a gap in the ids if a later segment survived (SPEC §10.6).
void expect_append_loss(const Report& rep) {
    require(!rep.violations.empty(), "MUTANT SURVIVED: no violation was reported");
    for (const auto& v : rep.violations) {
        constexpr std::string_view kGap = "expected id ";
        const std::string& detail = v.at("detail");
        std::uint64_t lost = 0;
        if (v.at("class") == "durability") lost = number(v.at("id"));
        else if (v.at("class") == "integrity" && detail.starts_with(kGap)) lost = number(detail.substr(kGap.size()));
        else fail("unexpected violation: " + v.at("class") + ": " + detail);
        require(lost >= 1 && lost <= kMiniOps && !is_rotation(lost),
                "lost id " + std::to_string(lost) + " is not on the append path");
        const bool in_window = v.at("dropped") != "-" || v.at("torn") != "-";
        require(in_window != (v.at("late") != "-"), "state " + v.at("state") + " has no single explanation");
    }
}

// At least one violation, and nothing but torn superblocks: every culprit sector lies in
// [first, last] on the device.
void expect_torn_superblock(const Report& rep, std::uint64_t first, std::uint64_t last) {
    require(!rep.violations.empty(), "BLIND: the torn superblock was not found");
    for (const auto& v : rep.violations) {
        const std::string where = "state " + v.at("state") + ": ";
        require(v.at("class") == "fs" && v.at("strategy") == "torn-tail",
                where + "unexpected " + v.at("class") + " violation: " + v.at("detail"));
        require(v.at("dropped") == "-" && v.at("late") == "-", where + "not explained by tearing alone");
        std::istringstream writes(v.at("torn"));  // <entry>:<lo>-<hi>[+<lo>-<hi>]@<device sector>,...
        for (std::string t; std::getline(writes, t, ',');) {
            const auto colon = t.find(':');
            const auto at = t.find('@');
            require(colon != std::string::npos && at != std::string::npos && colon < at, where + "bad torn=" + t);
            const std::uint64_t base = number(t.substr(at + 1));
            std::istringstream ranges(t.substr(colon + 1, at - colon - 1));
            for (std::string r; std::getline(ranges, r, '+');) {
                const auto dash = r.find('-');
                require(dash != std::string::npos, where + "bad torn=" + t);
                require(base + number(r.substr(0, dash)) >= first && base + number(r.substr(dash + 1)) <= last,
                        where + "culprit is outside the superblock: " + t);
            }
        }
    }
}

// Is the superblock in this image intact, in the judgement of the filesystem's own tools?
bool superblock_intact(const std::string& type, const fs::path& img) {
    if (type == "ext4") return harness::run({"dumpe2fs", "-h", img.string()}).code == 0;
    const auto r = harness::run({"btrfs", "inspect-internal", "dump-super", img.string()});
    const auto at = r.out.find("\ncsum\t");  // other fields are followed by [match] too
    require(r.code == 0 && at != std::string::npos, "cannot read superblock\n" + r.out);
    const std::string line = r.out.substr(at + 1, r.out.find('\n', at + 1) - at - 1);
    const bool match = line.ends_with("[match]");
    require(match || line.ends_with("[DON'T MATCH]"), "cannot read superblock checksum: " + line);
    return match;
}

// Proves each `fs` violation to be a torn superblock without relying on powercut's explanation:
// the checksum is broken in the state itself, but intact just before the write and just after it.
void prove_torn_superblock(const Context& c, const fs::path& work, const Report& rep) {
    const auto intact = [&](const std::string& state) {
        const fs::path img = work.string() + ".state.img";
        const auto r = powercut(c, "materialize", work, {"--state", state, "--out", img.string()});
        require(r.code == 0, "materialize exited " + std::to_string(r.code) + "\n" + r.out);
        const bool result = superblock_intact(c.fs, img);
        fs::remove(img);
        return result;
    };
    for (const auto& v : rep.violations) {
        const std::string& state = v.at("state");
        const std::uint64_t k = number(v.at("k"));
        require(v.at("detail").starts_with(c.fs + " does not mount: "), "state " + state + ": " + v.at("detail"));
        require(!intact(state), "state " + state + " has an intact superblock");
        require(intact(std::to_string(k) + "/-") && intact(std::to_string(k + 1) + "/-"),
                "the superblock is broken even before or after the write of state " + state);
    }
    std::printf("ok   %zu unmountable states have a torn superblock\n", rep.violations.size());
}

// XFS never writes its superblock (sector 0) in more than one sector, so it cannot tear.
void expect_untearable_superblock(const fs::path& log) {
    std::size_t writes = 0;
    walk_log(log, [&](const LogEntry& e, auto&&) {
        if (e.phase.empty() || e.sector != 0 || e.count == 0 || (e.flags & kLogMark) != 0) return;
        require(e.count == 1, "the superblock was written with " + std::to_string(e.count) + " sectors");
        ++writes;
    });
    require(writes > 0, "the superblock was never written after mkfs");
}

// Full btrfs transaction commits between begin and end. A log-tree commit changes only the first
// 512 bytes of the superblock; a full commit also changes the backup roots.
std::size_t full_commits(const fs::path& log, std::uint64_t ss) {
    std::string last;
    std::size_t commits = 0;
    walk_log(log, [&](const LogEntry& e, auto&& read) {
        if (e.phase.empty() || e.sector * ss != 65536 || e.count == 0 || (e.flags & kLogMark) != 0) return;
        const std::string now = read(0, 4096);
        if (e.phase == "begin" && !last.empty() && now.substr(512) != last.substr(512)) ++commits;
        last = now;
    });
    return commits;
}

// btrfs at 512 bytes is clean only while every fsync takes the log-tree path (SPEC §10.6). If a
// workload ever leaves it, say so, instead of leaving an unexplained `fs` violation.
Report explore_btrfs_512(const Context& c, const fs::path& work, const Workload& w, std::size_t want_commits) {
    capture(c, work, w);
    const std::size_t commits = full_commits(work / "log.img", 512);
    require(commits == want_commits, "expected " + std::to_string(want_commits) + " full transaction commits, but the capture has " +
                                         std::to_string(commits));
    fs::remove_all(work);
    const Report rep = explore_all(c, work, w, {"--keep"});
    require(full_commits(work / "log.img", 512) == want_commits, "the number of full transaction commits is not stable");
    return rep;
}

void superblock(const Context& c, const fs::path& work) {
    if (c.fs == "ext4") {  // long enough to wrap the journal, which checkpoints the superblock
        const Report rep = explore_all(c, work, mini(c, "none", 260), {"--strategies", "torn-tail", "--keep"});
        expect_torn_superblock(rep, 2, 3);
        return prove_torn_superblock(c, work, rep);
    }
    require(c.fs == "xfs", "no superblock gate for " + c.fs);
    capture(c, work, mini(c, "none"));
    expect_untearable_superblock(work / "log.img");
}

// --- Phase 2A: bundles (SPEC §10.8) ----------------------------------------------------------

Bundle read_bundle(const fs::path& dir) {
    std::set<std::string> names;
    for (const auto& e : fs::directory_iterator(dir)) names.insert(e.path().filename().string());
    require(names == std::set<std::string>{"acked", "image.data", "image.extents", "repro.meta"}, "wrong files in the bundle");
    Bundle b{read_meta(dir / "repro.meta"), 0, {}, slurp(dir / "image.data"), slurp(dir / "acked")};
    std::istringstream in(slurp(dir / "image.extents"));
    std::size_t count = 0;
    in >> b.device >> count;
    for (std::uint64_t off = 0, len = 0; in >> off >> len;) b.extents.emplace_back(off, len);
    require(extent_text(b) == slurp(dir / "image.extents"), "image.extents is not in canonical form");
    require(slurp(dir / "repro.meta").ends_with("\ncomplete=1\n"), "repro.meta is truncated");
    return b;
}

// Writes a bundle whose digests match its content, so only the intended defect can be rejected.
void write_bundle(const fs::path& dir, Bundle b) {
    fs::remove_all(dir);
    fs::create_directory(dir);
    spill(dir / "image.extents", extent_text(b));
    spill(dir / "image.data", b.data);
    spill(dir / "acked", b.acked);
    b.meta["sha256"] = sha256_of({dir / "image.extents", dir / "image.data"});
    b.meta["bytes"] = std::to_string(b.data.size());
    b.meta["acked_sha256"] = sha256_of({dir / "acked"});
    b.meta.erase("complete");
    std::string text = "repro_meta=" + b.meta["repro_meta"] + "\n";
    b.meta.erase("repro_meta");
    for (const auto& [k, v] : b.meta) text += k + "=" + v + "\n";
    spill(dir / "repro.meta", text + "complete=1\n");
}

harness::Result repro_run(const Context& c, const fs::path& dir, const Workload& w) {
    std::vector<std::string> argv{c.powercut, "repro-run", dir.string(), "--"};
    argv.insert(argv.end(), w.argv.begin(), w.argv.end());
    const auto loops = harness::run({"losetup", "--list", "--noheadings"}).out;
    auto r = harness::run(argv, {.timeout = kRunTimeout});
    require(harness::run({"losetup", "--list", "--noheadings"}).out == loops, "repro-run left a loop device behind");
    return r;
}

// Runs the bundle, requires `code` (0 or 1), and returns the printed result.
Fields replay_bundle(const Context& c, const fs::path& dir, const Workload& w, int code) {
    const auto r = repro_run(c, dir, w);
    require(r.code == code, "repro-run exited " + std::to_string(r.code) + ", expected " + std::to_string(code) + "\n" + r.out);
    Fields result;
    std::istringstream in(r.out);
    bool open = false;
    for (std::string line; std::getline(in, line);) {
        open = open || line == "repro_result=1";
        if (!open) continue;
        const auto eq = line.find('=');
        require(eq != std::string::npos, "malformed result line: " + line);
        result[line.substr(0, eq)] = line.substr(eq + 1);
        if (line == "complete=1") break;
    }
    require(result["complete"] == "1", "repro-run printed no complete result\n" + r.out);
    require(result["reproduced"] == std::to_string(code), "reproduced=" + result["reproduced"] + " disagrees with the exit code");
    return result;
}

// Names, sizes, times, inodes and content of a bundle and its directory.
std::string fingerprint(const fs::path& dir) {
    const auto r = harness::run({"sh", "-c", "cd \"$1\" && stat -c '%n %i %s %a %Y %Z %y %z' . * && sha256sum *", "sh", dir.string()});
    require(r.code == 0, "cannot read bundle: " + r.out);
    return r.out;
}

void bundle(const Context& c, const fs::path& tmp) {
    const fs::path work = tmp / "w";
    const Workload w = mini(c, "no_dir_fsync");
    const Report rep = explore_all(c, work, w, {"--keep"});
    require(rep.violations.size() >= 3, "too few violations to sample");
    fs::remove(work / "data.img");
    const std::size_t n = rep.violations.size();

    struct Export {
        fs::path dir;
        Fields violation;
    };
    std::vector<Export> exports;
    // The first, middle and last violation from the report, and the second one by its state.
    for (const std::size_t i : {std::size_t{0}, n / 2, n - 1, std::size_t{1}}) {
        const bool by_state = exports.size() == 3;
        const auto& v = rep.violations[i];
        const fs::path out = tmp / ("out" + std::to_string(exports.size()));
        std::vector<std::string> options{"--out", out.string()};
        if (by_state) options.insert(options.end(), {"--state", v.at("state")});
        else options.insert(options.end(), {"--from-report", work.string() + ".report", "--violation", std::to_string(i + 1)});
        const auto r = powercut(c, "repro", work, options, &w);
        require(r.code == 0, "repro exited " + std::to_string(r.code) + "\n" + r.out);

        Bundle b = read_bundle(out);
        const std::map<std::string, std::string> want{
            {"repro_meta", "1"}, {"fs", c.fs}, {"sector_size", c.sector}, {"fsck", "1"},
            {"data_size_bytes", std::to_string(captured_size(c, work))}, {"target", "mini_wal"},
            {"class", v.at("class")}, {"id", v.at("id")}, {"state", v.at("state")}, {"k", v.at("k")},
            {"mark", v.at("mark")}, {"strategy", by_state ? "-" : v.at("strategy")}, {"dropped", v.at("dropped")},
            {"torn", v.at("torn")}, {"late", v.at("late")}, {"sha256", v.at("sha256")}, {"bytes", v.at("bytes")},
            {"target_sha256", sha256_of({c.mini_wal})}, {"acked_sha256", sha256_of({out / "acked"})}};
        for (const auto& [key, value] : want)
            require(b.meta[key] == value, "repro.meta has " + key + "=" + b.meta[key] + ", expected " + value);
        for (const char* key : {"detail", "kernel", "mkfs", "target_args"})
            require(b.meta.contains(key), std::string("repro.meta has no ") + key);

        const fs::path img = tmp / "state.img";
        const auto m = powercut(c, "materialize", work, {"--state", v.at("state"), "--out", img.string()});
        require(m.code == 0, "materialize exited " + std::to_string(m.code) + "\n" + m.out);
        Bundle truth;
        read_image(img, truth);
        fs::remove(img);
        require(b.device == truth.device && b.extents == truth.extents && b.data == truth.data, "the bundle does not hold the state's image");
        require(sha256_of({out / "image.extents", out / "image.data"}) == v.at("sha256"), "sha256sum disagrees with sha256=");
        require(b.data.size() < (8U << 20), "the bundle is not small: " + std::to_string(b.data.size()) + " bytes");
        std::istringstream acked(b.acked);
        std::uint64_t id = 0;
        bool holds_lost_id = false;
        for (std::uint64_t next = 0; acked >> next; id = next) {
            require(next == id + 1, "acked is not the ascending list of acknowledged ids");
            holds_lost_id = holds_lost_id || std::to_string(next) == v.at("id");
        }
        require(holds_lost_id, "acked does not contain the lost id");
        exports.push_back({out, v});
    }

    fs::remove_all(work);
    fs::remove(work.string() + ".report");
    const fs::path moved = tmp / "elsewhere";
    fs::create_directory(moved);
    for (const auto& e : exports) {
        const fs::path dir = moved / e.dir.filename();
        fs::rename(e.dir, dir);
        const std::string before = fingerprint(dir);
        Fields result = replay_bundle(c, dir, w, 1);
        require(replay_bundle(c, dir, w, 1) == result, "the second replay of the same bundle differs");
        require(fingerprint(dir) == before, "repro-run changed the bundle");
        for (const char* key : {"class", "id", "sha256"})
            require(result[key] == e.violation.at(key), std::string("replay has ") + key + "=" + result[key]);
        require(result["target_match"] == "1", "the same target was not recognised");
        std::printf("ok   reproduced %s without the capture\n", e.violation.at("state").c_str());
    }
}

void bundle_reject(const Context& c, const fs::path& tmp) {
    const fs::path work = tmp / "w";
    const fs::path other = tmp / "other";
    const fs::path report = work.string() + ".report";
    const Workload w = mini(c, "no_dir_fsync");
    const Workload clean = mini(c, "none");
    const Report rep = explore_all(c, work, w, {"--keep"});
    const fs::path again = tmp / "again";
    capture(c, other, clean);
    capture(c, again, w);  // same workload, same events, but a filesystem with another UUID
    require(!rep.violations.empty(), "no violation to export");

    // Every state of a clean capture passes; it has more events than the mutant's.
    const fs::path out = tmp / "out";
    const auto refuse = [&](const char* what, const fs::path& dir, std::vector<std::string> options, const Workload& target) {
        options.insert(options.end(), {"--out", out.string()});
        const auto r = powercut(c, "repro", dir, options, &target);
        require(r.code == 2, std::string(what) + ": expected exit 2, got " + std::to_string(r.code) + "\n" + r.out);
        require(!fs::exists(out), std::string(what) + ": left a bundle behind");
        std::printf("ok   refused: %s\n", what);
    };
    refuse("a passing state", other, {"--state", rep.violations.front().at("k") + "/-"}, clean);
    refuse("a report from another capture", again, {"--from-report", report.string()}, w);

    const auto r = powercut(c, "repro", work, {"--from-report", report.string(), "--out", out.string()}, &w);
    require(r.code == 0, "repro exited " + std::to_string(r.code) + "\n" + r.out);
    const Bundle good = read_bundle(out);
    require(good.extents.size() >= 2, "image has a single extent");
    const std::uint64_t device = number(good.meta.at("data_size_bytes"));

    const fs::path bad = tmp / "bad";
    const auto reject = [&](const char* what) {
        const auto rr = repro_run(c, bad, w);
        require(rr.code == 2, std::string(what) + ": expected exit 2, got " + std::to_string(rr.code) + "\n" + rr.out);
        std::printf("ok   rejected: %s\n", what);
    };
    const auto edited = [&](const char* what, const std::function<void(Bundle&)>& edit) {
        Bundle b = good;
        edit(b);
        write_bundle(bad, b);
        reject(what);
    };
    const auto patched = [&](const char* what, const char* file, const std::function<void(std::string&)>& patch) {
        write_bundle(bad, good);
        std::string text = slurp(bad / file);
        patch(text);
        spill(bad / file, text);
        reject(what);
    };
    write_bundle(bad, good);
    (void)replay_bundle(c, bad, w, 1);  // write_bundle itself introduces no defect
    edited("unknown filesystem", [](Bundle& b) { b.meta["fs"] = "vfat"; });
    edited("bad sector size", [](Bundle& b) { b.meta["sector_size"] = "1000"; });
    edited("extent past the end of the device", [&](Bundle& b) { b.extents.back().first = device; });
    edited("extents out of order", [](Bundle& b) { std::swap(b.extents[0].first, b.extents[1].first); });
    edited("unaligned extent", [](Bundle& b) { b.extents.back().first += 512; });
    patched("flipped image byte", "image.data", [](std::string& s) { s[s.size() / 2] = static_cast<char>(s[s.size() / 2] ^ 1); });
    patched("truncated image", "image.data", [](std::string& s) { s.resize(s.size() - 4096); });
    patched("extent moved by one block", "image.extents", [&](std::string& s) {
        const std::string last = std::to_string(good.extents.back().first);
        s.replace(s.rfind('\n' + last + ' ') + 1, last.size(), std::to_string(good.extents.back().first + 4096));
    });
    patched("changed device size", "repro.meta", [&](std::string& s) {
        const std::string size = "data_size_bytes=" + std::to_string(device);
        s.replace(s.find(size), size.size(), "data_size_bytes=" + std::to_string(device + (1U << 20)));
    });
    patched("changed acked list", "acked", [](std::string& s) { s += "999\n"; });
    patched("truncated repro.meta", "repro.meta", [](std::string& s) { s.resize(s.size() - std::strlen("complete=1\n")); });
    Fields result = replay_bundle(c, out, w, 1);
    require(result["sha256"] == rep.violations.front().at("sha256"), "the intact bundle no longer reproduces");
}

// Damages an unmounted image so that it still mounts. The filesystem's own checker must agree
// that it was healthy before and is damaged after; otherwise the gate would prove nothing.
void damage(const std::string& type, const fs::path& img) {
    const auto offline_check = [&] {
        if (type == "ext4") return harness::run({"e2fsck", "-fn", img.string()});
        if (type == "xfs") return harness::run({"xfs_repair", "-n", "-f", img.string()});
        return harness::run({"btrfs", "check", "--readonly", "--check-data-csum", img.string()});
    };
    require(offline_check().code == 0, "the image is damaged before the test damages it");
    if (type == "ext4") {
        (void)harness::run({"debugfs", "-w", "-R", "setb 12000 4", img.string()});
    } else if (type == "xfs") {
        (void)harness::run({"xfs_db", "-x", "-f", "-c", "sb 0", "-c", "write -d fdblocks 7", img.string()});
    } else {  // one data byte of the last-written copy of segment 6
        std::fstream f(img, std::ios::in | std::ios::out | std::ios::binary);
        const std::string header("MWAL\6\0\0\0", 8);
        std::string block(4096, '\0');
        std::uint64_t found = 0;
        for (std::uint64_t off = 0; f.read(block.data(), static_cast<std::streamsize>(block.size())); off += block.size())
            if (block.starts_with(header)) found = off;
        require(found != 0, "segment 6 is not on the device");
        f.clear();
        f.seekg(static_cast<std::streamoff>(found + 2000));
        const char byte = static_cast<char>(f.get());
        f.seekp(static_cast<std::streamoff>(found + 2000));
        f.put(static_cast<char>(byte ^ 1));
        f.close();
        require(!f.fail(), "cannot damage the image");
    }
    const auto r = offline_check();
    require(r.code == (type == "ext4" ? 4 : 1), "the damage is not visible to the offline check\n" + r.out);
}

void health(const Context& c, const fs::path& tmp) {
    const fs::path work = tmp / "w";
    const fs::path img = tmp / "full.img";
    const Workload w = mini(c, "none");
    capture(c, work, w);
    const auto m = powercut(c, "materialize", work, {"--full", "--out", img.string()});
    require(m.code == 0, "materialize --full exited " + std::to_string(m.code) + "\n" + m.out);

    Bundle b;
    b.meta = {{"repro_meta", "1"}, {"fs", c.fs}, {"sector_size", c.sector},
              {"data_size_bytes", std::to_string(captured_size(c, work))}, {"class", "fs"}, {"id", "-"},
              {"detail", "-"}, {"state", "-"}, {"k", "-"}, {"mark", "-"}, {"strategy", "-"}, {"dropped", "-"},
              {"torn", "-"}, {"late", "-"}, {"fsck", "1"}, {"kernel", "-"}, {"mkfs", "-"}, {"target", "mini_wal"},
              {"target_args", "-"}, {"target_sha256", sha256_of({c.mini_wal})}};
    for (std::uint64_t id = 1; id <= w.ops; ++id) b.acked += std::to_string(id) + "\n";
    const fs::path dir = tmp / "bundle";
    read_image(img, b);
    write_bundle(dir, b);
    (void)replay_bundle(c, dir, w, 0);
    std::printf("ok   undamaged filesystem passes\n");

    damage(c.fs, img);
    read_image(img, b);
    write_bundle(dir, b);
    Fields result = replay_bundle(c, dir, w, 1);
    require(result["class"] == "fs", "filesystem damage was reported as " + result["class"]);
    std::printf("ok   damage reported as fs: %s\n", result["detail"].c_str());
}

void run_gate(const std::string& gate, const Context& c) {
    if (gate == "preflight") return preflight();
    if (gate == "fs_preflight") return fs_preflight();
    require_powercut(c);

    const harness::TempDir tmp;
    const fs::path work = tmp.path() / "w";
    if (gate == "replay_identity") return replay_identity(c, tmp.path());
    if (gate == "log_reject") return log_reject(c, tmp.path());
    if (gate == "determinism") return determinism(c, tmp.path());
    if (gate == "repro") return repro(c, tmp.path());
    if (gate == "teardown") return teardown(c, tmp.path());
    if (!c.fs.empty()) {
        if (gate == "fs_replay_identity") return fs_replay_identity(c, tmp.path());
        if (gate == "superblock") return superblock(c, work);
        if (gate == "health") return health(c, tmp.path());
        if (gate == "bundle") return bundle(c, tmp.path());
        if (gate == "bundle_reject") return bundle_reject(c, tmp.path());
        if (gate == "mutant_no_fdatasync") return expect_append_loss(explore_all(c, work, mini(c, "no_fdatasync")));
        if (gate == "mutant_no_dir_fsync" || gate == "mutant_ack_before_sync") {
            const Report rep = explore_all(c, work, mini(c, gate.substr(7)));
            expect_caught(rep, gate == "mutant_no_dir_fsync");
            require(rep.num("violations.durability") == rep.violations.size(), "unexpected class of violation");
            return;
        }
        const bool btrfs_512 = c.fs == "btrfs" && c.sector == "512";
        if (btrfs_512 && gate == "mini_wal_clean") return expect_clean(explore_btrfs_512(c, work, mini(c, "none"), 0));
        if (btrfs_512 && gate == "sqlite_full") return expect_clean(explore_btrfs_512(c, work, sqlite(c, "full"), 0));
        if (btrfs_512 && gate == "sqlite_normal") {
            const Report rep = explore_btrfs_512(c, work, sqlite(c, "normal"), 1);
            expect_torn_superblock(rep, 128, 135);
            prove_torn_superblock(c, work, rep);
            require(rep.num("info.lost_acked.max") >= 1, "BLIND: synchronous=NORMAL never lost a commit");
            return;
        }
    }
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
        require(argc == 6 || argc == 7,
                "usage: calibrate <gate> <powercut> <mini_wal> <sqlite_wal> <sector-size> [<fs>]");
        run_gate(argv[1], {argv[2], argv[3], argv[4], argv[5], argc == 7 ? argv[6] : ""});
        std::printf("PASS %s\n", argv[1]);
    });
}
