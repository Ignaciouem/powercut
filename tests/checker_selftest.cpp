// Gate S1: are the target checkers themselves trustworthy?
//
// Runs each target with no crash, damages its files directly, and requires the checker to
// report the right class. This says nothing about powercut; it shows only that a violation
// powercut exposes would be recognised, and that mutants fail only under power loss.

#include "harness.hpp"

#include <fstream>
#include <map>

#include <sqlite3.h>

namespace {

using harness::require;
namespace fs = std::filesystem;
using Ids = std::vector<std::uint64_t>;
using Damage = std::function<void(const fs::path&)>;

class Fixture {
public:
    Fixture(std::string bin, std::vector<std::string> args, std::uint64_t ops)
        : bin_(std::move(bin)), args_(std::move(args)) {
        fs::create_directory(dir());
        const auto s = phase("setup", {});
        require(s.code == 0, "setup failed: " + s.out);
        const auto w = phase("workload", {}, true);
        require(w.code == 0, "workload failed: " + w.out);
        acks_ = w.acks;
        require(acks_.size() == ops, "workload acked " + std::to_string(acks_.size()) + " operations");
    }
    fs::path dir() const { return tmp_.path() / "mnt"; }
    const Ids& acks() const { return acks_; }

    harness::Result check(const Ids& acked, std::vector<std::string> args = {}) const {
        const auto file = tmp_.path() / "acked";
        {
            std::ofstream out(file);
            for (const auto id : acked) out << id << '\n';
        }
        return phase("check", {"--acked", file.string()}, false, std::move(args));
    }

private:
    harness::Result phase(const std::string& name, const std::vector<std::string>& extra,
                          bool serve_acks = false, std::vector<std::string> args = {}) const {
        std::vector<std::string> argv{bin_, name, "--dir", dir().string()};
        argv.insert(argv.end(), extra.begin(), extra.end());
        const auto& tail = args.empty() ? args_ : args;
        argv.insert(argv.end(), tail.begin(), tail.end());
        return harness::run(argv, {.serve_acks = serve_acks});
    }
    std::string bin_;
    std::vector<std::string> args_;
    harness::TempDir tmp_;
    Ids acks_;
};

void expect_pass(const std::string& name, const harness::Result& r) {
    require(r.code == 0, name + ": expected pass, got exit " + std::to_string(r.code) + "\n" + r.out);
    std::printf("ok   %s\n", name.c_str());
}

// `cls` must be the class of the first violation, which is the one powercut reports.
void expect_violation(const std::string& name, const harness::Result& r, const std::string& cls) {
    require(r.code == 10, name + ": expected a violation, got exit " + std::to_string(r.code) + "\n" + r.out);
    const auto at = r.out.find("VIOLATION ");
    require(at != std::string::npos && r.out.compare(at + 10, cls.size(), cls) == 0,
            name + ": expected class " + cls + ", got\n" + r.out);
    std::printf("ok   %s -> %s\n", name.c_str(), cls.c_str());
}

void flip_byte(const fs::path& file, std::uint64_t off) {
    std::fstream f(file, std::ios::in | std::ios::out | std::ios::binary);
    f.seekg(static_cast<std::streamoff>(off));
    const char c = static_cast<char>(f.get() ^ 0x5a);
    f.seekp(static_cast<std::streamoff>(off));
    f.put(c);
    f.close();
    require(!f.fail(), "cannot damage " + file.string());
}

// Offset just past the first frame of a mini_wal segment.
std::uint64_t first_frame_end(const fs::path& segment) {
    constexpr std::uint64_t kSegmentHeader = 12;
    constexpr std::uint64_t kFrameHeader = 16;
    std::ifstream in(segment, std::ios::binary);
    in.seekg(kSegmentHeader + 4);
    std::uint64_t len = 0;
    for (int i = 0; i < 4; ++i) len |= static_cast<std::uint64_t>(in.get() & 0xff) << (8 * i);
    require(in.good(), "cannot read " + segment.string());
    return kSegmentHeader + kFrameHeader + len;
}

void mini_wal(const std::string& bin) {
    constexpr std::uint64_t kOps = 20;  // segments of 8: ids 1-8, 9-16, 17-20
    const auto args = [](const std::string& mutant, const std::string& seed = "7") {
        return std::vector<std::string>{"--ops", "20", "--seed", seed, "--segment-records", "8",
                                        "--mutant", mutant};
    };
    for (const char* mutant : {"none", "no_fdatasync", "no_dir_fsync", "ack_before_sync"}) {
        const Fixture f(bin, args(mutant), kOps);
        expect_pass(std::string("no crash, mutant=") + mutant, f.check(f.acks()));
        for (const char* seg : {"wal.00000001", "wal.00000002", "wal.00000003"})
            require(first_frame_end(f.dir() / "wal" / seg) > 4096,
                    std::string(seg) + ": first record fits in one 4 KiB block, so it cannot tear at 4096");
    }

    const auto damaged = [&](const Damage& damage, bool last_acked = true) {
        const Fixture f(bin, args("none"), kOps);
        damage(f.dir() / "wal");
        Ids acked = f.acks();
        if (!last_acked) acked.pop_back();
        return f.check(acked);
    };
    const Damage tear_last = [](const fs::path& wal) {
        fs::resize_file(wal / "wal.00000003", fs::file_size(wal / "wal.00000003") - 1);
    };
    expect_violation("torn acked record", damaged(tear_last), "durability");
    expect_pass("torn unacked record", damaged(tear_last, false));
    expect_violation("missing segment",
                     damaged([](const fs::path& w) { fs::remove(w / "wal.00000003"); }), "durability");
    expect_violation("rename not persisted", damaged([](const fs::path& w) {
                         fs::rename(w / "wal.00000003", w / "wal.tmp");
                     }), "durability");
    expect_violation("corrupt middle segment",
                     damaged([](const fs::path& w) { flip_byte(w / "wal.00000002", 200); }), "durability");
    expect_violation("missing wal directory",
                     damaged([](const fs::path& w) { fs::remove_all(w); }), "integrity");

    const Fixture f(bin, args("none"), kOps);
    expect_violation("valid CRC, wrong content", f.check(f.acks(), args("none", "8")), "atomicity");
}

void sql(const fs::path& path, const std::string& statements) {
    sqlite3* db = nullptr;
    char* err = nullptr;
    const bool ok = sqlite3_open(path.c_str(), &db) == SQLITE_OK &&
                    sqlite3_exec(db, statements.c_str(), nullptr, nullptr, &err) == SQLITE_OK;
    const std::string message = err != nullptr ? err : "";
    sqlite3_free(err);
    sqlite3_close(db);
    require(ok, "sql failed: " + message);
}

void sqlite_wal(const std::string& bin) {
    constexpr std::uint64_t kOps = 20;
    const auto args = [](const std::string& sync) {
        return std::vector<std::string>{"--ops", "20", "--seed", "7", "--sync", sync};
    };
    const auto damaged = [&](const std::string& sync, const Damage& damage) {
        const Fixture f(bin, args(sync), kOps);
        damage(f.dir() / "test.db");
        return f.check(f.acks());
    };
    const Damage nothing = [](const fs::path&) {};
    const Damage lose_last = [](const fs::path& db) {
        sql(db, "DELETE FROM txn WHERE id=20; DELETE FROM item WHERE txn=20; UPDATE head SET last=19;");
    };
    const Damage lose_middle = [](const fs::path& db) {
        sql(db, "DELETE FROM txn WHERE id=10; DELETE FROM item WHERE txn=10;");
    };

    for (const char* sync : {"full", "normal"}) {
        const std::string tag = std::string(" (") + sync + ")";
        expect_pass("no crash" + tag, damaged(sync, nothing));
        expect_violation("hole in history" + tag, damaged(sync, lose_middle), "integrity");
        expect_violation("lost item" + tag, damaged(sync, [](const fs::path& db) {
                             sql(db, "DELETE FROM item WHERE txn=20 AND k=1;");
                         }), "atomicity");
        expect_violation("orphan items" + tag, damaged(sync, [](const fs::path& db) {
                             sql(db, "DELETE FROM txn WHERE id=20; UPDATE head SET last=19;");
                         }), "atomicity");
        expect_violation("stale head" + tag, damaged(sync, [](const fs::path& db) {
                             sql(db, "UPDATE head SET last=19;");
                         }), "atomicity");
        expect_violation("damaged database header" + tag, damaged(sync, [](const fs::path& db) {
                             flip_byte(db, 0);
                         }), "integrity");
        expect_violation("damaged b-tree page" + tag, damaged(sync, [](const fs::path& db) {
                             flip_byte(db, 4096);  // page 2: root of txn
                         }), "integrity");
        expect_violation("missing database" + tag, damaged(sync, [](const fs::path& db) {
                             fs::remove(db);
                         }), "integrity");
    }
    expect_violation("lost last commit (full)", damaged("full", lose_last), "durability");
    const auto rolled_back = damaged("normal", lose_last);
    expect_pass("lost last commit (normal)", rolled_back);
    require(rolled_back.out.find("INFO lost_acked=1\n") != std::string::npos,
            "normal mode must report the lost ack:\n" + rolled_back.out);
}

}  // namespace

int main(int argc, char** argv) {
    return harness::guarded_main([&] {
        require(argc == 3, "usage: checker_selftest <mini_wal|sqlite_wal> <binary>");
        const std::string which = argv[1];
        if (which == "mini_wal") mini_wal(argv[2]);
        else if (which == "sqlite_wal") sqlite_wal(argv[2]);
        else harness::fail("unknown target " + which);
    });
}
