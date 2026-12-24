// SQLite WAL calibration target.
//
// Each operation is one transaction touching three tables and an index, so a half-applied
// transaction is visible. A small wal_autocheckpoint puts checkpoints and WAL resets inside
// the explored range.
//
// --sync full    every acknowledged commit must survive
// --sync normal  recent commits may roll back; the database must stay consistent

#include "common.hpp"

#include <sqlite3.h>

namespace {

using Bytes = std::vector<std::uint8_t>;
using target::die;

struct SqlError {
    int code;  // primary result code
    std::string message;
};

class Statement {
public:
    Statement(sqlite3* db, const char* sql) : db_(db) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK) fail();
    }
    ~Statement() { sqlite3_finalize(stmt_); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    Statement& bind(int i, std::uint64_t v) {
        if (sqlite3_bind_int64(stmt_, i, static_cast<sqlite3_int64>(v)) != SQLITE_OK) fail();
        return *this;
    }
    Statement& bind(int i, const Bytes& v) {
        if (sqlite3_bind_blob64(stmt_, i, v.data(), v.size(), SQLITE_TRANSIENT) != SQLITE_OK) fail();
        return *this;
    }
    bool step() {
        const int rc = sqlite3_step(stmt_);
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) fail();
        return rc == SQLITE_ROW;
    }
    std::uint64_t u64(int col) { return static_cast<std::uint64_t>(sqlite3_column_int64(stmt_, col)); }
    std::string text(int col) {
        const auto* p = sqlite3_column_text(stmt_, col);
        return p == nullptr ? "" : reinterpret_cast<const char*>(p);
    }
    Bytes blob(int col) {
        const auto* p = static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt_, col));
        const int n = sqlite3_column_bytes(stmt_, col);
        return p == nullptr ? Bytes{} : Bytes(p, p + n);
    }

private:
    [[noreturn]] void fail() const { throw SqlError{sqlite3_errcode(db_) & 0xff, sqlite3_errmsg(db_)}; }
    sqlite3* db_;
    sqlite3_stmt* stmt_ = nullptr;
};

class Database {
public:
    Database(const std::string& path, int flags) {
        const int rc = sqlite3_open_v2(path.c_str(), &db_, flags, nullptr);
        if (rc != SQLITE_OK) {
            const SqlError e{rc & 0xff, db_ != nullptr ? sqlite3_errmsg(db_) : "out of memory"};
            sqlite3_close(db_);
            throw e;
        }
    }
    ~Database() { sqlite3_close(db_); }
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    void exec(const char* sql) {
        Statement s(db_, sql);
        while (s.step()) {
        }
    }
    std::string scalar(const char* sql) {
        Statement s(db_, sql);
        return s.step() ? s.text(0) : "";
    }
    Statement prepare(const char* sql) { return Statement(db_, sql); }

private:
    sqlite3* db_ = nullptr;
};

constexpr std::size_t kMinBody = 100;
constexpr std::size_t kMaxBody = 5000;  // up to and beyond one page, so overflow pages are used

std::uint64_t item_count(std::uint64_t id) { return 1 + id % 3; }
Bytes txn_body(std::uint64_t seed, std::uint64_t id, std::uint64_t part) {
    return target::body(seed, id, part, kMinBody, kMaxBody);
}

void use_wal(Database& db) {
    if (const auto mode = db.scalar("PRAGMA journal_mode=WAL"); mode != "wal")
        die("journal_mode is '" + mode + "', not wal");
}

int setup(const std::string& path) {
    Database db(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    use_wal(db);
    db.exec("CREATE TABLE txn(id INTEGER PRIMARY KEY, n INTEGER NOT NULL, body BLOB NOT NULL)");
    db.exec("CREATE TABLE item(txn INTEGER NOT NULL, k INTEGER NOT NULL, body BLOB NOT NULL, "
            "PRIMARY KEY(txn, k))");
    db.exec("CREATE TABLE head(one INTEGER PRIMARY KEY CHECK(one = 1), last INTEGER NOT NULL)");
    db.exec("INSERT INTO head VALUES(1, 0)");
    return target::kPass;
}

int workload(const std::string& path, std::uint64_t ops, std::uint64_t seed, bool full) {
    const target::AckClient client;
    if (sqlite3_compileoption_used("DISABLE_DIRSYNC") != 0) die("libsqlite3 was built with DISABLE_DIRSYNC");
    Database db(path, SQLITE_OPEN_READWRITE);
    use_wal(db);
    db.exec(full ? "PRAGMA synchronous=FULL" : "PRAGMA synchronous=NORMAL");
    if (db.scalar("PRAGMA synchronous") != (full ? "2" : "1")) die("synchronous was not applied");
    db.exec("PRAGMA wal_autocheckpoint=32");

    for (std::uint64_t id = 1; id <= ops; ++id) {
        db.exec("BEGIN IMMEDIATE");
        db.prepare("INSERT INTO txn VALUES(?, ?, ?)")
            .bind(1, id).bind(2, item_count(id)).bind(3, txn_body(seed, id, 0)).step();
        for (std::uint64_t k = 1; k <= item_count(id); ++k)
            db.prepare("INSERT INTO item VALUES(?, ?, ?)")
                .bind(1, id).bind(2, k).bind(3, txn_body(seed, id, k)).step();
        db.prepare("UPDATE head SET last = ?").bind(1, id).step();
        db.exec("COMMIT");
        client.ack(id);
    }
    return target::kPass;
}

void verify(Database& db, std::uint64_t ops, std::uint64_t seed, bool full,
            const std::set<std::uint64_t>& acked, target::Verdict& verdict) {
    if (const auto result = db.scalar("PRAGMA integrity_check"); result != "ok") {
        verdict.violate("integrity", "-", "integrity_check: " + result.substr(0, result.find('\n')));
        return;
    }

    std::map<std::uint64_t, std::uint64_t> good_items;  // txn -> items with exact content
    auto items = db.prepare("SELECT txn, k, body FROM item ORDER BY txn, k");
    std::set<std::uint64_t> item_txns;
    while (items.step()) {
        const auto id = items.u64(0);
        const auto k = items.u64(1);
        item_txns.insert(id);
        if (k >= 1 && k <= item_count(id) && items.blob(2) == txn_body(seed, id, k))
            ++good_items[id];
        else
            verdict.violate("atomicity", id, "item " + std::to_string(k) + " is wrong");
    }

    std::set<std::uint64_t> present;
    std::uint64_t next = 1;
    auto txns = db.prepare("SELECT id, n, body FROM txn ORDER BY id");
    while (txns.step()) {
        const auto id = txns.u64(0);
        if (id != next || id > ops) verdict.violate("integrity", id, "expected id " + std::to_string(next));
        next = id + 1;
        present.insert(id);
        if (txns.u64(1) != item_count(id) || txns.blob(2) != txn_body(seed, id, 0) ||
            good_items[id] != item_count(id))
            verdict.violate("atomicity", id, "transaction is partially applied");
    }
    for (const auto id : item_txns)
        if (!present.contains(id)) verdict.violate("atomicity", id, "items exist without their transaction");

    const std::string last = db.scalar("SELECT last FROM head");
    const std::uint64_t newest = present.empty() ? 0 : *present.rbegin();
    if (last != std::to_string(newest))
        verdict.violate("atomicity", newest, "head.last is '" + last + "'");

    std::uint64_t lost = 0;
    for (const auto id : acked) {
        if (present.contains(id)) continue;
        ++lost;
        if (full) verdict.violate("durability", id, "acknowledged commit is missing");
    }
    target::Verdict::info("lost_acked", lost);
    target::Verdict::info("recovered", present.size());
}

int check(const std::string& path, std::uint64_t ops, std::uint64_t seed, bool full,
          const std::string& acked_path) {
    const auto acked = target::load_acked(acked_path);
    target::Verdict verdict;
    if (::access(path.c_str(), F_OK) != 0) {
        if (errno != ENOENT) target::die_errno("access " + path);
        verdict.violate("integrity", "-", "database from setup is missing");
        return verdict.exit_code();
    }
    try {
        Database db(path, SQLITE_OPEN_READWRITE);  // the first read runs WAL recovery
        verify(db, ops, seed, full, acked, verdict);
    } catch (const SqlError& e) {
        // SQLITE_ERROR here means the schema created by setup is gone. Anything else
        // (I/O, locking, memory) is an environment failure, not evidence about SQLite.
        if (e.code != SQLITE_CORRUPT && e.code != SQLITE_NOTADB && e.code != SQLITE_ERROR) throw;
        verdict.violate("integrity", "-", "sqlite: " + e.message);
    }
    return verdict.exit_code();
}

}  // namespace

int main(int argc, char** argv) {
    const target::Args args(argc, argv, {"--dir", "--ops", "--seed", "--sync", "--acked"});
    const auto ops = args.u64("--ops");
    const auto seed = args.u64("--seed");
    const std::string sync = args.get("--sync");
    if (sync != "full" && sync != "normal") die("--sync must be full or normal");
    const bool full = sync == "full";
    const std::string path = args.get("--dir") + "/test.db";

    try {
        if (args.phase() == "setup") return setup(path);
        if (args.phase() == "workload") return workload(path, ops, seed, full);
        if (args.phase() == "check") return check(path, ops, seed, full, args.get("--acked"));
    } catch (const SqlError& e) {
        die("sqlite (" + std::to_string(e.code) + "): " + e.message);
    }
    die("unknown phase: " + args.phase());
}
