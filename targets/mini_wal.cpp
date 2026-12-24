// Toy segmented WAL with three deliberate, single-fault mutants.
//
//   <dir>/wal/wal.<segno>   [segment header][frame]...
//
// Append path:    write frame -> fdatasync -> ACK
// Rotation path:  write header + first frame to wal.tmp -> fdatasync
//                 -> rename to wal.<segno> -> fsync(dir) -> ACK
//
// --mutant no_fdatasync     append path never syncs
// --mutant ack_before_sync  append path ACKs, then syncs
// --mutant no_dir_fsync     rotation path skips fsync(dir)
//
// The directory fault is on a rename, not a create: on journaled ext4, fdatasync() of a
// newly created file also commits its directory entry (SPEC §0.2).

#include "common.hpp"

#include <algorithm>
#include <array>
#include <optional>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>

namespace {

using Bytes = std::vector<std::uint8_t>;
using target::die;
using target::die_errno;

constexpr std::uint32_t kSegmentMagic = 0x4c41574d;  // "MWAL"
constexpr std::size_t kSegmentHeader = 12;           // magic, segno, crc
constexpr std::size_t kFrameHeader = 16;             // crc, len, id
constexpr std::size_t kMinBody = 1;
constexpr std::size_t kMaxBody = 6000;               // spans several sectors and pages
constexpr std::size_t kMinFirstBody = 4096;          // see record_body()
constexpr const char* kTmp = "wal.tmp";

enum class Mutant { none, no_fdatasync, no_dir_fsync, ack_before_sync };

Mutant parse_mutant(const std::string& s) {
    if (s == "none") return Mutant::none;
    if (s == "no_fdatasync") return Mutant::no_fdatasync;
    if (s == "no_dir_fsync") return Mutant::no_dir_fsync;
    if (s == "ack_before_sync") return Mutant::ack_before_sync;
    die("unknown mutant: " + s);
}

constexpr auto kCrcTable = [] {
    std::array<std::uint32_t, 256> t{};
    for (std::uint32_t i = 0; i < 256; ++i) {
        std::uint32_t c = i;
        for (int k = 0; k < 8; ++k) c = (c & 1U) != 0 ? (c >> 1) ^ 0x82f63b78U : c >> 1;
        t[i] = c;
    }
    return t;
}();

std::uint32_t crc32c(const std::uint8_t* p, std::size_t n) {
    std::uint32_t c = ~0U;
    for (std::size_t i = 0; i < n; ++i) c = kCrcTable[(c ^ p[i]) & 0xffU] ^ (c >> 8);
    return ~c;
}

template <typename T>
void put(Bytes& out, T v) {
    for (std::size_t i = 0; i < sizeof(T); ++i) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}

template <typename T>
T get(const std::uint8_t* p) {
    T v = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i) v = static_cast<T>(v | (static_cast<T>(p[i]) << (8 * i)));
    return v;
}

std::string segment_name(std::uint32_t segno) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "wal.%08u", segno);
    return buf;
}

Bytes encode_segment_header(std::uint32_t segno) {
    Bytes out;
    put(out, kSegmentMagic);
    put(out, segno);
    put(out, crc32c(out.data(), out.size()));
    return out;
}

bool starts_segment(std::uint64_t id, std::uint64_t per_segment) { return (id - 1) % per_segment == 0; }

// The first record of a segment always spans two 4 KiB blocks. It is synced in every mutant,
// so even with 4096-byte sectors each run flushes a write that can be torn (gate G11).
Bytes record_body(std::uint64_t seed, std::uint64_t id, std::uint64_t per_segment) {
    return target::body(seed, id, 0, starts_segment(id, per_segment) ? kMinFirstBody : kMinBody, kMaxBody);
}

Bytes encode_frame(std::uint64_t id, const Bytes& payload) {
    Bytes covered;  // the CRC covers len, id and payload
    put(covered, static_cast<std::uint32_t>(payload.size()));
    put(covered, id);
    covered.insert(covered.end(), payload.begin(), payload.end());
    Bytes out;
    put(out, crc32c(covered.data(), covered.size()));
    out.insert(out.end(), covered.begin(), covered.end());
    return out;
}

int open_dir(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) die_errno("open " + path);
    return fd;
}

void sync_or_die(int rc, const char* what) {
    if (rc != 0) die_errno(what);
}

int setup(const std::string& dir) {
    const std::string wal = dir + "/wal";
    if (::mkdir(wal.c_str(), 0755) != 0) die_errno("mkdir " + wal);
    for (const auto& path : {wal, dir}) {
        const int fd = open_dir(path);
        sync_or_die(::fsync(fd), "fsync dir");
        ::close(fd);
    }
    return target::kPass;
}

int workload(const std::string& dir, std::uint64_t ops, std::uint64_t seed,
             std::uint64_t per_segment, Mutant mutant) {
    const target::AckClient client;
    const int dirfd = open_dir(dir + "/wal");
    int fd = -1;
    std::uint32_t segno = 0;

    for (std::uint64_t id = 1; id <= ops; ++id) {
        const Bytes frame = encode_frame(id, record_body(seed, id, per_segment));

        if (starts_segment(id, per_segment)) {
            if (fd >= 0) ::close(fd);
            ++segno;
            fd = ::openat(dirfd, kTmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644);
            if (fd < 0) die_errno("create wal.tmp");
            Bytes first = encode_segment_header(segno);
            first.insert(first.end(), frame.begin(), frame.end());
            target::write_all(fd, first.data(), first.size());
            sync_or_die(::fdatasync(fd), "fdatasync");
            if (::renameat(dirfd, kTmp, dirfd, segment_name(segno).c_str()) != 0) die_errno("rename");
            if (mutant != Mutant::no_dir_fsync) sync_or_die(::fsync(dirfd), "fsync dir");
            client.ack(id);
            continue;
        }

        target::write_all(fd, frame.data(), frame.size());
        if (mutant == Mutant::ack_before_sync) client.ack(id);
        if (mutant != Mutant::no_fdatasync) sync_or_die(::fdatasync(fd), "fdatasync");
        if (mutant != Mutant::ack_before_sync) client.ack(id);
    }
    if (fd >= 0) ::close(fd);
    ::close(dirfd);
    return target::kPass;
}

struct Record {
    std::uint64_t id;
    Bytes payload;
};

Bytes read_file(int dirfd, const std::string& name) {
    const int fd = ::openat(dirfd, name.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) die_errno("open " + name);
    Bytes out;
    std::array<std::uint8_t, 65536> buf;
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) die_errno("read " + name);
        if (n == 0) break;
        out.insert(out.end(), buf.begin(), buf.begin() + n);
    }
    ::close(fd);
    return out;
}

std::vector<std::uint32_t> list_segments(int dirfd) {
    const int dupfd = ::openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR* d = dupfd < 0 ? nullptr : ::fdopendir(dupfd);
    if (d == nullptr) die_errno("opendir");
    std::vector<std::uint32_t> segs;
    errno = 0;
    while (const dirent* e = ::readdir(d)) {
        const std::string name = e->d_name;
        if (name.size() == 12 && name.starts_with("wal.") &&
            name.find_first_not_of("0123456789", 4) == std::string::npos)
            segs.push_back(static_cast<std::uint32_t>(target::parse_u64(name.substr(4))));
        errno = 0;
    }
    if (errno != 0) die_errno("readdir");
    ::closedir(d);
    std::sort(segs.begin(), segs.end());
    return segs;
}

std::optional<Record> decode_frame(const Bytes& data, std::size_t off) {
    if (data.size() - off < kFrameHeader) return std::nullopt;
    const std::uint8_t* p = data.data() + off;
    const auto len = get<std::uint32_t>(p + 4);
    if (len < kMinBody || len > kMaxBody || data.size() - off - kFrameHeader < len) return std::nullopt;
    if (get<std::uint32_t>(p) != crc32c(p + 4, kFrameHeader - 4 + len)) return std::nullopt;
    return Record{get<std::uint64_t>(p + 8), Bytes(p + kFrameHeader, p + kFrameHeader + len)};
}

// Keeps the longest valid prefix of the log and discards everything after it.
std::vector<Record> recover(int dirfd) {
    if (::unlinkat(dirfd, kTmp, 0) != 0 && errno != ENOENT) die_errno("unlink wal.tmp");
    std::vector<Record> records;
    std::uint32_t expected = 1;
    bool ended = false;
    for (const std::uint32_t segno : list_segments(dirfd)) {
        const std::string name = segment_name(segno);
        const Bytes data = ended || segno != expected ? Bytes{} : read_file(dirfd, name);
        const Bytes header = encode_segment_header(segno);
        if (data.size() < kSegmentHeader || !std::equal(header.begin(), header.end(), data.begin())) {
            if (::unlinkat(dirfd, name.c_str(), 0) != 0) die_errno("unlink " + name);
            ended = true;
            continue;
        }
        ++expected;
        std::size_t off = kSegmentHeader;
        while (off < data.size()) {
            auto rec = decode_frame(data, off);
            if (!rec) break;
            off += kFrameHeader + rec->payload.size();
            records.push_back(std::move(*rec));
        }
        if (off < data.size()) {
            const int fd = ::openat(dirfd, name.c_str(), O_WRONLY | O_CLOEXEC);
            if (fd < 0 || ::ftruncate(fd, static_cast<off_t>(off)) != 0 || ::fsync(fd) != 0)
                die_errno("truncate " + name);
            ::close(fd);
            ended = true;
        }
    }
    sync_or_die(::fsync(dirfd), "fsync dir");
    return records;
}

int check(const std::string& dir, std::uint64_t ops, std::uint64_t seed, std::uint64_t per_segment,
          const std::string& acked_path) {
    const auto acked = target::load_acked(acked_path);
    target::Verdict verdict;
    const std::string wal = dir + "/wal";
    if (::access(wal.c_str(), F_OK) != 0) {
        if (errno != ENOENT) die_errno("access " + wal);
        verdict.violate("integrity", "-", "wal directory from setup is missing");
        return verdict.exit_code();
    }

    const int dirfd = open_dir(wal);
    std::set<std::uint64_t> present;
    std::uint64_t next = 1;
    for (const Record& r : recover(dirfd)) {
        if (r.id != next || r.id > ops)
            verdict.violate("integrity", r.id, "expected id " + std::to_string(next));
        next = r.id + 1;
        if (r.payload != record_body(seed, r.id, per_segment))
            verdict.violate("atomicity", r.id, "payload differs from what was written");
        present.insert(r.id);
    }
    ::close(dirfd);
    for (const std::uint64_t id : acked)
        if (!present.contains(id)) verdict.violate("durability", id, "acknowledged record is missing");
    target::Verdict::info("recovered", present.size());
    return verdict.exit_code();
}

}  // namespace

int main(int argc, char** argv) {
    const target::Args args(argc, argv,
                            {"--dir", "--ops", "--seed", "--segment-records", "--mutant", "--acked"});
    const auto ops = args.u64("--ops");
    const auto seed = args.u64("--seed");
    const auto per_segment = args.u64("--segment-records");
    const Mutant mutant = parse_mutant(args.get_or("--mutant", "none"));
    if (per_segment == 0) die("--segment-records must be positive");

    if (args.phase() == "setup") return setup(args.get("--dir"));
    if (args.phase() == "workload") return workload(args.get("--dir"), ops, seed, per_segment, mutant);
    if (args.phase() == "check") return check(args.get("--dir"), ops, seed, per_segment, args.get("--acked"));
    die("unknown phase: " + args.phase());
}
