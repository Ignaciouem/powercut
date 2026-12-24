#include "log.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <sstream>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include "hash.hpp"

namespace powercut {

namespace {

constexpr std::uint64_t kMagic = 0x6a736677736872ULL;
constexpr std::uint64_t kVersion = 1;
constexpr std::uint64_t kKnownFlags = 0x1f;
constexpr std::size_t kEntryHeader = 32;
constexpr const char* kEndOfLog = "dm-log-writes-end";

template <typename T>
T le(const std::uint8_t* p) {
    T v = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i) v |= static_cast<T>(p[i]) << (8 * i);
    return v;
}

}  // namespace

bool valid_label(std::string_view label) {
    return !label.empty() && std::all_of(label.begin(), label.end(), [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
               c == '.' || c == '-';
    });
}

void write_capture_meta(const fs::path& workdir, const CaptureMeta& meta) {
    const fs::path final_path = workdir / kCaptureMeta;
    const fs::path temporary = final_path.string() + ".tmp";
    write_file(temporary, "capture_meta=1\ndata_size_bytes=" + std::to_string(meta.data_size) +
                              "\nsector_size=" + std::to_string(meta.sector_size) + "\nfs=" + meta.fs +
                              "\nmounted_ms=" + std::to_string(meta.mounted_ms) +
                              "\nflusher_ms=" + std::to_string(meta.flusher_ms) + "\nmkfs=" + meta.mkfs +
                              "\nkernel=" + meta.kernel + "\n");
    fs::rename(temporary, final_path);
}

Log::Log(const fs::path& workdir) {
    read_meta(workdir / kCaptureMeta);
    const Fd fd = open_or_throw(workdir / kLogImage, O_RDONLY);
    struct stat st {};
    if (::fstat(fd.get(), &st) != 0) fail_errno("fstat log");
    map_size_ = static_cast<std::uint64_t>(st.st_size);
    if (map_size_ < 512) throw Error("log is too small to hold a superblock");
    void* p = ::mmap(nullptr, map_size_, PROT_READ, MAP_SHARED, fd.get(), 0);
    if (p == MAP_FAILED) fail_errno("mmap log");
    map_ = static_cast<const std::uint8_t*>(p);
    try {
        parse();
        build_events();
        find_range();
        reject_ambiguous_order();
    } catch (...) {
        ::munmap(p, map_size_);
        throw;
    }
}

Log::~Log() { ::munmap(const_cast<std::uint8_t*>(map_), map_size_); }

void Log::read_meta(const fs::path& path) {
    Fields fields = parse_fields(read_small_file(path), path.string());
    if (fields["capture_meta"] != "1") throw Error(path.string() + " is missing or has an unknown version");
    meta_.data_size = parse_u64(fields["data_size_bytes"], "data_size_bytes");
    const auto ss = parse_u64(fields["sector_size"], "sector_size");
    if (ss != 512 && ss != 4096) throw Error("capture.meta: unsupported sector_size " + std::to_string(ss));
    if (meta_.data_size == 0 || meta_.data_size % ss != 0) throw Error("capture.meta: bad data_size_bytes");
    meta_.sector_size = static_cast<std::uint32_t>(ss);
    // Phase 1 captures have none of these.
    if (fields.contains("fs")) meta_.fs = powercut::filesystem(fields["fs"]).name;
    if (fields.contains("mkfs")) meta_.mkfs = fields["mkfs"];
    if (fields.contains("kernel")) meta_.kernel = fields["kernel"];
}

void Log::parse() {
    if (le<std::uint64_t>(map_) != kMagic) throw Error("log superblock: bad magic");
    if (le<std::uint64_t>(map_ + 8) != kVersion) throw Error("log superblock: unsupported version");
    const auto count = le<std::uint64_t>(map_ + 16);
    const auto ss = le<std::uint32_t>(map_ + 24);
    if (count == 0) throw Error("log superblock: no entries");
    if (ss != meta_.sector_size)
        throw Error("log superblock: sector size " + std::to_string(ss) + " disagrees with capture.meta");

    const std::uint64_t device_sectors = meta_.data_size / ss;
    std::uint64_t off = ss;
    for (std::uint64_t i = 0; i < count; ++i) {
        const auto bad = [&](const std::string& why) {
            return Error("log entry " + std::to_string(i) + " at byte " + std::to_string(off) + ": " + why);
        };
        if (map_size_ - off < ss) throw bad("header is past the end of the log");
        const std::uint8_t* h = map_ + off;
        const auto sector = le<std::uint64_t>(h);
        const auto nr = le<std::uint64_t>(h + 8);
        const auto flags = le<std::uint64_t>(h + 16);
        const auto data_len = le<std::uint64_t>(h + 24);
        const std::uint64_t payload = off + ss;

        if ((flags & ~kKnownFlags) != 0) throw bad("unknown flags");
        Entry e;
        e.sector = sector;
        e.flags = static_cast<std::uint32_t>(flags);
        if (e.is(Entry::kMark)) {
            if (flags != Entry::kMark || nr != 0) throw bad("malformed mark");
            // The kernel copies at most ss - 32 - 1 bytes of label (log_mark()).
            if (data_len < 1 || data_len > ss - kEntryHeader - 1) throw bad("bad mark length");
            e.label.assign(reinterpret_cast<const char*>(h + kEntryHeader), data_len);
            if (!valid_label(e.label)) throw bad("invalid character in mark label");
            off = payload;
            entries_.push_back(std::move(e));
            continue;
        }
        if (data_len != 0) throw bad("unexpected inline data");
        if (e.is(Entry::kFlush) && nr != 0) throw bad("flush carries data");
        if (e.is(Entry::kDiscard) && (e.is(Entry::kFlush) || e.is(Entry::kFua))) throw bad("discard with flush or FUA");
        if (!e.is(Entry::kFlush) && nr == 0) throw bad("write of zero sectors");
        if (nr > device_sectors || sector > device_sectors - nr) throw bad("write past the end of the device");
        e.nr_sectors = static_cast<std::uint32_t>(nr);
        off = payload;
        if (nr != 0 && !e.is(Entry::kDiscard)) {
            if (map_size_ - payload < nr * ss) throw bad("payload is past the end of the log");
            e.payload = map_ + payload;
            off += nr * ss;
        }
        entries_.push_back(std::move(e));
    }
    if (entries_.back().label != kEndOfLog)
        throw Error("log does not end with '" + std::string(kEndOfLog) + "': logging stopped early");
}

void Log::build_events() {
    std::uint32_t run = 0;  // first entry of the current run of plain writes
    for (std::uint32_t i = 0; i < entries_.size(); ++i) {
        const Entry& e = entries_[i];
        const bool plain = !e.is(Entry::kMark) && !e.is(Entry::kFlush) && !e.is(Entry::kFua);
        if (plain) continue;
        if (e.is(Entry::kFlush)) {
            events_.push_back({Event::Kind::flush_group, run, i});
        } else {
            if (run != i) {
                // Plain writes are logged only with their flush, or by the target's destructor
                // just before the final mark.
                if (i + 1 != entries_.size())
                    throw Error("log entry " + std::to_string(i) + ": plain writes are not followed by a flush");
                events_.push_back({Event::Kind::tail, run, i - 1});
            }
            events_.push_back({e.is(Entry::kMark) ? Event::Kind::mark : Event::Kind::fua, i, i});
        }
        run = i + 1;
    }
}

void Log::find_range() {
    std::map<std::string, std::uint32_t> at;
    for (std::uint32_t k = 0; k < events_.size(); ++k) {
        if (events_[k].kind != Event::Kind::mark) continue;
        const std::string& label = entries_[events_[k].first].label;
        if (label.starts_with("ack_")) {
            acks_.push_back({k, parse_u64(std::string_view(label).substr(4), "ack mark")});
        } else if (!at.emplace(label, k).second && (label == "mkfs" || label == "begin" || label == "end")) {
            throw Error("mark '" + label + "' appears twice");
        }
    }
    for (const char* label : {"mkfs", "begin", "end"})
        if (!at.contains(label)) throw Error("mark '" + std::string(label) + "' is missing");
    begin_ = at["begin"];
    end_ = at["end"];
    if (!(at["mkfs"] < begin_ && begin_ < end_)) throw Error("marks mkfs, begin, end are out of order");
}

// SPEC §3, A2: an FUA write may have completed before or after an overlapping plain write in
// either of the next two flush groups. If their bytes differ, the log cannot say which won.
void Log::reject_ambiguous_order() const {
    const auto content = [&](const Entry& e, std::uint64_t sector) {
        return e.payload == nullptr ? nullptr : e.payload + (sector - e.sector) * meta_.sector_size;
    };
    for (std::size_t k = 0; k < events_.size(); ++k) {
        if (events_[k].kind != Event::Kind::fua) continue;
        const Entry& fua = entries_[events_[k].first];
        int groups = 0;
        for (std::size_t g = k + 1; g < events_.size() && groups < 2; ++g) {
            if (events_[g].kind != Event::Kind::flush_group && events_[g].kind != Event::Kind::tail) continue;
            ++groups;
            for (std::uint32_t i = events_[g].writes_begin(); i < events_[g].writes_end(); ++i) {
                const Entry& w = entries_[i];
                const auto lo = std::max(w.sector, fua.sector);
                const auto hi = std::min(w.sector + w.nr_sectors, fua.sector + fua.nr_sectors);
                for (auto s = lo; s < hi; ++s) {
                    const auto* a = content(fua, s);
                    const auto* b = content(w, s);
                    if (b == nullptr ? is_all_zero(a, meta_.sector_size) : std::memcmp(a, b, meta_.sector_size) == 0) continue;
                    throw Error("log entries " + std::to_string(events_[k].first) + " (FUA) and " +
                                std::to_string(i) + " write sector " + std::to_string(s) +
                                " differently and their order is unknown");
                }
            }
        }
    }
}

std::vector<std::uint64_t> Log::acks_before(std::uint32_t k) const {
    std::vector<std::uint64_t> ids;
    for (const Ack& a : acks_)
        if (a.event < k) ids.push_back(a.id);
    std::sort(ids.begin(), ids.end());
    return ids;
}

std::string Log::last_mark_before(std::uint32_t k) const {
    while (k > 0)
        if (events_[--k].kind == Event::Kind::mark) return entries_[events_[k].first].label;
    return "-";
}

}  // namespace powercut
