// The dm-log-writes on-disk log (SPEC §1) and the event sequence it encodes (SPEC §3).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "filesystem.hpp"
#include "sys.hpp"

namespace powercut {

inline constexpr const char* kDataImage = "data.img";
inline constexpr const char* kLogImage = "log.img";
inline constexpr const char* kCaptureMeta = "capture.meta";

struct Entry {
    static constexpr std::uint64_t kFlush = 1 << 0;
    static constexpr std::uint64_t kFua = 1 << 1;
    static constexpr std::uint64_t kDiscard = 1 << 2;
    static constexpr std::uint64_t kMark = 1 << 3;
    static constexpr std::uint64_t kMetadata = 1 << 4;

    std::uint64_t sector = 0;  // in units of the log's sector size
    std::uint32_t nr_sectors = 0;
    std::uint32_t flags = 0;
    const std::uint8_t* payload = nullptr;  // into the mapped log; null for a discard (zeroes)
    std::string label;                      // marks only

    bool is(std::uint64_t flag) const { return (flags & flag) != 0; }
};

struct Event {
    enum class Kind { mark, fua, flush_group, tail };
    Kind kind;
    std::uint32_t first;  // log entries first..last, inclusive
    std::uint32_t last;   // for a flush group, the FLUSH entry itself

    // The writes this event makes durable: V(k) while it is in progress.
    std::uint32_t writes_begin() const { return first; }
    std::uint32_t writes_end() const {
        if (kind == Kind::mark) return first;
        return kind == Kind::flush_group ? last : last + 1;
    }
    std::uint32_t write_count() const { return writes_end() - writes_begin(); }
};

struct CaptureMeta {
    std::uint64_t data_size = 0;
    std::uint32_t sector_size = 0;
    std::string fs = "ext4";
    std::uint64_t mounted_ms = 0;  // from mount to the `end` mark
    std::uint64_t flusher_ms = 0;
    std::string mkfs = "-";  // version
    std::string kernel = "-";
};

class Log {
public:
    // Reads only log.img and capture.meta. Throws Error on anything malformed.
    explicit Log(const fs::path& workdir);
    ~Log();
    Log(const Log&) = delete;
    Log& operator=(const Log&) = delete;

    std::uint32_t sector_size() const { return meta_.sector_size; }
    std::uint64_t data_size() const { return meta_.data_size; }
    const CaptureMeta& meta() const { return meta_; }
    const Filesystem& filesystem() const { return powercut::filesystem(meta_.fs); }
    const std::vector<Entry>& entries() const { return entries_; }
    const std::vector<Event>& events() const { return events_; }
    std::uint32_t begin_event() const { return begin_; }
    std::uint32_t end_event() const { return end_; }
    std::vector<std::uint64_t> acks_before(std::uint32_t k) const;  // A(k), sorted
    std::string last_mark_before(std::uint32_t k) const;

private:
    void read_meta(const fs::path& path);
    void parse();
    void build_events();
    void find_range();
    void reject_ambiguous_order() const;

    const std::uint8_t* map_ = nullptr;  // shared, read-only: workers inherit it across fork()
    std::uint64_t map_size_ = 0;
    CaptureMeta meta_;
    std::vector<Entry> entries_;
    std::vector<Event> events_;
    std::uint32_t begin_ = 0;
    std::uint32_t end_ = 0;
    struct Ack {
        std::uint32_t event;
        std::uint64_t id;
    };
    std::vector<Ack> acks_;
};

void write_capture_meta(const fs::path& workdir, const CaptureMeta& meta);
bool valid_label(std::string_view label);

}  // namespace powercut
