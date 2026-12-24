// Disk images: D(k), the states built on it, and their incremental hashes (SPEC §3-§5).
#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "hash.hpp"
#include "log.hpp"

namespace powercut {

struct Range {  // sectors relative to an entry, inclusive
    std::uint32_t lo;
    std::uint32_t hi;
};

struct Piece {  // one write of V(k), whole or torn
    std::uint32_t entry;
    std::vector<Range> ranges;  // empty = the whole write
};

struct State {  // D(k) plus some of V(k), in application order
    std::uint32_t k;
    std::vector<Piece> pieces;
};

std::string describe(std::span<const Piece> pieces);  // "-" if empty
std::string describe(const State& state);
State parse_state(const Log& log, const std::string& text);

template <typename Visit>  // visit(sector offset within the entry)
void for_each_sector(const Log& log, const Piece& piece, Visit&& visit) {
    if (piece.ranges.empty()) {
        for (std::uint32_t s = 0; s < log.entries()[piece.entry].nr_sectors; ++s) visit(s);
        return;
    }
    for (const Range& r : piece.ranges)
        for (std::uint32_t s = r.lo; s <= r.hi; ++s) visit(s);
}

struct Extent {  // bytes
    std::uint64_t offset;
    std::uint64_t length;
    bool operator==(const Extent&) const = default;
};
std::string describe(std::uint64_t device_size, std::span<const Extent> extents);  // image.extents

// D(k) held in memory; only pages ever written with something other than zeroes are allocated.
class DurableImage {
public:
    explicit DurableImage(const Log& log);
    ~DurableImage();
    DurableImage(const DurableImage&) = delete;
    DurableImage& operator=(const DurableImage&) = delete;

    std::uint32_t k() const { return k_; }
    const std::uint8_t* sector(std::uint64_t s) const { return data_ + s * log_.sector_size(); }
    void move_to(std::uint32_t k);  // cheap forwards; backwards starts again from zero

    // While alive, the image holds `state` rather than D(k).
    class Overlay {
    public:
        Overlay(DurableImage& image, const State& state);
        ~Overlay();
        Overlay(const Overlay&) = delete;
        Overlay& operator=(const Overlay&) = delete;

    private:
        DurableImage& image_;
        std::vector<std::uint64_t> sectors_;
        std::vector<std::uint8_t> saved_;
    };

    void write_to(int fd) const;  // a file of the device's size that is all zero

    // The canonical form of an image (SPEC §10.7): its non-zero 4 KiB blocks and where they are.
    struct Content {
        std::string extents;  // text: device size and extent count, then each offset and length
        std::string data;
    };
    Content content() const;

    struct Sum {
        std::string sha256;       // of extents, then data
        std::uint64_t bytes = 0;  // size of data
    };
    Sum sum() const;

    // Bytes in blocks that have held anything but zeroes since the last step backwards.
    std::uint64_t touched_bytes() const;

private:
    void write_sector(const Entry& e, std::uint32_t offset);
    std::vector<Extent> extents() const;

    const Log& log_;
    std::uint8_t* data_;
    std::vector<std::uint8_t> touched_;  // per 4 KiB block
    std::uint32_t k_ = 0;
};

// V(k) prepared for hashing many candidate states without touching the image.
class Window {
public:
    Window(const Log& log, const DurableImage& durable);  // for event durable.k()

    std::uint32_t first() const { return first_; }  // log entry of w1
    std::uint32_t size() const { return static_cast<std::uint32_t>(offsets_.size() - 1); }
    std::uint32_t sectors(std::uint32_t write) const { return offsets_[write + 1] - offsets_[write]; }
    bool overlapping(std::span<const Piece> pieces);

    Digest128 hash(Digest128 durable, std::span<const Piece> pieces);

    // The (write, sector) pairs whose absence distinguishes a state from D(k) plus all of V(k).
    struct Missing {
        std::uint32_t write;  // index in V(k)
        std::uint32_t sector;
        auto operator<=>(const Missing&) const = default;
    };
    std::vector<Missing> missing(std::span<const Piece> pieces);
    std::vector<Piece> all_except(std::span<const Missing> missing) const;  // missing must be sorted

private:
    std::uint32_t slot(std::uint32_t write, std::uint32_t sector) const { return slots_[offsets_[write] + sector]; }

    const Log& log_;
    std::uint32_t first_;
    std::vector<std::uint32_t> offsets_;  // write -> index of its first sector in the arrays below
    std::vector<std::uint32_t> slots_;    // -> dense index of the device sector
    std::vector<Digest128> hashes_;       // -> hash of the content this write gives it
    std::vector<Digest128> durable_;      // slot -> hash of its D(k) content
    std::vector<std::int64_t> version_;   // scratch, by slot: index into hashes_, or -1 for D(k)
    std::vector<std::uint32_t> changed_;  // scratch: slots to reset
    void apply(std::span<const Piece> pieces);
    void reset();
};

}  // namespace powercut
