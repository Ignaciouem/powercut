#include "image.hpp"

#include <algorithm>
#include <cstring>
#include <unordered_map>

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace powercut {

namespace {
constexpr std::uint64_t kBlock = 4096;
}

// --- descriptors: <k>/<entry>[:<lo>-<hi>[+...]][,...] --------------------------------------

std::string describe(std::span<const Piece> pieces) {
    if (pieces.empty()) return "-";
    std::string out;
    for (const Piece& p : pieces) {
        if (!out.empty()) out += ',';
        out += std::to_string(p.entry);
        char separator = ':';
        for (const Range& r : p.ranges) {
            out += separator + std::to_string(r.lo) + '-' + std::to_string(r.hi);
            separator = '+';
        }
    }
    return out;
}

std::string describe(const State& state) { return std::to_string(state.k) + '/' + describe(state.pieces); }

std::string describe(std::uint64_t device_size, std::span<const Extent> extents) {
    std::string out = std::to_string(device_size) + ' ' + std::to_string(extents.size()) + '\n';
    for (const Extent& e : extents) out += std::to_string(e.offset) + ' ' + std::to_string(e.length) + '\n';
    return out;
}

State parse_state(const Log& log, const std::string& text) {
    const auto split = [](std::string_view s, char at) {
        std::vector<std::string_view> parts;
        while (true) {
            const auto pos = s.find(at);
            parts.push_back(s.substr(0, pos));
            if (pos == std::string_view::npos) return parts;
            s.remove_prefix(pos + 1);
        }
    };
    const auto number = [&](std::string_view s) {
        const auto v = parse_u64(s, "state descriptor");
        if (v > UINT32_MAX) throw Error("bad state descriptor: " + text);
        return static_cast<std::uint32_t>(v);
    };
    const auto slash = text.find('/');
    if (slash == std::string::npos) throw Error("bad state descriptor: " + text);
    State state{number(std::string_view(text).substr(0, slash)), {}};
    if (state.k > log.events().size()) throw Error("state descriptor: no event " + std::to_string(state.k));
    const std::string_view rest = std::string_view(text).substr(slash + 1);
    if (rest == "-") return state;
    if (state.k == log.events().size()) throw Error("state descriptor: nothing is volatile after the last event");
    const Event& event = log.events()[state.k];
    for (const auto item : split(rest, ',')) {
        const auto colon = item.find(':');
        Piece piece{number(item.substr(0, colon)), {}};
        if (piece.entry < event.writes_begin() || piece.entry >= event.writes_end())
            throw Error("state descriptor: entry " + std::to_string(piece.entry) + " is not volatile at event " +
                        std::to_string(state.k));
        if (colon != std::string_view::npos) {
            for (const auto range : split(item.substr(colon + 1), '+')) {
                const auto dash = range.find('-');
                if (dash == std::string_view::npos) throw Error("bad state descriptor: " + text);
                const Range r{number(range.substr(0, dash)), number(range.substr(dash + 1))};
                if (r.lo > r.hi || r.hi >= log.entries()[piece.entry].nr_sectors)
                    throw Error("state descriptor: sectors out of range: " + text);
                piece.ranges.push_back(r);
            }
        }
        state.pieces.push_back(std::move(piece));
    }
    return state;
}

// --- DurableImage --------------------------------------------------------------------------

DurableImage::DurableImage(const Log& log) : log_(log), touched_((log.data_size() + kBlock - 1) / kBlock) {
    void* p = ::mmap(nullptr, log.data_size(), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) fail_errno("mmap image");
    data_ = static_cast<std::uint8_t*>(p);
}

DurableImage::~DurableImage() { ::munmap(data_, log_.data_size()); }

void DurableImage::write_sector(const Entry& e, std::uint32_t offset) {
    const std::size_t ss = log_.sector_size();
    const std::uint64_t at = (e.sector + offset) * ss;
    // mkfs.xfs zeroes a 64 MiB log. Zeroes on a block that is still all zero change nothing.
    if (touched_[at / kBlock] == 0 && (e.payload == nullptr || is_all_zero(e.payload + offset * ss, ss))) return;
    if (e.payload == nullptr) std::memset(data_ + at, 0, ss);
    else std::memcpy(data_ + at, e.payload + offset * ss, ss);
    touched_[at / kBlock] = 1;
}

void DurableImage::move_to(std::uint32_t k) {
    if (k < k_) {
        if (::madvise(data_, log_.data_size(), MADV_DONTNEED) != 0) fail_errno("madvise");
        std::fill(touched_.begin(), touched_.end(), std::uint8_t{0});
        k_ = 0;
    }
    for (; k_ < k; ++k_) {
        const Event& event = log_.events()[k_];
        for (std::uint32_t i = event.writes_begin(); i < event.writes_end(); ++i)
            for (std::uint32_t s = 0; s < log_.entries()[i].nr_sectors; ++s) write_sector(log_.entries()[i], s);
    }
}

DurableImage::Overlay::Overlay(DurableImage& image, const State& state) : image_(image) {
    const std::size_t ss = image.log_.sector_size();
    for (const Piece& piece : state.pieces) {
        const Entry& e = image.log_.entries()[piece.entry];
        for_each_sector(image.log_, piece, [&](std::uint32_t s) {
            const auto* old = image.sector(e.sector + s);
            sectors_.push_back(e.sector + s);
            saved_.insert(saved_.end(), old, old + ss);
            image.write_sector(e, s);
        });
    }
}

DurableImage::Overlay::~Overlay() {
    const std::size_t ss = image_.log_.sector_size();
    for (std::size_t i = sectors_.size(); i-- > 0;)
        if (image_.touched_[sectors_[i] * ss / kBlock] != 0)
            std::memcpy(image_.data_ + sectors_[i] * ss, saved_.data() + i * ss, ss);
}

std::vector<Extent> DurableImage::extents() const {
    std::vector<Extent> out;
    for (std::size_t b = 0; b < touched_.size(); ++b) {
        const std::uint64_t at = b * kBlock;
        const std::uint64_t length = std::min(kBlock, log_.data_size() - at);
        if (touched_[b] == 0 || is_all_zero(data_ + at, length)) continue;
        if (!out.empty() && out.back().offset + out.back().length == at) out.back().length += length;
        else out.push_back({at, length});
    }
    return out;
}

void DurableImage::write_to(int fd) const {
    for (const Extent& e : extents()) pwrite_all(fd, data_ + e.offset, e.length, e.offset);
}

DurableImage::Content DurableImage::content() const {
    const auto runs = extents();
    Content out{describe(log_.data_size(), runs), {}};
    for (const Extent& e : runs) out.data.append(reinterpret_cast<const char*>(data_ + e.offset), e.length);
    return out;
}

DurableImage::Sum DurableImage::sum() const {
    const auto runs = extents();
    const std::string header = describe(log_.data_size(), runs);
    Sha256 sha;
    sha.update(header.data(), header.size());
    std::uint64_t bytes = 0;
    for (const Extent& e : runs) {
        sha.update(data_ + e.offset, e.length);
        bytes += e.length;
    }
    return {sha.hex(), bytes};
}

std::uint64_t DurableImage::touched_bytes() const {
    return static_cast<std::uint64_t>(std::count(touched_.begin(), touched_.end(), std::uint8_t{1})) * kBlock;
}

// --- Window --------------------------------------------------------------------------------

Window::Window(const Log& log, const DurableImage& durable) : log_(log), first_(0), offsets_{0} {
    if (durable.k() >= log.events().size()) return;
    const Event& event = log.events()[durable.k()];
    first_ = event.writes_begin();
    const std::size_t ss = log.sector_size();
    const std::vector<std::uint8_t> zero(ss);
    std::unordered_map<std::uint64_t, std::uint32_t> slot_of;
    for (std::uint32_t i = event.writes_begin(); i < event.writes_end(); ++i) {
        const Entry& e = log.entries()[i];
        for (std::uint32_t s = 0; s < e.nr_sectors; ++s) {
            const std::uint64_t sector = e.sector + s;
            const auto [it, added] = slot_of.try_emplace(sector, static_cast<std::uint32_t>(durable_.size()));
            if (added) durable_.push_back(sector_hash(sector, durable.sector(sector), ss));
            slots_.push_back(it->second);
            hashes_.push_back(sector_hash(sector, e.payload == nullptr ? zero.data() : e.payload + s * ss, ss));
        }
        offsets_.push_back(static_cast<std::uint32_t>(slots_.size()));
    }
    version_.assign(durable_.size(), -1);
}

void Window::apply(std::span<const Piece> pieces) {
    for (const Piece& piece : pieces) {
        const std::uint32_t w = piece.entry - first_;
        for_each_sector(log_, piece, [&](std::uint32_t s) {
            const std::uint32_t at = slot(w, s);
            if (version_[at] < 0) changed_.push_back(at);
            version_[at] = offsets_[w] + s;
        });
    }
}

void Window::reset() {
    for (const std::uint32_t at : changed_) version_[at] = -1;
    changed_.clear();
}

bool Window::overlapping(std::span<const Piece> pieces) {
    if (durable_.size() == slots_.size()) return false;  // no two writes share a sector
    std::size_t total = 0;
    for (const Piece& p : pieces) for_each_sector(log_, p, [&](std::uint32_t) { ++total; });
    apply(pieces);
    const bool result = changed_.size() < total;
    reset();
    return result;
}

Digest128 Window::hash(Digest128 durable, std::span<const Piece> pieces) {
    apply(pieces);
    for (const std::uint32_t at : changed_) {
        durable ^= durable_[at];
        durable ^= hashes_[static_cast<std::size_t>(version_[at])];
    }
    reset();
    return durable;
}

std::vector<Window::Missing> Window::missing(std::span<const Piece> pieces) {
    apply(pieces);
    std::vector<Missing> out;
    for (std::uint32_t w = 0; w < size(); ++w) {
        for (std::uint32_t s = 0; s < sectors(w); ++s) {
            const std::int64_t mine = offsets_[w] + s;
            const std::uint32_t at = slot(w, s);
            const std::int64_t held = version_[at];
            if (mine <= held) continue;  // present, or superseded by a later write that is
            const Digest128 content = held < 0 ? durable_[at] : hashes_[static_cast<std::size_t>(held)];
            if (content != hashes_[static_cast<std::size_t>(mine)]) out.push_back({w, s});
        }
    }
    reset();
    return out;
}

std::vector<Piece> Window::all_except(std::span<const Missing> missing) const {
    std::vector<Piece> pieces;
    auto next = missing.begin();
    for (std::uint32_t w = 0; w < size(); ++w) {
        Piece piece{first_ + w, {}};
        bool torn = false;
        for (std::uint32_t s = 0; s < sectors(w); ++s) {
            if (next != missing.end() && next->write == w && next->sector == s) {
                ++next;
                torn = true;
            } else if (!piece.ranges.empty() && piece.ranges.back().hi + 1 == s) {
                piece.ranges.back().hi = s;
            } else {
                piece.ranges.push_back({s, s});
            }
        }
        if (piece.ranges.empty()) continue;
        if (!torn) piece.ranges.clear();
        pieces.push_back(std::move(piece));
    }
    return pieces;
}

}  // namespace powercut
