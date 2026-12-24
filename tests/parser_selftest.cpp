// Gate S2: limits the log parser and image hash must respect, which a real capture never reaches.
//
// The logs here are synthetic, so this tests arithmetic only. That powercut understands what the
// kernel really writes is shown by calibrate.replay_identity and calibrate.log_reject.

#include "harness.hpp"

#include "hash.hpp"
#include "image.hpp"
#include "log.hpp"

namespace {

using harness::require;
using powercut::Digest128;
using powercut::Piece;
namespace fs = std::filesystem;

constexpr std::uint64_t kDeviceSize = 1 << 20;
constexpr std::uint64_t kFlush = 1, kFua = 2, kDiscard = 4, kMark = 8;
constexpr std::uint64_t kHuge = ~std::uint64_t{0};
constexpr const char* kAccepted = "";

struct Entry {
    std::uint64_t sector = 0, nr_sectors = 0, flags = 0;
    std::string data = {};  // payload, or the label of a mark
};

class Case {
public:
    Case(const harness::TempDir& tmp, std::uint32_t sector_size) : dir_(tmp.path()), ss_(sector_size) {}

    Entry mark(const std::string& label) const { return {0, 0, kMark, label}; }
    Entry flush() const { return {0, 0, kFlush}; }
    Entry discard(std::uint64_t sector) const { return {sector, 1, kDiscard}; }
    Entry write(std::uint64_t sector, char fill, std::uint64_t n = 1, std::uint64_t flags = 0) const {
        return {sector, n, flags, std::string(n * ss_, fill)};
    }
    Entry fua(std::uint64_t sector, char fill, std::uint64_t n = 1) const { return write(sector, fill, n, kFua); }

    // Writes a log holding `middle` between the marks every capture has, and parses it.
    powercut::Log parse(std::vector<Entry> middle) const {
        std::vector<Entry> all{mark("mkfs"), mark("begin")};
        all.insert(all.end(), middle.begin(), middle.end());
        all.push_back(mark("end"));
        all.push_back(mark("dm-log-writes-end"));
        std::string out = sector({0x6a736677736872ULL, 1, all.size(), ss_}, "");
        for (const Entry& e : all) {
            const bool is_mark = (e.flags & kMark) != 0;
            out += sector({e.sector, e.nr_sectors, e.flags, is_mark ? e.data.size() : 0}, is_mark ? e.data : "");
            if (!is_mark) out += e.data;
        }
        powercut::write_file(dir_ / powercut::kLogImage, out + std::string(4 * ss_, '\0'));
        powercut::write_capture_meta(dir_, {.data_size = kDeviceSize, .sector_size = ss_});
        return powercut::Log(dir_);
    }

    // `reason` is part of the expected error, so a log rejected for something else fails.
    void expect(const std::string& what, const std::string& reason, std::vector<Entry> middle) const {
        std::string got = kAccepted;
        try {
            (void)parse(std::move(middle));
        } catch (const powercut::Error& e) {
            got = e.what();
        }
        const bool ok = reason == kAccepted ? got == kAccepted : got.find(reason) != std::string::npos;
        require(ok, what + ": expected '" + reason + "', got '" + got + "'");
        std::printf("ok   %u: %s\n", ss_, what.c_str());
    }

    void check(const std::string& what, bool ok) const {
        require(ok, what);
        std::printf("ok   %u: %s\n", ss_, what.c_str());
    }

private:
    std::string sector(const std::array<std::uint64_t, 4>& words, const std::string& label) const {
        std::string s(ss_, '\0');
        std::memcpy(s.data(), words.data(), sizeof words);
        label.copy(s.data() + sizeof words, ss_ - sizeof words);
        return s;
    }

    fs::path dir_;
    std::uint32_t ss_;
};

void mark_limits(const Case& c, std::uint32_t ss) {
    c.expect("longest mark the kernel writes (SS-33)", kAccepted, {c.mark(std::string(ss - 33, 'a'))});
    c.expect("mark one byte longer", "bad mark length", {c.mark(std::string(ss - 32, 'a'))});
    c.expect("empty mark", "bad mark length", {c.mark("")});
}

void sector_limits(const Case& c, std::uint32_t ss) {
    const std::string past_end = "write past the end of the device";
    const std::uint64_t last = kDeviceSize / ss - 1;
    c.expect("write ending at the end of the device", kAccepted, {c.write(last, 1), c.flush()});
    c.expect("write one sector past it", past_end, {c.write(last, 1, 2), c.flush()});
    c.expect("huge sector, so that sector + count wraps", past_end, {{kHuge, 2, 0}, c.flush()});
    c.expect("huge count, so that sector + count wraps", past_end, {{1, kHuge, 0}, c.flush()});
}

// SPEC §3, A2.
void fua_overlap(const Case& c) {
    const std::string unknown = "their order is unknown";
    c.expect("FUA differs from a write in the next group", unknown, {c.fua(5, 1), c.write(5, 2), c.flush()});
    c.expect("... in the second group", unknown, {c.fua(5, 1), c.flush(), c.write(5, 2), c.flush()});
    c.expect("... in the third group, where the order is known", kAccepted,
             {c.fua(5, 1), c.flush(), c.flush(), c.write(5, 2), c.flush()});
    c.expect("FUA and write with the same bytes", kAccepted, {c.fua(5, 1), c.write(5, 1), c.flush()});
    c.expect("FUA and write that share one sector of four", unknown, {c.fua(5, 1, 4), c.write(8, 2, 4), c.flush()});
    c.expect("FUA data and a discard", unknown, {c.fua(5, 1), c.discard(5), c.flush()});
    c.expect("FUA zeroes and a discard", kAccepted, {c.fua(5, 0), c.discard(5), c.flush()});
}

// A sector of zeroes hashes the same however it came to be zero (SPEC §5).
void zero_writes(const Case& c) {
    const powercut::Log log = c.parse({c.write(5, 7), c.flush(), c.write(9, 0), c.discard(5), c.write(5, 0), c.flush()});
    constexpr std::uint32_t kFirst = 2, kSecond = 3;  // events: mkfs, begin, then the two groups
    powercut::DurableImage image(log);
    image.move_to(kFirst);
    powercut::Window first(log, image);
    const Digest128 written = first.hash({}, first.all_except({}));
    image.move_to(kSecond);
    powercut::Window second(log, image);
    require(second.size() == 3 && written != Digest128{}, "the log was not grouped as intended");

    const std::vector<Piece> fresh{{second.first(), {}}}, discarded{{second.first() + 1, {}}}, zeroed{{second.first() + 2, {}}};
    const auto sum = [&](const std::vector<Piece>& pieces) {
        const powercut::DurableImage::Overlay overlay(image, {kSecond, pieces});
        return image.sum();
    };
    c.check("zeroes written to an unwritten sector change nothing", second.hash(written, fresh) == written);
    c.check("zeroes written over data equal a discard", second.hash(written, zeroed) == second.hash(written, discarded));
    c.check("an image zeroed by writes equals an empty one", second.hash(written, zeroed) == Digest128{});
    c.check("SHA-256 agrees, and has nothing left to cover",
            sum(zeroed).sha256 == sum(discarded).sha256 && sum(zeroed).bytes == 0 && sum({}).bytes != 0);
}

}  // namespace

int main() {
    return harness::guarded_main([] {
        for (const std::uint32_t ss : {512U, 4096U}) {
            const harness::TempDir tmp;
            const Case c(tmp, ss);
            mark_limits(c, ss);
            sector_limits(c, ss);
            fua_overlap(c);
            zero_writes(c);
        }
        std::printf("PASS parser\n");
    });
}
