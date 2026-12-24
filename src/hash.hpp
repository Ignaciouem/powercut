// Content hashes: an incremental 128-bit image hash (SPEC §5) and SHA-256.
#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace powercut {

struct Digest128 {
    std::uint64_t a = 0;
    std::uint64_t b = 0;
    Digest128& operator^=(const Digest128& o) {
        a ^= o.a;
        b ^= o.b;
        return *this;
    }
    auto operator<=>(const Digest128&) const = default;
};

struct Digest128Hash {
    std::size_t operator()(const Digest128& d) const { return static_cast<std::size_t>(d.a); }
};

std::uint64_t xxh64(const std::uint8_t* data, std::size_t len, std::uint64_t seed);
bool is_all_zero(const std::uint8_t* data, std::size_t len);

// Contribution of one sector to the image hash: zero for an all-zero sector, so a written
// zero and a never-written sector are the same.
Digest128 sector_hash(std::uint64_t sector, const std::uint8_t* data, std::size_t len);

class Sha256 {
public:
    Sha256();
    void update(const void* data, std::size_t len);
    std::string hex();  // finishes the hash

private:
    void blocks(const std::uint8_t* p, std::size_t count);
    std::array<std::uint32_t, 8> state_;
    std::array<std::uint8_t, 64> buffer_{};
    std::uint64_t length_ = 0;
};

}  // namespace powercut
