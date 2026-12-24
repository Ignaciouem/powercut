#include "hash.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

#if defined(__aarch64__)
#include <arm_neon.h>
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

namespace powercut {

namespace {

static_assert(std::endian::native == std::endian::little);

constexpr std::uint64_t P1 = 0x9E3779B185EBCA87ULL;
constexpr std::uint64_t P2 = 0xC2B2AE3D27D4EB4FULL;
constexpr std::uint64_t P3 = 0x165667B19E3779F9ULL;
constexpr std::uint64_t P4 = 0x85EBCA77C2B2AE63ULL;
constexpr std::uint64_t P5 = 0x27D4EB2F165667C5ULL;

template <typename T>
T load(const std::uint8_t* p) {
    T v;
    std::memcpy(&v, p, sizeof v);
    return v;
}

std::uint64_t round64(std::uint64_t acc, std::uint64_t input) {
    return std::rotl(acc + input * P2, 31) * P1;
}
std::uint64_t merge64(std::uint64_t acc, std::uint64_t v) { return (acc ^ round64(0, v)) * P1 + P4; }

constexpr std::array<std::uint32_t, 64> K{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

void sha256_portable(std::uint32_t* s, const std::uint8_t* p, std::size_t count) {
    for (; count > 0; --count, p += 64) {
        std::array<std::uint32_t, 64> w;
        for (std::size_t i = 0; i < 16; ++i) w[i] = __builtin_bswap32(load<std::uint32_t>(p + 4 * i));
        for (std::size_t i = 16; i < 64; ++i) {
            const auto s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const auto s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::array<std::uint32_t, 8> v;
        std::copy_n(s, 8, v.begin());
        for (std::size_t i = 0; i < 64; ++i) {
            const auto S1 = std::rotr(v[4], 6) ^ std::rotr(v[4], 11) ^ std::rotr(v[4], 25);
            const auto t1 = v[7] + S1 + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
            const auto S0 = std::rotr(v[0], 2) ^ std::rotr(v[0], 13) ^ std::rotr(v[0], 22);
            const auto t2 = S0 + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            v = {t1 + t2, v[0], v[1], v[2], v[3] + t1, v[4], v[5], v[6]};
        }
        for (std::size_t i = 0; i < 8; ++i) s[i] += v[i];
    }
}

#if defined(__aarch64__)
__attribute__((target("sha2"))) void sha256_armv8(std::uint32_t* s, const std::uint8_t* p, std::size_t count) {
    uint32x4_t abcd = vld1q_u32(s);
    uint32x4_t efgh = vld1q_u32(s + 4);
    for (; count > 0; --count, p += 64) {
        const uint32x4_t abcd0 = abcd;
        const uint32x4_t efgh0 = efgh;
        const auto word = [&](std::size_t i) { return vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16 * i))); };
        uint32x4_t w0 = word(0);
        uint32x4_t w1 = word(1);
        uint32x4_t w2 = word(2);
        uint32x4_t w3 = word(3);
#pragma clang loop unroll(full)
        for (std::size_t r = 0; r < 16; ++r) {
            const uint32x4_t wk = vaddq_u32(w0, vld1q_u32(&K[4 * r]));
            const uint32x4_t prev = abcd;
            abcd = vsha256hq_u32(abcd, efgh, wk);
            efgh = vsha256h2q_u32(efgh, prev, wk);
            const uint32x4_t next = vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3);
            w0 = w1;
            w1 = w2;
            w2 = w3;
            w3 = next;
        }
        abcd = vaddq_u32(abcd, abcd0);
        efgh = vaddq_u32(efgh, efgh0);
    }
    vst1q_u32(s, abcd);
    vst1q_u32(s + 4, efgh);
}
#endif

}  // namespace

std::uint64_t xxh64(const std::uint8_t* p, std::size_t len, std::uint64_t seed) {
    const std::uint8_t* const end = p + len;
    std::uint64_t h = 0;
    if (len >= 32) {
        std::uint64_t v1 = seed + P1 + P2;
        std::uint64_t v2 = seed + P2;
        std::uint64_t v3 = seed;
        std::uint64_t v4 = seed - P1;
        for (; end - p >= 32; p += 32) {
            v1 = round64(v1, load<std::uint64_t>(p));
            v2 = round64(v2, load<std::uint64_t>(p + 8));
            v3 = round64(v3, load<std::uint64_t>(p + 16));
            v4 = round64(v4, load<std::uint64_t>(p + 24));
        }
        h = std::rotl(v1, 1) + std::rotl(v2, 7) + std::rotl(v3, 12) + std::rotl(v4, 18);
        for (const auto v : {v1, v2, v3, v4}) h = merge64(h, v);
    } else {
        h = seed + P5;
    }
    h += len;
    for (; end - p >= 8; p += 8) h = std::rotl(h ^ round64(0, load<std::uint64_t>(p)), 27) * P1 + P4;
    if (end - p >= 4) {
        h = std::rotl(h ^ (load<std::uint32_t>(p) * P1), 23) * P2 + P3;
        p += 4;
    }
    for (; p < end; ++p) h = std::rotl(h ^ (*p * P5), 11) * P1;
    h = (h ^ (h >> 33)) * P2;
    h = (h ^ (h >> 29)) * P3;
    return h ^ (h >> 32);
}

bool is_all_zero(const std::uint8_t* data, std::size_t len) {
    return len == 0 || (data[0] == 0 && std::memcmp(data, data + 1, len - 1) == 0);
}

Digest128 sector_hash(std::uint64_t sector, const std::uint8_t* data, std::size_t len) {
    if (is_all_zero(data, len)) return {};
    const std::uint64_t position = (sector + 1) * P3;
    return {xxh64(data, len, position), xxh64(data, len, ~position)};
}

Sha256::Sha256()
    : state_{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19} {}

void Sha256::blocks(const std::uint8_t* p, std::size_t count) {
#if defined(__aarch64__)
    static const bool accelerated = (::getauxval(AT_HWCAP) & HWCAP_SHA2) != 0;
    if (accelerated) return sha256_armv8(state_.data(), p, count);
#endif
    sha256_portable(state_.data(), p, count);
}

void Sha256::update(const void* data, std::size_t len) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    const std::size_t used = length_ % 64;
    length_ += len;
    if (used > 0) {
        const std::size_t take = std::min(len, 64 - used);
        std::memcpy(buffer_.data() + used, p, take);
        p += take;
        len -= take;
        if (used + take < 64) return;
        blocks(buffer_.data(), 1);
    }
    blocks(p, len / 64);
    std::memcpy(buffer_.data(), p + len / 64 * 64, len % 64);
}

std::string Sha256::hex() {
    const std::uint64_t bits = __builtin_bswap64(length_ * 8);
    const std::array<std::uint8_t, 64> pad{0x80};
    update(pad.data(), 1 + (119 - length_ % 64) % 64);
    update(&bits, sizeof bits);
    std::string out;
    for (const std::uint32_t word : state_)
        for (int shift = 28; shift >= 0; shift -= 4) out += "0123456789abcdef"[(word >> shift) & 0xf];
    return out;
}

}  // namespace powercut
