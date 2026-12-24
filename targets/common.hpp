// Shared by calibration targets. Implements the target contract in SPEC §7.
#pragma once

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

namespace target {

inline constexpr int kPass = 0;
inline constexpr int kError = 3;
inline constexpr int kViolation = 10;

[[noreturn]] inline void die(const std::string& what) {
    std::fprintf(stderr, "error: %s\n", what.c_str());
    std::exit(kError);
}

[[noreturn]] inline void die_errno(const std::string& what) {
    die(what + ": " + std::strerror(errno));
}

inline std::uint64_t parse_u64(const std::string& s) {
    if (s.empty() || s.find_first_not_of("0123456789") != std::string::npos) die("bad number: " + s);
    errno = 0;
    const std::uint64_t v = std::strtoull(s.c_str(), nullptr, 10);
    if (errno != 0) die_errno("bad number: " + s);
    return v;
}

// argv = <phase> (--key value)*
class Args {
public:
    Args(int argc, char** argv, std::initializer_list<std::string_view> allowed) {
        if (argc < 2) die("usage: <setup|workload|check> --dir D [--key value]...");
        phase_ = argv[1];
        for (int i = 2; i < argc; i += 2) {
            const std::string_view key = argv[i];
            bool known = false;
            for (const auto a : allowed) known = known || key == a;
            if (!known) die("unknown option: " + std::string(key));
            if (i + 1 >= argc) die("missing value for " + std::string(key));
            values_[std::string(key)] = argv[i + 1];
        }
    }
    const std::string& phase() const { return phase_; }
    const std::string& get(const std::string& key) const {
        const auto it = values_.find(key);
        if (it == values_.end()) die("missing option: " + key);
        return it->second;
    }
    std::string get_or(const std::string& key, const std::string& fallback) const {
        const auto it = values_.find(key);
        return it == values_.end() ? fallback : it->second;
    }
    std::uint64_t u64(const std::string& key) const { return parse_u64(get(key)); }

private:
    std::string phase_;
    std::map<std::string, std::string> values_;
};

inline void write_all(int fd, const void* data, std::size_t len) {
    const auto* p = static_cast<const char*>(data);
    while (len > 0) {
        const ssize_t n = ::write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            die_errno("write");
        }
        p += n;
        len -= static_cast<std::size_t>(n);
    }
}

// Blocks until the ack mark is in the dm-log-writes log.
class AckClient {
public:
    AckClient() {
        const char* fd = std::getenv("POWERCUT_ACK_FD");
        if (fd == nullptr) die("POWERCUT_ACK_FD is not set");
        fd_ = static_cast<int>(parse_u64(fd));
    }
    void ack(std::uint64_t id) const {
        const std::string msg = "ack_" + std::to_string(id) + "\n";
        write_all(fd_, msg.data(), msg.size());
        char reply = 0;
        ssize_t n = 0;
        do n = ::read(fd_, &reply, 1);
        while (n < 0 && errno == EINTR);
        if (n != 1 || reply != '+') die("ack " + std::to_string(id) + " was not confirmed");
    }

private:
    int fd_ = -1;
};

inline std::set<std::uint64_t> load_acked(const std::string& path) {
    std::ifstream in(path);
    if (!in) die("cannot open acked file " + path);
    std::set<std::uint64_t> ids;
    for (std::string line; std::getline(in, line);) ids.insert(parse_u64(line));
    if (in.bad()) die("cannot read acked file " + path);
    return ids;
}

class Verdict {
public:
    void violate(const char* cls, const std::string& id, const std::string& text) {
        std::printf("VIOLATION %s id=%s %s\n", cls, id.c_str(), text.c_str());
        failed_ = true;
    }
    void violate(const char* cls, std::uint64_t id, const std::string& text) {
        violate(cls, std::to_string(id), text);
    }
    static void info(const char* key, std::uint64_t value) {
        std::printf("INFO %s=%llu\n", key, static_cast<unsigned long long>(value));
    }
    int exit_code() const { return failed_ ? kViolation : kPass; }

private:
    bool failed_ = false;
};

inline std::uint64_t splitmix64(std::uint64_t& state) {
    std::uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

// Deterministic body for (seed, id, part): the checker recomputes it exactly.
inline std::vector<std::uint8_t> body(std::uint64_t seed, std::uint64_t id, std::uint64_t part,
                                      std::size_t min_len, std::size_t max_len) {
    std::uint64_t state = seed;
    state = splitmix64(state) ^ id;
    state = splitmix64(state) ^ part;
    std::vector<std::uint8_t> out(min_len + splitmix64(state) % (max_len - min_len + 1));
    for (auto& b : out) b = static_cast<std::uint8_t>(splitmix64(state) >> 56);
    return out;
}

}  // namespace target
