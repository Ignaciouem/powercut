#include "bundle.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "explore.hpp"

namespace powercut {

namespace {

constexpr const char* kMeta = "repro.meta";
constexpr const char* kExtents = "image.extents";
constexpr const char* kData = "image.data";
constexpr const char* kAcked = "acked";
constexpr std::uint64_t kBlock = 4096;
constexpr std::uint64_t kMaxText = 16ULL << 20;

// --- small helpers -------------------------------------------------------------------------

std::string sha256(std::initializer_list<std::string_view> parts) {
    Sha256 sha;
    for (const auto part : parts) sha.update(part.data(), part.size());
    return sha.hex();
}

// Regular files only: a bundle must not be able to make us wait on a FIFO or read a device.
std::string read_regular_file(const fs::path& path, std::uint64_t limit) {
    const Fd fd = open_or_throw(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    struct stat st {};
    if (::fstat(fd.get(), &st) != 0) fail_errno("fstat " + path.string());
    if (!S_ISREG(st.st_mode)) throw Error(path.string() + " is not a regular file");
    if (static_cast<std::uint64_t>(st.st_size) > limit) throw Error(path.string() + " is too large");
    std::string out(static_cast<std::size_t>(st.st_size), '\0');
    std::size_t have = 0;
    while (have < out.size()) {
        const ssize_t n = ::read(fd.get(), out.data() + have, out.size() - have);
        if (n < 0) fail_errno("read " + path.string());
        if (n == 0) throw Error(path.string() + " shrank while it was read");
        have += static_cast<std::size_t>(n);
    }
    return out;
}

// The file execvp() would run.
fs::path resolve_program(const std::string& program) {
    if (program.find('/') != std::string::npos) return program;
    const char* path = std::getenv("PATH");
    std::string_view rest = path != nullptr ? path : "/usr/bin:/bin";
    while (true) {
        const auto colon = rest.find(':');
        const fs::path candidate = fs::path(rest.substr(0, colon)) / program;
        if (::access(candidate.c_str(), X_OK) == 0) return candidate;
        if (colon == std::string_view::npos) throw Error("cannot find " + program + " in PATH");
        rest.remove_prefix(colon + 1);
    }
}

std::string program_digest(const std::string& program) {
    const fs::path path = resolve_program(program);
    std::ifstream in(path, std::ios::binary);
    Sha256 sha;
    std::array<char, 65536> buffer;
    while (in.read(buffer.data(), buffer.size()) || in.gcount() > 0) sha.update(buffer.data(), static_cast<std::size_t>(in.gcount()));
    if (!in.eof()) throw Error("cannot read " + path.string());
    return sha.hex();
}

// One word that a shell reads back as `s`, on one line whatever it contains.
std::string quoted(const std::string& s) {
    const auto safe = [](unsigned char c) {
        return std::isalnum(c) != 0 || std::string_view("_-./=:,+@%").find(static_cast<char>(c)) != std::string_view::npos;
    };
    if (!s.empty() && std::all_of(s.begin(), s.end(), safe)) return s;
    std::string out = "$'";
    for (const char c : s) {
        if (c == '\'' || c == '\\') {
            out += '\\';
            out += c;
        } else if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f) {
            std::array<char, 5> hex;
            std::snprintf(hex.data(), hex.size(), "\\x%02x", static_cast<unsigned>(static_cast<unsigned char>(c)));
            out += hex.data();
        } else {
            out += c;
        }
    }
    return out + "'";
}

std::string id_text(const Violation& v) { return v.id ? std::to_string(*v.id) : "-"; }

// --- reports -------------------------------------------------------------------------------

// The fields of the n-th violation line.
Fields nth_violation(const fs::path& report, std::uint64_t n) {
    std::ifstream in(report);
    if (!in) throw Error("cannot read " + report.string());
    Fields found;
    std::string last;
    std::uint64_t seen = 0;
    for (std::string line; std::getline(in, line); last = line) {
        if (!line.starts_with("violation ") || ++seen != n) continue;
        const auto detail = line.find(" detail=");
        if (detail == std::string::npos) throw Error(report.string() + ": malformed violation: " + line);
        std::string fields = line.substr(10, detail - 10);
        std::replace(fields.begin(), fields.end(), ' ', '\n');
        found = parse_fields(fields, report.string());
        for (const char* key : {"class", "id", "state", "strategy", "dropped", "torn", "late", "sha256"})
            if (!found.contains(key)) throw Error(report.string() + ": violation has no " + key);
    }
    if (last != "complete=1") throw Error(report.string() + " is not a complete report");
    if (found.empty()) throw Error(report.string() + " has " + std::to_string(seen) + " violations, not " + std::to_string(n));
    return found;
}

// --- bundles -------------------------------------------------------------------------------

struct Bundle {
    Fields meta;
    std::uint64_t data_size = 0;
    std::uint32_t sector_size = 0;
    std::vector<Extent> extents;
    std::string data, acked;
};

// image.extents, accepted only in the exact form that describe() writes.
std::vector<Extent> parse_extents(const std::string& text, std::uint64_t data_size) {
    const Error bad("image.extents is malformed");
    std::vector<Extent> out;
    std::string_view rest = text;
    std::uint64_t end = 0;
    for (bool header = true; !rest.empty(); header = false) {
        const auto nl = rest.find('\n');
        const auto line = rest.substr(0, nl);
        const auto space = line.find(' ');
        if (nl == std::string_view::npos || space == std::string_view::npos) throw bad;
        rest.remove_prefix(nl + 1);
        const Extent e{parse_u64(line.substr(0, space), "image.extents"), parse_u64(line.substr(space + 1), "image.extents")};
        if (header) continue;  // checked below, by writing it again
        if (e.offset % kBlock != 0 || e.length % kBlock != 0 || e.length == 0) throw Error("image.extents: unaligned extent");
        if (!out.empty() && e.offset <= end) throw Error("image.extents: extents overlap, touch or are out of order");
        if (e.offset >= data_size || e.length > data_size - e.offset) throw Error("image.extents: extent past the end of the device");
        out.push_back(e);
        end = e.offset + e.length;
    }
    if (describe(data_size, out) != text) throw bad;
    return out;
}

Bundle read_bundle(const fs::path& dir) {
    Bundle b;
    const std::string meta = read_regular_file(dir / kMeta, kMaxText);
    if (!meta.starts_with("repro_meta=1\n")) throw Error("not a bundle, or an unknown version: " + dir.string());
    if (!meta.ends_with("\ncomplete=1\n")) throw Error("repro.meta is truncated");
    b.meta = parse_fields(meta, kMeta);
    for (const char* key : {"fs", "sector_size", "data_size_bytes", "sha256", "bytes", "acked_sha256", "class", "id", "target_sha256"})
        if (!b.meta.contains(key)) throw Error(std::string("repro.meta has no ") + key);

    (void)filesystem(b.meta.at("fs"));
    const auto ss = parse_u64(b.meta.at("sector_size"), "sector_size");
    if (ss != 512 && ss != 4096) throw Error("repro.meta: unsupported sector_size " + std::to_string(ss));
    b.sector_size = static_cast<std::uint32_t>(ss);
    b.data_size = parse_u64(b.meta.at("data_size_bytes"), "data_size_bytes");
    if (b.data_size == 0 || b.data_size > kMaxDataSize || b.data_size % kBlock != 0) throw Error("repro.meta: bad data_size_bytes");

    const std::string extents = read_regular_file(dir / kExtents, kMaxText);
    b.extents = parse_extents(extents, b.data_size);
    b.data = read_regular_file(dir / kData, b.data_size);
    b.acked = read_regular_file(dir / kAcked, kMaxText);
    std::uint64_t total = 0;
    for (const Extent& e : b.extents) total += e.length;
    if (b.data.size() != total || parse_u64(b.meta.at("bytes"), "bytes") != total) throw Error("image.data has the wrong size");
    if (sha256({extents, b.data}) != b.meta.at("sha256")) throw Error("the image does not match its sha256");
    if (sha256({b.acked}) != b.meta.at("acked_sha256")) throw Error("acked does not match its sha256");
    return b;
}

}  // namespace

void export_bundle(const fs::path& workdir, const ExportOptions& options, const Checker& checker) {
    fs::path out = fs::absolute(options.out).lexically_normal();
    if (!out.has_filename()) out = out.parent_path();  // "B/"
    if (fs::exists(fs::symlink_status(out))) throw Error(out.string() + " already exists");
    const Log log(workdir);
    const std::optional<Fields> reported =
        options.report ? std::optional(nth_violation(*options.report, options.violation)) : std::nullopt;
    const std::string descriptor = reported ? reported->at("state") : *options.state;
    const State state = parse_state(log, descriptor);

    DurableImage image(log);
    image.move_to(state.k);
    const DurableImage::Overlay overlay(image, state);
    const DurableImage::Content content = image.content();
    const std::string digest = sha256({content.extents, content.data});
    if (reported && digest != reported->at("sha256"))
        throw Error("state " + descriptor + " is not the reported image: the report is from another capture");

    const Result result = Replayer(log, checker, workdir, "repro").replay(state);
    if (!result.error.empty()) throw Error("state " + descriptor + ": " + result.error);
    if (result.violations.empty()) throw Error("state " + descriptor + " does not violate anything");
    const Violation v = result.verdict();
    if (reported && (v.cls != reported->at("class") || id_text(v) != reported->at("id")))
        throw Error("state " + descriptor + " now gives " + v.cls + " id=" + id_text(v) + ", but the report says " +
                    reported->at("class") + " id=" + reported->at("id"));
    const Explanation why = reported ? Explanation{reported->at("dropped"), reported->at("torn"), reported->at("late")}
                                     : explain(log, checker, workdir, state);

    std::string args;
    for (const auto& a : checker.target.args) args += (args.empty() ? "" : " ") + quoted(a);
    const std::string acked = acked_file(log.acks_before(state.k));
    const std::vector<std::pair<const char*, std::string>> meta{
        {"repro_meta", "1"},
        {"fs", log.meta().fs},
        {"sector_size", std::to_string(log.sector_size())},
        {"data_size_bytes", std::to_string(log.data_size())},
        {"sha256", digest},
        {"bytes", std::to_string(content.data.size())},
        {"acked_sha256", sha256({acked})},
        {"class", v.cls},
        {"id", id_text(v)},
        {"detail", v.text},
        {"state", descriptor},
        {"k", std::to_string(state.k)},
        {"mark", log.last_mark_before(state.k)},
        {"strategy", reported ? reported->at("strategy") : "-"},
        {"dropped", why.dropped},
        {"torn", why.torn},
        {"late", why.late},
        {"fsck", checker.fsck ? "1" : "0"},
        {"kernel", log.meta().kernel},
        {"mkfs", log.meta().mkfs},
        {"target", quoted(fs::path(checker.target.program).filename().string())},
        {"target_args", args},
        {"target_sha256", program_digest(checker.target.program)},
        {"complete", "1"}};
    std::string text;
    for (const auto& [key, value] : meta) text += std::string(key) + '=' + value + '\n';

    // Written next to its final place and renamed, so an incomplete bundle never has the final name.
    const fs::path temporary = out.string() + ".tmp." + std::to_string(::getpid());
    if (!fs::create_directory(temporary)) throw Error(temporary.string() + " already exists");
    try {
        write_file(temporary / kExtents, content.extents);
        write_file(temporary / kData, content.data);
        write_file(temporary / kAcked, acked);
        write_file(temporary / kMeta, text);
        fs::rename(temporary, out);
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(temporary, ignored);
        throw;
    }
}

int run_bundle(const fs::path& bundle, const Checker& checker) {
    // Everything is read once, here. From now on the bundle can neither change nor be changed.
    const Bundle b = read_bundle(bundle);
    const std::string digest = program_digest(checker.target.program);

    const Workdir workdir(fs::path(kScratch) / ("repro-" + std::to_string(::getpid())));
    if (free_bytes(workdir.path()) < b.data.size() + 2 * kHeadroom) throw Error("not enough space in " + workdir.path().string());
    const Result result = [&] {
        Sandbox sandbox(filesystem(b.meta.at("fs")), b.data_size, b.sector_size, checker, workdir.path(), "repro");
        return sandbox.judge(b.acked, [&](int fd) {
            std::size_t at = 0;
            for (const Extent& e : b.extents) {
                pwrite_all(fd, b.data.data() + at, e.length, e.offset);
                at += e.length;
            }
        });
    }();
    if (!result.error.empty()) throw Error(result.error);

    const bool violated = !result.violations.empty();
    const Violation v = violated ? result.verdict() : Violation{"-", std::nullopt, "-"};
    const bool same = violated && v.cls == b.meta.at("class") && id_text(v) == b.meta.at("id");
    std::printf("repro_result=1\nreproduced=%d\nclass=%s\nid=%s\nsha256=%s\ndetail=%s\ntarget_match=%d\ncomplete=1\n",
                same ? 1 : 0, v.cls.c_str(), id_text(v).c_str(), b.meta.at("sha256").c_str(), v.text.c_str(),
                digest == b.meta.at("target_sha256") ? 1 : 0);
    if (!violated) return kExitClean;
    return same ? kExitViolations : kExitDifferent;
}

}  // namespace powercut
