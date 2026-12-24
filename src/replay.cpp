#include "replay.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sstream>

#include <fcntl.h>

namespace powercut {

namespace {

constexpr milliseconds kCheckTimeout{30'000};
constexpr milliseconds kFsckTimeout{60'000};
constexpr int kCheckPass = 0;
constexpr int kCheckViolation = 10;

class Stopwatch {
public:
    std::uint64_t lap() {
        const auto now = Clock::now();
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(now - std::exchange(last_, now)).count());
    }

private:
    Clock::time_point last_ = Clock::now();
};

}  // namespace

Violation Result::verdict() const {
    Violation v = violations.front();
    for (const Violation& other : violations)
        if (other.cls == v.cls && other.id && (!v.id || *other.id < *v.id)) v.id = other.id;
    return v;
}

std::string acked_file(const std::vector<std::uint64_t>& ids) {
    std::string text;
    for (const auto id : ids) text += std::to_string(id) + '\n';
    return text;
}

// --- Sandbox -------------------------------------------------------------------------------

Sandbox::Sandbox(const Filesystem& type, std::uint64_t data_size, std::uint32_t sector_size, const Checker& checker,
                 const fs::path& workdir, const std::string& tag)
    : type_(type), data_size_(data_size), checker_(checker), workdir_(workdir), backing_{workdir / (tag + ".img")},
      mountpoint_{workdir / (tag + ".mnt")}, acked_{workdir / (tag + ".acked")},
      file_(create_sparse(backing_.path, data_size)), loop_(Loop::attach(backing_.path, sector_size)) {
    fs::create_directory(mountpoint_.path);
}

Result Sandbox::judge(const std::string& acked, const std::function<void(int)>& fill) {
    Result result;
    // The device still caches the previous state. Drop that before replacing the file under it, and
    // again afterwards in case something read the device in between.
    Stopwatch watch;
    loop_.drop_cache();
    result.timings[Phase::flush] = watch.lap();
    if (::fallocate(file_.get(), FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, static_cast<off_t>(data_size_)) != 0)
        fail_errno("empty " + backing_.path.string());
    fill(file_.get());
    if (acked_content_ != acked) {
        write_file(acked_.path, acked);
        acked_content_ = acked;
    }
    result.timings[Phase::write] = watch.lap();
    loop_.drop_cache();
    result.timings[Phase::flush] += watch.lap();

    if (const std::string damage = recover(result); !damage.empty()) {
        // A full tmpfs looks like a damaged filesystem. Do not blame the filesystem for it.
        if (free_bytes(workdir_) < kHeadroom) throw Error("out of space in " + workdir_.string());
        result.violations.insert(result.violations.begin(), {"fs", std::nullopt, damage});
        result.error.clear();  // it explains whatever the target ran into
    }
    return result;
}

std::string Sandbox::recover(Result& result) {
    Stopwatch watch;
    Mount mount;
    if (const int e = mount.try_mount(loop_.device(), mountpoint_.path, type_.name, type_.replay_options); e != 0) {
        if (!means_damaged(e)) throw Error("mount " + loop_.device() + " as " + type_.name + ": " + std::strerror(e));
        return type_.name + " does not mount: " + std::strerror(e);
    }
    result.timings[Phase::mount] = watch.lap();

    run_target_check(result);
    result.timings[Phase::check] = watch.lap();

    std::string damage =
        type_.kernel_errors(open_or_throw(mountpoint_.path, O_RDONLY | O_DIRECTORY).get(), loop_.name());
    mount.unmount();
    result.timings[Phase::umount] = watch.lap();

    if (damage.empty() && checker_.fsck) damage = run_fsck();
    result.timings[Phase::fsck] = watch.lap();
    return damage;
}

void Sandbox::run_target_check(Result& result) {
    const auto r = run(checker_.target.command("check", mountpoint_.path, {"--acked", acked_.path.string()}),
                       {.timeout = kCheckTimeout});
    std::istringstream lines(r.output);
    for (std::string line; std::getline(lines, line);) {
        std::istringstream in(line);
        std::string word;
        in >> word;
        if (word == "INFO") {
            in >> word;
            const auto eq = word.find('=');
            if (eq == std::string::npos) throw Error("malformed check output: " + line);
            result.info.emplace_back(word.substr(0, eq), parse_u64(word.substr(eq + 1), "INFO value"));
        } else if (word == "VIOLATION") {
            Violation v;
            std::string id;
            in >> v.cls >> id;
            std::getline(in >> std::ws, v.text);
            if ((v.cls != "durability" && v.cls != "atomicity" && v.cls != "integrity") || !id.starts_with("id="))
                throw Error("malformed check output: " + line);
            if (id != "id=-") v.id = parse_u64(id.substr(3), "violation id");
            result.violations.push_back(std::move(v));
        }
    }
    const bool expected = !r.signaled && !r.timed_out &&
                          (result.violations.empty() ? r.code == kCheckPass : r.code == kCheckViolation);
    if (!expected) {
        result.error = "target check " + r.describe() + " with " + std::to_string(result.violations.size()) +
                       " violations reported\n" + r.output;
        result.violations.clear();
    }
}

std::string Sandbox::run_fsck() {
    // The tool reads through the block device's page cache, the filesystem did not write through
    // it. Drop it, so that the tool sees what unmount left on the device.
    loop_.drop_cache();
    auto argv = type_.fsck;
    argv.push_back(loop_.device());
    const Outcome r = run(argv, {.timeout = kFsckTimeout});
    if (r.ok()) return {};
    if (r.signaled || r.timed_out || !type_.fsck_found_damage(r.code))
        throw Error(argv.front() + " " + r.describe() + "\n" + r.output);
    std::string what = argv.front() + " " + r.describe();
    std::istringstream lines(r.output);
    for (std::string line; std::getline(lines, line);) {
        const bool noise = line.find_first_not_of(" \t") == std::string::npos ||
                           std::any_of(type_.fsck_noise.begin(), type_.fsck_noise.end(),
                                       [&](const std::string& prefix) { return line.starts_with(prefix); });
        if (!noise) return what + ": " + line;
    }
    return what;
}

// --- Replayer ------------------------------------------------------------------------------

Replayer::Replayer(const Log& log, const Checker& checker, const fs::path& workdir, const std::string& tag)
    : log_(log), image_(log), sandbox_(log.filesystem(), log.data_size(), log.sector_size(), checker, workdir, tag) {}

Result Replayer::replay(const State& state) {
    Stopwatch watch;
    image_.move_to(state.k);
    const DurableImage::Overlay overlay(image_, state);
    const auto prepared = watch.lap();
    Result result = sandbox_.judge(acked_file(log_.acks_before(state.k)), [&](int fd) { image_.write_to(fd); });
    result.k_checked = state.k;
    result.timings[Phase::write] += prepared;
    watch.lap();
    if (!result.violations.empty()) result.sum = image_.sum();
    result.timings[Phase::hash] = watch.lap();
    return result;
}

}  // namespace powercut
