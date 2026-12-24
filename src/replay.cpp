#include "replay.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sstream>

#include <fcntl.h>

namespace powercut {

namespace {

constexpr milliseconds kCheckTimeout{30'000};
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

// What ext4 returns for an image it judges damaged. Anything else is our environment.
bool means_damaged(int error) {
    return error == EUCLEAN || error == EBADMSG || error == EINVAL || error == EIO;
}

}  // namespace

Replayer::Replayer(const Log& log, const Target& target, const fs::path& workdir, const std::string& tag)
    : log_(log), target_(target), workdir_(workdir), backing_{workdir / (tag + ".img")},
      mountpoint_{workdir / (tag + ".mnt")}, acked_{workdir / (tag + ".acked")}, image_(log),
      file_(create_sparse(backing_.path, log.data_size())), loop_(Loop::attach(backing_.path, log.sector_size())) {
    fs::create_directory(mountpoint_.path);
}

Result Replayer::replay(const State& state) {
    Result result;
    result.k_checked = state.k;
    // The device still caches the previous state. Drop that before replacing the file under it, and
    // again afterwards in case something read the device in between.
    Stopwatch watch;
    loop_.drop_cache();
    result.timings[Phase::flush] = watch.lap();
    image_.move_to(state.k);
    const DurableImage::Overlay overlay(image_, state);
    if (::fallocate(file_.get(), FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, static_cast<off_t>(log_.data_size())) != 0)
        fail_errno("empty " + backing_.path.string());
    image_.write_to(file_.get());
    if (acked_k_ != state.k) {
        std::string ids;
        for (const auto id : log_.acks_before(state.k)) ids += std::to_string(id) + '\n';
        write_file(acked_.path, ids);
        acked_k_ = state.k;
    }
    result.timings[Phase::write] = watch.lap();
    loop_.drop_cache();
    result.timings[Phase::flush] += watch.lap();

    judge(result);
    watch.lap();
    if (!result.violations.empty()) result.sum = image_.sum();
    result.timings[Phase::hash] = watch.lap();
    return result;
}

void Replayer::judge(Result& result) {
    const auto damaged = [&](const std::string& text) {
        // A full tmpfs looks like a damaged filesystem. Do not blame ext4 for it.
        if (free_bytes(workdir_) < log_.data_size()) throw Error("out of space in " + workdir_.string());
        result.violations.push_back({"fs", std::nullopt, text});
    };

    Stopwatch watch;
    Mount mount;
    if (const int e = mount.try_mount(loop_.device(), mountpoint_.path, ""); e != 0) {
        if (!means_damaged(e)) throw Error("mount " + loop_.device() + ": " + std::strerror(e));
        damaged("ext4 does not mount: " + std::string(std::strerror(e)));
        return;
    }
    result.timings[Phase::mount] = watch.lap();

    run_check(result);
    result.timings[Phase::check] = watch.lap();

    const std::string errors = read_small_file("/sys/fs/ext4/" + loop_.name() + "/errors_count");
    if (errors != "0\n") damaged("ext4 recorded errors: " + errors.substr(0, errors.find('\n')));
    mount.unmount();
    result.timings[Phase::umount] = watch.lap();
}

void Replayer::run_check(Result& result) {
    const auto r = run(target_.command("check", mountpoint_.path, {"--acked", acked_.path.string()}), {.timeout = kCheckTimeout});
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

}  // namespace powercut
