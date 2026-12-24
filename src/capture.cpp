#include "capture.hpp"

#include <cstring>

#include <fcntl.h>
#include <unistd.h>

#include "block.hpp"
#include "log.hpp"

namespace powercut {

namespace {

constexpr std::uint64_t kDataSize = 64ULL << 20;
constexpr std::uint64_t kLogSize = 1ULL << 30;
constexpr milliseconds kPhaseTimeout{600'000};

void create_sparse(const fs::path& path, std::uint64_t size) {
    const Fd fd = open_or_throw(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (::ftruncate(fd.get(), static_cast<off_t>(size)) != 0) fail_errno("ftruncate " + path.string());
}

void require_ok(const Outcome& r, const std::string& what) {
    if (!r.ok()) throw Error(what + " " + r.describe() + "\n" + r.output);
}

}  // namespace

std::vector<std::string> Target::command(const std::string& phase, const fs::path& dir,
                                         const std::vector<std::string>& extra) const {
    std::vector<std::string> argv{program, phase, "--dir", dir.string()};
    argv.insert(argv.end(), extra.begin(), extra.end());
    argv.insert(argv.end(), args.begin(), args.end());
    return argv;
}

void capture(const fs::path& workdir, std::uint32_t sector_size, const Target& target) {
    remove_stale_devices();
    const fs::path mountpoint = workdir / "mnt";
    fs::create_directory(mountpoint);
    create_sparse(workdir / kDataImage, kDataSize);
    create_sparse(workdir / kLogImage, kLogSize);

    // Declaration order is teardown order in reverse: unmount, remove dm, detach loops.
    Loop data = Loop::attach(workdir / kDataImage, sector_size);
    Loop log = Loop::attach(workdir / kLogImage, 512);
    LogWritesDevice device("powercut-" + std::to_string(::getpid()), kDataSize, data, log);
    data.release_fd();
    log.release_fd();
    Mount mount;

    require_ok(run({"mkfs.ext4", "-q", "-F", "-b", "4096", "-E",
                    "nodiscard,lazy_itable_init=0,lazy_journal_init=0", device.path()}),
               "mkfs.ext4");
    device.mark("mkfs");
    if (const int e = mount.try_mount(device.path(), mountpoint, "commit=600"); e != 0)
        throw Error("mount " + device.path() + ": " + std::strerror(e));

    require_ok(run(target.command("setup", mountpoint), {.timeout = kPhaseTimeout}), "target setup");
    if (::syncfs(open_or_throw(mountpoint, O_RDONLY | O_DIRECTORY).get()) != 0) fail_errno("syncfs");
    device.mark("begin");

    const auto on_ack = [&](std::string_view message) {
        if (!message.starts_with("ack_")) throw Error("bad ack message: '" + std::string(message) + "'");
        (void)parse_u64(message.substr(4), "ack id");
        device.mark(message);
    };
    require_ok(run(target.command("workload", mountpoint), {.timeout = kPhaseTimeout, .on_ack = on_ack}),
               "target workload");
    device.mark("end");

    mount.unmount();
    device.require_still_logging();
    device.remove();
    data.detach();
    log.detach();
    fs::remove(mountpoint);
    write_capture_meta(workdir, kDataSize, sector_size);
}

}  // namespace powercut
