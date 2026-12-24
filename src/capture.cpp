#include "capture.hpp"

#include <cstring>

#include <fcntl.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "block.hpp"
#include "log.hpp"

namespace powercut {

namespace {

constexpr std::uint64_t kLogSize = 1ULL << 30;
constexpr milliseconds kPhaseTimeout{600'000};

void require_ok(const Outcome& r, const std::string& what) {
    if (!r.ok()) throw Error(what + " " + r.describe() + "\n" + r.output);
}

std::string first_line_of(const std::vector<std::string>& argv) {
    const Outcome r = run(argv);
    require_ok(r, argv.front());
    return r.output.substr(0, r.output.find('\n'));
}

std::string kernel_release() {
    struct utsname name {};
    if (::uname(&name) != 0) fail_errno("uname");
    return name.release;
}

}  // namespace

std::vector<std::string> Target::command(const std::string& phase, const fs::path& dir,
                                         const std::vector<std::string>& extra) const {
    std::vector<std::string> argv{program, phase, "--dir", dir.string()};
    argv.insert(argv.end(), extra.begin(), extra.end());
    argv.insert(argv.end(), args.begin(), args.end());
    return argv;
}

void capture(const fs::path& workdir, const CaptureOptions& options, const Target& target) {
    const Filesystem& fs_under_test = filesystem(options.fs);
    CaptureMeta meta{.data_size = options.data_size != 0 ? options.data_size : fs_under_test.default_data_size,
                     .sector_size = options.sector_size,
                     .fs = options.fs,
                     .mkfs = first_line_of(fs_under_test.mkfs_version),
                     .kernel = kernel_release()};
    remove_stale_devices();
    const fs::path mountpoint = workdir / "mnt";
    fs::create_directory(mountpoint);
    create_sparse(workdir / kDataImage, meta.data_size);
    create_sparse(workdir / kLogImage, kLogSize);

    // Declaration order is teardown order in reverse: unmount, remove dm, detach loops.
    Loop data = Loop::attach(workdir / kDataImage, meta.sector_size);
    Loop log = Loop::attach(workdir / kLogImage, 512);
    LogWritesDevice device("powercut-" + std::to_string(::getpid()), meta.data_size, data, log);
    data.release_fd();
    log.release_fd();
    Mount mount;

    auto mkfs = fs_under_test.mkfs;
    mkfs.push_back(device.path());
    require_ok(run(mkfs), mkfs.front());
    device.mark("mkfs");
    const auto mounted = Clock::now();
    if (const int e = mount.try_mount(device.path(), mountpoint, fs_under_test.name, fs_under_test.capture_options); e != 0)
        throw Error("mount " + device.path() + " as " + fs_under_test.name + ": " + std::strerror(e));
    meta.flusher_ms = static_cast<std::uint64_t>(fs_under_test.flusher_interval().count());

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
    meta.mounted_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<milliseconds>(Clock::now() - mounted).count());
    if (meta.mounted_ms >= meta.flusher_ms)
        throw Error("the workload kept " + fs_under_test.name + " mounted for " + std::to_string(meta.mounted_ms) +
                    " ms, but a kernel thread flushes on its own after " + std::to_string(meta.flusher_ms) +
                    " ms, which the crash-state model does not allow");

    mount.unmount();
    device.flush();
    device.require_still_logging();
    device.remove();
    data.detach();
    log.detach();
    fs::remove(mountpoint);
    write_capture_meta(workdir, meta);
}

}  // namespace powercut
