#include "filesystem.hpp"

#include <array>
#include <cerrno>
#include <cstring>

#include <linux/btrfs.h>
#include <linux/types.h>
#include <sys/ioctl.h>
#include <sys/statvfs.h>
#include <unistd.h>

namespace powercut {

namespace {

// struct xfs_fsop_geom, version 5. The kernel does not export XFS ioctls in its uapi headers.
struct XfsGeometry {
    __u32 sizes[8];
    __u64 blocks[4];
    __u8 uuid[16];
    __u32 stripe[2];
    __s32 version;
    __u32 flags;
    __u32 more_sizes[4];
    __u32 sick;     // metadata the kernel found to be corrupt
    __u32 checked;
    __u64 reserved[17];
};
static_assert(sizeof(XfsGeometry) == 256);
constexpr unsigned long kXfsGeometry = _IOR('X', 126, XfsGeometry);

milliseconds commit_interval() { return milliseconds{600'000}; }  // commit=600

milliseconds xfs_log_interval() {
    auto text = read_small_file("/proc/sys/fs/xfs/xfssyncd_centisecs");
    if (!text.empty() && text.back() == '\n') text.pop_back();
    return milliseconds{static_cast<std::int64_t>(parse_u64(text, "fs.xfs.xfssyncd_centisecs") * 10)};
}

std::string forced_read_only(int root) {
    struct statvfs st {};
    if (::fstatvfs(root, &st) != 0) fail_errno("fstatvfs");
    return (st.f_flag & ST_RDONLY) != 0 ? "the kernel made it read-only" : "";
}

std::string ext4_errors(int root, const std::string& loop_name) {
    const std::string count = read_small_file("/sys/fs/ext4/" + loop_name + "/errors_count");
    if (count != "0\n") return "ext4 recorded errors: " + count.substr(0, count.find('\n'));
    return forced_read_only(root);
}

std::string xfs_errors(int root, const std::string&) {
    if (::syncfs(root) != 0) return "xfs shut down: " + std::string(std::strerror(errno));
    XfsGeometry geometry{};
    if (::ioctl(root, kXfsGeometry, &geometry) != 0) fail_errno("XFS_IOC_FSGEOMETRY");
    if (geometry.sick != 0) return "xfs reports sick metadata: " + std::to_string(geometry.sick);
    return forced_read_only(root);
}

std::string btrfs_errors(int root, const std::string&) {
    constexpr std::array<const char*, BTRFS_DEV_STAT_VALUES_MAX> kNames{"write", "read", "flush", "corruption",
                                                                        "generation"};
    btrfs_ioctl_get_dev_stats stats{};
    stats.devid = 1;
    stats.nr_items = BTRFS_DEV_STAT_VALUES_MAX;
    if (::ioctl(root, BTRFS_IOC_GET_DEV_STATS, &stats) != 0) fail_errno("BTRFS_IOC_GET_DEV_STATS");
    for (std::size_t i = 0; i < kNames.size(); ++i)
        if (stats.values[i] != 0) return "btrfs counted " + std::string(kNames[i]) + " errors: " + std::to_string(stats.values[i]);
    return forced_read_only(root);
}

const std::array<Filesystem, 3> kFilesystems{{
    {.name = "ext4",
     .default_data_size = 64ULL << 20,
     .mkfs = {"mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "nodiscard,lazy_itable_init=0,lazy_journal_init=0"},
     .mkfs_version = {"mkfs.ext4", "-V"},
     .capture_options = "commit=600",
     .replay_options = "",
     .flusher_interval = commit_interval,
     .kernel_errors = ext4_errors,
     .fsck = {"e2fsck", "-fn"},  // -f: a freshly replayed filesystem is marked clean and would be skipped
     .fsck_found_damage = [](int code) { return (code & 4) != 0; },
     .fsck_noise = {"e2fsck ", "Pass "}},
    {.name = "xfs",
     .default_data_size = 300ULL << 20,
     .mkfs = {"mkfs.xfs", "-q", "-f", "-K"},
     .mkfs_version = {"mkfs.xfs", "-V"},
     .capture_options = "nodiscard",
     .replay_options = "nouuid,nodiscard",
     .flusher_interval = xfs_log_interval,
     .kernel_errors = xfs_errors,
     .fsck = {"xfs_repair", "-n"},
     .fsck_found_damage = [](int code) { return code == 1 || code == 2; },  // 2: the log is still dirty
     .fsck_noise = {"Phase ", "        - "}},
    {.name = "btrfs",
     .default_data_size = 128ULL << 20,
     .mkfs = {"mkfs.btrfs", "-q", "-f", "-K"},
     .mkfs_version = {"mkfs.btrfs", "--version"},
     .capture_options = "commit=600,nodiscard",
     .replay_options = "commit=600,nodiscard",
     .flusher_interval = commit_interval,
     .kernel_errors = btrfs_errors,
     .fsck = {"btrfs", "check", "--readonly", "--check-data-csum"},
     .fsck_found_damage = [](int code) { return code == 1; },
     .fsck_noise = {"Opening filesystem", "Checking filesystem", "UUID:", "["}},
}};

}  // namespace

const Filesystem& filesystem(std::string_view name) {
    for (const Filesystem& f : kFilesystems)
        if (f.name == name) return f;
    throw Error("unsupported filesystem: '" + std::string(name) + "' (ext4, xfs or btrfs)");
}

bool means_damaged(int mount_errno) {
    return mount_errno == EUCLEAN || mount_errno == EBADMSG || mount_errno == EINVAL || mount_errno == EIO;
}

}  // namespace powercut
