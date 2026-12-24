# powercut: specification

Status: Phase 1 (§0 to §9) approved 2026-12-24 and implemented in `src/`. Phase 2A (§10) approved and implemented 2026-12-25.
Platform: Ubuntu 26.04 LTS arm64, kernel 7.0, in the Lima VM `linux-lab` (§9).
Kernel facts are from `drivers/md/dm-log-writes.c` (target 1.1.0; identical in 7.0 and mainline), `drivers/md/dm.c`, `fs/ext4/fsync.c`, `fs/jbd2/`.
Numbers marked *(budget)* are targets, not measurements.

## 0. Where this deviates from the brief

| # | Brief | Spec | Why |
|---|---|---|---|
| 0.1 | Dedup by image hash; never replay an identical image twice | Same, but each unique image is checked against the **largest** ack set of any crash point that produces it (§5) | An ack mark does not change the disk. The images just before and just after `ack_7` are identical. Keeping the first-seen ack set would discard exactly the state that exposes `ack_before_sync`. |
| 0.2 | Mutant 2 drops the dir fsync after creating/renaming | Mutant 2 drops it after **rename** | On journaled ext4, `fdatasync()` of a newly created file commits the transaction that holds its dirent, so the create-only mutant is not a bug there and cannot be caught. A rename after that sync lands in a later, uncommitted transaction. |
| 0.3 | Write is durable if completed before a FLUSH | Durable if logged in a flush group whose FLUSH completed (§3) | Log order is not completion order: marks and FUA writes overtake plain writes that completed earlier. |

## 1. On-disk log format

All integers little-endian, decoded bytewise. `SS` = `super.sectorsize` = logical block size of the **data** device (512 or 4096).
`sector` and `nr_sectors` are in units of `SS`, not 512.

Super, at byte 0, occupying one `SS`:

| Off | Size | Field | Accept |
|---|---|---|---|
| 0 | 8 | magic | `0x6a736677736872` |
| 8 | 8 | version | `1` |
| 16 | 8 | nr_entries | `>= 1` |
| 24 | 4 | sectorsize | `512` or `4096` |
| 28 | 4 | struct padding | ignore (uninitialised kernel stack) |

Entry header, occupying one `SS`:

| Off | Size | Field |
|---|---|---|
| 0 | 8 | sector |
| 8 | 8 | nr_sectors |
| 16 | 8 | flags |
| 24 | 8 | data_len |
| 32 | data_len | mark label, MARK only, not NUL-terminated |

| Flag | Bit | Payload after header |
|---|---|---|
| FLUSH | `1<<0` | none (`nr_sectors == 0`) |
| FUA | `1<<1` | `nr_sectors * SS` |
| DISCARD | `1<<2` | **none**, though `nr_sectors > 0` |
| MARK | `1<<3` | none; label is inside the header sector |
| METADATA | `1<<4` | hint from `REQ_META`; no effect on the model |

Walk:

```
off = SS
repeat nr_entries:
    e = header(off); off += SS
    if !(e.flags & DISCARD): payload = [off, off + e.nr_sectors*SS); off += e.nr_sectors*SS
```

Reject the whole capture (exit 2, naming entry index and byte offset) if any of these holds:

- super fails the Accept column, or any read passes end of file
- `capture.meta` is missing or malformed, its `sector_size` differs from `SS`, or `data_size_bytes` is not a positive multiple of `SS`
- `flags & ~0x1f`
- MARK combined with another flag, `nr_sectors != 0`, `data_len` outside `1..SS-33` (the kernel truncates labels to that), or a label character outside `[A-Za-z0-9_.-]`
- FLUSH with `nr_sectors != 0`. dm core splits PREFLUSH+data into an empty flush followed by the data write, so this never reaches the target
- DISCARD combined with FLUSH or FUA
- non-MARK with `data_len != 0`
- non-MARK, non-FLUSH with `nr_sectors == 0`
- `(sector + nr_sectors) * SS > data_size_bytes` (from `capture.meta`), checked without overflow
- last entry is not MARK `dm-log-writes-end`. This is how a log that ran out of space or hit an I/O error shows up: the target silently stops logging
- `mkfs`, `begin` or `end` mark missing, duplicated or out of order

Read rules: parse only after `dmsetup remove` returns (`nr_entries` is rewritten only on FUA and MARK, and the log thread is asynchronous). Read the log's **backing file**, not `/dev/loopN`, whose page cache dm bypasses.

## 2. Capture

1. Block SIGINT, SIGTERM, SIGHUP (§2.2). `unshare(CLONE_NEWNS)`, then **immediately** `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`. Ubuntu's `/` is `MS_SHARED`; without this, mounts propagate to the host and survive SIGKILL.
2. Create sparse `data.img` (64 MiB) and `log.img` (1 GiB) in the workdir (default `/tmp/powercut/run-<pid>`). Refuse (exit 2) a workdir that is not on tmpfs: images and mount points must never land on the VirtioFS share.
3. Loop-attach both (§2.1). Data dev logical block size = `--sector-size`; log dev = 512.
4. `dmsetup create powercut-<pid> --table "0 <512B sectors> log-writes <data> <log>"`. dm now holds both loops; close their fds.
5. Preflight, fail if either is false: `/sys/block/dm-N/queue/write_cache` is `write back`; `/sys/block/dm-N/queue/fua` is `1`. Otherwise the block layer strips flushes before dm sees them.
6. `mkfs.ext4 -b 4096 -E nodiscard,lazy_itable_init=0,lazy_journal_init=0`; mark `mkfs`.
7. Mount at `<workdir>/mnt`: `noatime,commit=600`. The long commit interval removes jbd2's timer as a concurrent flusher (§3, A1).
8. Run target `setup`; `syncfs`; mark `begin`.
9. Run target `workload`; each ack inserts mark `ack_<id>`; on exit 0, mark `end`.
10. Unmount; `fsync` the dm device (below); check `dmsetup status` has no `logging_disabled`; `dmsetup remove --retry` (udev may briefly hold the device); wait for both loops to detach.
11. Write `capture.meta` to a temporary name and rename it. It is last, so its presence means the capture is complete.

**Why the `fsync` in step 10.** The target's destructor puts writes that were never flushed at the **head** of its logging queue (`list_splice_init(&unflushed_blocks, &logging_blocks)` in `log_writes_dtr`). If its thread still has entries queued, those writes are logged before entries that really came first: the log is rejected, or worse, accepted with the wrong order. Unmounting btrfs ends with such a write, the mirror superblock. The race hit about 1 in 2,000 captures. With the thread starved on purpose, 9 of 48 btrfs captures were rejected and 2 rebuilt a wrong image; with the `fsync`, 0 of 46. After it nothing is unflushed, so a capture never ends in a TAIL (G1 checks).

**`capture.meta`.** The log does not record the size of the data device. One `key=value` per line:

```
capture_meta=1
data_size_bytes=67108864
sector_size=512
```

`explore` and `materialize` take the device size from here and never open `data.img`, which exists only as ground truth for G1.

**Marks.** `DM_TARGET_MSG` ioctl from the controller, the same kernel path as `dmsetup message <dev> 0 mark <label>`. Labels: `[A-Za-z0-9_.-]+`. `powercut mark <dev> <label>` exposes it as a CLI; `<dev>` is `powercut-<pid>` or `/dev/mapper/powercut-<pid>`.

**Ack hook.** The target inherits a stream socket in `POWERCUT_ACK_FD`. It writes `ack_<id>\n` and blocks until it reads one byte, `+`, sent after the ioctl returns. The mark is therefore logged before the target issues its next write.

### 2.1 Loop devices and descriptors

- **Attach:** `LOOP_CTL_GET_FREE`, open `/dev/loopN`, `LOOP_CONFIGURE` with `LO_FLAGS_AUTOCLEAR`. Another process can take the device between the first and last step, so on `EBUSY` restart from `LOOP_CTL_GET_FREE`: up to 100 tries, 1 to 10 ms jittered backoff, then exit 2.
- **Hold, capture:** AUTOCLEAR fires on last close. Keep both loop fds open until `dmsetup create` has returned and taken its own references, then close them.
- **Hold, explore:** each worker attaches one loop device at startup and keeps its fd open until it exits. Every state reuses it, so udev sees one attach and one detach per worker instead of one of each per state. AUTOCLEAR still detaches it if the worker is killed. Attribution replays in the controller use one more device, attached only if one is needed.
- **Cache invalidation, explore.** While the fd is open, `umount(2)` is never the last close, so the kernel does not drop the device's page cache. A page left from the previous state would silently give a wrong verdict. Each state therefore starts with, in this order:
  1. (the previous state is unmounted)
  2. `ioctl(loop_fd, BLKFLSBUF, 0)`: write back and drop everything cached
  3. empty the backing file (`FALLOC_FL_PUNCH_HOLE` over its whole length), then write the new non-zero extents
  4. `ioctl(loop_fd, BLKFLSBUF, 0)`: drop anything read in between, e.g. by udev
  5. `mount(2)`

  `BLKFLSBUF` returns 0 even if it had to keep a page that something still references. So after each one, `cachestat(2)` on the loop fd must report 0 cached pages; otherwise retry for 1 s, then exit 2.
- **Detach:** happens at the last close: `dmsetup remove` in capture, worker exit in explore. If udev/blkid has the device open, the kernel does not return `EBUSY`; it **defers** the detach to the last close (`loop_clr_fd`, 7.0). So wait until `/sys/block/loopN/loop/backing_file` is gone or names another file: up to 5 s, then exit 2.
- **`umount` returning `EBUSY`** means a process still has a file open. Retry for 1 s, then exit 2. Never use `MNT_DETACH`; it would hide the leak.
- **Close-on-exec:** every descriptor is created with it (`O_CLOEXEC`, `SOCK_CLOEXEC`, `pipe2`, `accept4`, `F_DUPFD_CLOEXEC`, `MFD_CLOEXEC`, `EPOLL_CLOEXEC`). The one exception is the target's `POWERCUT_ACK_FD`, cleared in the child after `fork`.

### 2.2 Processes, signals, teardown

- **Workers are forked processes, not threads.** Close-on-exec alone leaves a window between `fork` and `exec` in which a child holds every descriptor of a threaded parent.
- **Every child** (`mkfs.ext4`, `dmsetup`, `setup`, `workload`, `check`, workers) runs `setpgid(0, 0)` (also called by the parent, to close the race), `prctl(PR_SET_PDEATHSIG, SIGKILL)`, then exits if `getppid()` is no longer its parent. Stdin is `/dev/null`. The signal mask is restored before `exec`.
- **Handlers** for SIGINT, SIGTERM and SIGHUP only store the signal number in a `volatile sig_atomic_t`, installed without `SA_RESTART`. The signals stay blocked except inside `ppoll()`, which is the only place powercut waits (children via `pidfd`), so a signal cannot be lost between testing the flag and blocking.
- **On signal, in this order:**
  1. Stop children. Direct children: `kill(-pgid, SIGKILL)`. Workers: SIGTERM, on which each kills and reaps its `check` group and unwinds its own mount and loop; after 5 s, SIGKILL.
  2. Reap all of them. Nothing below may run while a child is alive, or `umount` fails with `EBUSY`.
  3. Unwind the LIFO undo stack: `umount`, `dmsetup remove`, wait for loops to detach, remove the workdir.
  4. `_exit(128 + N)` (§7).
- Normal exit and errors unwind the same stack. Further signals during teardown are ignored.
- **SIGKILL of the controller:** children die by `PDEATHSIG`, mounts with the private namespace, and loops by AUTOCLEAR. A leftover `powercut-<pid>` dm device, with the loops it holds, is removed by the next run once that pid is dead.

## 3. Crash-state model

### Events

The kernel appends to the log in three ways only:

- MARK: immediately, when the message arrives.
- FUA write: at its completion.
- Plain writes and discards: held until a FLUSH. Those complete when the FLUSH is *submitted* are appended, contiguously and followed by the FLUSH entry, when it *completes*.

So the log parses uniquely into events:

```
event := MARK(label) | FUA(w) | FG(run, FLUSH)      run = maximal block of plain/discard entries
```

Plain entries after the last FLUSH form `TAIL(run)`, an FG whose flush never completes. Positions inside a run are not moments in time and are never used as crash points.

### Legal states

For crash point `k` (events `1..k-1` finished, event `k` in progress):

```
D(k) = all writes in events 1..k-1, applied in log order          durable, always present
V(k) = {w}  if event k = FUA(w)
       run  if event k = FG(run) or TAIL(run)
       {}   if event k = MARK                                      volatile
A(k) = { id : MARK(ack_id) in events 1..k-1 }                      must survive
```

An image is a legal state at `k` iff **every sector independently** holds either its `D(k)` content or the content given to it by some write in `V(k)`.

- The atomic unit is one `SS` sector. Missing, reordered and torn writes are all instances of this rule.
- Order matters only where writes in `V(k)` overlap. Reordering disjoint writes is the same as choosing a subset.
- A discard's content is zeroes (a loop device punches a hole).
- An FG is not an epoch: any subset of its sectors may persist.

Explored range: `k` from `begin` to `end` inclusive, plus the final state `D(end)`. mkfs, mount, setup and unmount are not explored; attribution alone may look past `end` (§6).

### Assumptions and known gaps

- **A1, one flush in flight.** If flush F2 is submitted after F1 but completes first, writes F1 had claimed are logged after F2 although F2 made them durable, giving a **false positive**. The log cannot reveal this. Controlled by `commit=600` and single-threaded targets.
- **A2, FUA overlap.** With A1, a plain write in flush group `G_j` and an overlapping FUA write logged between `G_{j-2}` and `G_j` have unknown relative order. If their bytes differ, reject the capture (exit 2).
- **Gap 1, missed states.** A write still in flight when a flush is submitted is logged in a later group. States where it persisted but an earlier-group write did not are legal and are not generated.
- **Gap 2, missed states.** At a MARK or FUA event, plain writes that had already reached the device are not offered as volatile, because the log does not say whether they were submitted yet.

Gaps 1 and 2 can hide a bug; they cannot invent one. A clean run means "no violation in the generated states", not proof of correctness.

## 4. State generation

For each `k`, with `V(k) = w1..wm` in log order. Every strategy starts from `D(k)`.

| Strategy | States |
|---|---|
| `prefix` | `w1..wj`, `j = 0..m` (`j = 0` is `D(k)` itself) |
| `drop-one` | all except `wj`, each `j` |
| `keep-one` | only `wj`, each `j` |
| `subset-reorder` | `m <= 6`: all `2^m` subsets. `m > 6`: 64 seeded random subsets. Each subset containing overlapping writes is also applied in up to 8 seeded permutations |
| `torn-tail` | `w1..w(j-1)` whole plus part of `wj` with `n >= 2` sectors: first `t`, last `t` for `t` in `{1, n/2, n-1}`, and even sectors only |

- PRNG: splitmix64 seeded from `(--seed, k, strategy)`. Same capture and seed give the same states.
- `m = 0` yields only `D(k)`.
- `--max-states N` caps replays; default is no cap. Anything dropped is counted in `capped`, never silent. Calibration requires `capped=0`.

State descriptor, used in reports and accepted by `materialize`:

```
<k>/<entry>[:<lo>-<hi>[+<lo>-<hi>]...][,<entry>...]     application order; <k>/- if nothing from V(k)
```

`entry` is the log entry index; ranges are inclusive, in `SS` sectors, relative to the entry. Example: `41/37,38,39:0-3`.

## 5. Deduplication

- `H(image)` = XOR over non-zero sectors of `h128(sector_index, content)`; `h128` = XXH64 under two seeds. All-zero sectors contribute 0.
- `is_all_zero()` is tested on the content of **every** sector written, not only for DISCARD. ext4 writes many zeroed blocks; hashing them would make a written zero differ from a never-written one and break E4.
- Incremental: a candidate costs O(sectors changed relative to `D(k)`), with no image written.
- Pass 1 generates all candidates and keeps `H -> (max k, strategy, descriptor)`. Pass 2 replays each `H` once, using `A(max k)`.
- Sound: recovery depends only on the image, and `A` grows with `k`. An id lost at any `k` is also missing at `max k`, and `(image, max k)` is itself a legal state.
- A hash collision could only hide a state. At 10^6 states the 128-bit probability is about 10^-27.
- SHA-256 is computed only for violating images, for the report. It covers the device size, and the offset, length and content of every non-zero extent (§10.7), so free space costs nothing.

## 6. Replay loop

Per worker process (§2.2; default `min(nproc, 8)`), each in its own namespace: `unshare(CLONE_NEWNS)` then `MS_REC | MS_PRIVATE`, as in §2 step 1.

Nothing is sent to a worker. The state list and parsed index are inherited copy-on-write at `fork`; write payloads stay in one shared read-only mapping of `log.img`. Workers claim 4 consecutive states at a time from a shared atomic counter and stream verdicts back over a pipe each.

1. Hold `D(k)` in memory and advance it as `k` increases.
2. Put the state on the worker's loop device: a sparse tmpfs file of `data_size_bytes`, attached at worker startup with the capture's sector size. Flush, empty the file, write the non-zero extents of `D(k)` plus the state delta, flush (§2.1).
3. `mount(2)` ext4 `noatime`, so the kernel replays the journal.
4. Run target `check` with a 30 s timeout; on timeout, kill its process group and reap it.
5. Read `/sys/fs/ext4/loopN/errors_count`; unmount.

Full rewrite is chosen over `dm-snapshot`: the allocated part of a 64 MiB ext4 image is small, and a snapshot adds a dm create/remove per state. Revisit if images exceed 1 GiB. Throughput: 20 states/s per worker *(budget)*; measured with 4 workers in the Lima VM, about 150 to 235 per worker when states pass and 110 to 140 on the mutants where most states fail. Attaching a loop device per state instead was 2 to 3 times slower: udevd could not keep up with the events, and unmounts waited for it.

**Memory.** Before exploring, require free tmpfs of at least `(jobs + 1) * data_size_bytes` (320 MiB for 4 jobs), else exit 2. A full tmpfs would surface as ext4 I/O errors and look like an `fs` violation. Measured over 12 calibration captures: `data.img` 8 to 9 MiB, `log.img` 9 to 13 MiB allocated.

Classification:

| Observation | Result |
|---|---|
| check exits 0 | pass |
| check exits 10 | violation, class from its output |
| mount fails, or `errors_count > 0` | violation, class `fs` |
| any other exit, signal, timeout | `errors.checker`; the run exits 2 |

### Attribution

For a violating state at `k`, exactly one of two answers is reported:

1. **Culprit in `V(k)`.** Restore everything dropped or torn; the result is `D(k)` plus all of `V(k)`. If that passes, restore entries and torn sectors one at a time, keeping each restoration that still fails. What remains is a 1-minimal set, reported in `dropped` (the write is absent from the state) and `torn` (it is present in part, or an older write landed over it). Format: `<entry>:<lo>-<hi>[+...]@<device sector>`, listing only the culprit sectors.
2. **Not durable yet.** If the state still fails with all of `V(k)` restored, or `V(k)` is empty, no choice within `V(k)` explains it. Scan forward from event `k`, inclusive, for the first FUA, FG or TAIL event `e` such that the image after `e` passes against `A(k)`. Report `late=<first>-<last>`: the log entries from the first FUA/FG/TAIL event at or after `k` through the end of `e`. If no such event exists, `late=never`: the data was never sent to the device.

The scan crosses `end` and runs to the end of the log. It must: `no_fdatasync` data is written only at unmount, so the image at `end` still fails.

### Result memo

Pass 2 and attribution share a map `H -> (k_checked, violations)`.

- `check` reports every violation it finds. A result obtained with `A(k')` therefore answers any `k <= k'`: drop the durability violations whose id is not in `A(k)`.
- A lookup with `k > k_checked` is a miss; replay with `A(k)` and update the entry.
- Images after whole events are shared by every violation that scans over them, so the forward scan costs at most one replay per event per run.
- Replays done for attribution are counted in `attribution_replays`, never in `replayed`.

### Superblock tearing at `SS=512`

- **ext4 superblock (real risk).** 1024 bytes, checksum in the second 512-byte sector, changing fields in the first, read before journal replay. A torn checkpoint of it is legal and makes the filesystem unmountable. If the `fs` class fires, look here first. It must be diagnosed, not filtered.
- **jbd2 journal superblock (written with FUA, not the same risk).** Also 1024 bytes with one checksum, but every field that changes (`s_sequence`, `s_start`, `s_errno`, `s_head`) and `s_checksum` (offset 0xFC) are in the first 512 bytes; the second half is the static `s_users`. A 512-byte tear yields exactly the old or the new superblock, so the checksum stays valid. It is still explored like any FUA write.
- **Checked on a real capture.** Tearing every logged superblock write at 512 bytes, in both directions, made ext4 refuse to mount for each ext4 superblock write (3 of 3) and never for a journal superblock write (7 of 7). All were outside `begin`..`end`.
- **It happens mid-workload.** `mini_wal --mutant none --ops 260` at `SS=512` wraps the 4 MiB journal, so jbd2 checkpoints. One of 18,416 images fails, class `fs`, attributed to device sector 3 of the superblock write. Cause: on the first file open after a mount, ext4 journals the mount path into `s_last_mounted` (0x88, first sector) and updates `s_checksum` (0x3FC, second sector); the checkpoint writes both in place. The fully old and fully new images pass; the torn one gives `invalid superblock checksum`. `e2fsck` cannot repair it here because a 64 MiB filesystem has one block group and no backup superblock.
- This is an ext4 limit on devices that are atomic only at 512 bytes, not a target bug, and such a run correctly exits 1. The calibration workloads (40 to 48 operations) finish before the first checkpoint, so G5 and G9 do not cover it.

## 7. Interfaces

### Target

```
<target> setup    --dir <mnt> <args>
<target> workload --dir <mnt> <args>                  env POWERCUT_ACK_FD
<target> check    --dir <mnt> --acked <file> <args>   file: one decimal id per line
```

`<args>` is identical for all phases. `check` performs recovery, then verification. Exit 0 = pass, 10 = violation, 3 = error. Its stdout:

```
VIOLATION <durability|atomicity|integrity> id=<n|-> <text>
INFO <key>=<integer>
```

`check` prints one `VIOLATION` line for every violation it finds, not only the first; the memo in §6 depends on it.

### powercut

```
powercut capture     --workdir W [--sector-size 512|4096] -- <target> <args>
powercut explore     --workdir W --report R [--seed N] [--strategies a,b] [--jobs N] [--max-states N] -- <target> <args>
powercut run         = capture + explore; removes W unless --keep
powercut materialize --workdir W (--full | --state <descriptor>) --out <img>
powercut mark        <dm-dev> <label>
```

Exit: 0 no violations, 1 violations found, 2 error, 128+N on signal N.
"128+N" means a normal exit, `_exit(128 + N)`: the parent sees `WIFEXITED` with that status. powercut never re-raises the signal, so `WIFSIGNALED` always means it died without cleaning up.
`run` and `capture` remove the workdir on error or signal; `explore` and `materialize` never do.
`materialize --full` applies every entry in the log to a zeroed image of `data_size_bytes`. Neither it nor `explore` may read `data.img`.

### Report

Text, one `key=value` per line, in this order; `complete=1` is last, so a truncated report is detectable.

```
powercut_report=1
sector_size= entries= flushes= acks= crash_points=          (flushes and acks: between begin and end)
candidates= candidates.torn= unique_images= replayed= attribution_lookups= attribution_replays= attribution_ms= capped= state_digest=
jobs= explore_ms= avg_us.<phase>=                          (flush, write, mount, check, umount, hash)
violations.total= violations.durability= violations.atomicity= violations.integrity= violations.fs=
errors.checker=
info.<key>.max=
violation class= id= k= mark= strategy= state= dropped= torn= late= sha256= bytes= detail=<rest of line>
complete=1
```

(Keys are grouped above for brevity; `violation` lines are the exception and hold all their fields on one line.)
`mark` = last mark before `k`. `id` = lowest violated id. `dropped`, `torn` and `late` follow §6; an empty field is `-`. `sha256` = digest of the image in the canonical form of §10.7: it commits to the device size and to the offset and length of each non-zero extent as well as to the bytes, so moved data cannot collide. `bytes` = size of the non-zero content. `violations.*` count images, by the class of the first `VIOLATION` line. `state_digest` = SHA-256 over the sorted `(H, max k)` list.

## 8. Phase 1 non-goals

- Filesystems other than ext4 with a journal; `fast_commit`, `data=writeback`, `nobarrier`, DAX, external journals.
- Closing Gaps 1 and 2 (needs submission timestamps, e.g. from blktrace or BPF).
- Multi-threaded or multi-client targets (violates A1).
- Exhaustive `2^n` exploration for `n > 6`.
- Tearing below the logical sector; bit rot, misdirected writes, or devices that lie about FLUSH/FUA.
- Crashes during recovery (double faults).
- Multiple data devices, RAID, zoned devices.
- Running outside the Linux VM; running without root.
- Synthetic logs as evidence. Rejection tests corrupt a **real** captured log.

## 9. Environment

| What | Where |
|---|---|
| Source | the repo, at the same path on macOS and in the VM (VirtioFS). Source files only |
| Build tree | `/tmp/powercut/build` |
| Workdirs, images, mount points, reports, test scratch | `/tmp/powercut/` |

`/tmp` in the VM is a 2 GiB tmpfs, so everything under it is lost on reboot and counts against the VM's 4 GiB of RAM. The 1 GiB `log.img` is sparse; only logged bytes use memory.

Run from the repo on macOS:

```
limactl shell linux-lab -- make selftest     # checker self-tests, no root
limactl shell linux-lab -- make verify       # everything; uses sudo for the test step only
```

Kernel: 6.5 or later, for `cachestat(2)` (§2.1).

Packages: `clang` or `g++`, `cmake`, `ninja-build`, `make`, `libsqlite3-dev`, `dmsetup`, `e2fsprogs`, `util-linux`, `kmod`.

## 10. Phase 2A

Status: approved and implemented 2026-12-25. Phase 1 (§0 to §9) applies unchanged unless a rule here replaces it.
Numbers are measured in `linux-lab` with a throwaway prototype (57,528 replayed states: every filesystem, sector size and calibration workload) unless marked *(budget)*.

### 10.1 Filesystems

`--fs ext4|xfs|btrfs`, default `ext4`. Everything that depends on the filesystem is in one table in the code:

| | ext4 | xfs | btrfs |
|---|---|---|---|
| Default `--data-size` | 64 MiB | 300 MiB | 128 MiB |
| Smallest `mkfs` accepts | below 64 MiB | 300 MiB | 109 MiB (metadata is DUP by default) |
| `mkfs` | as §2 | `mkfs.xfs -q -f -K` | `mkfs.btrfs -q -f -K` |
| Capture mount options | `noatime,commit=600` | `noatime,nodiscard` | `noatime,commit=600,nodiscard` |
| Replay mount options | `noatime` | `noatime,nouuid,nodiscard` | `noatime,commit=600,nodiscard` |
| Background flusher (A1) | jbd2, `commit=600` | log worker, `fs.xfs.xfssyncd_centisecs` (30 s) | transaction kthread, `commit=600` |
| Kernel health, before unmount (all: not forced read-only) | `errors_count` is 0 | `syncfs` succeeds (fails after a shutdown); `XFS_IOC_FSGEOMETRY` reports `sick == 0` | all 5 `BTRFS_IOC_GET_DEV_STATS` counters are 0 |
| Offline check, after unmount | `e2fsck -fn` | `xfs_repair -n` | `btrfs check --readonly --check-data-csum` |
| Its cost per state | 2 ms | 9 to 16 ms | 2 to 3 ms |

- `mkfs` options are the distribution's defaults otherwise. Unsupported small filesystems (`mkfs.xfs --unsupported`) are not used: they are not what anyone runs.
- **`--data-size <MiB>`**, up to 1024. Below a filesystem's minimum, `mkfs` fails and capture exits 2 with its message.
- Replay mounts also use `nosuid,nodev`.
- `nodiscard`: loop devices support discard, and btrfs would otherwise discard asynchronously from a kernel thread.
- **Duplicate UUIDs.** Every worker mounts a copy of the same filesystem at the same time. XFS needs `nouuid`. Btrfs gives each copy a temporary fsid, which needs Linux 6.7, and forgets a single-device filesystem when it is unmounted, so nothing carries over to the next state. Checked on one capture (1,931 images): 1, 4 and 8 workers report identical violations, also while another process runs `btrfs device scan` in a loop. G14 repeats the comparison of 1 and 4. A mount that fails with `EEXIST` or `EBUSY` is an environment error (exit 2), never an `fs` violation.

### 10.2 Assumption A1 per filesystem

A kprobe on `log_writes_map` counted flushes submitted to the log target while another was pending, between `begin` and `end`:

| Workload | ext4 | xfs | btrfs |
|---|---|---|---|
| `mini_wal`, SQLite `FULL`, SQLite `NORMAL` | 0 of 148 | 0 of 155 | 0 of 141 |
| Control: 4 parallel `fsync` writers | 1 of 41 | 3 of 53 | 0 of 44 |

The control shows that the probe sees overlaps on ext4 and xfs; on btrfs it saw none even there. So A1 holds for single-threaded targets on all three, as long as no timer fires. Capture enforces that: it records `mounted_ms` (mount until the `end` mark) and `flusher_ms` (600000, or the XFS interval read from the sysctl), and exits 2 unless `mounted_ms < flusher_ms`. powercut never changes the sysctl, because it is global. Calibration workloads take 7 to 19 ms from `begin` to `end`.

The event model (§3) needs no change. XFS writes its log, and btrfs its superblock, as FUA writes of up to many sectors: `V(k) = {w}` with `n > 1`, explored by `torn-tail`.

### 10.3 `capture.meta`

`capture_meta=1` stays. New keys, after the existing three:

```
fs=xfs
mounted_ms=41
flusher_ms=30000
mkfs=<first line of the tool's --version output>
kernel=<uname -r>
```

A missing `fs` means `ext4`, so Phase 1 captures stay valid. An unknown `fs` rejects the capture (exit 2). `explore`, `materialize` and `repro` take the filesystem from here and have no `--fs` option.

### 10.4 Memory

tmpfs is 2 GiB and RAM 4 GiB. Measured at `SS=512`:

| MiB | ext4 | xfs | btrfs |
|---|---|---|---|
| `data.img` + `log.img` allocated | 17 | 131 | 17 |
| Added by explore, 4 workers | 5 | 10 | 9 |
| Largest worker RSS | 17 | 84 | 19 |
| Non-zero content of one image | 1.2 | 2.3 | 2.1 |
| Last non-zero byte at | 14 | 225 | 71 |

- `mkfs.xfs` zeroes its 64 MiB log through the device, so those zeroes are in both images.
- **Zeroes written to a block that was never written** leave the in-memory image untouched. Otherwise every XFS worker would hold and scan 64 MiB of zeroes.
- **Free-space check** replaces §6: `(jobs + 1) * (N + 32 MiB)`, where `N` is the number of bytes in blocks that are ever non-zero, known after pass 1. The old rule, `(jobs + 1) * data_size_bytes`, would demand 1.5 GiB for XFS although 10 MiB are used.
- Before reporting any `fs` violation, at least 32 MiB of tmpfs must still be free; otherwise exit 2.
- The persistent loop per worker (§2.1) is unchanged. The offline check reads through it, so its cached pages are dropped by the next state's first flush.

### 10.5 Verdict

Replaces the classification table in §6:

| Step | Observation | Result |
|---|---|---|
| mount | `EUCLEAN`, `EBADMSG`, `EINVAL`, `EIO` | `fs`; nothing else runs |
| mount | any other error | exit 2 |
| kernel health | not clean | `fs` |
| offline check | reports damage: `e2fsck` 4 (alone or with other bits), `xfs_repair` 1 or 2, `btrfs check` 1 | `fs` |
| offline check | any other non-zero exit, signal, timeout (60 s) | exit 2 |
| target check | exit 0 / exit 10 | pass / violation, class from its output |
| target check | any other exit, signal, timeout | `errors.checker` if the filesystem is healthy; otherwise `fs` only |

- `fs` comes first in the list of violations, because it explains whatever the target then reports.
- **The last row matters on btrfs.** Reading a block with a bad data checksum returns `EIO`, so the target exits 3. That is a filesystem fault, not a broken checker.
- **The offline check sees the state after unmount.** The device's page cache is dropped first (`BLKFLSBUF`, `cachestat` = 0, as in §2.1), because the filesystem writes its metadata past that cache and the tool reads through it. `e2fsck` needs `-f`: a freshly replayed filesystem is marked clean and would be skipped. `xfs_repair` 2 means a dirty log; with `-n` it was seen to report that as 1, and both count.
- `--no-fsck` (explore, run, repro, repro-run) skips the offline check. The report states `fsck=0|1`. Calibration requires 1.
- The offline check found nothing in any prototype state that mounted, so it adds no false positives. Gate G17 shows that it does find damage.

### 10.6 Expected differences between filesystems

| Case | ext4 | xfs | btrfs |
|---|---|---|---|
| `mini_wal` clean, SQLite `FULL` | clean | clean | clean |
| SQLite `NORMAL` | clean, loses up to 4 acks | same | same, plus the torn superblock at `SS=512` |
| `ack_before_sync` | `durability`, append ids | same | same |
| `no_dir_fsync` | `durability`, rotation ids | same | same |
| `no_fdatasync` | `durability`, id 2 | mostly `integrity`, "expected id 2" | mostly `integrity`, "expected id 2" |
| Torn superblock, `SS=512` | unmountable | impossible | unmountable |

- **`no_dir_fsync` is caught on all three.** The next `fdatasync` of the renamed file also persists the rename on each of them, so only the rotation acks are exposed.
- **`no_fdatasync`.** Appended data is lost on all three, but the file differs. On ext4 the segment is longer than its data (8192 bytes, zeroes from 5611), so recovery stops there. On XFS and btrfs its size matches the data that was written, so it ends cleanly after record 1, recovery goes on to segment 2, and finds id 9 where it expects 2. Both are the same bug on the append path, and the loss is real: on all three, record 2 first appears in the log **after** the `end` mark, written by the unmount, although its ack was logged long before.
- **Superblock.** ext4: §6. XFS: the kernel writes its superblock as exactly one sector at either `SS`, so no state can tear it. Btrfs: 4096 bytes at 64 KiB (device sectors 128 to 135), written with FUA at every fsync, checksum in the first 32 bytes. In the 141 writes captured, an fsync changes only the first 512 bytes, so a tear is harmless; a full transaction commit also changes 512-byte sectors 1, 5 and 6, and a tear then gives `superblock checksum mismatch`. `mount` does not try the mirror copy at 64 MiB, but `btrfs rescue super-recover` repairs it from there. ext4 has no such copy at 64 MiB (§6).
- **What triggers a full btrfs commit** is data volume, not time (`commit=600` rules out the timer). In SQLite `NORMAL`, one `fdatasync` of the WAL covers a whole checkpoint interval of pages; btrfs allocates a new chunk for them, and `btrfs_log_dentry_safe` then returns `BTRFS_LOG_FORCE_COMMIT`. Clean `mini_wal` and SQLite `FULL` stay on the log-tree path: 0 full commits in 160 captures, half of them with 6 busy loops on 4 CPUs. The margin is at least 2x: `FULL` with 96 operations has none, with 192 it has 1; `mini_wal` has none up to 384. G15 counts the commits in the log, so a change here fails with that explanation and not as an unexplained `fs` violation.
- In calibration only SQLite `NORMAL` reaches a full commit: 5 of 1,931 images, the same in every capture made. These are legal states and real findings. They are asserted, not excused (G15).

### 10.7 Image digest

**Changes §5 and the meaning of two report fields.** Hashing up to the last non-zero block costs powercut 3 ms per failing image on ext4, 19 ms on btrfs and 64 to 79 ms on XFS, whose last block is at 225 MiB. That is most of the time spent on such an image. Instead:

```
extents = first line "<device size> <number of extents>\n", then one line "<offset> <length>\n"
          per maximal run of non-zero 4 KiB blocks, ascending; all in decimal bytes
data    = the bytes of those runs, concatenated
sha256  = SHA-256(extents || data)            bytes = size of data
```

Measured per failing image: 0.2 ms on ext4, 0.3 ms on btrfs, 1.0 ms on XFS. It is canonical: equal images give equal digests, however their zeroes came about. It is also unambiguous: the count in the first line fixes where `extents` ends, so different device sizes or offsets always hash different input. The two parts are exactly the bundle files of §10.8, so `cat image.extents image.data | sha256sum` checks it.

### 10.8 Reproducer bundle

```
powercut repro     --workdir W (--state <descriptor> | --from-report R [--violation N]) --out B [--no-fsck] -- <target> <args>
powercut repro-run B [--no-fsck] -- <target> <args>
```

`--violation N` is the N-th `violation` line of `R`, from 1; default 1. A bundle is a directory:

| File | Content |
|---|---|
| `repro.meta` | `key=value` lines, below |
| `image.extents`, `image.data` | the failing image before recovery, as in §10.7 |
| `acked` | `A(k)`: one decimal id per line, ascending |

```
repro_meta=1
fs= sector_size= data_size_bytes= sha256= bytes= acked_sha256=
class= id= detail=                                      the expected verdict
state= k= mark= strategy= dropped= torn= late=          where it came from; strategy is - with --state
fsck= kernel= mkfs= target= target_args= target_sha256=
complete=1
```

- **Size:** 1.2 to 2.3 MiB in calibration, uncompressed; `tar --zstd` makes about 170 KB of it. No sparse file and no compression library, so a bundle may be written to any filesystem, including the VirtioFS share. The capture's `log.img` is not needed.
- **`target`** is the program's file name without its path. `target_args` is recorded as given, quoted for a shell where needed, so it can contain paths; nothing else identifies the user or machine beyond the kernel release.
- **By hand,** without powercut: `truncate -s <device size> img`, then copy each extent with `dd conv=notrunc`.

**`repro`** never writes a bundle that does not reproduce:

1. Rebuild the state from the log; compute its digest. With `--from-report`, it must equal the report's `sha256`, otherwise the report is from another capture (exit 2).
2. Replay it once (§6, §10.5) against `A(k)`. A pass is exit 2. With `--from-report`, class and `id` must equal the report's.
3. Attribution: copied from the report, or computed for `--state`.
4. Write to a temporary directory next to `B`, then rename. `B` must not exist. Any failure leaves nothing.

Exit 0 on success, 2 on error, 128+N on a signal.

**`repro-run`** treats a bundle as untrusted input, because it runs as root. It reads the bundle once, never writes to it, and gives the same result every time:

1. Validate everything before touching a device: regular files only, no symlinks; known `fs`, `SS` and data size within limits; `image.extents` exactly in the form of §10.7, for the device size in `repro.meta`: ascending, non-adjacent, 4 KiB-aligned, inside the device; `bytes`, `sha256` and `acked_sha256` match; `complete=1` last. Otherwise exit 2.
2. Mount options come from §10.1, never from the bundle, plus `nosuid,nodev`. `target`, `target_args` and `detail` are for the reader; powercut ignores them. The target to run is always the one after `--`.
3. Rebuild the image in a private workdir under `/tmp/powercut`, replay it once on one loop device, clean up as in §2.2.
4. Print `repro_result=1`, `reproduced=0|1`, `class=`, `id=`, `sha256=`, `detail=`, `target_match=0|1` (against `target_sha256`), `complete=1`.

| Exit | Meaning |
|---|---|
| 0 | no violation: e.g. the target has been fixed |
| 1 | reproduced: same class and `id` |
| 3 | a violation, but a different one |
| 2, 128+N | as in §7 |

A malicious filesystem image can still attack the kernel's filesystem code. Run bundles from strangers only in a disposable VM.

### 10.9 Interfaces

```
capture, run            + --fs ext4|xfs|btrfs  --data-size <MiB>
explore, run            + --no-fsck
repro, repro-run        new
```

Report: `fs=` and `fsck=` follow `powercut_report=1`; `avg_us.fsck` follows `avg_us.umount`; `sha256` and `bytes` as in §10.7.

### 10.10 Phase 2A non-goals

- Several devices, RAID, zoned devices, external logs, XFS realtime; btrfs profiles, compression, `nodatacow` or subvolumes other than the defaults.
- Finding or fixing filesystem bugs beyond reporting them. Running the filesystems' repair tools in write mode.
- XFS metadata write-back inside the explored range: calibration never fills the 64 MiB log or reaches the 30 s timer, so torn in-place XFS metadata is not covered.
- Bundles for more than one state; replaying a bundle on another filesystem or sector size.

### 10.11 Environment

Installed in `linux-lab` already; nothing to add: `xfsprogs` 6.18.0, `btrfs-progs` 6.17.1, `e2fsprogs` 1.47.2; modules `xfs` and `btrfs` load on 7.0.0-44. New requirements for other machines: those packages, and Linux 6.7 (§10.1).
