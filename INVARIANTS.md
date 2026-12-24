# Invariants and calibration gates

Notation (`k`, `D`, `V`, `A`) is from SPEC §3. A gate is an executable check; `make verify` is green only if every gate passes. A gate that cannot run **fails**; nothing is skipped.

## Target invariants: checked on every replayed image

| ID | Class | Invariant |
|---|---|---|
| T1 | durability | Every id in `A(k)` is present after recovery |
| T2 | atomicity | Every present operation is complete and byte-exact, acked or not |
| T3 | integrity | Present ids are exactly `1..m`, with no hole and nothing beyond what was issued |
| T4 | integrity | The target's own structure check passes (SQLite: `integrity_check` = `ok`) |
| T5 | fs | ext4 mounts and records no errors |

Under SQLite `synchronous=NORMAL`, T1 is waived: a lost ack is reported as `INFO lost_acked`, not a violation. T2 to T5 still apply.

An unacked operation may be present or absent. Both are legal.

## Explorer invariants

| ID | Invariant | Gate |
|---|---|---|
| E1 | Applying the whole parsed log to a zeroed device reproduces the real device byte for byte | G1 |
| E2 | A malformed or incomplete log is rejected, never partially used | G2 |
| E3 | Same capture and seed give the same states | G3 |
| E4 | Each unique image is replayed exactly once, against its largest ack set (attribution replays are counted separately) | G5 to G11 |
| E5 | Nothing is dropped silently: `capped = 0`, `errors.checker = 0`, `complete = 1` | G5 to G11 |
| E6 | A reported state descriptor rebuilds the exact failing image | G4 |
| E7 | No process, mount, dm device, loop device or workdir survives exit or a signal; no mount is ever visible outside powercut's namespace | G12 |
| E8 | Every violation is explained: by a minimal dropped/torn set or by `late`, never both or neither | G6 to G8 |
| E9 | `explore` and `materialize` need only `log.img` and `capture.meta` | G1, G3, G4 |
| E10 | Nothing cached from one state reaches the next: the loop device has 0 cached pages before the image is replaced and before it is mounted | checked at run time for every state (SPEC §2.1); exit 2 |

## Gates

Every calibration gate except G0 and G12 runs at sector sizes 512 and 4096.

| Gate | ctest name | Pass condition |
|---|---|---|
| S1 | `selftest.mini_wal`, `selftest.sqlite_wal` | The checkers accept undamaged state and reject each kind of damage with the right class. All mutants pass when there is **no** crash. Needs neither root nor powercut |
| S2 | `selftest.parser` | 18 cases at each sector size: mark length limits, sector overflow, FUA overlap (A2), and all-zero writes hashing like unwritten sectors. No root. Its logs are synthetic, so it tests arithmetic only and is no evidence about what the kernel writes; that is G1 and G2, on real captures |
| G0 | `calibrate.preflight` | Root; `log-writes` dm target available; required tools present; `/tmp/powercut` is on tmpfs |
| G1 | `calibrate.replay_identity` | `capture.meta` matches the device; `materialize --full` equals `data.img`, compared by the test with `data.img` moved out of powercut's reach |
| G2 | `calibrate.log_reject` | Each of 9 corruptions of a real capture exits 2 (7 in the log, including a write past the end of the device; 2 in `capture.meta`); the restored capture is accepted |
| G3 | `calibrate.determinism` | Two `explore` runs over one capture, with `data.img` deleted, give the same `state_digest` |
| G4 | `calibrate.repro` | `materialize --state` of 10 violations, spread over the report, matches their `sha256` over the first `bytes` bytes, and is all zero after them |
| G5 | `calibrate.mini_wal_clean` | 0 violations |
| G6 | `calibrate.mutant_no_fdatasync` | Caught: at least 1 durability violation, none starting at a rotation record |
| G7 | `calibrate.mutant_no_dir_fsync` | Caught: at least 1 durability violation, all starting at a rotation record |
| G8 | `calibrate.mutant_ack_before_sync` | Caught: at least 1 durability violation, none starting at a rotation record |
| G9 | `calibrate.sqlite_full` | 0 violations |
| G10 | `calibrate.sqlite_normal` | 0 violations **and** `info.lost_acked.max >= 1` |
| G11 | (within G5 to G10) | Non-vacuity, below |
| G12 | `calibrate.teardown` | SIGINT, SIGTERM and SIGHUP, during capture and during exploration: `WIFEXITED` with status 128+N (not `WIFSIGNALED`), and E7 holds |

**G6 to G8, caught for the right reason.** Each mutant has one fault, on either the append path or the rotation path. The lowest missing id shows which path lost data, so a mutant that is "caught" through the wrong path fails its gate.

**G10, sensitivity.** NORMAL really does lose recent commits on power loss. If powercut never observes that, it is not exploring unsynced states, and the zero in G9 means nothing.

**G11, non-vacuity.** For every run: `acks` = operations issued; `flushes > 0`; `crash_points >= acks`; `candidates.torn > 0`; `replayed = unique_images`; `unique_images < candidates`; exit code agrees with `violations.total`.

`candidates.torn > 0` at sector size 4096 needs a flushed write of at least 2 sectors, and jbd2 writes single 4 KiB blocks, so file data must provide it. The targets guarantee this by construction:

- `mini_wal`: the first record of every segment has a body of at least 4096 bytes, so with its headers it spans two blocks and is synced before the rename, in every mutant. Asserted by S1.
- `sqlite_wal`: every commit appends several contiguous WAL frames. FULL syncs them per commit; NORMAL syncs them at each checkpoint, which `wal_autocheckpoint=32` triggers during the workload. Commits after a checkpoint stay unsynced, which is what G10 observes.

Audit on real captures at 4096 (log parsed by a throwaway script, `begin` to `end`). The last column checks only `D(k)` just after each ack, not the full state space:

| Workload | Flushed writes of 2+ sectors | Largest | After an ack, `D(k)` fails for |
|---|---|---|---|
| `mini_wal` clean | 8 | 2 | none |
| `no_fdatasync` | 6 | 2 | 47 of 48 acks, first lost id 2; still failing at `end` |
| `no_dir_fsync` | 8 | 2 | the 6 rotation acks only |
| `ack_before_sync` | 8 | 2 | the 42 append acks only |
| `sqlite_wal` FULL | 62 | 13 | none |
| `sqlite_wal` NORMAL | 27 | 39 | none; up to 4 acked commits rolled back |

## Rules for changing gates

1. A failing clean control (G5, G9) is a bug in powercut until a specific state is shown to be legal and the target shown to be at fault.
2. Never make a gate pass by filtering states, raising a threshold, or excusing a violation class. Change SPEC §3 first, with the kernel reasoning.
3. A1 (SPEC §3) is the one known source of false positives. Citing it requires evidence of overlapping flushes from a block trace.
