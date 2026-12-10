# SPEC_ADDON — normative additions to SPEC.md (R11)

This document specifies what SPEC.md leaves implementation-defined or does not
cover, so that every implementation sharing an archive behaves the same.
SPEC.md stays the primary authority; nothing here may contradict it. Where
this addendum fixes a choice SPEC allows, implementations claiming
conformance to SPEC + SPEC_ADDON MUST follow it.

Key words MUST, SHOULD, MAY as in SPEC.md. Byte orders are stated per field.

Status of each part: **A1–A3** fixed by decision of 2026-12-05 (format of
the Go reference adopted, plus the `DROPPED` destination of A1.4, for which a
patch to the Go reference exists: patches/go/0001-prune-dropped-groups.patch);
**A4** fixed by SPEC §13.1.1 (one mechanism for all implementations); **A5**
fixed by decision of 2026-12-05.

**Go reference (2026-12-10):** conforms to A1–A9 with patches 0001–0005
from STASH-RS and the follow-ups recorded in IMPLEMENTATION.md ("Findings
from STASH-RS"): the A6.3 and A7.1/A7.2 findings below are fixed, the mount
options of A6.4 (`nosuid, nodev, noexec`) and the SEALED warning of A7.3
were added.

---

## A1. Health metadata (SPEC §13.9: storage format)

### A1.1 Location and names

All health files live in the directory `health/` at the archive root (not
inside a generation directory). Names (lowercase hexadecimal, 16 digits):

```text
health/prune-<to>.prepared.jsonl     prepared EMERGENCY_PRUNE record
health/prune-<to>.jsonl              committed EMERGENCY_PRUNE record
health/unrecoverable-<gen>.idx       UNRECOVERABLE marker index of generation <gen>
health/cleared-<gen>.log             acknowledgements (deletes) for generation <gen>
```

`<to>` is the destination generation of the pruning compaction. Any other
name in `health/` is **foreign** health metadata: an implementation MUST
NOT delete it, MUST report it, and MUST treat the parity protection state as
unknown (SPEC §13.9) until a full verification. A name containing `.tmp-` is
an interrupted write of this addendum's own protocol and MAY be removed.

Every file is written by the durable replacement protocol: write a
temporary file in `health/`, fsync it, rename it over the final name, fsync
`health/`. The directory `health/` is created (and the archive root fsynced)
before the first file.

### A1.2 Keys and path digests

For an encrypted archive, with `DEK` the archive key and `archive_id` from
the header:

```text
K_aead = HKDF-SHA-256(IKM = DEK, salt = archive_id, info = "STASH-HEALTH-AEAD-R10", L = 32)
K_mac  = HKDF-SHA-256(IKM = DEK, salt = archive_id, info = "STASH-HEALTH-MAC-R10",  L = 32)
```

The digest under which a marker names a path:

```text
encrypted:   digest(path) = HMAC-SHA-256(K_mac, path_utf8)
unencrypted: digest(path) = SHA-256("STASH-UNRECOVERABLE" || path_utf8)
```

### A1.3 EMERGENCY_PRUNE record (`prune-*.jsonl`)

A record is UTF-8 text, one JSON object per line, each line terminated by
`\n`, at most 1,048,576 bytes per line including `\n`. Line 0 is the header,
line 1 the event, then the details (A1.4), then the trailer. Numbers are
JSON integers; strings use JSON escaping as produced by Go `encoding/json`
(`<`, `>`, `&` escaped as `\u003c`, `\u003e`, `\u0026`).

Header (always plaintext), keys in this order, `superseded_versions` and
`unavailable_blobs` omitted when zero / empty:

```json
{"stash_health":1,"event":"EMERGENCY_PRUNE","from_generation":F,"to_generation":T,"encrypted":B,
 "lost_extents":N,"lost_versions":N,"superseded_versions":N,"unrecoverable_groups":N,
 "rebuilt_groups":N,"regrouped_members":N,"unavailable_blobs":[b,...]}
```

Event line:

```json
{"kind":"event","operator":"...","reason":"...","time":"RFC 3339, UTC, fractional seconds without trailing zeros"}
```

`operator` and `reason` are each 1..4096 bytes and not only whitespace.

Trailer (always plaintext, last line):

```json
{"end":{"lines":N,"sha256":"<hex>"}}
```

where `N` is the number of lines before the trailer and `sha256` is the
lowercase hex SHA-256 of all bytes before the trailer line.

**Sealing.** In an encrypted archive every line between the header and the
trailer (event and details) is stored as

```json
{"sealed":"<lowercase hex of nonce[12] || ciphertext || tag[16]>"}
```

AES-256-GCM under `K_aead`, a random 96-bit nonce, plaintext = the line's
JSON object (without `\n`), and

```text
AAD = "STASH-HEALTH" || archive_id[32] || uint64_be(to_generation) || uint64_be(line_index)
```

with `line_index` the 0-based line number in the file. In an encrypted
archive an unsealed event or detail line is an error.

A reader MUST check the trailer before reporting anything from the record.
Without the key a reader reports the header counts only, marked sealed.

### A1.4 Detail lines and their order

Detail object fields, in this key order, each omitted when zero / empty /
false:

```text
kind  path  file_ver  offset  blob  hash  status  group_id  k  m  present  held_live  regrouped  dest
```

Kinds and their fields:

| kind | fields | meaning |
|---|---|---|
| `extent` | `path`, `file_ver`, `offset`, `blob`, `hash` (lowercase hex frame hash) | one manifest location that can be neither found nor rebuilt |
| `object` | `path`, `file_ver`, `status` | a version given up: `UNRECOVERABLE`, or `SUPERSEDED` when it was deleted or rewritten while the prune ran |
| `group` | `group_id`, `k`, `m`, `present`, `held_live`, `status`, `dest`, (`regrouped`) | parity impact (SPEC §13.9): `UNRECOVERABLE` → `dest` `REGROUPED` with the number of surviving live DATA/PACKED members rewritten; `DEGRADED` → `dest` `REBUILT` |

Order of the detail lines (MUST): all `extent` lines, then all `object`
lines, then all `group` lines, each block sorted ascending by:

```text
extent: (blob, frame_hash bytes, path bytes, file_ver, offset)
object: (path bytes, file_ver)
group:  group_id
```

`present` is the number of group members available after reconstruction
(DATA/PACKED members rebuilt from parity count; lost PARITY members do not).
`held_live` is true when a DATA/PACKED member of the group holds a live
extent.

**Which groups get a `group` line (MUST; SPEC §13.9 parity impact analysis).**
A frame "that will be lost" is a member that cannot be read intact from the
source generation (missing or damaged). Every parity group of the source with
at least one such member gets exactly one `group` line; no other group does.
A group with all members intact is HEALTHY: its protection does not change and
it is not recorded. Classification and destination:

| status | condition | `dest` when `held_live` | `dest` otherwise |
|---|---|---|---|
| `UNRECOVERABLE` | a DATA/PACKED member can be neither read nor rebuilt from parity | `REGROUPED` (surviving live members rewritten into new, fully protected groups; `regrouped` = their number) | `DROPPED` |
| `DEGRADED` | every DATA/PACKED member is readable or rebuilt; one or more members missing | `REBUILT` (copied whole: DATA/PACKED rebuilt byte-identically, PARITY recomputed, SPEC §7.3.1), or `REGROUPED` with `regrouped` when A5 rewrites its live members | `DROPPED` |

`DROPPED`: the group holds no live data and is not carried into the
destination. Header counts: `unrecoverable_groups` counts every
`UNRECOVERABLE` line; `rebuilt_groups` counts `DEGRADED` lines with `dest`
`REBUILT`; `regrouped_members` sums `regrouped` of `UNRECOVERABLE` lines.

---

## A2. Order and content of the UNRECOVERABLE listing

The list of UNRECOVERABLE paths is produced by walking the committed records
in ascending `to` order and, within a record, its `object` lines in their
stored order; a path is listed when its marker stands with the same
`file_ver` and `pruned_into` and it has no live version.

---

## A3. Operator interface texts (reference CLI)

SPEC defines no CLI. Implementations providing the reference command set
MUST produce these texts (`<prog>` is the program name: `stash`, `stash-rs`).

**Compaction summary** (`compact`):

```text
generation F -> T: V versions, <src size> -> <dest size>
frames copied C, rebuilt R, regrouped W; parity recomputed P; small objects repacked S
EMERGENCY PRUNE: N extents lost, N versions UNRECOVERABLE (removed from the live state); parity groups: N unrecoverable (N surviving members regrouped), N rebuilt; record health/prune-<to>.jsonl
removed generations [g g ...]
```

(the third line only after a prune, the last only when generations were removed).

**GC-blocked error hint**, appended to the error
`committed data missing or damaged: N committed extents cannot be found or rebuilt, e.g. PATH vVER at OFF (blob BB); the generation is GC-blocked (§13.8)`:

```text
 (salvage what you can first; if the loss is permanent, never for a resource that is only unreachable: <prog> compact -emergency-prune N -operator NAME -reason TEXT)
```

**Refusals**: `emergency prune refused: an operator and a reason are required (§13.9)`;
on a count mismatch the message names the current count and the confirmed one and states that nothing was changed.

**UNRECOVERABLE lookup** (`get`, `stat`):

```text
PATH: version V is UNRECOVERABLE: an emergency prune into generation T gave it up (record health/prune-<to>.jsonl; restore it from another copy, or delete the path to acknowledge)
```

**`ls -pruned`**, one line per path (A2 order):

```text
UNRECOVERABLE  vV  pruned into generation T  PATH
```

**`health [-v]`**:

```text
UNKNOWN   health/<name>: health metadata of another implementation; parity protection is unknown until stash verify
no emergency prunes
PRUNE     generation F -> T, <time RFC 3339 seconds> by <operator>: <reason>
PRUNE     generation F -> T, (sealed: pass the key)
          N extents lost, N versions UNRECOVERABLE; groups N unrecoverable (N members regrouped), N rebuilt[; N versions SUPERSEDED (deleted or rewritten during the prune)][; blobs unavailable [b b]]
  extent  PATH vV at OFF (blob BB, HASH)
  object  PATH vV STATUS
  group   G (k=K m=M, P present) STATUS -> DEST
```

**`verify`** additions (after the FAILED lines):

```text
pruned    N emergency prunes gave data up (stash health -v); N paths still UNRECOVERABLE (stash ls -pruned)
unknown   health/<name>: another implementation's health metadata (parity state checked above)
```

**`mount`** (on stderr, before serving):

```text
N objects are hidden by directories of the same name (e.g. "PATH"); read them with <prog> get
N paths are UNRECOVERABLE (<prog> ls -pruned): listed, but reading them fails with EIO
mounted ARCHIVE on MOUNTPOINT (read-only snapshot of generation G; mount again to see later commits); Ctrl-C or umount ends it
```

**Flags** may follow positional arguments; `--` ends flag parsing.

Without the key, `health` on an encrypted archive MAY show the header counts
marked sealed (as above) or require the key.

---

## A4. Reader pins (SPEC §13.1.1)

```text
pins/<16 uppercase hex generation_id>-<16 lowercase hex random>.pin
content (20 bytes): "STPIN\0\0\0" || expiry (int64 LE, Unix nanoseconds) || CRC32C(first 16 bytes) (LE)
```

Default lifetime 10 minutes, renewed every third of it, removed when the
reader closes. GC MUST keep a generation with a pin that is unexpired or
does not decode; an unreadable `pins/` directory stops GC.

---

## A5. Compaction rewrite policy (SPEC §13.7.1 MAY, §8)

Rationale: compaction copies every live byte anyway; copying a group whole
also writes its dead members, so rewriting never writes more than copying —
the cost is CPU (decrypt, re-seal, parity), not I/O. A compaction that changes
nothing is a pure copy, because after it every group is wholly live.

1. A parity group is byte-copied whole (with its `group_id`) only when every
   DATA/PACKED member is present and every entry of every DATA/PACKED member
   is live (a group copied whole MUST be complete, SPEC §7.3, missing
   PARITY members are recomputed).
2. Otherwise its live members are rewritten and the old group is dropped: a
   DATA member or a wholly live PACKED member is regrouped (stored payload
   bytes kept, new group fields, new `frame_ordinal`, fresh nonce when
   encrypted); the live entries of a partly dead PACKED member are repacked.
   A missing dead member is not rebuilt for this.
3. A partly dead PACKED frame outside any group is repacked.
4. Without the archive key an encrypted archive's groups are byte-copied
   whole (SPEC §13.7.1); a compactor that cannot do that without the key
   MUST refuse rather than rewrite.
5. Regrouped members are batched by equal `frame_quanta`, up to `parity_k`
   per group, member `i` of a group on blob `i mod blob_count`; remaining
   members form short groups at the end.
6. Repacked objects are packed greedily in the order collected, a frame being
   closed when the next object would exceed the uncompressed capacity
   (`MAX_FRAME_SIZE − 120 − 56·encrypted − 112·parity` minus entry bytes) or
   65,535 entries; entries of each frame sorted bytewise (SPEC §8).
7. New ordinals and group IDs are taken only below a durable destination
   reservation (SPEC §2.1.3.1, §15.6 step 3).
8. Post-Mark groups whose `group_id` is not below the destination's initial
   `groups.alloc` value are always rewritten (SPEC §13.4).

**Status:** confirmed 2026-12-05; implemented by both the regular and the
repairing compaction of the Rust implementation.


---

## A6. Read-only mount view (SPEC §18.2)

SPEC §18.2 fixes the safety rules (read-only, one pinned generation, public
API only, `EROFS` for every mutation, nothing in the archive modified). This
part fixes the view, so that two implementations show the same tree.

1. **Tree.** A live object path `a/b/c` is the regular file `c` in directory
   `a/b`; directories exist implicitly (a directory exists when a live object
   or a standing UNRECOVERABLE path lies below it). Names compare bytewise.
2. **Shadowing.** When a path is both an object and a directory prefix
   (`a` and `a/b`), the directory wins; the object is not shown. The mount
   reports their number and one example (A3) and they stay readable through
   the library (`get`).
3. **UNRECOVERABLE paths** (SPEC §13.9, a standing marker and no live
   version) are listed in their directory, so that tools do not take the loss
   for a deletion; `lookup`/`stat`/`open`/`read` of such a path fail with
   `EIO`, never `ENOENT`.
4. **Attributes.** Files `0444`, directories `0555`; owner and group of the
   archive directory; size = object length; `nlink` 1 / 2; all times = the
   moment of mounting; `blksize` 65,536. Mount options `ro, nosuid, nodev,
   noexec, default_permissions`, file-system name `stash`.
5. **Extended attributes** of a file: `user.stash.version` (decimal
   `file_ver`) and `user.stash.extents` (decimal number of manifest extents);
   none on directories; all others `ENODATA`.
6. **statfs:** block size 4096, blocks = ⌈total bytes of the shown files /
   4096⌉, no free blocks, files = number of shown files, name length 255.
7. **Reads** return verified bytes only (parity repair allowed, SPEC §7);
   damage that cannot be repaired is `EIO`, never zeros or partial data.
8. **Mutations:** `EROFS` (create, mknod, mkdir, unlink, rmdir, symlink,
   link, rename, setattr/truncate, write, open for writing or with
   `O_TRUNC`, setxattr, removexattr, fallocate, copy_file_range).
9. **Lifetime.** The snapshot and its reader pin (A4) are held until unmount;
   SIGINT/SIGTERM unmount cleanly. A reader's lease lock lives in
   `pins/<GEN>.readers.lock` (never inside a generation directory).

**Status:** confirmed 2026-12-05 with the P6 implementation (points 1, 2, 4–6
match the Go reference; point 3 differs from it: Go answers `ENOENT` for an
UNRECOVERABLE path, contrary to SPEC §13.9).


---

## A7. Crash leftovers (SPEC §10.4.2, §13, §17.6)

1. **Verify and never-committed groups.** A parity group with a missing
   member that no live extent refers to (a crash between the DATA and PARITY
   frames of a group, SPEC §17.6, or a dead group) protects nothing and is
   not damage: `verify` counts it separately ("incomplete but not
   referenced") and does not fail because of it; compaction drops it
   (SPEC_ADDON A5). *Clarification (2026-12-10):* "no live extent refers
   to" includes a live member lost whole (Prefix and tail destroyed), which
   leaves no trace among the surviving members. A group therefore counts as
   referenced when a surviving DATA/PACKED member holds a live extent, when
   it rebuilt a frame that the read of a live version asked for during the
   same verification, or when some live extent could not be read or rebuilt
   and the group lacks a DATA/PACKED member.
2. **GC deletion.** An implementation MAY delete a generation directory by
   first renaming it to `retired-<16 uppercase hex generation_id>` and then
   removing it. Every GC MUST remove leftover `retired-*` directories (an
   interrupted deletion) and leftover `generation-*` directories other than
   `root.current` that are not pinned (SPEC §13.1.1).
3. **Blob tails at writer open** follow SPEC §10.4.2. A SEALED blob is
   reported (`warning: blob BB is SEALED …`) and skipped: new frames go to the
   writable blobs in turn (member `i` of a group on `writable[i mod n]`);
   with no writable blob, or fewer than two in a parity archive, writes fail
   and name compaction as the remedy.
4. **KEK rotation (SPEC §15.9.1)** happens outside the format: both
   implementations take the archive DEK itself; wrapping it with a KEK/KMS is
   deployment state (SPEC §15.1). Rewrapping changes no archive byte.

**Status:** confirmed 2026-12-05 (A6, A7). The Go reference reports point 1 as
damage ("PROBLEMS FOUND") and does not know point 2's `retired-*` names
(it removes `generation-*` directly); patches after the Rust step.


---

## A8. Verified checkpoint (SPEC §10.4.2, E1-23)

The verified checkpoint of a generation lives in
`generation-<ID>/health/verified.bin` (format of the Go reference):

```text
"STVERIFY" || archive_id[32] || generation_id (u64 LE) || blob_count (u8)
|| per blob: End (u64 LE) || offset of the frame ending at End (u64 LE) || its frame_hash[32]
|| CRC32C of all preceding bytes (u32 LE)
```

An entry with `End = 0` means "no checkpoint" for that blob (a SEALED blob,
or no frame). A file that is missing, damaged, or of another archive or
generation is ignored: the open then validates every frame completely.

A writer records it (atomic replacement) only after the blobs are durable:
at the end of a clean session, after its open-time walk (the valid run just
validated — so repeated crashes do not re-validate the same frames), and for
a compaction destination before the Switch (its frames were verified by the
staging read-back). Below `End` the next open checks Prefix, Master Trailer
and outer Pre-Trailer CRC of every frame and validates the frame ending at
`End` completely; a walk that does not end exactly there ignores the
checkpoint. Readers of the format ignore the file.

**Status:** fixed 2026-12-05 (format of the Go reference, as A1).


---

## A9. Writer packing policy (SPEC §8 MAY)

Objects of length 1 … `pack_max` are written into PACKED frames, where
`pack_max = min(65,536, capacity of an otherwise empty frame for the path)`
and the capacity is `MAX_FRAME_SIZE − 116 − 4 − entry bytes − 4 − 56·encrypted
− 112·parity` (entry bytes = LEB128 path length + path + 24). Empty objects
keep the single-frame empty-object form of SPEC §6.4.5.

A batch (one group commit) is sorted bytewise by path and packed greedily;
a frame is closed at MAX_PACKED_ENTRIES, when its payload plus entry bytes
reach `target = max(16 KiB, ⌈batch bytes / want⌉)` (`want = parity_k` with
parity, else implementation-chosen, ≥ 1), or when the next object does not
fit. With parity, consecutive frames form groups of up to `parity_k`, every
member sized to the largest of its group. One path appears at most once per
batch. Frames are durable before the commit; the commit appends one `ADD`
per object (`loc [blob, frame_hash, 0, length]`) and flushes once.

**Status:** fixed 2026-12-05 with P7b (the policy of the Go reference;
`want` without parity: Go uses the number of CPUs, Rust 1 — the layout is
not part of interoperability).
