# SPEC_ADDON — normative additions to SPEC.md (R11)

This document specifies what SPEC.md leaves implementation-defined or does not
cover, so that every implementation sharing an archive behaves the same.
SPEC.md stays the primary authority; nothing here may contradict it. Where
this addendum fixes a choice SPEC allows, implementations claiming
conformance to SPEC + SPEC_ADDON MUST follow it.

Key words MUST, SHOULD, MAY as in SPEC.md. Byte orders are stated per field.

Status of each part: **A1–A3** fixed by decision of 2026-12-05 (format of
the Go reference adopted, plus the `DROPPED` destination of A1.4, Go patch
0001); **A4** fixed by SPEC §13.1.1 (one mechanism for all implementations);
**A5** fixed by decision of 2026-12-05 (DEGRADED groups that are rewritten
are `REGROUPED`, A1.4, Go patch 0002). **A6** and **A7** written down
2026-12-10 from the STASH-RS traceability (docs/SPEC_TRACE_P5.md) and Go
patches 0003–0005; the text of A6/A7 was reconstructed and is to be
confirmed against STASH-RS.

The Go reference implements A1–A7 (patches 0001–0005 and the verify fix
that follows them, branch `stash-rs-patches`).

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
| `group` | `group_id`, `k`, `m`, `present`, `held_live`, `status`, `dest`, (`regrouped`) | parity impact (SPEC §13.9): `status` and `dest` as in the table below; `regrouped` = the number of live DATA/PACKED members rewritten into new groups |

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
| `DEGRADED` | every DATA/PACKED member is readable or rebuilt; one or more members missing | `REBUILT` when the group is copied whole under A5 rule 1 (DATA/PACKED rebuilt byte-identically, PARITY recomputed, SPEC §7.3.1); otherwise `REGROUPED` (A5 rule 2: its live members are rewritten, `regrouped` = their number) | `DROPPED` |

`DROPPED`: the group holds no live data and is not carried into the
destination. Header counts: `unrecoverable_groups` counts every
`UNRECOVERABLE` line; `rebuilt_groups` counts `DEGRADED` lines with `dest`
`REBUILT`; `regrouped_members` sums `regrouped` over the `UNRECOVERABLE`
lines only (the members saved from groups that lost data, as the A3
compaction summary states). The members of a `DEGRADED` group that is
`REGROUPED` appear in its own `regrouped` field and are not added to the
header count, because no protection was lost for them.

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

**`mount`**, on standard error at start (the second line only when there
are UNRECOVERABLE paths, A6.2):

```text
mounted ARCHIVE on MOUNTPOINT (read-only snapshot of generation G; mount again to see later commits); Ctrl-C or umount ends it
N paths are UNRECOVERABLE (<prog> ls -pruned): listed, but reading them fails with EIO
```

**`verify`** groups line, with the unreferenced part only when N > 0 (A7.1):

```text
groups    T: H healthy, D degraded, U unrecoverable, C conflicting, I inconsistent; N incomplete but not referenced (never committed or dead; compaction drops them)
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

**Status:** confirmed 2026-12-05. Known Rust deviation: the repairing
compaction of a damaged generation still copies healthy sparse groups whole
(rule 1–2 applied only by the regular compaction path); tracked in
docs/SPEC_TRACE_P5.md.

---

## A6. Read-only mount (SPEC §18.2, §13.9 / R11-1)

### A6.1 Snapshot

A mount pins one validated generation for its lifetime with a reader pin
(A4) and removes the pin at unmount. It MUST NOT create, modify or lock any
file of the archive other than its own pin in `pins/` (in particular no lock
file inside a generation directory). Every mutation returns `EROFS`.

### A6.2 Mount start

The mount names the pinned generation and reports the number of
UNRECOVERABLE paths of the snapshot (texts in A3).

### A6.3 UNRECOVERABLE paths

A path whose version an Emergency Pruning gave up (SPEC §13.9, R11-1) and
that has no live version:

- is listed in its directory, as a regular file;
- makes its parent directories exist, even when no live path lies below them;
- fails `lookup`, `getattr`, `open` and `read` with `EIO`, never `ENOENT`.

A loss is thus never taken for a deletion by tools that walk the mount. The
set is the A2 listing of the pinned generation; it does not change while
the mount lives. Where a live object and an UNRECOVERABLE path below it
(`a` and `a/b`) collide, the directory wins, as for live paths.

---

## A7. Crash durability (SPEC §10.4.2, §17.6)

### A7.1 Unreferenced incomplete groups are not damage

A crash between the DATA/PACKED and the PARITY frames of a group (SPEC
§17.6) leaves an incomplete group that no commit refers to; the groups of
dead versions are in the same position. Such a group protects nothing.
Verification MUST NOT report it as DEGRADED or UNRECOVERABLE, and it MUST
NOT make the verification fail; it MAY be reported separately
(*unreferenced*). Compaction drops it.

An incomplete group is unreferenced only when none of the following holds:

1. a surviving DATA/PACKED member holds a live extent;
2. the group rebuilt, during the same verification, a frame that the read
   of a live version asked for (a live member lost whole, Prefix and tail
   destroyed, leaves no trace among the surviving members);
3. some live extent could not be read or rebuilt, and the group lacks a
   DATA/PACKED member (it may have held that extent).

A group for which any of them holds is classified as SPEC §7 / §13.9
requires (DEGRADED or UNRECOVERABLE). The verification of a compaction's
destination is unaffected: every group there MUST be healthy.

### A7.2 Interrupted deletion of a generation

An implementation MAY delete a generation by renaming its directory to

```text
retired-<16 uppercase hex generation_id>
```

and then removing it. Readers ignore the name (SPEC §2.1). A crash in
between leaves such a directory, which is no longer part of the archive.
GC MUST remove every `retired-<16 uppercase hex>` directory whose id is not
the current generation, together with that generation's
`health/unrecoverable-<gen>.idx` and `health/cleared-<gen>.log`, then fsync
the archive root, and report the id among the removed generations. Other
names MUST be left alone. A `retired-` directory naming the current
generation MUST NOT be removed.

### A7.3 SEALED blobs

A SEALED blob (SPEC §10.4.2) stops writes to that blob only: the writer
records the sealed state in its health metadata and continues on the other
blobs. Writes fail only when no blob remains writable or the parity spread
of SPEC §7.4 can no longer be met. Known Rust deviation: STASH-RS stops the
whole writer (docs/SPEC_TRACE_P5.md, P7).
