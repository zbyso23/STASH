# 🌀 STASH

**Self-describing Tagged Archive Streamable Heaps**

🌀 STASH is an open archival format designed for server, enterprise, and datacenter workloads where recovery, integrity, and predictable behavior matter more than minimizing every byte of overhead.

It stores data in immutable, grid-aligned frames distributed across one or more append-only blobs. Frames carry enough physical and recovery metadata to be discovered, validated, and reconstructed without trusting normal indexes or the primary manifest.

> **Project status:** 🌀 STASH 2.0 Revision R11 is frozen at wire version `0x0006`. R11 is R10 with its Erratum E1 consolidated after the Go reference implementation was built against it (SPEC §20.6); it changes no byte on disk. R10 completed R9: it defined encodings R9 left open, closed nonce-reuse and rollback gaps found in review, and kept the R8/R9 binary structure layouts unchanged. The Go reference implementation covers the whole specification and is in external review.

[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![STASH R11](https://img.shields.io/badge/STASH-R11-5965a8)](SPEC.md)
[![Wire 0x0006](https://img.shields.io/badge/wire-0x0006-blue)](SPEC.md)
[![License MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![STASH-RS](https://img.shields.io/badge/Rust-STASH--RS-orange?logo=rust)](https://github.com/zbyso23/STASH-RS)

**Two implementations, one archive format.** This repository contains the Go reference implementation. The independent Rust implementation is available at [github.com/zbyso23/STASH-RS](https://github.com/zbyso23/STASH-RS). Consult each implementation's documentation for its current interoperability and security-policy coverage.

## Table of contents

- [Features](#features)
- [Why STASH exists](#why-stash-exists)
- [Deployment profiles](#deployment-profiles)
- [Build and installation](#build-and-installation)
- [Quick start](#quick-start)
- [Command-line interface](#command-line-interface)
- [Go library and FUSE](#go-library-and-fuse)
- [Testing](#testing)
- [Benchmarks and scale testing](#benchmarks-and-scale-testing)
- [Golden vectors](#golden-vectors)
- [Specification](#specification)
- [Technical reference](#technical-reference)
  - [Core design](#core-design)
  - [Frame-size modes](#two-immutable-frame-size-modes)
  - [Workload fit](#workload-fit)
  - [Physical layout](#physical-layout)
  - [Integrity and recovery](#integrity-and-recovery)
  - [Parity and repair](#parity-and-repair)
  - [Encryption](#encryption)
  - [Threat model and anti-rollback](#threat-model-and-anti-rollback)
  - [Manifest and logical state](#manifest-and-logical-state)
  - [Compaction and generations](#compaction-and-generations)
  - [Development approach](#development-approach)
  - [Repository layout](#repository-layout)
  - [Non-goals](#non-goals)
- [Contributing](#contributing)
- [License](#license)

## Features

| Area | Capabilities |
|---|---|
| 📦 Storage | Immutable DATA and PACKED frames, streaming I/O, up to 255 blobs per generation |
| 📐 Geometry | 4 KiB frame quanta, VARIABLE and FIXED modes |
| 📝 Transactions | Copy-on-Write object versions, bounded JSONL journal, commit and abort |
| ⚡ Compression | STORE and Zstandard (levels 1, 3, 9) |
| 🔍 Integrity | CRC32C, SHA-256, BLAKE3, rebuildable physical indexes |
| 🔐 Confidentiality | AES-256-GCM, HKDF-SHA-256 key separation and durably reserved nonces |
| 🛡️ Recovery | Raw blob discovery, XOR and Reed-Solomon, parity-aware reconstruction |
| ♻️ Maintenance | Generation compaction, repair, garbage collection and explicit Emergency Pruning |
| ⚓ Freshness | STANDARD and HARDENED policies, external Generation Anchor |
| 🧭 Access | Public Go library, CLI, pinned read-only FUSE snapshots |
| 📊 Scalability | Bounded streaming state, external sorting, disk-backed metadata and memory measurements |
| 🧪 Validation | Independent golden vectors, corruption fixtures, fuzzing and crash-injection tests |


## Why STASH exists

Many archive formats are straightforward to write but difficult to recover when indexes, catalogs, filenames, or surrounding metadata are damaged. 🌀 STASH treats disaster recovery as a format-level property rather than an implementation afterthought.

The format is built around these priorities:

1. **Predictable grid geometry** — every physical frame occupies a validated multiple of 4096 bytes.
2. **Immutable Copy-on-Write storage** — committed frames are never modified in place.
3. **Self-describing recovery** — raw blobs retain the information needed to discover frame geometry, integrity state, parity membership, and recoverable logical metadata.
4. **Whole-frame integrity and conservative deduplication** — hashes cover the exact stored payload representation; physical sharing must not destroy independent recovery identity.
5. **Enterprise throughput** — independent blob writers, indexed normal access, parallel recovery where geometry permits it, and bounded streaming processing.

🌀 STASH is intended for archival storage, verifiable replication, incremental backup, disaster recovery, and long-lived datasets. It is not intended to replace ZIP, TAR, or a general-purpose desktop filesystem.

> **Checksums and hashes detect corruption; redundancy repairs it.**

CRC32C, content hashes, and AEAD authentication detect damage or tampering. They do not reconstruct missing bytes. Repair requires parity, another intact copy, external replication, or another recovery source.

## Deployment profiles

The profile names are presets over existing archive parameters; no separate `profile_id` is stored on disk.

| Profile | Hash | Compression | Encryption | Intended use |
|---|---|---|---|---|
| **BASELINE** | SHA-256 | STORE | none | Minimum interoperable profile |
| **SECURE** | SHA-256 | STORE | AES-256-GCM | Conservative authenticated archival profile |
| **FAST** | BLAKE3 | ZSTD_FAST | none | High-throughput ingest and recovery |

The Go reference implementation supports all three profiles.

Geometry, parity, blob count, PACKED support, and `MAX_FRAME_SIZE` remain orthogonal archive properties.

### Security policies

R11 separates data-processing profiles from deployment security policy.

```text
STANDARD
    no trusted external anti-rollback anchor required

HARDENED
    trusted external Generation Anchor required
```

`BASELINE`, `SECURE`, and `FAST` select hash/compression/encryption behavior. `STANDARD` and `HARDENED` select freshness/anti-rollback guarantees. They are orthogonal.

Common combinations include:

```text
BASELINE + STANDARD
SECURE   + STANDARD
SECURE   + HARDENED
FAST     + STANDARD
FAST     + HARDENED
```

`SECURE + HARDENED` is the recommended configuration for adversarial enterprise storage. `FAST + HARDENED` is valid when freshness matters even though confidentiality is not required.

HARDENED is not a wire feature. Enabling it does not change archive bytes and does not introduce a new `profile_id`, header field, or wire version.

## Build and installation

### Requirements and platforms

- Go **1.24 or newer** (as declared in `go.mod`).
- Git and a POSIX-compatible shell for the examples and scale harnesses.
- Linux is the primary documented build and test environment. Real FUSE mounts additionally need an available `/dev/fuse` device and appropriate mount permissions.
- The FUSE adapter uses `go-fuse/v2`, a pure-Go library. No separate C compression or cryptographic development libraries are required by the Go module.
- Python is needed only to regenerate independent golden vectors, not to build the CLI or run the checked-in fixture tests.

| Platform | Status |
|---|---|
| Linux | Primary documented environment |
| Linux with FUSE | Real read-only mount tests when `/dev/fuse` is available |
| macOS / other Unix | Platform-specific build, locking, durability and mount behavior require validation |
| Windows | Not claimed as supported; the implementation includes Unix filesystem code |

### Build from source

```sh
git clone https://github.com/zbyso23/STASH.git
cd STASH
go mod download
mkdir -p bin
go build -o bin/stash ./cmd/stash
./bin/stash help
```

Optional installation into Go's executable directory:

```sh
go install ./cmd/stash
```

Ensure `GOBIN` (or `$(go env GOPATH)/bin` when `GOBIN` is unset) is on your `PATH`.

### Offline build

Prepare dependencies while online, then retain the generated `vendor/` directory for offline builds:

```sh
go mod vendor
# Subsequent offline build and tests, with the required Go toolchain installed:
GOTOOLCHAIN=local GOPROXY=off go build -mod=vendor -o bin/stash ./cmd/stash
GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor ./...
```

## Quick start

The examples assume `stash` is on `PATH` (or substitute `./bin/stash`). Use a fresh working directory and archive names that do not already exist.

### Create, store, inspect and retrieve

```sh
printf 'Hello STASH!\n' > hello.txt
stash create -profile baseline demo.stash
stash put demo.stash hello.txt
stash info demo.stash
stash ls demo.stash
stash stat demo.stash hello.txt
stash get -o restored.txt demo.stash hello.txt
cmp hello.txt restored.txt
stash verify demo.stash
stash export demo.stash restored/
```

### Streaming input and versioning

```sh
printf 'Updated content\n' | stash put -as hello.txt demo.stash -
stash get demo.stash hello.txt
stash stat demo.stash hello.txt
```

A Put of an existing path creates a complete new object version rather than modifying committed frames in place.

### Compression and parity

```sh
stash create -profile fast -blobs 4 -parity rs -k 3 -m 1 fast.stash
stash put fast.stash hello.txt
stash verify fast.stash
```

Parity tolerates missing shards, not an arbitrary number of lost blobs. Blob placement determines whether a whole-blob loss is recoverable.

### Encrypted archive

```sh
stash keygen archive.key
stash create -profile secure -key-file archive.key secure.stash
stash put -key-file archive.key secure.stash hello.txt
stash get -key-file archive.key secure.stash hello.txt
stash verify -key-file archive.key secure.stash
```

Keep the key backed up securely outside the archive. Do not commit keys to Git. SECURE alone does not provide external freshness guarantees; see HARDENED in the technical reference.

### Maintenance and recovery

```sh
stash rm demo.stash hello.txt
stash compact demo.stash
stash verify demo.stash
stash gc demo.stash
```

These commands change archive state; GC removes unused generations. Use them on the disposable example archive first. For a damaged archive, begin with a read-only raw recovery scan, preferably on a preserved copy:

```sh
stash recover damaged.stash
```

Use `stash recover -h` and `stash salvage -h` for recovery options. Raw discovery without a trustworthy manifest does not establish which object version was current.

### Read-only mount

```sh
mkdir -p mountpoint
stash mount fast.stash mountpoint
```

The command serves a pinned read-only snapshot until interrupted or unmounted. It requires a working FUSE environment.

## Command-line interface

The reference executable is `stash` (`cmd/stash`):

```text
stash keygen          write a new random archive key
stash create          create a new archive
stash info            show the archive parameters (no key needed)
stash put             store files; directories recursively
stash get             write one object to stdout or -o
stash export          write every live object into a directory
stash ls              list live objects (-pruned: UNRECOVERABLE paths)
stash stat            show object versions
stash rm              delete objects
stash verify          read and check everything (exit 3 on damage)
stash compact         copy live data into a new generation, repairing damage
                      (-emergency-prune N -operator NAME -reason TEXT)
stash health          list Emergency Pruning records (-v: what was lost)
stash gc              remove unused old generations
stash recover         raw recovery scan from the blob files (read-only)
stash salvage         recover the current versions into a new archive
stash mount           mount a read-only snapshot (FUSE)
stash enroll          make an archive HARDENED with -anchor
stash leave-hardened  make a HARDENED archive STANDARD again
stash authorize       authorize a verified local state that leads the anchor
```

Archive creation:

```text
stash create ARCHIVE
    [-profile baseline|secure|fast]
    [-mode variable|fixed]
    [-hash sha256|blake3] [-compression store|zstd-fast|zstd|zstd-dense]
    [-frame-size SIZE]            maximum frame size, e.g. 64K or 4M (default 4M)
    [-blobs N]                    default 4
    [-parity none|xor|rs] [-k K] [-m M]
    [-key-file FILE]              or $STASH_KEY; required by -profile secure
```

Every command that opens an archive accepts `-key-file`, `-anchor DIR` (file Generation Anchor), `-policy standard|hardened` (or `$STASH_POLICY`), and `-memory-mib N`. HARDENED is an operating policy and changes no wire bytes; `stash enroll` turns it on for an existing archive after a full verification.

## Go library and FUSE

### Reference implementation architecture

The Go library is the authoritative implementation of wire parsing, validation, manifests, indexing, parity, recovery, compaction, and encryption semantics.

```text
                 +------------------------+
                 |   Go 🌀 STASH library   |
                 |   format + operations   |
                 +-----------+------------+
                             |
                +------------+------------+
                |                         |
         +------v------+           +------v------+
         |  stash CLI  |           | FUSE adapter|
         | thin client |           |  read-only  |
         +-------------+           +-------------+
```

The CLI and FUSE adapter call only the public library API. They must not implement independent wire-format parsers or recovery logic.

#### Go library

The public API is the package at the module root (`stash.go`):

- `Create`, `Open`, `OpenReadOnly`, `Describe` — create an archive, open it for writing (one writer at a time), open a read-only snapshot, show its parameters without a key
- `Put`, `PutReader`, `Get`, `OpenObject` (sequential and random reads), `Delete`, `Stat`, `List`, `Walk` (streaming, by prefix)
- `Verify` — structural and full-content verification, parity groups included
- `Recover`, `Salvage` — raw disaster recovery from the blob files, and recovery of the selected versions into a new archive
- `Compact`, `GC` — compaction into a new generation (repairing through parity), Emergency Pruning, removal of old generations
- `PruneRecords`, `PruneDetails`, `Unrecoverable`, `Health`, `Repairs` — health state and what Emergency Pruning gave up
- `NewFileAnchor`, `Enroll`, `LeaveHardened`, `AuthorizeAnchorTransition` — HARDENED policy with a Generation Anchor

Physical indexes are rebuilt automatically when they are missing or stale. Keys are passed as raw 32-byte DEKs (`NewKey`); a KMS/KEK provider and a pluggable storage backend are not part of the public API (storage goes through the internal `vfs` layer). Rename is not a separate operation: it is a `Put` of the new path followed by a `Delete` of the old one.

Wire structures and binary codecs remain internal packages so callers cannot construct partially valid frames.

### Read-only FUSE

The official FUSE adapter is permanently read-only.

A mount pins one validated `generation_id` for its lifetime, providing a stable snapshot even if compaction creates and switches to a newer generation in the background.

All mutation attempts return `EROFS`.

The adapter does not mutate blobs, manifests, persistent indexes, generations, or root metadata.

If persistent indexes are missing, the adapter may construct temporary in-memory lookup state through the public Go library.

## Testing

Run from the repository root:

```sh
go test ./...
go test -count=1 ./...
go test -race ./...
```

The second command bypasses cached test results; the race detector requires a supported platform and its usual Go toolchain prerequisites (including a C compiler where required). Real mount tests may be skipped when FUSE is unavailable. Use `-v` to inspect individual test and skip results.

Focused regression examples:

```sh
go test ./internal/wire ./internal/frame ./internal/manifest
go test ./internal/parity ./internal/recovery ./internal/archive
go test ./internal/seal ./internal/anchor ./internal/alloc
go test ./fusefs ./cmd/stash
```

Fuzz individual targets, one at a time:

```sh
go test ./internal/wire -run '^$' -fuzz '^FuzzDecodeArchiveHeader$' -fuzztime 60s
go test ./internal/manifest -run '^$' -fuzz '^FuzzDecodeLine$' -fuzztime 60s
```

The test suite includes wire encodings, boundary and corruption cases, manifest transactions, crash simulation, parity reconstruction, encryption, anchor behavior and FUSE snapshots. See [IMPLEMENTATION.md](IMPLEMENTATION.md) for milestone evidence and [SPEC.md](SPEC.md) §17 for normative conformance requirements.

## Benchmarks and scale testing

### Go benchmarks

```sh
go test -run '^$' -bench . -benchmem -count=5 .
go test -run '^$' -bench . -benchmem ./internal/blob ./internal/frame
go test -run '^$' -bench . -benchmem ./...
```

Report the Go version, CPU, core count, filesystem, storage device, archive geometry, parity configuration, data compressibility and memory budget with results. Distinguish algorithm throughput from durable archive throughput: `fsync` latency and group commit can dominate measurements.

### Archive-scale and memory harnesses

Start with deliberately small datasets in **dedicated disposable directories**:

```sh
STASH_MEMLIMIT=128 sh tools/scale.sh ./bench-scale 10000 100 10000
STASH_MEMLIMIT=128 sh tools/memscale.sh ./bench-memory 100 1000
```

| Script | Arguments | Purpose |
|---|---|---|
| `tools/scale.sh` | `workdir [small_n] [extents_n] [index_n]` | Fresh-process archive build, open, read, verify, recovery, compaction and index measurements |
| `tools/memscale.sh` | `[workdir] [extents_n] [small_n]` | Compare retained metadata heap at 1× and 10× dataset size |

`scale.sh` reports wall time, peak live heap, RSS and latencies where measured. `memscale.sh` checks retained non-cache heap growth against its documented 1.2× threshold or 1.5 MiB absolute allowance. Both use `STASH_MEMLIMIT` in MiB and write `results.txt` in the work directory.

**Disk-space warning:** the default full scale workload is large: 10 million small objects (~8 GB), one million ten-frame objects (~41 GB), and 100 million synthetic index records (~6.4 GB plus merge scratch). Compaction needs additional space for the destination generation. The harnesses remove their generated archive directories; never point them at production data. Inspect their output for errors as well as result lines.

Historical benchmark measurements and their conditions are recorded in [IMPLEMENTATION.md](IMPLEMENTATION.md); they are not universal performance guarantees.

## Golden vectors

The checked-in golden fixtures are independent of the production Go encoders. They live in package-local `testdata/golden.json` files and are generated from the specification using the Python scripts in `testdata/gen/`.

| Generator | Coverage |
|---|---|
| `gen_golden.py` | Wire structures, CRC32C and binary layouts |
| `gen_golden_m2.py` | Complete frames, object IDs and canonical Unicode path data |
| `gen_golden_m4.py` | Physical index encoding |
| `gen_golden_m5.py` | Canonical manifest records |
| `gen_golden_m8.py` | XOR, Reed-Solomon and canonical recovery shards |
| `gen_golden_m14.py` | Zstandard, HKDF, AEAD frames and encrypted manifest envelopes |

The fixture tests run as part of `go test ./...`; no Python is required for that step.

### Regenerate fixtures

Use an isolated Python environment with Unicode **15.1.0** (required by the M2 generator, e.g. Python 3.13), and install the independent compression and crypto libraries:

```sh
python3 -m venv .venv-golden
. .venv-golden/bin/activate
python -c 'import unicodedata; assert unicodedata.unidata_version == "15.1.0"'
python -m pip install zstandard cryptography

for generator in gen_golden.py gen_golden_m2.py gen_golden_m4.py \
                 gen_golden_m5.py gen_golden_m8.py gen_golden_m14.py; do
    python "testdata/gen/$generator"
done

git diff
go test -count=1 ./...
```

Regeneration rewrites fixtures. Review every difference; record generator dependency versions for reproducibility. Never regenerate expected bytes from the encoder being tested merely to make a failing test pass.

### Cross-implementation conformance

The [STASH-RS repository](https://github.com/zbyso23/STASH-RS) contains the independent Rust implementation and its interoperability tooling. Golden fixtures and cross-implementation archive tests serve complementary purposes: byte-level agreement alone does not establish complete archive lifecycle or HARDENED interoperability.

## Specification

The normative format definition is:

- [`SPEC.md`](SPEC.md) — **🌀 STASH 2.0 Revision R11** (R10 with Erratum E1 consolidated), wire version `0x0006`
- [`SPEC_ADDON.md`](SPEC_ADDON.md) — what SPEC leaves implementation-defined, fixed so that implementations sharing an archive behave the same: health metadata format, operator texts, reader pins, compaction rewrite policy, the read-only mount view, crash leftovers, the verified checkpoint, and the writer packing policy. It changes no wire byte and never overrides SPEC.

The specification defines binary layouts, manifest encoding, invariants, validation order, recovery behavior, concurrency, parity, compaction, encryption, resource limits, security policies, and required conformance tests.

R11 keeps the R8/R9 binary on-disk structure layouts unchanged; R10 added the Allocator State file. Erratum E1 (SPEC §20.5) adds the `ADD_ABORT` manifest operation, Allocator State kind 4, and a keyed object identifier for encrypted archives; it was applied before any implementation or media existed. R11 readers open R9 media, except media that violates rules R10 tightened (listed in SPEC §20.2); R11 writers initialize Allocator State for R9 archives through an explicit step. R11 itself adds one behavioral rule (a version given up by Emergency Pruning is reported as UNRECOVERABLE, never as absent) and keeps the `-R10` names of the HKDF info strings, which are part of the key derivation (SPEC §20.6).

If this README and the specification disagree, **the specification wins**.

> **🌀 STASH 2.0 R11 is frozen at wire version `0x0006`. R11 does not change the R8/R9 binary wire format. Any future on-disk format change requires a new wire-version revision backed by implementation or conformance evidence.**

## Technical reference

The following sections retain the detailed format design, invariants and implementation architecture. For normative requirements, always consult SPEC.

### Core design

- Append-only writes and immutable committed frames
- Copy-on-Write logical updates through new frames and manifest records
- One to 255 independently writable blobs per generation
- 4096-byte base quantum
- 64-byte Archive Header at the start of every blob
- 16-byte Frame Prefix at the start of every frame
- 96-byte Master Trailer at the end of every frame
- VARIABLE and FIXED frame-size modes selected at archive creation
- Explicit logical placement for non-packed DATA
- Self-describing parity-group membership
- PACKED frames for small objects
- Rebuildable per-blob physical offset indexes
- Append-only JSONL manifest with bounded transactional records
- XOR and Reed-Solomon parity
- Optional AES-256-GCM authenticated encryption
- Crash-safe generation switching and compaction
- Bounded parsing, checked arithmetic, and streamable archive-scale processing

#### Deliberately narrow algorithm surface

🌀 STASH R11 intentionally keeps the algorithm matrix small:

```text
HASH
    SHA-256
    BLAKE3

COMPRESSION
    STORE
    ZSTD_FAST      level 1
    ZSTD_DEFAULT   level 3
    ZSTD_DENSE     level 9

PARITY
    NONE
    XOR
    REED-SOLOMON

ENCRYPTION
    NONE
    AES-256-GCM

KDF
    HKDF-SHA-256
```

Unknown or reserved wire identifiers fail closed.

### Two immutable frame-size modes

The archive selects its frame-size mode at creation time. The mode is immutable for the lifetime of that archive.

#### VARIABLE

`VARIABLE` is the normal/default enterprise mode.

Each frame may choose its physical size as a positive multiple of 4096 bytes, bounded by the archive's configured maximum frame size:

```text
frame_size = frame_quanta * 4096
```

This reduces padding and allows physical allocation to match stored data more closely.

A VARIABLE frame begins with a validated Frame Prefix containing its physical extent, allowing raw recovery to advance deterministically from one valid frame to the next.

VARIABLE geometry does **not** make modifications cheap. Every object version is self-contained: each frame records the path and version it belongs to, so a new version never shares frames with an older one. Changing, appending to, or renaming an object rewrites that object. Committed frames themselves remain immutable.

#### FIXED

Every frame occupies exactly `MAX_FRAME_SIZE`.

This restores direct slot arithmetic:

```text
frame_start(n) = 0x40 + n * MAX_FRAME_SIZE
```

FIXED is intended for workloads where deterministic slot geometry, direct physical addressing, and maximum recovery-scan parallelism justify the additional padding.

### Workload fit

Self-contained versions are a deliberate trade-off: they let raw recovery rebuild every version without the manifest, at the cost of rewriting an object whenever it changes.

🌀 STASH is a strong fit for:

- archival objects;
- backups and snapshots;
- append-oriented logs;
- WAL/archive-log retention;
- immutable segments and SSTable-like files;
- media objects;
- versioned datasets;
- data modeled as many immutable objects (segments, chunks, log files), so that a change rewrites only the affected objects.

🌀 STASH is **not** optimized to act as a block store for one large mutable object. Every change to an object, including an append, writes a complete new version of it.

This does not make database workloads categorically unsuitable. Append logs, immutable table segments, checkpoints, dumps, and snapshots can be natural 🌀 STASH workloads; the poor fit is specifically one large object that changes often. Incremental backups fit well when each backup increment is stored as its own objects.

### Physical layout

Every blob begins with a 64-byte Archive Header:

```text
0x0000  Archive Header, 64 bytes
0x0040  frame area begins
```

Every physical frame has the form:

```text
[ Frame Prefix: 16 B ]
[ stored payload ]
[ zero padding ]
[ Pre-Trailer ]
[ pre_trailer_len: 4 B ]
[ Master Trailer: 96 B ]
```

The complete frame size is always an integral multiple of 4096 bytes. Frames start at `0x40 + j * 4096`, so frame boundaries sit 64 bytes past absolute 4 KiB boundaries; the last 64 bytes of each frame share a storage page with the start of the next frame, and writers preserve those bytes when appending.

Each archive also keeps small 64-byte **Allocator State** files that reserve generation IDs, object versions, frame ordinals, manifest sequence numbers, and parity group IDs before use, so that no identifier (and, when encrypted, no AES-GCM nonce) is ever reused after a crash.

The Frame Prefix allows VARIABLE-mode recovery to validate frame geometry before reading or allocating the complete frame. The Master Trailer carries immutable frame metadata used for integrity, logical reconstruction, hashing, and parity discovery.

The normative byte layout is defined only by [`SPEC.md`](SPEC.md).

### Integrity and recovery

Normal reads use a mandatory rebuildable physical offset index:

```text
frame_hash -> one or more physical frame candidates
```

The index is maintained for performance but is not authoritative for correctness. If it is missing, stale, or corrupt, 🌀 STASH can rebuild it from raw blob scanning.

Disaster recovery deliberately follows an independent path:

1. discover and validate blob Archive Headers;
2. group compatible blobs by archive and generation identity;
3. scan FIXED slots or VARIABLE frame-grid boundaries (`0x40 + j * 4096`);
4. validate Frame Prefix geometry before large reads or allocations;
5. validate frame integrity and stored payload hashes;
6. rebuild physical indexes;
7. reconstruct logical objects from surviving self-describing metadata;
8. discover parity groups directly from frame metadata;
9. use XOR/Reed-Solomon recovery when sufficient members survive;
10. surface gaps, conflicts, degraded data, or unrecoverable data explicitly.

A corrupt frame must not terminate recovery of unrelated later frames where resynchronization is possible. Frames found only by resynchronization, and every frame after them in that blob, are labeled as unverified provenance, because payload bytes can imitate a frame.

Without a manifest, recovery returns every reconstructable object version, including deleted and superseded ones; it does not claim to know which version was current.

#### Deduplication semantics

`hash_payload` covers the exact stored payload representation.

A matching payload hash is a **candidate lookup key**, not by itself proof that two frames are interchangeable. Physical sharing is allowed only when the recovery-visible identity required by the format is compatible as well.

This deliberately favors manifest-independent disaster recovery over aggressive payload-only deduplication.

🌀 STASH does not define:

- sub-frame content-defined deduplication;
- convergent encryption;
- cross-archive plaintext deduplication;
- cross-tenant plaintext deduplication.

### Parity and repair

🌀 STASH supports:

```text
NONE
XOR
Reed-Solomon
```

Members of one parity group have identical physical frame geometry and, when parity is enabled, the group must span more than one blob.

Parity operates over a normatively defined recovery representation so that a successfully reconstructed member can recover the data and metadata needed to rebuild a valid frame, rather than only reconstructing an opaque payload fragment.

Parity metadata is self-describing, so group discovery does not depend on the manifest.

Reed-Solomon uses a fixed, fully specified code (GF(2^8) with polynomial `0x11D` and a systematic Vandermonde matrix), so independent implementations produce identical parity. Tolerance counts lost shards; a group survives the loss of a whole blob only when no blob holds more than `m` of its members.

### Encryption

Encrypted archives use:

```text
AES-256-GCM
12-byte nonce
16-byte authentication tag
HKDF-SHA-256 key separation
```

The Archive Header explicitly identifies whether encryption is enabled.

Independent derived AEAD keys are used for:

- frame payloads;
- encrypted Pre-Trailer metadata;
- manifest records.

Stored nonces are authoritative for decryption. Normal compaction copies encrypted live frames byte-for-byte and does not decrypt and re-encrypt them merely because their physical location changes.

Without keys, recovery can still perform the keyless structural work permitted by the format, such as discovering physical frame geometry and parity structure. Protected plaintext paths and encrypted logical metadata require the archive key. The object identifier stored in plaintext frame trailers is keyed in encrypted archives, so paths cannot be confirmed by guessing; object sizes and parity layout remain visible.

A deployment may rotate a KEK/KMS wrapping key without changing frame bytes. Changing the archive DEK requires explicit migration to a new archive.

### Threat model and anti-rollback

🌀 STASH provides strong structural validation, content-integrity checks, authenticated encryption when enabled, and optional erasure recovery.

R11 distinguishes:

```text
integrity
authenticity
freshness
```

CRC32C, hashes, and AEAD can prove that a generation is internally valid and authentic. They cannot by themselves prove that it is the newest generation ever accepted.

A malicious storage administrator who can restore an entire older but previously valid generation, the matching old `root.current`, and its manifest/frame set can therefore present a state that still passes CRC, hash, AEAD, and parity validation.

The same applies inside one generation: the manifest is append-only, so truncating it to an earlier point yields an older valid state with the same generation ID.

HARDENED policy addresses both with a trusted external **Generation Anchor** stored outside the rollback-capable archive namespace.

The anchor binds:

```text
archive_id
generation_id
root_digest
manifest_length
manifest_digest
```

and advances on every reported-durable commit (with group commit) as well as on every generation switch. For encrypted archives it also binds the Allocator State reservations, so rolling back the allocator files cannot force AES-GCM nonce reuse.

Suitable trust domains include KMS/HSM metadata, TPM-backed monotonic state, a write-once audit service, a remote control plane with compare-and-swap/monotonic semantics, or another state store that cannot be rolled back together with the archive.

STANDARD does not require this external freshness proof. HARDENED must fail closed if the anchor is unavailable or indicates rollback; it must not silently degrade to STANDARD.

### Manifest and logical state

`manifest.jsonl` is an append-only logical journal.

Manifest processing is bounded and streaming. Large objects use multi-record transactions rather than unbounded JSON lines:

```text
ADD_BEGIN
ADD_EXTENT
...
ADD_COMMIT
```

A large-object transaction becomes visible only after a valid durable commit record. A transaction that will not commit is closed with `ADD_ABORT`, by the writer on error or on its next start after a crash, so interrupted writes never pile up.

Each path has at most one current version. Object versions come from an archive-wide counter and are never reused, so a re-added path never collides with an old one. Rename is a new object followed by a delete of the old path: it never loses data on a crash, but it is not atomic.

For encrypted archives, every manifest record is an encrypted envelope. Each record also carries a hash of the previous record, which detects deleted, inserted, or reordered records. Manifest sequence numbers share one generation-wide nonce namespace across the complete manifest graph and are reserved durably before use.

The normative operation schemas and encodings are defined in `SPEC.md`.

### Compaction and generations

Compaction follows the lifecycle:

```text
Mark
  ↓
Sweep
  ↓
Freeze / Merge
  ↓
Switch
  ↓
GC
```

A new generation is built without modifying the currently authoritative generation in place.

The new generation becomes authoritative only after its required blobs, manifest state, indexes, and root metadata are durable. The root switch is atomic.

Under STANDARD policy:

```text
destination generation durable
-> atomically switch root.current
-> fsync root directory
```

Under HARDENED policy:

```text
destination generation durable
-> verify destination generation
-> prepare new root.current
-> durably advance external Generation Anchor
-> atomically switch root.current
-> fsync root directory
```

If a crash happens after anchor advance but before the local root switch, a HARDENED reopen must locate and verify the anchored generation and complete the local switch. If local `root.current` is older than the trusted anchor, the storage is stale/rolled back and must not be accepted as current.

Encrypted live frames are copied byte-for-byte during ordinary compaction.

If required live data cannot be verified in the destination, garbage collection is blocked rather than silently discarding the only surviving copy.

Emergency Pruning is an explicit operator-authorized data-loss path and must perform parity-impact analysis and record degraded or unrecoverable state durably.

### Development approach

The reference implementation is developed with strict TDD.

Every new behavior follows:

```text
R11 invariant
    ↓
failing test
    ↓
minimum implementation
    ↓
boundary / corruption test
    ↓
refactor
    ↓
fuzz / crash / recovery validation where applicable
    ↓
exit gate
```

The R11 required test matrix is part of the specification and is **not optional implementation guidance**.

Implementation milestones progress approximately through:

```text
wire constants and checked arithmetic
    ↓
Archive Header / Frame Prefix / Master Trailer / Pre-Trailer codecs
    ↓
frame geometry and complete frame codec
    ↓
blob I/O
    ↓
physical offset indexes
    ↓
manifest transactions and durability
    ↓
logical reconstruction and Copy-on-Write
    ↓
PACKED frames
    ↓
raw disaster recovery
    ↓
XOR / Reed-Solomon parity
    ↓
compaction and generation switching
    ↓
Generation Anchor / anti-rollback semantics
    ↓
cryptography
    ↓
public Go API
    ↓
CLI
    ↓
read-only FUSE
    ↓
fuzzing / crash injection / recovery torture
    ↓
performance baselines
```

Independent golden vectors must not be generated by the production encoder under test.

Every untrusted parser is expected to receive fuzz coverage, and every persistent mutation path is expected to receive crash-injection coverage.

### Repository layout

```text
.
├── README.md
├── SPEC.md               normative format specification (R11)
├── SPEC_ADDON.md         implementation-defined parts fixed for interoperability
├── IMPLEMENTATION.md     implementation status, milestones and audit fixes
├── LICENSE
├── go.mod, go.sum
├── stash.go              public Go API
│
├── cmd/stash/            CLI
├── fusefs/               read-only FUSE adapter
│
├── internal/
│   ├── wire/             constants, header/prefix/trailer/pre-trailer codecs, validation
│   ├── checked/          checked arithmetic
│   ├── frame/            complete frames, recovery shards
│   ├── blob/             blob I/O, scanning, hop-and-read, resynchronization
│   ├── index/            physical offset indexes
│   ├── manifest/         manifest records, journal, state
│   ├── archive/          writer, reader, commit, compaction, GC, prune, verify, repair
│   ├── recovery/         raw disaster recovery
│   ├── parity/           XOR and Reed-Solomon
│   ├── seal/             AES-256-GCM, HKDF key separation
│   ├── compress/         Zstandard profiles
│   ├── alloc/            Allocator State
│   ├── anchor/           Generation Anchor providers
│   ├── canonpath/        canonical paths (NFC, Unicode 15.0)
│   ├── ident/            hashes and object identifiers
│   ├── kvtab/, extsort/  bounded-memory tables and external sorting
│   ├── membudget/, memprobe/, bufpool/
│   └── vfs/              filesystem layer, atomic replacement, crash simulation
│
├── testdata/gen/         independent golden-vector generators (Python)
└── tools/                scale and memory measurements
```

Golden vectors live in `testdata/golden.json` of each package and are produced by the generators in `testdata/gen/`, never by the Go encoder under test.

### Non-goals

- General-purpose desktop archive replacement
- Writable POSIX filesystem semantics
- Full POSIX metadata fidelity as a wire-format goal
- In-place committed-frame mutation
- Sub-block or content-defined chunking deduplication
- Convergent or cross-tenant plaintext deduplication
- Dependence on a proprietary catalog for correctness
- Tape-specific optimization
- Mixing frame-size modes inside one archive
- Network protocol or distributed consensus
- IAM/RBAC policy model
- A built-in vendor-specific trusted anti-rollback service (R11 defines the abstraction/policy, not a mandatory provider)
- Atomic multi-path transactions (including atomic rename)
- Sharing frames between versions of an object

## Contributing

The Go reference implementation is complete; the project is in external review and interoperability testing.

Early contributions are most valuable in:

- independent review of R11 invariants;
- independently constructed binary golden vectors;
- adversarial recovery and corruption fixtures;
- Go binary-codec and bounded-allocation review;
- checked-arithmetic review;
- manifest crash-safety tests;
- parity interoperability tests;
- compaction, generation-switch, and Generation Anchor crash tests;
- fuzzing and crash-injection infrastructure;
- filesystem and object-storage backend testing;
- reproducible performance benchmarks.

Speculative format additions are not sufficient reason to change the frozen `0x0006` wire format.

A proposed wire-format change should be backed by concrete implementation evidence such as a minimal reproducer, failing conformance test, interoperability failure, security finding, recovery failure, or measured performance result.

## License

🌀 STASH is open-source software licensed under the [MIT License](LICENSE).

**Author:** © 2025-2026 Zbigniew Lipka
