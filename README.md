# native-ipc-rs

[![CI](https://github.com/ro-ag/native-ipc-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ro-ag/native-ipc-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/native-ipc.svg)](https://crates.io/crates/native-ipc)
[![docs.rs](https://docs.rs/native-ipc/badge.svg)](https://docs.rs/native-ipc)
[![license](https://img.shields.io/crates/l/native-ipc.svg)](LICENSE-MIT)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-blue.svg)](rust-toolchain.toml)
[![platforms](https://img.shields.io/badge/platforms-Linux%20%26%20Windows%20ARM64%2FAMD64%20%7C%20macOS%20ARM64-informational.svg)](#supported-targets)

`native-ipc-rs` consolidates safe cross-process shared memory behind a single
Rust library. No portable OS primitive exists for sealed, least-authority
anonymous shared memory — `memfd_create` and file seals are Linux-only, macOS
instead attenuates Mach memory-entry rights, and Windows duplicates
exact-rights section handles — so this workspace pairs one security-oriented,
pointer-free wire/layout core with a native adapter for each kernel's own
mechanism. It is not yet a complete process transport.

## Why this repository exists

**One safe library instead of three unsafe FFI surfaces.** Every mainstream
kernel can share memory with least authority, but each one does it with a
different, non-portable mechanism, and the portable denominators are the weak
ones. POSIX `shm_open` exists across Unix systems but offers a shared, named
namespace and no sealing; `memfd_create`'s anonymous, sealable
objects never left Linux; macOS expresses the same policy as Mach memory
entries whose maximum protection clamps a peer's rights; Windows expresses it
as exact-access duplicated section handles. An application that wants the
strong per-OS behavior otherwise ends up owning three unrelated unsafe FFI
surfaces, three transfer channels, and three peer-authentication schemes.
`native-ipc-rs` consolidates them: one API, one security contract, and the
strongest native object each kernel provides (see
[supported targets](#supported-targets) for the exact mechanism per platform).

**Safety, not just portability.** Shared memory is fast, but a conventional
wrapper can accidentally turn an untrusted process into a holder of writable
aliases, native handles with excess rights, or Rust references whose
invariants another process can violate. Serialization alone does not solve
capability transfer, mapping permissions, peer identity, process cleanup, or
replay across restarts.

This repository addresses both concerns:

- a pointer-free core manually encodes fixed-width wire/layout data and checks
  every hostile length, offset, role, generation, sequence, and resource bound;
- native adapters ask each kernel for least-authority mappings and authenticate
  the exact helper process before transferring them; and
- safe runtime APIs expose owned payload copies and typed reader/writer
  capabilities instead of shared Rust slices.

```mermaid
flowchart LR
    subgraph A["Process A"]
        AA["Application"] --> AC["Bounded codec"]
        AC --> AW["Sole writer"]
        AR["Read-only reader"] --> AO["Owned hostile bytes"]
        ACTL["Bootstrap endpoint"]
    end

    subgraph K["Kernel-enforced capabilities"]
        RAB["Region A → B"]
        RBA["Region B → A"]
        AUTH["Private authenticated control channel"]
    end

    subgraph B["Process B"]
        BA["Application"] --> BC["Bounded codec"]
        BC --> BW["Sole writer"]
        BR["Read-only reader"] --> BO["Owned hostile bytes"]
        BCTL["Bootstrap endpoint"]
    end

    AW -->|"RW only in A"| RAB
    RAB -->|"RO in B"| BR
    BW -->|"RW only in B"| RBA
    RBA -->|"RO in A"| AR
    ACTL <-->|"identity, capabilities, READY"| AUTH
    AUTH <-->|"identity, capabilities, READY"| BCTL
```

The workspace contains:

- `native-ipc`: public facade;
- `native-ipc-core`: explicit codecs, checked layouts, publication sequencing,
  and capability bindings;
- `native-ipc-testkit`: golden-vector and adversarial conformance helpers.

Native backends are private modules of `native-ipc`. The superseded 0.4
`native-ipc-platform` package remains available from the `v0.4.0` tag and its
published crate, but is not a vNext workspace package or public API.

## Integration model and scope

`native-ipc` is used to build **both ends** of a connection — a host and a child
runner, both your own code — that share memory through this library. It is not a
tool for running an unknown program safely.

The intended shape is a main **host** process, a disposable **child runner**
(a small program you write and sign) that loads one untrusted artifact — a VST3
plugin, a model runner, a third-party C library — as an in-process shared object,
and `native-ipc` shared memory as the bulk data channel between them. A bounded
authenticated control channel handles negotiation, capability transfer, and
non-real-time lifecycle messages. The untrusted artifact operates only on the
regions and opaque control payloads the host grants.

The contract is that the library launches only code you control. Untrusted logic
runs solely as an in-process library inside that runner, never as a standalone
process the library was handed. Applications own signing, sandbox, filesystem,
network, and deployment policy; the library binds the launch to the configured
exact executable identity. It owns race-resistant direct-child lifecycle and
reports incomplete cleanup honestly when the kernel cannot complete it. Windows
adds non-breakaway Job containment, Linux does not promise hostile escaped-
descendant cleanup, and the private macOS design empirically denies process
creation, outbound signals, and launchd service use. None of the supported model
requires or permits root. See
[`docs/integration-model.md`](docs/integration-model.md) for the full scope,
the honest residuals, and the per-platform mechanism.

The consumer type surface is intended to be identical on every supported
platform; only the underlying kernel mechanism differs (see
[supported targets](#supported-targets)). The shared-memory allocation core
ships on all platforms. The vNext session composition is public on
Linux, macOS Arm64, and Windows (macOS enabled 2026-07-16 after the shared
public session conformance corpus ran green there) and ships since the `0.6`
release line as an experimental API. The exact module inventory,
cross-target enforcement, and stable-core versus
experimental-vNext boundary are recorded in
[`docs/public-api.md`](docs/public-api.md).
Consumers can inspect this through the common const
`native_ipc::session::backend_status()` API: every supported target reports
`BackendStatus::Available`; `Unavailable` remains reserved for targets whose
adapter is not composed.

## How memory is accessed

Ordinary byte slices exist only while a new mapping is private and quiescent.
The creator writes the canonical layout, validates the complete page-rounded
range, chooses the sole writer, and asks the OS to attenuate the peer's rights.
After authenticated transfer and import, the peer signals `READY` and the
creator acknowledges `COMMIT`; consuming typestates expose runtime APIs only
after that barrier completes. Runtime access remains mapping-owned and never
returns shared references.

The private fixed-width control manifest is application-neutral. It binds each
transaction to authenticated process identities, a unique transfer ID,
canonical opaque region IDs, independent object incarnations, writer/access
direction, ordinals, aggregate totals, and exact logical/mapped lengths. Layout
schemas and generations belong to optional application adapters above this
native transcript. Control operations require exclusive channel access, so
independent transfers cannot interleave.

```mermaid
sequenceDiagram
    participant C as Creator
    participant OS as Native kernel
    participant P as Authenticated peer
    participant R as Shared region

    C->>OS: Allocate zeroed region with non-executable library view
    OS-->>C: Exclusive quiescent mapping
    C->>R: Encode canonical header, slots, and routes
    C->>C: Validate full mapping and padding
    C->>OS: Create exact RO or sole-RW peer capability
    OS-->>P: Transfer capability over private channel
    P->>P: Import with exact access and validate again
    P-->>C: READY
    C-->>P: COMMIT
    C->>R: Copy payload, then Release-publish sequence
    P->>R: Acquire sequence and checked length
    P->>P: Copy payload into owned storage
    P->>R: Fence and recheck generation/sequence/length
    P->>R: Publish exact acknowledgement for reuse
```

The recheck bounds memory access and detects metadata changes. It does not make
a malicious writer's payload trustworthy: same-sequence mutation may still
produce a torn owned copy, so protocol decoding must remain hostile-input safe.

## Common memory interface

`native_ipc::memory::NativeRegion` selects the strongest supported anonymous
shared-memory object at compile time — a sealed `memfd` on Linux, a Mach VM
memory entry on macOS, an unnamed section on Windows. Applications describe
intent rather than calling Mach, Unix, or Win32 APIs directly:

```rust
use native_ipc::memory::{
    CleanupPolicy, NativeRegion, RegionOptions, WriterOwner,
};

# fn demo() -> Result<(), native_ipc::memory::MemoryError> {
let options = RegionOptions::growable(
    64 * 1024,             // initial logical bytes
    1024 * 1024,           // maximum before sharing
    WriterOwner::Creator,  // peer receives read-only access
)
.with_cleanup(CleanupPolicy::ClearThenRelease);

let mut region = NativeRegion::allocate(options)?;
region.initialize(|bytes| bytes[..4].copy_from_slice(b"NIPC"));
region.grow(128 * 1024)?; // replaces the still-private mapping
region.clear();           // zero all mapped bytes and keep it reusable
region.destroy();         // zero all mapped bytes, then release explicitly
# Ok(())
# }
```

| Operation | State | Guarantee |
| --- | --- | --- |
| `RegionOptions::fixed` | Before allocation | Mapping cannot grow |
| `RegionOptions::growable` | Private only | Replacement growth up to an explicit maximum |
| `initialize` | Quiescent | Closure sees logical bytes; padding remains hidden and zero |
| `clear` | Quiescent | Volatile-zero the complete mapping and retain it for reuse |
| `destroy` | Quiescent | Volatile-zero, fence, unmap, and close the anonymous object |
| `prepare_for_sharing` | Consuming transition | Remove byte/growth access and retain the seal/permission plan |

Sealing is deliberately not an optional Boolean. `SealPolicy::RequiredOnShare`
is fixed by the safe interface. The consuming platform transition applies
`memfd` seals, Mach maximum rights, or exact Windows handle rights according to
the selected backend. Size, writer ownership, and permissions cannot change
after sharing.

## Examples

Add the public facade with:

```sh
cargo add native-ipc
```

Runnable core examples demonstrate the two pieces applications configure
before native capability transfer:

```sh
cargo run -p native-ipc-core --example bounded_codec
cargo run -p native-ipc-core --example checked_layout
cargo run -p native-ipc-testkit --example hostile_inputs
cargo run -p native-ipc --example common_memory
```

- [`bounded_codec.rs`](crates/native-ipc-core/examples/bounded_codec.rs) defines
  a manual little-endian protocol, encodes an envelope, and decodes it under
  explicit message/payload/allocation limits.
- [`checked_layout.rs`](crates/native-ipc-core/examples/checked_layout.rs)
  composes two directional, single-writer regions with exact acknowledgement
  routes and bounded capacities.
- [`hostile_inputs.rs`](crates/native-ipc-testkit/examples/hostile_inputs.rs)
  generates bounded truncation, bit-mutation, and boundary-value corpora.
- [`common_memory.rs`](crates/native-ipc/examples/common_memory.rs) uses the
  portable fixed/grow/clear/destroy lifecycle without selecting an OS backend.

## Security invariants

- Wire data is manually encoded little-endian fixed-width fields. Rust object
  layouts, pointers, references, `usize`, native handles, and implicit
  serialization formats never cross the boundary.
- Every message and region is bound to a 256-bit schema, a nonzero generation,
  numeric roles, fixed capacity, and checked relative ranges.
- Each mapping has exactly one writer. A peer reader receives only a read-only
  native capability; no shared page is writable by both processes.
- Writers publish with Release ordering. Readers Acquire, copy hostile bytes to
  owned memory, fence, and recheck generation, sequence, and length. This does
  not prove payload integrity or detect malicious same-sequence mutation.
- Ring reuse requires a unique per-slot route with exact owner, target, slot,
  cell, generation, and prior sequence. Equal re-acknowledgement is
  intentionally idempotent for retransmission.
- Store capabilities require a consumed platform sole-writer witness;
  OS-enforced read-only witnesses grant only acquire capabilities.
- Runtime mappings never expose ordinary Rust slices. Slice access exists only
  in consuming, pre-transfer quiescent platform typestates.

## Normative vNext contract

The post-0.4 requirements are specified in
[`docs/native-ipc-vnext-spec.md`](docs/native-ipc-vnext-spec.md). The document
defines the platform-neutral opaque region API, true 1..=16 mixed-direction
atomic batches, session lifecycle, native security rules, VST3-oriented generic
acceptance profile, adversarial test matrix, and release gates.

The dependency-ordered implementation phases are recorded in
[`docs/vnext-implementation-plan.md`](docs/vnext-implementation-plan.md).

## Current status

The vNext line, released in `0.5.0` as an experimental API, composes the safe
public session API on Linux, macOS Arm64, and Windows:
one-shot `receiver_main!` bootstrap, bilateral `Session<Ready>` negotiation,
bounded opaque control, atomic mixed-direction batches, checked active mappings,
lease-aware close/abort, and bounded failure/cleanup diagnostics. The public
macOS path spawns the configured executable directly, authenticates it over
an audit-token/nonce Mach channel inherited through a dedicated task registered
port, preserves the child's ordinary launchd bootstrap port, and owns exact
direct-child cleanup.
Separately, the backend-private same-user launcher authenticates its broker,
enters cooperative `ptrace`, proves the relationship with an initial stop,
installs the inherited SBPL/`RLIMIT_NPROC=1` profile, and crosses `exec` through
the kernel trap before target code. The hidden fixed broker caller composes
launcher spawn, FD 4 plan delivery, clean-exec signature verification, FD 5
trace reporting/Ready-bound resume, and exact reap through one child wait
domain. Native tests prove exact FD topology, launchd lookup/registration denial,
fork/spawn denial, signal denial, exec inheritance, target substitution
rejection, and Darwin's reap-to-`ECHILD` behavior. This remains source/mechanism
evidence for the backend-private launcher: no deployer-supplied minimal helpers
are installed, signed, packaged, notarized, or proven replacement-resistant, and
no capability allowlist is complete. Public macOS sessions themselves are enabled
(2026-07-16) over the direct-spawn path. The exact evidence and residuals are in
[`docs/macos-supervisor-boundary.md`](docs/macos-supervisor-boundary.md).
The three extracted `cargo package` crates rebuild and pass the all-feature and
no-default workspace suites on physical Apple Silicon at its recorded head and
on native Windows AMD64 at the recorded Windows checkpoint. Windows
public sessions bind held executable identity, PID-authenticated message
transport, exact process/whole-Job lifecycle, full-manifest
IMPORTED/SEALED/READY/COMMIT, and post-COMMIT activation. The exact-release
rerun is enforced by the tag-gated release workflow. Physical (non-virtualized)
Linux Arm64 evidence, non-macOS packaged-crate conformance, and the
installed/signed macOS helper (launcher) architecture remain outstanding.

Implemented in the current source tree (`0.7.0`):

- generic message envelopes and explicit codec traits with allocation/record
  limits;
- checked configurable directional region and slot layouts;
- role/generation/capacity/index/count/permission-bound reader and writer
  capabilities;
- split acknowledgement reader/writer capabilities and exact reuse checks;
- a common cross-platform native-memory lifecycle API with fixed or bounded
  pre-share growth, mandatory sealing, reusable clearing, and explicit
  clear-and-destroy;
- canonical, manifest-bound `CAPABILITY -> READY -> COMMIT` transactions that
  keep runtime mappings unavailable until both peers finish validation;
- bounded indexed acknowledgement-route lookup plus clone-free HELLO exchange,
  exact reserved-byte framing, and native receive buffers that expose only the
  successful kernel-written prefix;
- macOS Mach VM quiescent/local-writer/remote-writer typestates, including live
  permission probes, authenticated bootstrap, memory-entry transfer/import,
  READY/COMMIT exchange, and a bidirectional helper-process fixture;
- Linux sealed `memfd`, short-read-safe exact `SCM_RIGHTS`, per-record
  `SCM_CREDENTIALS`, clone-time `pidfd`, and owned helper lifecycle;
- Windows least-rights unnamed sections, exact-PID private named pipes,
  suspended Job-contained helpers, and cross-process handle import;
- portable golden vectors, deterministic adversarial fixtures, Miri, and
  bounded coverage-guided fuzz targets.

### Platform capabilities

#### Supported targets

| Platform | Architecture | Rust target | Shared-memory capability | Peer authentication | Lifecycle containment |
| --- | --- | --- | --- | --- | --- |
| Linux | AMD64 | `x86_64-unknown-linux-gnu` | Sealed anonymous `memfd` + exact `SCM_RIGHTS` | per-record `SCM_CREDENTIALS` bound to exact child | clone-time `pidfd` + owned helper cleanup |
| Linux | ARM64 | `aarch64-unknown-linux-gnu` | Sealed anonymous `memfd` + exact `SCM_RIGHTS` | per-record `SCM_CREDENTIALS` bound to exact child | clone-time `pidfd` + owned helper cleanup |
| macOS | ARM64 | `aarch64-apple-darwin` | Mach memory-entry send rights | Mach audit token + nonce bootstrap (+ private signature gate in the deployer launcher) | audit-token-authenticated direct spawn + exact reap; private same-user ptrace/SBPL launcher for deployer helpers |
| Windows | AMD64 | `x86_64-pc-windows-msvc` | Least-rights unnamed section handles | both named-pipe endpoint PIDs | suspended spawn + kill-on-close Job |
| Windows | ARM64 | `aarch64-pc-windows-msvc` | Least-rights unnamed section handles | both named-pipe endpoint PIDs | suspended spawn + kill-on-close Job |

The public facade fails compilation on other target combinations. The
platform-neutral `native-ipc-core` crate remains usable
wherever its documented 64-bit atomic requirement is met. The CI matrix is configured to run the full
workspace and native permission/helper-process tests on all five targets; no
Intel macOS support is claimed. Linux AMD64 additionally runs every workspace
and native lifecycle test under AddressSanitizer. Leak detection and
stack-use-after-return detection are enabled, and the standard library is
rebuilt with instrumentation so the check covers allocation boundaries beyond
this workspace's crates.

Child-process resource limits are opt-in through
`SessionOptions::with_child_process_limits`. Windows enforces per-process
commit memory, per-process user CPU time, and active-process count on the
child Job before the child runs. Linux and macOS reject every requested limit
with `SessionError::UnsupportedChildProcessLimits` rather than weakening it;
install runner-side limits separately on those targets.

The `0.7` release line ships the vNext session API as an experimental surface;
per the vNext specification §16 its shapes may still change between 0.x
releases. Guard bands now ship on every vnext active view mapping, with their
actual installed/requested outcome reported through
`ActiveReader::guard_capability` and `ActiveWriter::guard_capability`; private
quiescent mappings that never reach an active view remain unguarded. Still
intentionally outside the published line are payload authenticity or
encryption and a stable `1.0` compatibility promise. The published crates
remain low-level building blocks for applications that explicitly own
protocol negotiation, resource budgets, and compatibility policy.

## Toolchain and validation

The MSRV is Rust 1.100 with edition 2024. Before submitting a change, run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features --all-targets
cargo test --workspace --no-default-features --all-targets --locked
cargo check --workspace --no-default-features --all-targets
RUSTFLAGS="--cfg loom" cargo test -p native-ipc --lib --locked \
  backend::reaper_ownership_tests::concurrent_final_owner_drops_latch_reaper_termination \
  -- --exact
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
cargo deny check
git diff --check
```

The Loom model is intentionally limited to syscall-free in-process lifecycle
synchronization. Kernel eventual-consistency tests retain bounded retries; see
[`docs/concurrency-testing.md`](docs/concurrency-testing.md) for the tool
comparison and coverage boundary. Keep the Loom invocation filtered to that
exact model: a broad cfg-Loom test run would execute ordinary unit tests with
Loom synchronization primitives outside a `loom::model` closure.

The Linux AMD64 sanitizer job uses nightly Rust because sanitizers and
instrumented standard-library builds are not stable compiler features:

```sh
ASAN_OPTIONS="detect_leaks=1:detect_stack_use_after_return=1:halt_on_error=1" \
RUSTFLAGS="-Zsanitizer=address -Cforce-frame-pointers=yes" \
RUSTDOCFLAGS="-Zsanitizer=address -Cforce-frame-pointers=yes" \
cargo +nightly test -Zbuild-std --workspace --all-features --all-targets \
  --locked --target x86_64-unknown-linux-gnu
```

The project is dual-licensed under [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option.
