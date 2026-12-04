# Faster-SCvPIR

Lean experiment tree for negacyclic/NTT preprocessing acceleration in
[Small-Client verifiable PIR](https://eprint.iacr.org/2025/1714).
It keeps the core protocol implementation and the machinery needed to run the
formal paper-v1 matrix; unit tests, source-marker verification and the separate
security-model assessment are not included.

| Profile | Main pad | Offline pad |
|---|---|---|
| `dense` | Dense | Dense |
| `negacyclic-main` | Negacyclic / exact NTT | Dense |
| `negacyclic-offline` | Dense | Negacyclic / exact NTT |
| `negacyclic-both` | Negacyclic / exact NTT | Negacyclic / exact NTT |

The experiment uses honestly generated hints and a static database in one
process. External hint authentication and network transmission are outside its
scope.

## Layout

```
hintless_simplepir/   PIR protocol, server/client, database, preprocessing backends
verisimplepir/        vPIR verification/proof layer
linpir/               RLWE/BFV delegation machinery
lwe/                  LWE types/encryption and exact negacyclic NTT
manifests/            Frozen paper-v1 sizes, profiles and cryptographic parameters
experiments/          Manifest resolution, matrix scheduling and result summarization
scripts/              Bash entry points and feature modules under scripts/lib/
baselines/            Source-paper reference values
toolchain/, tools/    Pinned Eigen archive and Bazel 6.5.0
```

The C++ experiment driver is `hintless_simplepir/pir_experiment.cc`, built as
`//hintless_simplepir:pir_experiment`.

## Requirements

- Linux x86-64 or aarch64, Python 3.10+, GNU Make, Bash, Git and standard Linux
  utilities.
- Native builds: Clang with C++17, unzip, pkg-config, OpenSSL and GSL
  development headers.
- The bundled Bazel binary is x86-64. On other architectures set `BAZEL_BIN` to
  a matching Bazel 6.5.0 executable.

## Run the experiment

```bash
make native-prepare        # unpack the pinned Eigen 3.4.0 archive
make paper-list            # show sizes and profiles
make paper-dry-run         # resolve the full matrix without running
make paper-build           # build the shared native binary
make paper-run SIZE=1gib PROFILE=negacyclic-both CPU_SET=2
make paper-matrix REPETITIONS=5 ORDER_SEED=20260909 CPU_SET=2
make paper-summarize SESSION_ID=matrix-...
```

Sizes, row/column layouts, record widths, stacking and ring degrees live in
`manifests/paper-v1.json`; the manifest checksum is verified on every run. The
runner receives the geometry through `--db-rows`, `--db-columns`,
`--db-record-bits` and `--db-stack-cells`, so no C++ size table needs to be kept
in sync.

The matrix covers six database layouts, four profiles and the requested number
of repetitions (120 runs for five repetitions). Formal runs require an explicit
CPU set and the performance CPU governor; scripts never change host settings.
Memory use depends on the layout, profile and host; no fixed memory threshold is
enforced, and the run context records only the memory actually available.

### First build and network

The first Bazel build fetches external repositories from GitHub. The project
`.bazelrc` retries transient download failures and scales HTTP timeouts. If the
machine reaches GitHub through a proxy, preserve the proxy variables:

```bash
PIR_KEEP_PROXY=1 make paper-run SIZE=128mib PROFILE=negacyclic-both CPU_SET=2
```

Otherwise the runner unsets inherited proxy variables. To avoid network fetches
entirely, copy a populated `cache/repository/` directory from a machine that has
already built successfully. `cache/` is not tracked by Git.

Raw logs are written under `logs/paper-v1/<SIZE>/<PROFILE>/<RUN_ID>/`, schedules
under `logs/paper-v1/schedules/`, and summarized CSV outputs under
`results/paper-v1/`. Generated state is ignored by Git.

### Incremental v1 (Insert / Modification / Deletion)

The v1 incremental path starts with the full paper-v1 geometry occupied. An
insertion at the current physical end grows the database by one zero-filled row,
then writes the new cell; subsequent inserts fill the remaining columns of that
row, and the next exhausted row grows another row. Without an update plan, the
driver keeps the full-database paper-v1 behavior.

```bash
make incremental-run SIZE=128mib PROFILE=negacyclic-both \
  UPDATE_PLAN=manifests/incremental-v1-samples/modify.txt \
  QUERY_INDEX=0 VERIFY_UPDATES=1
```

A plan is a text file with one operation per line:

```text
insert <value>                     # cell-level append at the logical end
modify <index> <value>             # cell-level in-place update
delete <index>                     # cell-level weak deletion
insert-record <hex>                # append a whole stacked record
modify-record <record_index> <hex> # replace a whole stacked record
delete-record <record_index>       # weak delete a whole stacked record
```

The record-level commands use an even-length hex payload of exactly
`db_stack_cells` bytes (`2 * db_stack_cells` hex characters). A stacked record
occupies `db_stack_cells` consecutive physical rows of one column: record `i`
maps to `t = i / columns`, `c = i % columns`, and its cells are
`(t * stack_cells + j, c)` for `j in [0, stack_cells)`. Records are ordered
row-major over `(stack group, column)`. A query for a stacked record uses the
cell index of its first cell, `(t * stack_cells) * columns + c`, which is
row-aligned to `stack_cells`. The cell-level commands remain the natural
choice for `stack_cells = 1` and for single-cell edits inside a stacked record.
For example, on 512 MiB (`db_stack_cells = 8`):

```bash
make incremental-run SIZE=512mib PROFILE=negacyclic-both \
  UPDATE_PLAN=manifests/incremental-v1-samples/stacked-512mib.txt \
  QUERY_INDEX=0 VERIFY_UPDATES=1 LINPIR_REBUILD=block
```

Repeated writes to the same cell within one batch are collapsed into the cell's
net *signed* change before `H`, `H2`, and `Z′` are updated. The delta must be the
true difference, because the database stores bytes modulo 256 while the
hints/proof are over a large prime modulus: a write that wraps a cell (e.g.
253 → 123) is a change of −130, and sending +126 instead would leave the hints
differing from `D` by 256·A[col]. The updater prints `[UPDATE_TIMING]` lines for
normalization, row growth, database delta, hint-row delta, A₂ growth, LinPIR
refresh (with encode/database/server/preprocess breakdown), H2 delta, client C′
growth, client Z′ delta, and total.

#### LinPIR refresh mode

`incremental-run` exposes three LinPIR refresh strategies, matching the paper's
schemes A/B/C:

```bash
# A: full rebuild (default, original behaviour)
LINPIR_REBUILD=full
# B: re-encode only the BSGS blocks touched by the batch
LINPIR_REBUILD=block
# C: fold the hint-row deltas into a plaintext copy, then re-encode only the
#    diagonals whose slots change
LINPIR_REBUILD=exact
```

All three are reachable through the Makefile:

```bash
make incremental-run SIZE=128mib PROFILE=negacyclic-both \
  UPDATE_PLAN=manifests/incremental-v1-samples/modify.txt \
  QUERY_INDEX=0 VERIFY_UPDATES=1 LINPIR_REBUILD=exact
```

The driver accepts `--linpir-rebuild=full|block|exact` (`partial` is an alias
for `block`). One update plan is one batch and triggers exactly one LinPIR
refresh, so each run is a single-rebuild benchmark. The log records
`linpir_rebuild_requested=...`, `linpir_rebuild_effective=...`, and, when a
request falls back, `linpir_rebuild_fallback=block_count_change` or
`linpir_rebuild_fallback=plaintext_modulus_mismatch`.

Timing markers per scheme, all reported as `[UPDATE_TIMING]` and all ending in
`linpir_total` for direct comparison:

| Scheme | Stage markers |
|---|---|
| A `full` | `linpir_encode`, `linpir_database_create`, `linpir_server_create`, `linpir_preprocess` |
| B `block` | `linpir_block_hint_encode`, `linpir_block_diagonal`, `linpir_block_baby`, `linpir_block_giant`, `linpir_block_total` |
| C `exact` | `linpir_exact_hint_encode`, `linpir_exact_diagonal`, `linpir_exact_baby`, `linpir_exact_giant`, `linpir_exact_total` |

Scheme B re-encodes the affected blocks' diagonals and recomputes their baby
pads and giant Horner chain. Scheme C instead applies the signed hint-row
deltas to a stored plaintext copy of the matrix and re-encodes only the
diagonals whose slots actually change, so there is no dense re-encode pass.
Both require the BSGS layout and fall back to A when the row-block count
changes; C additionally requires the LinPIR plaintext modulus to equal the hint
modulus and pays a one-time 32-bit copy of the matrix at preprocessing. The
exact-mode reference covers the rows present at preprocessing; a row-growth
batch that kept the LinPIR block count unchanged would need that reference
extended. With the frozen paper geometries, a stacked insert grows a full
`db_stack_cells` group, always changes the LinPIR block count, and therefore
falls back to full; the stale-reference case is not reachable there.

Important: `EncodeBfv` is linear over `Z_t` but **not** over `Z_Q`, and an
unscaled BFV plaintext is not decodable back to its message. Scheme C
therefore never adds scaled basis polynomials; it rebuilds the message and
re-encodes, which is what keeps it exactly equal to A.

On the 128 MiB `negacyclic-both` geometry, a one-cell modification measured
roughly 1.81 s (A), 0.47 s (B) and 0.33 s (C) of LinPIR refresh. A mixed plan
that appends records and therefore grows the database gates the row-block count
and falls back to A, so all three modes then measure about 2.1–2.4 s; scheme
selection only pays off for updates that keep the block geometry. See
`sandbox/linpir_rebuild/README.md` for the isolated correctness/timing lab,
which reports a zero coefficient difference for both B and C against a full
rebuild.

If `--initial-records` is omitted, the database starts with `rows * columns`
cells. For 128 MiB the first insert is written at index `134217728` in a newly
grown row, so an insert-only smoke test can use `QUERY_INDEX=134217728`; the
second insert at `134217729` uses the free cell in that same new row. A lower
`--initial-records` value can still create a preallocated free tail for testing.
For stacked layouts, `--initial-records` counts cells and must be a multiple of
`db_stack_cells`; `CreateFast` initializes that many cells in the same
record-major order used by updates, so the free tail starts on a record
boundary.

v1 requires a single shard (`--db-record-bits=8` with the paper parameters) and
supports both stack-free and stacked layouts. Row growth is supported for
structured offline profiles (`negacyclic-offline`, `negacyclic-both`); dense
`A_2` has no seed from which to extend deterministically. For a stacked layout,
a record insert grows `db_stack_cells` physical rows when the current stack
group is exhausted. The row-growth path does not rerun `VeriSimplePIR`'s
construction-time `ell % 8`/LWE-slack/SIS checks; existing-client verification is
generic and tested, while new-client registration or a security claim would need
that revalidation (or growth in multiple-of-8 rows). When driving the C++ API
directly rather than `make incremental-run`, `Server::ApplyUpdateBatch` grows
`D/H` automatically; the caller must also call
`YpirOfflinePreprocessor::EnsureRows(server_rows)` before updating `H_2`, and
`ClientIncrementalState::AppendChallengeColumn` once per new physical row
(`db_stack_cells` times per grown stack group) before `ApplyBatch`. The
experiment driver performs both steps.

The implementation updates `D/Dᵀ`, grows `H`/`C′`/`A_2`/`H_2` for new rows, and
updates `Z′` locally on the client. Under BSGS, `LINPIR_REBUILD=full` refreshes
every LinPIR database/server from the current H using the existing public seeds;
`LINPIR_REBUILD=block` keeps those pads and rebuilds only the affected blocks,
falling back to the full path when the block count changes. A non-BSGS build
uses the existing affected-block rebuild. `--verify-updates` compares H, H2, and
the compressed proof against full recomputation after the batch. Deletion is
weak: queries return the replacement value, and clients that retained old
hints/state can still recover the old value. Owner signatures and version
enforcement are not part of this v1 core. See
`manifests/incremental-v1.json`, `manifests/incremental-v1-samples/`, the
isolated lab in `sandbox/linpir_rebuild/`, and the LinPIR rebuild analysis in
`GUIDE/LinPIR-rebuild-acceleration-analysis.md`. A paper-oriented, symbol-consistent
derivation of the update algebra and LinPIR block rebuild is in
`GUIDE/Incremental-SCvPIR-系统改造与公式.md`.

## ARM64 / Raspberry Pi

```bash
export BAZEL_BIN="$(command -v bazel)"
bazel --version   # must report 6.5.0
```

Use `PIR_SCALAR=1` to compile Highway in scalar fallback mode. Timings measured
on ARM are not comparable with the paper's x86-64 reference values.

## Attribution

The protocol implementation derives from Rathee, Lee and Popa's SCvPIR
([Verifiable-Hintless-PIR](https://github.com/mayank0403/Verifiable-Hintless-PIR)).
Structured hint generation follows
[YPIR](https://github.com/menonsamir/ypir). See
[upstream provenance and licenses](docs/UPSTREAMS.md).
