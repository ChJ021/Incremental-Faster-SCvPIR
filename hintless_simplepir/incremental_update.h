// Copyright 2026
// Licensed under the Apache License, Version 2.0.

#ifndef HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_UPDATE_H_
#define HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_UPDATE_H_

#include <cstdint>
#include <vector>

#include "absl/status/statusor.h"

namespace hintless_pir {
namespace hintless_simplepir {

// The three operations supported by the v1 incremental path.
enum class UpdateType : int {
  kInsert = 0,
  kModify = 1,
  kDelete = 2,
};

// A single cell update.
// - kInsert: `(row, col)` must be the current logical end; `delta` is the
//   value written into the zero-filled cell (0..255).
// - kModify: `delta = new_value - old_value` as a plain signed integer.
// - kDelete: same as kModify, with the replacement value as `new_value`.
//   The server never receives the old value or the replacement separately.
//
// `delta` must be the *true* signed change, not its residue modulo 2^8. The
// database cell is updated modulo 2^8, but H, H2 and Z' live over a large
// prime modulus; sending +126 for a 253 -> 123 write would leave the hints
// differing from D by 256 * A[col]. Deltas of successive writes to the same
// cell telescope to (final_value - original_value).
struct CellUpdate {
  UpdateType type;
  int64_t row;
  int64_t col;
  int64_t delta;
};

// One atomically applied update batch. The v1 core does not enforce owner
// signatures yet; the version is carried so the signed-log layer can be added
// without changing the update executor interfaces.
struct UpdateBatch {
  uint64_t version = 1;
  std::vector<CellUpdate> updates;
};

// Collapses repeated operations on the same cell into one canonical update
// whose delta is the net *signed* change. This is required because the
// database stores values modulo 2^8 while H, H2 and Z' are updated over a
// different modulus: an unsigned net change would differ from the real cell
// change by a multiple of 256 and make the hint/proof disagree with the
// database.
//
// Inserts are preserved as inserts (net value from the zero-filled cell) and
// keep their append order; repeated modifications/deletions on a live cell
// become a single kModify whose delta is the shortest signed representative
// modulo 2^8. A net-zero live-cell change is dropped. The function is
// idempotent.
//
// `stack_cells` selects the logical cell order. With stack_cells == 1 this is
// the usual row-major order. With stack_cells > 1 a record occupies
// `stack_cells` consecutive rows of one column, and records are ordered
// row-major over (stack group, column); see stacked_layout.h. Insert updates
// must follow that same order, and live-cell checks use it as well.
absl::StatusOr<UpdateBatch> NormalizeUpdateBatch(
    const UpdateBatch& batch, int64_t initial_logical_records,
    int64_t db_rows, int64_t db_cols, int64_t stack_cells = 1);

}  // namespace hintless_simplepir
}  // namespace hintless_pir

#endif  // HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_UPDATE_H_
