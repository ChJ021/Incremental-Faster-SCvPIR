// Copyright 2026
// Licensed under the Apache License, Version 2.0.

#include "hintless_simplepir/incremental_update.h"

#include <cstdint>
#include <map>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "hintless_simplepir/stacked_layout.h"

namespace hintless_pir {
namespace hintless_simplepir {

// The database cell is stored modulo 2^8, while H, H2 and Z' live in a large
// prime modulus. The update must therefore carry the *true* integer cell
// change: writing 123 into a cell that held 253 is a change of -130, not
// +126. Deltas are computed by the client from the actual old value and
// telescope across repeated writes to the same cell, so they are summed
// verbatim here.

absl::StatusOr<UpdateBatch> NormalizeUpdateBatch(
    const UpdateBatch& batch, int64_t initial_logical_records,
    int64_t db_rows, int64_t db_cols, int64_t stack_cells) {
  if (db_rows <= 0 || db_cols <= 0) {
    return absl::InvalidArgumentError(
        "database dimensions must be positive");
  }
  if (stack_cells <= 0) {
    return absl::InvalidArgumentError("stack cell count must be positive");
  }
  if (db_rows % stack_cells != 0) {
    return absl::InvalidArgumentError(
        "database rows must be divisible by the stack cell count");
  }
  if (initial_logical_records % stack_cells != 0) {
    return absl::InvalidArgumentError(
        "logical cell count must align to the stack cell count");
  }
  const int64_t capacity = db_rows * db_cols;
  if (initial_logical_records < 0 ||
      initial_logical_records > capacity) {
    return absl::InvalidArgumentError("invalid logical record count");
  }

  struct CellState {
    bool inserted = false;
    int64_t net_delta = 0;
  };
  std::map<int64_t, CellState> states;
  std::vector<int64_t> order;
  int64_t logical = initial_logical_records;

  for (const CellUpdate& op : batch.updates) {
    if (op.row < 0 || op.row >= db_rows || op.col < 0 ||
        op.col >= db_cols) {
      return absl::InvalidArgumentError("update cell is out of range");
    }
    const int64_t delta = op.delta;
    const int64_t index = op.row * db_cols + op.col;
    if (op.type == UpdateType::kInsert) {
      const StackedCellCoordinate expected =
          StackedCellAtOrder(logical, db_cols, stack_cells);
      if (op.row != expected.row || op.col != expected.col) {
        return absl::InvalidArgumentError(
            "insertions must append at the logical end of the database");
      }
      if (logical >= capacity) {
        return absl::InvalidArgumentError("database capacity is exhausted");
      }
      if (states.find(index) != states.end()) {
        return absl::InvalidArgumentError("cell is inserted more than once");
      }
      CellState state;
      state.inserted = true;
      // An insert writes into a zero-filled cell, so the change is the value
      // itself and must not be re-wrapped to a signed representative.
      state.net_delta = delta;
      states.emplace(index, state);
      order.push_back(index);
      ++logical;
    } else if (op.type == UpdateType::kModify ||
               op.type == UpdateType::kDelete) {
      if (StackedCellOrder(op.row, op.col, db_cols, stack_cells) >= logical) {
        return absl::InvalidArgumentError(
            "update targets a cell outside the logical database");
      }
      auto it = states.find(index);
      if (it == states.end()) {
        it = states.emplace(index, CellState{}).first;
        order.push_back(index);
      }
      // Sum true signed deltas; this telescopes to
      // (final_value - original_value) for a sequence of writes to one cell.
      it->second.net_delta += delta;
    } else {
      return absl::InvalidArgumentError("unknown update type");
    }
  }

  UpdateBatch normalized;
  normalized.version = batch.version;
  for (int64_t index : order) {
    const CellState& state = states.at(index);
    const int64_t row = index / db_cols;
    const int64_t col = index % db_cols;
    if (state.inserted) {
      // Preserve the insert even when the net value is zero: it still advances
      // the logical record count.
      normalized.updates.push_back(
          CellUpdate{UpdateType::kInsert, row, col, state.net_delta});
    } else if (state.net_delta != 0) {
      normalized.updates.push_back(
          CellUpdate{UpdateType::kModify, row, col, state.net_delta});
    }
  }
  return normalized;
}

}  // namespace hintless_pir
}  // namespace hintless_simplepir
