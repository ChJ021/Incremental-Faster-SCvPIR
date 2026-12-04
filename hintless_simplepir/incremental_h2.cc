// Copyright 2026
// Licensed under the Apache License, Version 2.0.

#include "hintless_simplepir/incremental_h2.h"

#include <cstdint>
#include <map>
#include <utility>
#include <vector>

#include "absl/numeric/int128.h"
#include "absl/status/status.h"
#include "absl/strings/str_cat.h"

namespace hintless_pir {
namespace hintless_simplepir {

absl::Status ApplyH2Updates(Matrix64* h2,
                            const std::vector<CellUpdate>& updates,
                            const OfflinePadRowFn& pad_row,
                            uint64_t modulus) {
  if (h2 == nullptr) {
    return absl::InvalidArgumentError("H_2 matrix must not be null");
  }
  if (modulus == 0) {
    return absl::InvalidArgumentError("H_2 modulus must be non-zero");
  }

  // Collapse repeated writes to one cell before touching H2. Deltas are the
  // true signed cell changes (D is stored modulo 2^8 while H2 is over a prime).
  std::map<std::pair<int64_t, int64_t>, int64_t> net_deltas;
  for (const CellUpdate& op : updates) {
    if (op.col < 0 || static_cast<uint64_t>(op.col) >= h2->rows) {
      return absl::InvalidArgumentError("H_2 update column is out of range");
    }
    if (op.row < 0) {
      return absl::InvalidArgumentError("H_2 update row is out of range");
    }
    // Sum true signed deltas; this telescopes across repeated writes.
    net_deltas[{op.row, op.col}] += op.delta;
  }

  for (const auto& [cell, delta] : net_deltas) {
    if (delta == 0) {
      continue;
    }
    const int64_t row = cell.first;
    const int64_t col = cell.second;
    absl::StatusOr<std::vector<uint64_t>> a2_row = pad_row(row);
    if (!a2_row.ok()) {
      return a2_row.status();
    }
    if (a2_row->size() != h2->cols) {
      return absl::InvalidArgumentError(
          absl::StrCat("A_2 row has length ", a2_row->size(),
                       " but H_2 has ", h2->cols, " columns"));
    }
    uint64_t* h2_row =
        h2->data + static_cast<uint64_t>(col) * h2->cols;
    // delta may be negative; its residue modulo `modulus` is equivalent, and
    // the 128-bit product keeps that residue from overflowing.
    const int64_t m = static_cast<int64_t>(modulus);
    const uint64_t delta_mod = static_cast<uint64_t>(
        ((delta % m) + m) % m);
    for (uint64_t k = 0; k < h2->cols; ++k) {
      const uint64_t a2 = (*a2_row)[k] % modulus;
      const uint64_t term = static_cast<uint64_t>(
          (static_cast<absl::uint128>(delta_mod) * a2) % modulus);
      h2_row[k] = (h2_row[k] % modulus + term) % modulus;
    }
  }
  return absl::OkStatus();
}

}  // namespace hintless_simplepir
}  // namespace hintless_pir
