// Copyright 2026
// Licensed under the Apache License, Version 2.0.

#ifndef HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_H2_H_
#define HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_H2_H_

#include <cstdint>
#include <functional>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "hintless_simplepir/incremental_update.h"
#include "verisimplepir/src/lib/pir/mat.h"

namespace hintless_pir {
namespace hintless_simplepir {

// Returns row `row` of the offline public pad A_2 (length offline ring
// degree).
using OfflinePadRowFn =
    std::function<absl::StatusOr<std::vector<uint64_t>>(int64_t row)>;

// Applies incremental cell deltas to H_2 = D^T A_2:
//   H_2[col, :] += delta * A_2[row, :]  (mod `modulus`)
// `delta` is the signed cell change (shortest representative modulo 2^8), so
// it may be negative; the update reduces it modulo `modulus` internally.
// The caller updates one H_2 matrix (one shard) at a time.
absl::Status ApplyH2Updates(Matrix64* h2,
                            const std::vector<CellUpdate>& updates,
                            const OfflinePadRowFn& pad_row,
                            uint64_t modulus);

}  // namespace hintless_simplepir
}  // namespace hintless_pir

#endif  // HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_H2_H_
