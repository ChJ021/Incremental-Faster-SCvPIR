// Copyright 2026
// Licensed under the Apache License, Version 2.0.

#ifndef HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_STATE_H_
#define HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_STATE_H_

#include <cstddef>
#include <cstdint>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/types/span.h"
#include "hintless_simplepir/incremental_update.h"
#include "verisimplepir/src/lib/pir/mat.h"

namespace hintless_pir {
namespace hintless_simplepir {

// The client-side persistent state needed for incremental v1:
//   R        : gamma x kappa random compression matrix
//   C' = R C : gamma x db_rows compressed challenge
//   Z' = R Z : gamma x db_cols compressed proof
// All three are copied from the values produced during preprocessing.
class ClientIncrementalState {
 public:
  static absl::StatusOr<ClientIncrementalState> Create(
      const Matrix& r, const Matrix& c_prime, const Matrix& z_prime,
      int64_t logical_records, int64_t db_rows, int64_t db_cols,
      uint64_t version, int64_t stack_cells = 1);

  // Applies a batch to Z'. In the capacity-preallocation model C' is fixed:
  //   Z'[:, col] += delta * C'[:, row]  (mod q)
  // Inserts must target the current logical end and advance logical_records.
  absl::Status ApplyBatch(const UpdateBatch& batch);

  // Appends one compressed challenge column C'[:, new_row] = R * c_new for a
  // newly grown physical row. The caller samples c_new locally (values 0/1).
  absl::Status AppendChallengeColumn(absl::Span<const uint8_t> challenge);

  const Matrix& r() const { return r_; }
  const Matrix& c_prime() const { return c_prime_; }
  const Matrix& z_prime() const { return z_prime_; }
  int64_t logical_records() const { return logical_records_; }
  uint64_t version() const { return version_; }
  size_t StateBytes() const;

 private:
  ClientIncrementalState(Matrix r, Matrix c_prime, Matrix z_prime,
                         int64_t logical_records, int64_t db_rows,
                         int64_t db_cols, uint64_t version,
                         int64_t stack_cells)
      : r_(r),
        c_prime_(c_prime),
        z_prime_(z_prime),
        logical_records_(logical_records),
        db_rows_(db_rows),
        db_cols_(db_cols),
        version_(version),
        stack_cells_(stack_cells) {}

  Matrix r_;
  Matrix c_prime_;
  Matrix z_prime_;
  int64_t logical_records_;
  int64_t db_rows_;
  int64_t db_cols_;
  uint64_t version_;
  int64_t stack_cells_ = 1;
};

}  // namespace hintless_simplepir
}  // namespace hintless_pir

#endif  // HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_STATE_H_
