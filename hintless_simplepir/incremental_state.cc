// Copyright 2026
// Licensed under the Apache License, Version 2.0.

#include "hintless_simplepir/incremental_state.h"

#include <cstddef>
#include <cstdint>
#include <utility>

#include "absl/status/status.h"

namespace hintless_pir {
namespace hintless_simplepir {
namespace {
// Main LWE modulus used by the compressed challenge/proof matrices.
constexpr uint64_t kMainModulus = 4278255617ULL;
}  // namespace

absl::StatusOr<ClientIncrementalState> ClientIncrementalState::Create(
    const Matrix& r, const Matrix& c_prime, const Matrix& z_prime,
    int64_t logical_records, int64_t db_rows, int64_t db_cols,
    uint64_t version, int64_t stack_cells) {
  if (r.rows != c_prime.rows || r.rows != z_prime.rows) {
    return absl::InvalidArgumentError(
        "compressed state matrices must share the same row count");
  }
  if (c_prime.cols != static_cast<uint64_t>(db_rows)) {
    return absl::InvalidArgumentError(
        "compressed challenge width must equal the database row count");
  }
  if (z_prime.cols != static_cast<uint64_t>(db_cols)) {
    return absl::InvalidArgumentError(
        "compressed proof width must equal the database column count");
  }
  if (stack_cells <= 0) {
    return absl::InvalidArgumentError("stack cell count must be positive");
  }
  if (db_rows % stack_cells != 0) {
    return absl::InvalidArgumentError(
        "database rows must be divisible by the stack cell count");
  }
  if (logical_records < 0 || logical_records > db_rows * db_cols) {
    return absl::InvalidArgumentError("invalid logical record count");
  }
  if (logical_records % stack_cells != 0) {
    return absl::InvalidArgumentError(
        "logical cell count must align to the stack cell count");
  }
  return ClientIncrementalState(r, c_prime, z_prime, logical_records, db_rows,
                                db_cols, version, stack_cells);
}

absl::Status ClientIncrementalState::ApplyBatch(const UpdateBatch& batch) {
  if (batch.version != version_ + 1) {
    return absl::InvalidArgumentError(
        "update batch version is not the next client version");
  }
  // Deltas are net signed cell changes (shortest representative modulo 2^8);
  // reduce them into the main modulus without losing sign.
  absl::StatusOr<UpdateBatch> normalized = NormalizeUpdateBatch(
      batch, logical_records_, db_rows_, db_cols_, stack_cells_);
  if (!normalized.ok()) {
    return normalized.status();
  }
  for (const CellUpdate& op : normalized->updates) {
    if (op.type == UpdateType::kInsert) {
      logical_records_++;
    }

    const uint64_t delta = static_cast<uint64_t>(
        (op.delta % static_cast<int64_t>(kMainModulus) +
         static_cast<int64_t>(kMainModulus)) %
        static_cast<int64_t>(kMainModulus));
    for (uint64_t i = 0; i < c_prime_.rows; ++i) {
      const uint64_t challenge =
          c_prime_.data[i * c_prime_.cols + static_cast<uint64_t>(op.row)];
      const uint64_t product = (delta * challenge) % kMainModulus;
      uint32_t& proof =
          z_prime_.data[i * z_prime_.cols + static_cast<uint64_t>(op.col)];
      proof = static_cast<uint32_t>(
          (static_cast<uint64_t>(proof) + product) % kMainModulus);
    }
  }
  version_ = normalized->version;
  return absl::OkStatus();
}

absl::Status ClientIncrementalState::AppendChallengeColumn(
    absl::Span<const uint8_t> challenge) {
  if (challenge.size() != r_.cols) {
    return absl::InvalidArgumentError(
        "challenge length must equal the R column count");
  }
  Matrix new_c_prime(c_prime_.rows, c_prime_.cols + 1);
  for (uint64_t i = 0; i < c_prime_.rows; ++i) {
    for (uint64_t j = 0; j < c_prime_.cols; ++j) {
      new_c_prime.data[i * new_c_prime.cols + j] =
          c_prime_.data[i * c_prime_.cols + j];
    }
    uint64_t accumulator = 0;
    for (uint64_t j = 0; j < r_.cols; ++j) {
      if (challenge[static_cast<size_t>(j)]) {
        accumulator =
            (accumulator + r_.data[i * r_.cols + j]) % kMainModulus;
      }
    }
    new_c_prime.data[i * new_c_prime.cols + c_prime_.cols] =
        static_cast<uint32_t>(accumulator);
  }
  c_prime_ = new_c_prime;
  ++db_rows_;
  return absl::OkStatus();
}

size_t ClientIncrementalState::StateBytes() const {
  return (r_.rows * r_.cols + c_prime_.rows * c_prime_.cols +
          z_prime_.rows * z_prime_.cols) *
         sizeof(Elem);
}

}  // namespace hintless_simplepir
}  // namespace hintless_pir
