// Modified by Mayank Rathee
// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "linpir/database.h"

#include <chrono>
#include <memory>
#include <utility>
#include <vector>

#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/types/span.h"
#include "linpir/parameters.h"
#include "shell_encryption/montgomery.h"
#include "shell_encryption/rns/rns_bfv_ciphertext.h"
#include "shell_encryption/status_macros.h"
#include "verisimplepir/src/lib/bigint/BigIntegerAlgorithms.h"

namespace hintless_pir {
namespace linpir {

namespace {

inline int DivAndRoundUp(int x, int y) { return (x + y - 1) / y; }

double NowMs() {
  using Clock = std::chrono::steady_clock;
  return std::chrono::duration<double, std::milli>(
             Clock::now().time_since_epoch())
      .count();
}

}  // namespace

template <typename RlweInteger>
absl::StatusOr<std::unique_ptr<Database<RlweInteger>>>
Database<RlweInteger>::Create(
    const RlweParameters<RlweInteger>& rlwe_params,
    const RnsContext* rns_context,
    const std::vector<std::vector<RlweInteger>>& data) {
  if (rns_context == nullptr) {
    return absl::InvalidArgumentError("`rns_context` must not be null.");
  }
  if (data.empty()) {
    return absl::InvalidArgumentError("`data` must not be empty.");
  }

  std::vector<const PrimeModulus*> moduli = rns_context->MainPrimeModuli();
  RLWE_ASSIGN_OR_RETURN(Encoder encoder, Encoder::Create(rns_context));

  int num_rows = data.size();
  int num_cols = data[0].size();
  int num_slots_per_group = 1 << (rlwe_params.log_n - 1);
  if (num_cols > num_slots_per_group) {
    std::cout << "RLWE: data has more columns than supported by RLWE parameters." << std::endl;
    return absl::InvalidArgumentError(
        "`data` has more columns than supported by RLWE parameters.");
  }

  int num_slots = num_slots_per_group * 2;
  int num_polynomials_per_block = rlwe_params.rows_per_block / 2; // This is the number of rotations.
  int num_blocks = DivAndRoundUp(num_rows, rlwe_params.rows_per_block);
  std::vector<std::vector<RnsPolynomial>> diagonals(num_blocks);
  for (int i = 0; i < num_blocks; ++i) {
    diagonals[i].reserve(num_polynomials_per_block);

    // Each block is a rectangle matrix divided into square submatrices of
    // dimension rows_per_block * rows_per_block, and there are rows_per_block
    // many diagonals. Since we assume data has number of columns < number of
    // slots per group, we pack diagonals 0..(rows_per_block/2 - 1) in the first
    // slot group, and rows_per_block/2..rows_per_block in the second group.
    //
    // *--@--*--@-. <- first group starts with the diagonal *, and the second
    // -*--@--*--@.    group starts with the diagonal @, where . means empty
    // --*--@--*--.    positions when extending the block into multiple square
    // @--*--@--*-.    matrices.
    // -@--*--@--*.
    int row_idx_begin = i * rlwe_params.rows_per_block;
    // The j'th and rows_per_block/2 + j'th diagonals.
    for (int j = 0; j < num_polynomials_per_block; ++j) {
      std::vector<RlweInteger> diag_values(num_slots, 0);
      // first group of slots
      for (int k = 0; k < num_slots_per_group; ++k) {
        int row_idx = row_idx_begin + (k % rlwe_params.rows_per_block);
        int col_idx = (k + j) % num_slots_per_group;
        if (row_idx < num_rows && col_idx < num_cols) {  // valid indices
          diag_values[k] = data[row_idx][col_idx];
        }
      }
      // second group of slots
      for (int k = 0; k < num_slots_per_group; ++k) {
        int row_idx = row_idx_begin + (k % rlwe_params.rows_per_block);
        int col_idx =
            (rlwe_params.rows_per_block / 2 + k + j) % num_slots_per_group;
        if (row_idx < num_rows && col_idx < num_cols) {  // valid indices
          diag_values[num_slots_per_group + k] = data[row_idx][col_idx];
        }
      }
      RLWE_ASSIGN_OR_RETURN(
          RnsPolynomial diagonal,
          encoder.EncodeBfv(diag_values, moduli, /*is_scaled=*/false));
      diagonals[i].push_back(std::move(diagonal));
    }
  }
  return absl::WrapUnique(
      new Database<RlweInteger>(rns_context, std::move(moduli),
                                std::move(encoder), rlwe_params.rows_per_block,
                                num_rows, num_cols, num_slots_per_group,
                                std::move(diagonals)));
}

template <typename RlweInteger>
absl::StatusOr<std::unique_ptr<Database<RlweInteger>>>
Database<RlweInteger>::CreateBSGS(
    const RlweParameters<RlweInteger>& rlwe_params,
    const RnsContext* rns_context,
    const std::vector<std::vector<RlweInteger>>& data) {
  if (rns_context == nullptr) {
    return absl::InvalidArgumentError("`rns_context` must not be null.");
  }
  if (data.empty()) {
    return absl::InvalidArgumentError("`data` must not be empty.");
  }

  std::vector<const PrimeModulus*> moduli = rns_context->MainPrimeModuli();
  RLWE_ASSIGN_OR_RETURN(Encoder encoder, Encoder::Create(rns_context));

  int num_rows = data.size();
  int num_cols = data[0].size();
  int num_slots_per_group = 1 << (rlwe_params.log_n - 1); // 2 groups
  if (num_cols > num_slots_per_group) {
    std::cout << "RLWE: data has more columns than supported by RLWE parameters." << std::endl;
    return absl::InvalidArgumentError(
        "`data` has more columns than supported by RLWE parameters.");
  }

  int num_slots = num_slots_per_group * 2;
  int num_polynomials_per_block = rlwe_params.rows_per_block / 2; // This is the number of rotations.

  int num_blocks = DivAndRoundUp(num_rows, rlwe_params.rows_per_block);
  int num_rotations = num_polynomials_per_block;

  //int giant_steps_total = std::ceil(std::sqrt(num_rotations) / rlwe_params.baby_steps_bias_factor); // like row count
  //int baby_steps_total = std::ceil((float)num_rotations / giant_steps_total); // like column count
  auto baby_giant = find_optimal_bsgs(num_rotations, num_blocks);
  int baby_steps_total = baby_giant.first;
  int giant_steps_total = baby_giant.second;
  std::cout << "Baby steps total: " << baby_steps_total << ", Giant steps total: " << giant_steps_total << std::endl;
  std::cout << "BSGS DISTINCT rotations total (Hintless has 511; baby steps once, giant steps multiple times): " << baby_steps_total + (giant_steps_total * num_blocks) << std::endl;
  int two_n = 1 << (rlwe_params.log_n + 1);
  const BigUnsigned five = 5;
  const BigUnsigned two_n_big = two_n;
  int five_inv_mod_2n = modinv(five, two_n_big).toInt();
  //std::cout << "Modular Inverse: 5^-1 % " << two_n << " = " << five_inv_mod_2n << std::endl;

  if (rlwe_params.rows_per_block > num_rows) {
    std::cout << "WARNING: RLWE: RLWE params rows_per_block has more rows that number of rows in data. Code should still work fine." << std::endl;
  }

  //std::vector<std::vector<RnsPolynomial>> diagonals(num_blocks);
  std::vector<std::vector<std::vector<RnsPolynomial>>> diagonals_bsgs(num_blocks); // outermost is #blocks, then #giant_steps_total, then #baby_steps_total

  for (int i = 0; i < num_blocks; ++i) {
    //diagonals[i].reserve(num_polynomials_per_block);
    diagonals_bsgs[i].resize(giant_steps_total);

    // Each block is a rectangle matrix divided into square submatrices of
    // dimension rows_per_block * rows_per_block, and there are rows_per_block
    // many diagonals. Since we assume data has number of columns < number of
    // slots per group, we pack diagonals 0..(rows_per_block/2 - 1) in the first
    // slot group, and rows_per_block/2..rows_per_block in the second group.
    //
    // *--@--*--@-. <- first group starts with the diagonal *, and the second
    // -*--@--*--@.    group starts with the diagonal @, where . means empty
    // --*--@--*--.    positions when extending the block into multiple square
    // @--*--@--*-.    matrices.

    // -@--*--@--*.
    int row_idx_begin = i * rlwe_params.rows_per_block;
    // The j'th and rows_per_block/2 + j'th diagonals.

    // j -> (Gid, bid) // giant_id, baby_id where j = Gid * baby_steps_total + bid

    for (int Gid = 0; Gid < giant_steps_total; Gid++) {
      diagonals_bsgs[i][Gid].reserve(baby_steps_total);
      int rotation_power = small_modexp_2n(five_inv_mod_2n, Gid * baby_steps_total, 1 << rlwe_params.log_n);

      for (int bid = 0; bid < baby_steps_total; bid++) {
        std::vector<RlweInteger> diag_values(num_slots, 0);

        int j = Gid * baby_steps_total + bid;
        if (j < num_rotations) {
          // only fill if the current rotation idx is in bounds. Otherwise diag_values is already initilized to 0 and won't affect further computation with it.
          // first group of slots
          for (int k = 0; k < num_slots_per_group; ++k) {
            int row_idx = row_idx_begin + (k % rlwe_params.rows_per_block);
            int col_idx = (k + j) % num_slots_per_group;
            if (row_idx < num_rows && col_idx < num_cols) {  // valid indices
              diag_values[k] = data[row_idx][col_idx];
            }
          }
          // second group of slots
          for (int k = 0; k < num_slots_per_group; ++k) {
            int row_idx = row_idx_begin + (k % rlwe_params.rows_per_block);
            int col_idx =
                (rlwe_params.rows_per_block / 2 + k + j) % num_slots_per_group;
            if (row_idx < num_rows && col_idx < num_cols) {  // valid indices
              diag_values[num_slots_per_group + k] = data[row_idx][col_idx];
            }
          }
        }
        RLWE_ASSIGN_OR_RETURN(
            RnsPolynomial diagonal,
            encoder.EncodeBfv(diag_values, moduli, /*is_scaled=*/false));
        // reverse rotation diagonal as per BSGS
        RLWE_ASSIGN_OR_RETURN(RnsPolynomial diagonal_rotated,
                          diagonal.Substitute(rotation_power, moduli));
        diagonals_bsgs[i][Gid].push_back(std::move(diagonal_rotated));
      }
    }
  }
  auto database =
      absl::WrapUnique(new Database<RlweInteger>(
          rns_context, std::move(moduli), std::move(encoder),
          rlwe_params.rows_per_block, num_rows, num_cols,
          num_slots_per_group, std::move(diagonals_bsgs)));
  database->data_values_ = data;
  return database;
}

template <typename RlweInteger>
absl::StatusOr<
    std::vector<rlwe::RnsBfvCiphertext<rlwe::MontgomeryInt<RlweInteger>>>>
Database<RlweInteger>::InnerProductWith(
    absl::Span<const RnsCiphertext> ct_rotated_queries) const {
  if (ct_rotated_queries.size() != diagonals_[0].size()) {
    return absl::InvalidArgumentError(
        "`ct_rotated_queries` does not contain correct number of ciphertexts.");
  }

  std::vector<RnsCiphertext> ct_inner_products;
  ct_inner_products.reserve(diagonals_.size());
  for (int i = 0; i < diagonals_.size(); ++i) {
    RLWE_ASSIGN_OR_RETURN(RnsCiphertext ct_inner_product,
                          ct_rotated_queries[0].AbsorbSimple(diagonals_[i][0]));
    for (int j = 1; j < ct_rotated_queries.size(); ++j) {
      RLWE_RETURN_IF_ERROR(ct_inner_product.FusedAbsorbAddInPlace(
          ct_rotated_queries[j], diagonals_[i][j]));
    }
    ct_inner_products.push_back(std::move(ct_inner_product));
  }
  return ct_inner_products;
}

template <typename RlweInteger>
absl::Status Database<RlweInteger>::Preprocess(
    absl::Span<const RnsPolynomial> pad_rotated_queries) {
  if (pad_rotated_queries.size() != diagonals_[0].size()) {
    return absl::InvalidArgumentError(
        "`pad_rotated_queries` does not contain correct number of "
        "polynomials.");
  }

  pad_inner_products_.clear();
  pad_inner_products_.reserve(diagonals_.size());
  for (int i = 0; i < diagonals_.size(); ++i) {
    RLWE_ASSIGN_OR_RETURN(
        RnsPolynomial pad_inner_product,
        pad_rotated_queries[0].Mul(diagonals_[i][0], moduli_));
    for (int j = 1; j < pad_rotated_queries.size(); ++j) {
      RLWE_RETURN_IF_ERROR(pad_inner_product.FusedMulAddInPlace(
          pad_rotated_queries[j], diagonals_[i][j], moduli_));
    }
    pad_inner_products_.push_back(std::move(pad_inner_product));
  }
  return absl::OkStatus();
}

template <typename RlweInteger>
absl::Status Database<RlweInteger>::PreprocessBSGS(
    absl::Span<const RnsPolynomial> pad_rotated_queries) {
  if (pad_rotated_queries.size() != diagonals_bsgs_[0][0].size()) {
    return absl::InvalidArgumentError(
        "`pad_rotated_queries` does not contain correct number of "
        "polynomials.");
  }

  pad_inner_products_baby_.clear();
  pad_inner_products_baby_.resize(diagonals_bsgs_.size());
  for (int i = 0; i < diagonals_bsgs_.size(); ++i) {
    pad_inner_products_baby_[i].reserve(diagonals_bsgs_[i].size());
    for (int Gid = 0; Gid < diagonals_bsgs_[i].size(); Gid++) {
      RLWE_ASSIGN_OR_RETURN(
        RnsPolynomial pad_inner_product,
        pad_rotated_queries[0].Mul(diagonals_bsgs_[i][Gid][0], moduli_));
      for (int j = 1; j < pad_rotated_queries.size(); ++j) {
        RLWE_RETURN_IF_ERROR(pad_inner_product.FusedMulAddInPlace(
            pad_rotated_queries[j], diagonals_bsgs_[i][Gid][j], moduli_));
      }
      pad_inner_products_baby_[i].push_back(std::move(pad_inner_product));
    }
  }

  return absl::OkStatus();
}

template <typename RlweInteger>
absl::Status Database<RlweInteger>::RebuildBlock(
    int64_t block,
    const std::vector<std::vector<RlweInteger>>& data_block,
    absl::Span<const RnsPolynomial> pad_rotated_queries) {
  if (diagonals_.empty()) {
    return absl::UnimplementedError(
        "incremental LinPIR updates require the non-BSGS layout");
  }
  if (block < 0 || block >= static_cast<int64_t>(diagonals_.size())) {
    return absl::InvalidArgumentError("LinPIR block is out of range");
  }
  const int num_polynomials_per_block = rows_per_block_ / 2;
  if (pad_rotated_queries.size() !=
      static_cast<size_t>(num_polynomials_per_block)) {
    return absl::InvalidArgumentError(
        "pad rotation count does not match LinPIR block size");
  }
  const int num_slots = num_slots_per_group_ * 2;
  const int64_t row_idx_begin = block * rows_per_block_;
  for (int j = 0; j < num_polynomials_per_block; ++j) {
    std::vector<RlweInteger> diag_values(num_slots, 0);
    for (int k = 0; k < num_slots_per_group_; ++k) {
      const int row_offset = k % rows_per_block_;
      const int64_t row_idx = row_idx_begin + row_offset;
      const int col_idx = (k + j) % num_slots_per_group_;
      if (row_idx < num_rows_ && col_idx < num_cols_ &&
          row_offset < static_cast<int>(data_block.size()) &&
          col_idx < static_cast<int>(data_block[row_offset].size())) {
        diag_values[k] = data_block[row_offset][col_idx];
      }
    }
    for (int k = 0; k < num_slots_per_group_; ++k) {
      const int row_offset = k % rows_per_block_;
      const int64_t row_idx = row_idx_begin + row_offset;
      const int col_idx =
          (rows_per_block_ / 2 + k + j) % num_slots_per_group_;
      if (row_idx < num_rows_ && col_idx < num_cols_ &&
          row_offset < static_cast<int>(data_block.size()) &&
          col_idx < static_cast<int>(data_block[row_offset].size())) {
        diag_values[num_slots_per_group_ + k] =
            data_block[row_offset][col_idx];
      }
    }
    RLWE_ASSIGN_OR_RETURN(
        RnsPolynomial diagonal,
        encoder_.EncodeBfv(diag_values, moduli_, /*is_scaled=*/false));
    diagonals_[block][j] = std::move(diagonal);
  }

  if (pad_inner_products_.size() != diagonals_.size()) {
    return absl::FailedPreconditionError(
        "LinPIR database has not been preprocessed");
  }
  RLWE_ASSIGN_OR_RETURN(
      RnsPolynomial pad_inner_product,
      pad_rotated_queries[0].Mul(diagonals_[block][0], moduli_));
  for (int j = 1; j < num_polynomials_per_block; ++j) {
    RLWE_RETURN_IF_ERROR(pad_inner_product.FusedMulAddInPlace(
        pad_rotated_queries[j], diagonals_[block][j], moduli_));
  }
  pad_inner_products_[block] = std::move(pad_inner_product);
  return absl::OkStatus();
}

template <typename RlweInteger>
absl::Status Database<RlweInteger>::RebuildBlockBSGS(
    int64_t block,
    const std::vector<std::vector<RlweInteger>>& data_block,
    absl::Span<const RnsPolynomial> pad_rotated_queries,
    int baby_steps_total, int giant_steps_total,
    BlockRebuildTiming* timing) {
  if (diagonals_bsgs_.empty()) {
    return absl::UnimplementedError(
        "incremental LinPIR block updates require the BSGS layout");
  }
  if (block < 0 || block >= static_cast<int64_t>(diagonals_bsgs_.size())) {
    return absl::InvalidArgumentError("LinPIR block is out of range");
  }
  if (data_block.empty()) {
    return absl::InvalidArgumentError("LinPIR block data must not be empty");
  }
  if (data_block.size() > static_cast<size_t>(rows_per_block_)) {
    return absl::InvalidArgumentError(
        "LinPIR block data has more rows than rows_per_block");
  }
  if (baby_steps_total <= 0 || giant_steps_total <= 0) {
    return absl::InvalidArgumentError("invalid BSGS step counts");
  }
  if (pad_rotated_queries.size() !=
      static_cast<size_t>(baby_steps_total)) {
    return absl::InvalidArgumentError(
        "pad rotation count does not match the baby-step count");
  }
  if (pad_inner_products_baby_.size() != diagonals_bsgs_.size()) {
    return absl::FailedPreconditionError(
        "LinPIR database has not been preprocessed");
  }
  for (const auto& row : data_block) {
    if (row.size() != static_cast<size_t>(num_cols_)) {
      return absl::InvalidArgumentError(
          "LinPIR block row width does not match the database width");
    }
  }

  const int log_n = rns_context_->LogN();
  const int num_slots = num_slots_per_group_ * 2;
  const int num_rotations = rows_per_block_ / 2;
  const int two_n = 1 << (log_n + 1);
  const BigUnsigned five = 5;
  const BigUnsigned two_n_big = two_n;
  const int five_inv_mod_2n = modinv(five, two_n_big).toInt();
  if (timing != nullptr) {
    *timing = BlockRebuildTiming{};
  }

  const double diagonal_start = NowMs();
  std::vector<std::vector<RnsPolynomial>> new_diagonals(giant_steps_total);
  for (int Gid = 0; Gid < giant_steps_total; ++Gid) {
    new_diagonals[static_cast<size_t>(Gid)].reserve(baby_steps_total);
    const int rotation_power =
        small_modexp_2n(five_inv_mod_2n, Gid * baby_steps_total,
                        1 << log_n);
    for (int bid = 0; bid < baby_steps_total; ++bid) {
      std::vector<RlweInteger> diag_values(num_slots, 0);
      const int j = Gid * baby_steps_total + bid;
      if (j < num_rotations) {
        for (int k = 0; k < num_slots_per_group_; ++k) {
          const int row_offset = k % rows_per_block_;
          const int col_idx = (k + j) % num_slots_per_group_;
          if (row_offset < static_cast<int>(data_block.size()) &&
              col_idx < num_cols_) {
            diag_values[static_cast<size_t>(k)] =
                data_block[static_cast<size_t>(row_offset)]
                          [static_cast<size_t>(col_idx)];
          }
        }
        for (int k = 0; k < num_slots_per_group_; ++k) {
          const int row_offset = k % rows_per_block_;
          const int col_idx =
              (rows_per_block_ / 2 + k + j) % num_slots_per_group_;
          if (row_offset < static_cast<int>(data_block.size()) &&
              col_idx < num_cols_) {
            diag_values[static_cast<size_t>(num_slots_per_group_ + k)] =
                data_block[static_cast<size_t>(row_offset)]
                          [static_cast<size_t>(col_idx)];
          }
        }
      }
      RLWE_ASSIGN_OR_RETURN(
          RnsPolynomial diagonal,
          encoder_.EncodeBfv(diag_values, moduli_, /*is_scaled=*/false));
      RLWE_ASSIGN_OR_RETURN(
          RnsPolynomial diagonal_rotated,
          diagonal.Substitute(rotation_power, moduli_));
      new_diagonals[static_cast<size_t>(Gid)].push_back(
          std::move(diagonal_rotated));
    }
  }
  diagonals_bsgs_[static_cast<size_t>(block)] = std::move(new_diagonals);
  const double diagonal_done = NowMs();

  auto& pads = pad_inner_products_baby_[static_cast<size_t>(block)];
  pads.clear();
  pads.reserve(static_cast<size_t>(giant_steps_total));
  const auto& diagonals = diagonals_bsgs_[static_cast<size_t>(block)];
  for (int Gid = 0; Gid < giant_steps_total; ++Gid) {
    const auto& baby_diagonals = diagonals[static_cast<size_t>(Gid)];
    if (static_cast<int>(baby_diagonals.size()) != baby_steps_total) {
      return absl::InternalError(
          "rebuilt diagonal does not match the baby-step count");
    }
    RLWE_ASSIGN_OR_RETURN(
        RnsPolynomial pad,
        pad_rotated_queries[0].Mul(baby_diagonals[0], moduli_));
    for (int j = 1; j < baby_steps_total; ++j) {
      RLWE_RETURN_IF_ERROR(pad.FusedMulAddInPlace(
          pad_rotated_queries[static_cast<size_t>(j)],
          baby_diagonals[static_cast<size_t>(j)], moduli_));
    }
    pads.push_back(std::move(pad));
  }
  const double baby_done = NowMs();

  if (timing != nullptr) {
    timing->diagonal_ms = diagonal_done - diagonal_start;
    timing->baby_pad_ms = baby_done - diagonal_done;
  }
  return absl::OkStatus();
}

template <typename RlweInteger>
absl::Status Database<RlweInteger>::MaterializeMessages(
    int baby_steps_total, int giant_steps_total) {
  if (diagonals_bsgs_.empty()) {
    return absl::FailedPreconditionError(
        "message materialization requires the BSGS layout");
  }
  if (baby_steps_total <= 0 || giant_steps_total <= 0) {
    return absl::InvalidArgumentError("invalid BSGS step counts");
  }
  if (!data_reference_.empty()) {
    return absl::OkStatus();
  }
  data_reference_.assign(
      static_cast<size_t>(num_rows_),
      std::vector<uint32_t>(static_cast<size_t>(num_cols_), 0));
  for (int64_t row = 0; row < num_rows_; ++row) {
    for (int64_t col = 0; col < num_cols_; ++col) {
      data_reference_[static_cast<size_t>(row)][static_cast<size_t>(col)] =
          static_cast<uint32_t>(data_values_[static_cast<size_t>(row)]
                                            [static_cast<size_t>(col)]);
    }
  }
  // The 64-bit copy is only needed to seed the 32-bit reference; release it so
  // the steady-state overhead of scheme C stays at one 32-bit matrix.
  std::vector<std::vector<RlweInteger>>().swap(data_values_);
  return absl::OkStatus();
}

template <typename RlweInteger>
absl::Status Database<RlweInteger>::ApplyHintRowDeltasBSGS(
    int64_t block,
    absl::Span<const HintRowDelta<RlweInteger>> deltas,
    absl::Span<const RnsPolynomial> pad_rotated_queries,
    int baby_steps_total, int giant_steps_total,
    BlockRebuildTiming* timing) {
  if (timing != nullptr) {
    *timing = BlockRebuildTiming{};
  }
  if (diagonals_bsgs_.empty()) {
    return absl::UnimplementedError(
        "exact LinPIR updates require the BSGS layout");
  }
  if (block < 0 || block >= static_cast<int64_t>(diagonals_bsgs_.size())) {
    return absl::InvalidArgumentError("LinPIR block is out of range");
  }
  if (deltas.empty()) {
    return absl::OkStatus();
  }
  if (baby_steps_total <= 0 || giant_steps_total <= 0) {
    return absl::InvalidArgumentError("invalid BSGS step counts");
  }
  if (pad_rotated_queries.size() != static_cast<size_t>(baby_steps_total)) {
    return absl::InvalidArgumentError(
        "pad rotation count does not match the baby-step count");
  }
  if (pad_inner_products_baby_.size() != diagonals_bsgs_.size()) {
    return absl::FailedPreconditionError(
        "LinPIR database has not been preprocessed");
  }
  if (data_reference_.empty() ||
      static_cast<int64_t>(data_reference_.size()) != num_rows_) {
    return absl::FailedPreconditionError(
        "exact LinPIR updates require a materialized message cache");
  }
  if (num_cols_ != num_slots_per_group_) {
    return absl::FailedPreconditionError(
        "exact LinPIR updates require the hint width to equal the slot group");
  }
  const int log_n = rns_context_->LogN();
  const int num_slots = num_slots_per_group_ * 2;
  const int num_rotations = rows_per_block_ / 2;
  const int two_n = 1 << (log_n + 1);
  const BigUnsigned five = 5;
  const BigUnsigned two_n_big = two_n;
  const int five_inv_mod_2n = modinv(five, two_n_big).toInt();
  const RlweInteger plaintext_modulus = rns_context_->PlaintextModulus();

  const double diagonal_start = NowMs();
  // `EncodeBfv` is linear over Z_t but not over Z_Q, and the message is not
  // recoverable from an unscaled BFV polynomial. The exact path therefore
  // folds every delta into the stored plaintext first, then rebuilds and
  // re-encodes each affected diagonal exactly once.
  std::vector<int> changed_rows;
  std::vector<const HintRowDelta<RlweInteger>*> changed_deltas;
  changed_rows.reserve(deltas.size());
  changed_deltas.reserve(deltas.size());
  for (const HintRowDelta<RlweInteger>& delta : deltas) {
    const int64_t row_offset = delta.row - block * rows_per_block_;
    if (row_offset < 0 || row_offset >= rows_per_block_) {
      return absl::InvalidArgumentError(
          "hint row does not belong to the requested LinPIR block");
    }
    if (delta.values.size() != static_cast<size_t>(num_slots_per_group_)) {
      return absl::InvalidArgumentError(
          "hint row delta must cover exactly one slot group");
    }
    changed_rows.push_back(static_cast<int>(row_offset));
    changed_deltas.push_back(&delta);
    for (int64_t col = 0; col < num_cols_; ++col) {
      uint32_t& cell =
          data_reference_[static_cast<size_t>(delta.row)]
                         [static_cast<size_t>(col)];
      cell = static_cast<uint32_t>(
          (static_cast<uint64_t>(cell) +
           delta.values[static_cast<size_t>(col)]) %
          static_cast<uint64_t>(plaintext_modulus));
    }
  }

  // A diagonal is affected when some changed row lands in one of its
  // message slots with a non-zero delta.
  std::vector<std::vector<bool>> affected(
      static_cast<size_t>(giant_steps_total),
      std::vector<bool>(static_cast<size_t>(baby_steps_total), false));
  for (int Gid = 0; Gid < giant_steps_total; ++Gid) {
    for (int bid = 0; bid < baby_steps_total; ++bid) {
      const int j = Gid * baby_steps_total + bid;
      if (j >= num_rotations) {
        continue;
      }
      for (size_t idx = 0; idx < changed_rows.size(); ++idx) {
        const int row_offset_i = changed_rows[idx];
        const HintRowDelta<RlweInteger>& delta = *changed_deltas[idx];
        const int first_col = (row_offset_i + j) % num_slots_per_group_;
        const int second_col =
            (rows_per_block_ / 2 + row_offset_i + j) % num_slots_per_group_;
        if ((first_col < num_cols_ &&
             delta.values[static_cast<size_t>(first_col)] %
                     plaintext_modulus != 0) ||
            (second_col < num_cols_ &&
             delta.values[static_cast<size_t>(second_col)] %
                     plaintext_modulus != 0)) {
          affected[static_cast<size_t>(Gid)][static_cast<size_t>(bid)] = true;
          break;
        }
      }
    }
  }

  const int64_t row_idx_begin =
      block * static_cast<int64_t>(rows_per_block_);
  std::vector<RlweInteger> message(static_cast<size_t>(num_slots), 0);
  for (int Gid = 0; Gid < giant_steps_total; ++Gid) {
    const int rotation_power =
        small_modexp_2n(five_inv_mod_2n, Gid * baby_steps_total,
                        1 << log_n);
    for (int bid = 0; bid < baby_steps_total; ++bid) {
      if (!affected[static_cast<size_t>(Gid)][static_cast<size_t>(bid)]) {
        continue;
      }
      const int j = Gid * baby_steps_total + bid;
      std::fill(message.begin(), message.end(), 0);
      for (int k = 0; k < num_slots_per_group_; ++k) {
        const int64_t row_idx = row_idx_begin + (k % rows_per_block_);
        if (row_idx >= num_rows_) {
          continue;
        }
        const int col1 = (k + j) % num_slots_per_group_;
        if (col1 < num_cols_) {
          message[static_cast<size_t>(k)] = static_cast<RlweInteger>(
              data_reference_[static_cast<size_t>(row_idx)]
                             [static_cast<size_t>(col1)]);
        }
        const int col2 =
            (rows_per_block_ / 2 + k + j) % num_slots_per_group_;
        if (col2 < num_cols_) {
          message[static_cast<size_t>(num_slots_per_group_ + k)] =
              static_cast<RlweInteger>(
                  data_reference_[static_cast<size_t>(row_idx)]
                                 [static_cast<size_t>(col2)]);
        }
      }
      RLWE_ASSIGN_OR_RETURN(
          RnsPolynomial diagonal,
          encoder_.EncodeBfv(message, moduli_, /*is_scaled=*/false));
      RLWE_ASSIGN_OR_RETURN(
          RnsPolynomial rotated,
          diagonal.Substitute(rotation_power, moduli_));
      diagonals_bsgs_[static_cast<size_t>(block)][static_cast<size_t>(Gid)]
                     [static_cast<size_t>(bid)] = std::move(rotated);
    }
  }
  const double diagonal_done = NowMs();

  auto& pads = pad_inner_products_baby_[static_cast<size_t>(block)];
  pads.clear();
  pads.reserve(static_cast<size_t>(giant_steps_total));
  const auto& diagonals = diagonals_bsgs_[static_cast<size_t>(block)];
  for (int Gid = 0; Gid < giant_steps_total; ++Gid) {
    const auto& baby_diagonals = diagonals[static_cast<size_t>(Gid)];
    if (static_cast<int>(baby_diagonals.size()) != baby_steps_total) {
      return absl::InternalError(
          "rebuilt diagonal does not match the baby-step count");
    }
    RLWE_ASSIGN_OR_RETURN(
        RnsPolynomial pad,
        pad_rotated_queries[0].Mul(baby_diagonals[0], moduli_));
    for (int j = 1; j < baby_steps_total; ++j) {
      RLWE_RETURN_IF_ERROR(pad.FusedMulAddInPlace(
          pad_rotated_queries[static_cast<size_t>(j)],
          baby_diagonals[static_cast<size_t>(j)], moduli_));
    }
    pads.push_back(std::move(pad));
  }
  const double baby_done = NowMs();

  if (timing != nullptr) {
    timing->diagonal_ms = diagonal_done - diagonal_start;
    timing->baby_pad_ms = baby_done - diagonal_done;
  }
  return absl::OkStatus();
}

template <typename RlweInteger>
absl::Status Database<RlweInteger>::SetPreprocessedFinalPadsBSGS(std::vector<RnsPolynomial> pads) {
  
  pad_inner_products_giant_.clear();
  pad_inner_products_giant_.reserve(pads.size());
  for (int i = 0; i < pads.size(); i++) {
    pad_inner_products_giant_.push_back(pads[i]);
  }
  return absl::OkStatus();
  
}


template <typename RlweInteger>
absl::StatusOr<
    std::vector<rlwe::RnsBfvCiphertext<rlwe::MontgomeryInt<RlweInteger>>>>
Database<RlweInteger>::InnerProductWithPreprocessedPads(
    absl::Span<const RnsCiphertext> ct_rotated_queries) const {
  if (pad_inner_products_.size() != diagonals_.size()) {
    return absl::FailedPreconditionError("There is no preprocessed data.");
  }
  if (ct_rotated_queries.size() != diagonals_[0].size()) {
    return absl::InvalidArgumentError(
        "`ct_rotated_queries` does not contain correct number of ciphertexts.");
  }

  std::vector<RnsCiphertext> ct_inner_products;
  ct_inner_products.reserve(diagonals_.size());
  for (int i = 0; i < diagonals_.size(); ++i) {

    
    
    auto error_params = ct_rotated_queries[0].ErrorParams();
    RnsCiphertext ct_inner_product(
        RnsCiphertext::CreateZero(moduli_, error_params));
    for (int j = 0; j < ct_rotated_queries.size(); ++j) {
      RLWE_RETURN_IF_ERROR(
          ct_inner_product.FusedAbsorbAddInPlaceWithoutPadLazily(
              ct_rotated_queries[j], diagonals_[i][j]));
    }
    RLWE_RETURN_IF_ERROR(ct_inner_product.MergeLazyOperations());
    

    RLWE_RETURN_IF_ERROR(
        ct_inner_product.SetPadComponent(pad_inner_products_[i]));
    ct_inner_products.push_back(std::move(ct_inner_product));
  }

  return ct_inner_products;
}

template <typename RlweInteger>
absl::StatusOr<
    std::vector<std::vector<rlwe::RnsBfvCiphertext<rlwe::MontgomeryInt<RlweInteger>>>>>
Database<RlweInteger>::InnerProductWithPreprocessedPadsBSGS(
    absl::Span<const RnsCiphertext> ct_rotated_queries) const {
  if (pad_inner_products_baby_.size() != diagonals_bsgs_.size()) {
    return absl::FailedPreconditionError("There is no preprocessed data.");
  }
  if (ct_rotated_queries.size() != diagonals_bsgs_[0][0].size()) {
    return absl::InvalidArgumentError(
        "`ct_rotated_queries` does not contain correct number of ciphertexts.");
  }
  
  std::vector<std::vector<RnsCiphertext>> ct_inner_products;
  ct_inner_products.resize(diagonals_bsgs_.size());
  for (int i = 0; i < diagonals_bsgs_.size(); ++i) {
    ct_inner_products[i].reserve(diagonals_bsgs_[i].size());
    for (int Gid = 0; Gid < diagonals_bsgs_[i].size(); Gid++) {
      auto error_params = ct_rotated_queries[0].ErrorParams();
      RnsCiphertext ct_inner_product(
        RnsCiphertext::CreateZero(moduli_, error_params));

      for (int j = 0; j < ct_rotated_queries.size(); ++j) {
        RLWE_RETURN_IF_ERROR(
            ct_inner_product.FusedAbsorbAddInPlaceWithoutPadLazily(
                ct_rotated_queries[j], diagonals_bsgs_[i][Gid][j]));
      }
      RLWE_RETURN_IF_ERROR(ct_inner_product.MergeLazyOperations());
      RLWE_RETURN_IF_ERROR(
        ct_inner_product.SetPadComponent(pad_inner_products_baby_[i][Gid]));
    ct_inner_products[i].push_back(std::move(ct_inner_product));
    }
  }

  return ct_inner_products;
}

template class Database<Uint32>;
template class Database<Uint64>;

}  // namespace linpir
}  // namespace hintless_pir
