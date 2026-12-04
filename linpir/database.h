/*
 * Modified by Mayank Rathee
 * Copyright 2024 Google LLC.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef HINTLESS_PIR_LINPIR_DATABASE_H_
#define HINTLESS_PIR_LINPIR_DATABASE_H_

#include <cstdint>
#include <memory>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/types/span.h"
#include "linpir/parameters.h"
#include "shell_encryption/montgomery.h"
#include "shell_encryption/rns/finite_field_encoder.h"
#include "shell_encryption/rns/rns_bfv_ciphertext.h"
#include "shell_encryption/rns/rns_context.h"
#include "shell_encryption/rns/rns_modulus.h"
#include "shell_encryption/rns/rns_polynomial.h"
#include "lwe/utils.h"

namespace hintless_pir {
namespace linpir {

// Timing breakdown for a BSGS block rebuild. `giant_pad_ms` is filled by
// `linpir::Server`, which owns the giant-step pads.
struct BlockRebuildTiming {
  double diagonal_ms = 0;
  double baby_pad_ms = 0;
  double giant_pad_ms = 0;
};

// One hint-row delta: the signed change of a whole plaintext hint row.
// `values[col]` is the change of `H[row][col]`, and `values.size() == d0`.
// A single database cell update changes one hint row exactly this way
// (`H[row, :] += delta * A[col, :]`), which is the unit that the exact
// (scheme C) refresh works on.
template <typename RlweInteger>
struct HintRowDelta {
  int64_t row;
  std::vector<RlweInteger> values;
};

// The database to the LinPIR scheme is a matrix arranged into blocks of
// diagonals, such that the matrix-vector product with a query vector is
// computed as the inner products between the diagonals and rotations of
// the query vector.
template <typename RlweInteger>
class Database {
 public:
  using ModularInt = rlwe::MontgomeryInt<RlweInteger>;
  using RnsContext = rlwe::RnsContext<ModularInt>;
  using RnsPolynomial = rlwe::RnsPolynomial<ModularInt>;
  using RnsCiphertext = rlwe::RnsBfvCiphertext<ModularInt>;
  using PrimeModulus = rlwe::PrimeModulus<ModularInt>;
  using Encoder = rlwe::FiniteFieldEncoder<ModularInt>;

  static absl::StatusOr<std::unique_ptr<Database>> Create(
      const RlweParameters<RlweInteger>& rlwe_params,
      const RnsContext* rns_context,
      const std::vector<std::vector<RlweInteger>>& data);


  static absl::StatusOr<std::unique_ptr<Database>>
    CreateBSGS(
    const RlweParameters<RlweInteger>& rlwe_params,
    const RnsContext* rns_context,
    const std::vector<std::vector<RlweInteger>>& data);

  // Preprocess the database with the given random pads to speedup inner product
  // computation when query is available.
  absl::Status Preprocess(absl::Span<const RnsPolynomial> pad_rotated_queries);

  absl::Status PreprocessBSGS(absl::Span<const RnsPolynomial> pad_rotated_queries);

  absl::Status SetPreprocessedFinalPadsBSGS(std::vector<RnsPolynomial> pads);

  // Rebuilds one row-block of the diagonal encoding from `data_block` and
  // recomputes the corresponding preprocessed pad inner product. Only the
  // non-BSGS diagonal layout is supported by the incremental v1 path.
  absl::Status RebuildBlock(
      int64_t block,
      const std::vector<std::vector<RlweInteger>>& data_block,
      absl::Span<const RnsPolynomial> pad_rotated_queries);

  // Rebuilds one row-block of the BSGS diagonal encoding from `data_block`
  // (rows relative to the block) and recomputes that block's baby-step pad
  // inner products. `data_block` may be shorter than `rows_per_block` for the
  // final partial block. Requires the BSGS layout and a preprocessed server.
  absl::Status RebuildBlockBSGS(
      int64_t block,
      const std::vector<std::vector<RlweInteger>>& data_block,
      absl::Span<const RnsPolynomial> pad_rotated_queries,
      int baby_steps_total,
      int giant_steps_total,
      BlockRebuildTiming* timing = nullptr);

  // Applies sparse hint-row deltas to one BSGS block without re-encoding any
  // diagonal. A changed hint row occupies exactly two slots per diagonal, so
  // the two basis messages are encoded once and reused across all `(G, j_b)`;
  // the cost is O(rows * g * b) cheap additions instead of O(b * g) dense NTT
  // encodings.
  absl::Status ApplyHintRowDeltasBSGS(
      int64_t block,
      absl::Span<const HintRowDelta<RlweInteger>> deltas,
      absl::Span<const RnsPolynomial> pad_rotated_queries,
      int baby_steps_total,
      int giant_steps_total,
      BlockRebuildTiming* timing = nullptr);

  // Records the plaintext matrix the BSGS layout was built from so that
  // `ApplyHintRowDeltasBSGS` can rebuild a diagonal's message vector after a
  // delta. Must be called once after `CreateBSGS`/`PreprocessBSGS`. The cost is
  // a 32-bit copy of the matrix (smaller than one H matrix).
  absl::Status MaterializeMessages(int baby_steps_total,
                                   int giant_steps_total);

  // Compute the matrix-vector product with the encrypted query vector.
  absl::StatusOr<std::vector<RnsCiphertext>> InnerProductWith(
      absl::Span<const RnsCiphertext> ct_rotated_queries) const;

  // Compute the matrix-vector product with the encrypted query vector when the
  // database has been preprocessed.
  // Returns error if `Preprocess` has not been called.
  absl::StatusOr<std::vector<RnsCiphertext>> InnerProductWithPreprocessedPads(
      absl::Span<const RnsCiphertext> ct_rotated_queries) const;

  absl::StatusOr<std::vector<std::vector<RnsCiphertext>>> InnerProductWithPreprocessedPadsBSGS(
      absl::Span<const RnsCiphertext> ct_rotated_queries) const;

  // Accessors
  int NumBlocks() const { return diagonals_.size(); }
  int NumBlocksBSGS() const { return diagonals_bsgs_.size(); }
  int NumDiagonalsPerBlock() const { return diagonals_[0].size(); }
  bool IsPreprocessed() const { return !pad_inner_products_.empty(); }
  std::vector<std::vector<RnsPolynomial>>& GetBabyInnerProductsPad() {return pad_inner_products_baby_;};

 private:
  explicit Database(const RnsContext* rns_context,
                    std::vector<const PrimeModulus*> moduli, Encoder encoder,
                    int rows_per_block, int64_t num_rows, int64_t num_cols,
                    int num_slots_per_group,
                    std::vector<std::vector<RnsPolynomial>> diagonals)
      : rns_context_(rns_context),
        moduli_(std::move(moduli)),
        encoder_(std::move(encoder)),
        rows_per_block_(rows_per_block),
        num_rows_(num_rows),
        num_cols_(num_cols),
        num_slots_per_group_(num_slots_per_group),
        diagonals_(std::move(diagonals)) {}

  explicit Database(const RnsContext* rns_context,
                    std::vector<const PrimeModulus*> moduli, Encoder encoder,
                    int rows_per_block, int64_t num_rows, int64_t num_cols,
                    int num_slots_per_group,
                    std::vector<std::vector<std::vector<RnsPolynomial>>> diagonals_bsgs)
      : rns_context_(rns_context),
        moduli_(std::move(moduli)),
        encoder_(std::move(encoder)),
        rows_per_block_(rows_per_block),
        num_rows_(num_rows),
        num_cols_(num_cols),
        num_slots_per_group_(num_slots_per_group),
        diagonals_bsgs_(std::move(diagonals_bsgs)) {}

  const RnsContext* rns_context_;

  const std::vector<const PrimeModulus*> moduli_;

  const Encoder encoder_;

  const int rows_per_block_;
  const int64_t num_rows_;
  const int64_t num_cols_;
  const int num_slots_per_group_;

  // Database matrix arranged into blocks of sub-matrices, where each sub-matrix
  // is stored as a vector of diagonals packed in RnsPolynomial.
  std::vector<std::vector<RnsPolynomial>> diagonals_;

  // Diagonals for BSGS (are nested to another level over diagonals_)
  std::vector<std::vector<std::vector<RnsPolynomial>>> diagonals_bsgs_;

  // Plaintext values of the matrix the BSGS layout was built from, kept so the
  // exact (scheme C) refresh can rebuild a diagonal's message vector after a
  // delta. Stored as 32-bit because the LinPIR plaintext modulus fits in 32
  // bits, which keeps this copy smaller than one H matrix. Empty unless
  // `MaterializeMessages()` has been called.
  std::vector<std::vector<uint32_t>> data_reference_;

  // The encoded matrix `CreateBSGS` was called with. Only used by
  // `MaterializeMessages()`; released once the 32-bit reference is built.
  std::vector<std::vector<RlweInteger>> data_values_;

  // The random pads, i.e. the "a" parts, of the ciphertexts encrypting the
  // matrix-vector products between the blocks of diagonals and the query vector
  std::vector<RnsPolynomial> pad_inner_products_;

  std::vector<std::vector<RnsPolynomial>> pad_inner_products_baby_;

  std::vector<RnsPolynomial> pad_inner_products_giant_;
};

}  // namespace linpir
}  // namespace hintless_pir

#endif  // HINTLESS_PIR_LINPIR_DATABASE_H_
