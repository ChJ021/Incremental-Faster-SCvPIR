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

#ifndef HINTLESS_PIR_HINTLESS_SIMPLEPIR_SERVER_H_
#define HINTLESS_PIR_HINTLESS_SIMPLEPIR_SERVER_H_

#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"

#include "hintless_simplepir/database_hwy.h"
#include "hintless_simplepir/incremental_update.h"
#include "hintless_simplepir/main_preprocessor.h"

#include "hintless_simplepir/parameters.h"
#include "hintless_simplepir/serialization.pb.h"
#include "linpir/database.h"
#include "linpir/server.h"
#include "lwe/types.h"
#include "shell_encryption/montgomery.h"
#include "shell_encryption/rns/rns_context.h"

namespace hintless_pir {
namespace hintless_simplepir {

// The server part of the HintlessPir protocol.
class Server {
 public:
  static absl::StatusOr<std::unique_ptr<Server>> Create(
      const Parameters& params);

  // Creates a server holding a random database supporting the given parameters.
  static absl::StatusOr<std::unique_ptr<Server>>
  CreateWithRandomDatabaseRecords(const Parameters& params);

  // Function that creates fake database with random entries where database and it's transpose aren't even consistent. This is just to avoid expensive transpose during evaluation which doesn't affect our key performance metrics.
  static absl::StatusOr<std::unique_ptr<Server>>
  CreateWithRandomDatabaseRecordsFake(const Parameters& params);

  // Creates faster because it uses static data to fill up the matrix. Good if
  // you are using very large matrices. `logical_records` < 0 means the full
  // capacity; a smaller value leaves a zero-filled tail for later insertions.
  static absl::StatusOr<std::unique_ptr<Server>>
  CreateWithFastDatabaseRecords(const Parameters& params,
                                int64_t logical_records = -1);

  // Refreshes the server's public parameters and preprocess the database and
  // LinPir servers. The server's public parameters are used by the clients to
  // generate their requests, accessible via `GetPublicParams()`. This should
  // be called before accepting client requests.
  absl::Status Preprocess();

  absl::Status PreprocessBSGS();

  // Applies one signed/batch update to D, H, and the LinPIR encoding of H.
  // H2 is owned by the caller in the experiment driver; see the incremental
  // helper module. Must be called after Preprocess().
  absl::Status ApplyUpdateBatch(const UpdateBatch& batch);

  uint64_t version() const { return version_; }
  uint64_t logical_records() const {
    return database_ == nullptr ? 0 : database_->NumRecords();
  }
  int64_t db_rows() const { return params_.db_rows; }

  absl::StatusOr<HintlessPirResponse> HandleRequest(
      const HintlessPirRequest& request, bool skip_pir_query = false);

  absl::StatusOr<HintlessPirResponse> HandleRequestBSGS(
    const HintlessPirRequest& request, bool skip_pir_query = false);

  absl::StatusOr<HintlessPirResponse> HandlePrepareRequest(
    const HintlessPirRequest& request);

  absl::StatusOr<HintlessPirResponse> HandlePrepareRequestBSGS(
    const HintlessPirRequest& request);

  absl::StatusOr<HintlessPirResponse> HandleRequestSkipLinPir(
    const HintlessPirRequest& request);

  // Returns the server's public parameters that are sent to the client.
  HintlessPirServerPublicParams GetPublicParams() const;

  absl::StatusOr<std::vector<Database::LweMatrix>> TransposeProduct(const Database::LweMatrix& A, bool secondary = false);

  absl::StatusOr<std::vector<Database::LweMatrix64>> TransposeProduct64(const Database::LweMatrix64& A, bool secondary = false);

  absl::StatusOr<std::vector<Database::LweMatrix>> DirectProduct(const Database::LweMatrix& A, bool secondary = false);

  std::vector<Database::LweMatrix> TransposeProductFake();

  std::vector<Database::LweMatrix64> TransposeProductFake64();

  std::vector<Database::LweMatrix> DirectProductFake();

  absl::StatusOr<std::vector<std::vector<Database::LweVector>>> TransposeProductCiphertexts(
    const std::vector<Database::LweVector>& cts);

  absl::StatusOr<std::vector<std::vector<Database::LweVector64>>> TransposeProductCiphertexts64(
    const std::vector<Database::LweVector64>& cts);

  Database* GetDatabase() const { return database_.get(); }

  const lwe::Matrix* LweQueryPad() const {
    return main_preprocessor_ == nullptr
               ? nullptr
               : main_preprocessor_->DensePadIfMaterialized();
  }

  const MainPreprocessor* MainPreprocessorForTesting() const {
    return main_preprocessor_.get();
  }

 private:
  using RlweInteger = Parameters::RlweInteger;
  using RlweModularInt = rlwe::MontgomeryInt<RlweInteger>;
  using RlweRnsContext = rlwe::RnsContext<RlweModularInt>;
  using LinPirServer = linpir::Server<RlweInteger>;
  using LinPirDatabase = linpir::Database<RlweInteger>;

  explicit Server(
      Parameters params, std::unique_ptr<Database> database,
      std::vector<std::unique_ptr<const RlweRnsContext>> rlwe_contexts)
      : params_(std::move(params)),
        database_(std::move(database)),
        rlwe_contexts_(std::move(rlwe_contexts)) {}

  // Refreshes the server's public parameters.
  // This is part of the preprocess steps.
  absl::Status GeneratePublicParams();

  // Rebuilds the LinPIR databases/servers from the current H using the
  // existing public seeds. This is the default full-refresh path.
  absl::Status RebuildLinPirFromHints();

  // Rebuilds only the BSGS blocks touched by an update batch using the
  // existing public pads. The caller must guarantee that the number of LinPIR
  // row blocks is unchanged.
  absl::Status ApplyLinPirBlockUpdates(
      const std::set<int64_t>& affected_blocks);

  // Exact (sparse) refresh: pushes the hint-row deltas into the affected BSGS
  // diagonals directly, so no diagonal is re-encoded. `row_deltas` maps a hint
  // row to its signed change in Z_t. Requires the LinPIR plaintext modulus to
  // equal the LWE modulus (the default profile) and an unchanged block count.
  absl::Status ApplyLinPirExactUpdates(
      const std::map<int64_t, std::vector<int64_t>>& row_deltas);

  // Appends zero physical rows to the database and updates row-dependent
  // parameters. Insert semantics are applied by the caller afterwards.
  absl::Status GrowRows(int64_t new_rows);

  // Returns if the server has been preprocessed to accept requests.
  bool IsPreprocessed() const { return main_preprocessor_ != nullptr; }

  // The parameters of the SimplePIR protocol. db_rows may grow at runtime.
  Parameters params_;

  // Holding the database matrices and the hint matrices.
  std::unique_ptr<Database> database_;

  std::vector<std::unique_ptr<const RlweRnsContext>> rlwe_contexts_;

  std::string prng_seed_lwe_query_pad_;
  std::unique_ptr<MainPreprocessor> main_preprocessor_;

  std::vector<std::string> prng_seed_linpir_ct_pads_;
  std::string prng_seed_linpir_gk_pad_;
  std::string prng_seed_linpir_gk_pad_baby_;
  std::string prng_seed_linpir_gk_pad_giant_;

  std::vector<std::vector<std::unique_ptr<LinPirDatabase>>> linpir_databases_;
  std::vector<std::unique_ptr<LinPirServer>> linpir_servers_;

  // Logical version and row-block updates are driven by Server::ApplyUpdateBatch.
  uint64_t version_ = 0;
};

}  // namespace hintless_simplepir
}  // namespace hintless_pir

#endif  // HINTLESS_PIR_HINTLESS_SIMPLEPIR_SERVER_H_
