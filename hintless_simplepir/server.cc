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

#include "hintless_simplepir/server.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "Eigen/Core"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"

#include "hintless_simplepir/database_hwy.h"
#include "hintless_simplepir/main_preprocessor.h"

#include "hintless_simplepir/parameters.h"
#include "hintless_simplepir/serialization.pb.h"
#include "hintless_simplepir/stacked_layout.h"
#include "hintless_simplepir/utils.h"
#include "lwe/lwe_symmetric_encryption.h"
#include "lwe/types.h"
#include "shell_encryption/prng/single_thread_chacha_prng.h"
#include "shell_encryption/prng/single_thread_hkdf_prng.h"
#include "shell_encryption/status_macros.h"

namespace hintless_pir {
namespace hintless_simplepir {

namespace {

// Returns an error if `params` uses an invalid PRNG type.
inline absl::Status CheckForValidPrngType(const Parameters& params) {
  if (!(params.prng_type == rlwe::PRNG_TYPE_HKDF ||
        params.prng_type == rlwe::PRNG_TYPE_CHACHA)) {
    return absl::InvalidArgumentError("Invalid PRNG type in `params`.");
  }
  return absl::OkStatus();
}

bool IsImportantStage0Timing(const char* stage) {
  return std::strcmp(stage, "main_public_params_and_pad") == 0 ||
         std::strcmp(stage, "main_hint_matrix_product") == 0;
}

void PrintStage0Timing(const char* stage, double duration_ms) {
  if (!IsImportantStage0Timing(stage)) {
    return;
  }
  std::cout << "[STAGE0_TIMING] scope=server stage=" << stage
            << " duration_ms=" << duration_ms
            << " duration_s=" << duration_ms / 1000 << std::endl;
}

void PrintUpdateTiming(const char* stage, double duration_ms) {
  std::cout << "[UPDATE_TIMING] scope=server stage=" << stage
            << " duration_ms=" << duration_ms
            << " duration_s=" << duration_ms / 1000 << std::endl;
}

}  // namespace

absl::StatusOr<std::unique_ptr<Server>> Server::Create(
    const Parameters& params) {
  RLWE_RETURN_IF_ERROR(CheckForValidPrngType(params));

  // Create RLWE contexts, one per plaintext modulus in `ts`.
  auto const& rlwe_params = params.linpir_params;
  int num_linpir_instances = rlwe_params.ts.size();
  std::vector<std::unique_ptr<const RlweRnsContext>> rlwe_contexts;
  rlwe_contexts.reserve(num_linpir_instances);
  for (int i = 0; i < num_linpir_instances; ++i) {
    RLWE_ASSIGN_OR_RETURN(
        auto rlwe_context,
        RlweRnsContext::CreateForBfvFiniteFieldEncoding(
            rlwe_params.log_n, rlwe_params.qs, /*ps=*/{}, rlwe_params.ts[i]));
    rlwe_contexts.push_back(
        std::make_unique<const RlweRnsContext>(std::move(rlwe_context)));
  }

  // Create a Database object holding the database and hint matrices.
  RLWE_ASSIGN_OR_RETURN(auto database, Database::Create(params));

  return absl::WrapUnique(
      new Server(params, std::move(database), std::move(rlwe_contexts)));
}

absl::StatusOr<std::unique_ptr<Server>> Server::CreateWithRandomDatabaseRecordsFake(
    const Parameters& params) {
  RLWE_RETURN_IF_ERROR(CheckForValidPrngType(params));

  // Create RLWE contexts, one per plaintext modulus in `ts`.
  auto const& rlwe_params = params.linpir_params;
  int num_linpir_instances = rlwe_params.ts.size();
  std::vector<std::unique_ptr<const RlweRnsContext>> rlwe_contexts;
  rlwe_contexts.reserve(num_linpir_instances);
  for (int i = 0; i < num_linpir_instances; ++i) {
    //std::cout << i << " log n " << rlwe_params.log_n << " q " << rlwe_params.qs[0] << ", " << rlwe_params.qs[1] << " ts " << rlwe_params.ts[i] << std::endl;
    RLWE_ASSIGN_OR_RETURN(
        auto rlwe_context,
        RlweRnsContext::CreateForBfvFiniteFieldEncoding(
            rlwe_params.log_n, rlwe_params.qs, /*ps=*/{}, rlwe_params.ts[i]));
    rlwe_contexts.push_back(
        std::make_unique<const RlweRnsContext>(std::move(rlwe_context)));
  }
  std::cout << "Created RLWE contexts" << std::endl;
  // Create a Database holding random records.
  RLWE_ASSIGN_OR_RETURN(auto database, Database::CreateRandomFake(params));

  return absl::WrapUnique(
      new Server(params, std::move(database), std::move(rlwe_contexts)));
}

absl::StatusOr<std::unique_ptr<Server>> Server::CreateWithRandomDatabaseRecords(
    const Parameters& params) {
  RLWE_RETURN_IF_ERROR(CheckForValidPrngType(params));

  // Create RLWE contexts, one per plaintext modulus in `ts`.
  auto const& rlwe_params = params.linpir_params;
  int num_linpir_instances = rlwe_params.ts.size();
  std::vector<std::unique_ptr<const RlweRnsContext>> rlwe_contexts;
  rlwe_contexts.reserve(num_linpir_instances);
  for (int i = 0; i < num_linpir_instances; ++i) {
    //std::cout << i << " log n " << rlwe_params.log_n << " q " << rlwe_params.qs[0] << ", " << rlwe_params.qs[1] << " ts " << rlwe_params.ts[i] << std::endl;
    RLWE_ASSIGN_OR_RETURN(
        auto rlwe_context,
        RlweRnsContext::CreateForBfvFiniteFieldEncoding(
            rlwe_params.log_n, rlwe_params.qs, /*ps=*/{}, rlwe_params.ts[i]));
    rlwe_contexts.push_back(
        std::make_unique<const RlweRnsContext>(std::move(rlwe_context)));
  }
  std::cout << "Created RLWE contexts" << std::endl;
  // Create a Database holding random records.
  RLWE_ASSIGN_OR_RETURN(auto database, Database::CreateRandom(params));

  return absl::WrapUnique(
      new Server(params, std::move(database), std::move(rlwe_contexts)));
}

absl::StatusOr<std::unique_ptr<Server>> Server::CreateWithFastDatabaseRecords(
    const Parameters& params, int64_t logical_records) {
  RLWE_RETURN_IF_ERROR(CheckForValidPrngType(params));

  // Create RLWE contexts, one per plaintext modulus in `ts`.
  auto const& rlwe_params = params.linpir_params;
  int num_linpir_instances = rlwe_params.ts.size();
  std::vector<std::unique_ptr<const RlweRnsContext>> rlwe_contexts;
  rlwe_contexts.reserve(num_linpir_instances);
  for (int i = 0; i < num_linpir_instances; ++i) {
    //std::cout << i << std::endl;
    RLWE_ASSIGN_OR_RETURN(
        auto rlwe_context,
        RlweRnsContext::CreateForBfvFiniteFieldEncoding(
            rlwe_params.log_n, rlwe_params.qs, /*ps=*/{}, rlwe_params.ts[i]));
    rlwe_contexts.push_back(
        std::make_unique<const RlweRnsContext>(std::move(rlwe_context)));
  }

  // Create a Databas holding random records.
  RLWE_ASSIGN_OR_RETURN(auto database,
                        Database::CreateFast(params, logical_records));

  return absl::WrapUnique(
      new Server(params, std::move(database), std::move(rlwe_contexts)));
}

absl::Status Server::GeneratePublicParams() {
  int num_linpir_instances = params_.linpir_params.ts.size();
  if (params_.prng_type == rlwe::PRNG_TYPE_HKDF) {
    // Sample PRNG seeds for LWE "A" matrix and LinPIR.
    RLWE_ASSIGN_OR_RETURN(prng_seed_lwe_query_pad_,
                          rlwe::SingleThreadHkdfPrng::GenerateSeed());
    prng_seed_linpir_ct_pads_.clear();
    prng_seed_linpir_ct_pads_.resize(num_linpir_instances);
    for (int i = 0; i < num_linpir_instances; ++i) {
      RLWE_ASSIGN_OR_RETURN(prng_seed_linpir_ct_pads_[i],
                            rlwe::SingleThreadHkdfPrng::GenerateSeed());
    }
    RLWE_ASSIGN_OR_RETURN(prng_seed_linpir_gk_pad_,
                          rlwe::SingleThreadHkdfPrng::GenerateSeed());
    RLWE_ASSIGN_OR_RETURN(prng_seed_linpir_gk_pad_baby_,
                          rlwe::SingleThreadHkdfPrng::GenerateSeed());
    RLWE_ASSIGN_OR_RETURN(prng_seed_linpir_gk_pad_giant_,
                          rlwe::SingleThreadHkdfPrng::GenerateSeed());
  } else {
    RLWE_ASSIGN_OR_RETURN(prng_seed_lwe_query_pad_,
                          rlwe::SingleThreadChaChaPrng::GenerateSeed());
    prng_seed_linpir_ct_pads_.clear();
    prng_seed_linpir_ct_pads_.resize(num_linpir_instances);
    for (int i = 0; i < num_linpir_instances; ++i) {
      RLWE_ASSIGN_OR_RETURN(prng_seed_linpir_ct_pads_[i],
                            rlwe::SingleThreadChaChaPrng::GenerateSeed());
    }
    RLWE_ASSIGN_OR_RETURN(prng_seed_linpir_gk_pad_,
                          rlwe::SingleThreadChaChaPrng::GenerateSeed());
    RLWE_ASSIGN_OR_RETURN(prng_seed_linpir_gk_pad_baby_,
                          rlwe::SingleThreadChaChaPrng::GenerateSeed());
    RLWE_ASSIGN_OR_RETURN(prng_seed_linpir_gk_pad_giant_,
                          rlwe::SingleThreadChaChaPrng::GenerateSeed());
  }
  RLWE_ASSIGN_OR_RETURN(
      main_preprocessor_,
      CreateMainPreprocessor(params_, prng_seed_lwe_query_pad_));
  return absl::OkStatus();
}

namespace {

// Given `matrix` with mod-q entries, returns `matrix` mod p, where modular
// numbers are in balanced representation.

template <typename Integer>
std::vector<std::vector<Integer>> EncodeLweMatrix(
    const Database::LweMatrix& matrix, Integer q, Integer p) {
  Integer q_half = q >> 1;
  int num_rows = matrix.size();
  int num_cols = matrix[0].size();
  std::vector<std::vector<Integer>> matrix_mod_p(num_rows);
  for (int i = 0; i < num_rows; ++i) {
    matrix_mod_p[i].reserve(num_cols);
    for (int j = 0; j < num_cols; ++j) {
      Integer x = static_cast<Integer>(matrix[i][j]);
      matrix_mod_p[i].push_back(ConvertModulus(x, q, p, q_half));
    }
  }
  return matrix_mod_p;
}


}  // namespace

absl::Status Server::Preprocess() {
  // Refresh the PRNG seeds.
  RLWE_RETURN_IF_ERROR(GeneratePublicParams()); // Generates gk_pad_seed for BSGS and also non-BSGS case

  std::cout << "Generated public params" << std::endl;

  // Make sure the hint is up to date using the selected runtime backend.
  RLWE_ASSIGN_OR_RETURN(auto hints,
                        main_preprocessor_->ComputeHint(*database_));
  RLWE_RETURN_IF_ERROR(database_->SetHints(std::move(hints)));
  //std::cout << "Updated hints" << std::endl;

  RlweInteger lwe_modulus = RlweInteger{1} << params_.lwe_modulus_bit_size;
  if (SOL_NTT_PRIME > 0) {
    lwe_modulus = SOL_NTT_PRIME;
  }
  size_t num_shards = database_->NumShards();

  // Create LinPir databases (holding the preprocessed hints) and servers.
  linpir_servers_.clear();
  linpir_servers_.resize(rlwe_contexts_.size());
  linpir_databases_.clear();
  linpir_databases_.resize(rlwe_contexts_.size());
  for (int k = 0; k < rlwe_contexts_.size(); ++k) {
    std::cout << "Creating LinPIR databases and servers" << std::endl;
    RlweInteger plaintext_modulus = rlwe_contexts_[k]->PlaintextModulus();

    // One LinPir database per shard, for the current plaintext modulus.
    std::vector<std::unique_ptr<LinPirDatabase>> linpir_databases_mod_tk;
    linpir_databases_mod_tk.reserve(num_shards);


    for (const Database::LweMatrix& hint : database_->Hints()) {

      std::vector<std::vector<RlweInteger>> hint_mod_tk =
          EncodeLweMatrix(hint, lwe_modulus, plaintext_modulus);
      RLWE_ASSIGN_OR_RETURN(
          auto linpir_database,
          LinPirDatabase::Create(params_.linpir_params, rlwe_contexts_[k].get(),
                                 hint_mod_tk));
      linpir_databases_mod_tk.push_back(std::move(linpir_database));
    }
    std::cout << "Created LinPIR database" << std::endl;
    std::vector<LinPirDatabase*> linpir_databases_ptrs;
    std::transform(linpir_databases_mod_tk.begin(),
                   linpir_databases_mod_tk.end(),
                   std::back_inserter(linpir_databases_ptrs),
                   [](auto& ptr) { return ptr.get(); });
    //std::cout << "Transform done" << std::endl;
    RLWE_ASSIGN_OR_RETURN(
        auto linpir_server_mod_tk,
        LinPirServer::Create(params_.linpir_params, rlwe_contexts_[k].get(),
                             linpir_databases_ptrs,
                             prng_seed_linpir_ct_pads_[k],
                             prng_seed_linpir_gk_pad_));

    RLWE_RETURN_IF_ERROR(linpir_server_mod_tk->Preprocess());

    linpir_databases_[k] = std::move(linpir_databases_mod_tk);
    linpir_servers_[k] = std::move(linpir_server_mod_tk);
  }

  return absl::OkStatus();
}

absl::Status Server::PreprocessBSGS() {
  const double preprocess_start = currentDateTime();

  // Refresh the PRNG seeds.
  double stage_start = currentDateTime();
  RLWE_RETURN_IF_ERROR(GeneratePublicParams()); // Generates gk_pad_seed for BSGS and also non-BSGS case
  PrintStage0Timing("main_public_params_and_pad",
                    currentDateTime() - stage_start);

  //std::cout << "Generated public params" << std::endl;

  // Make sure the hint is up to date using the selected runtime backend.
  stage_start = currentDateTime();
  RLWE_ASSIGN_OR_RETURN(auto hints,
                        main_preprocessor_->ComputeHint(*database_));
  PrintStage0Timing("main_hint_matrix_product",
                    currentDateTime() - stage_start);
  stage_start = currentDateTime();
  RLWE_RETURN_IF_ERROR(database_->SetHints(std::move(hints)));
  PrintStage0Timing("main_hint_install_output",
                    currentDateTime() - stage_start);
  //std::cout << "Updated hints" << std::endl;

  RlweInteger lwe_modulus = RlweInteger{1} << params_.lwe_modulus_bit_size;
  if (SOL_NTT_PRIME > 0) {
    lwe_modulus = SOL_NTT_PRIME;
  }
  size_t num_shards = database_->NumShards();

  // Create LinPir databases (holding the preprocessed hints) and servers.
  linpir_servers_.clear();
  linpir_servers_.resize(rlwe_contexts_.size());
  linpir_databases_.clear();
  linpir_databases_.resize(rlwe_contexts_.size());
  for (int k = 0; k < rlwe_contexts_.size(); ++k) {
    double hint_encode_ms = 0;
    double database_create_ms = 0;
    //std::cout << "Creating LinPIR databases and servers" << std::endl;
    RlweInteger plaintext_modulus = rlwe_contexts_[k]->PlaintextModulus();

    // One LinPir database per shard, for the current plaintext modulus.
    std::vector<std::unique_ptr<LinPirDatabase>> linpir_databases_mod_tk;
    linpir_databases_mod_tk.reserve(num_shards);


    for (const Database::LweMatrix& hint : database_->Hints()) {
      stage_start = currentDateTime();
      std::vector<std::vector<RlweInteger>> hint_mod_tk =
          EncodeLweMatrix(hint, lwe_modulus, plaintext_modulus);
      hint_encode_ms += currentDateTime() - stage_start;
      stage_start = currentDateTime();
      RLWE_ASSIGN_OR_RETURN(
          auto linpir_database,
          LinPirDatabase::CreateBSGS(params_.linpir_params, rlwe_contexts_[k].get(),
                                 hint_mod_tk));
      database_create_ms += currentDateTime() - stage_start;
      linpir_databases_mod_tk.push_back(std::move(linpir_database));
    }
    PrintStage0Timing("linpir_hint_modulus_encode", hint_encode_ms);
    PrintStage0Timing("linpir_database_create_bsgs", database_create_ms);
    //std::cout << "Created LinPIR database" << std::endl;
    std::vector<LinPirDatabase*> linpir_databases_ptrs;
    std::transform(linpir_databases_mod_tk.begin(),
                   linpir_databases_mod_tk.end(),
                   std::back_inserter(linpir_databases_ptrs),
                   [](auto& ptr) { return ptr.get(); });
    //std::cout << "Transform done" << std::endl;
    stage_start = currentDateTime();
    RLWE_ASSIGN_OR_RETURN(
        auto linpir_server_mod_tk,
        LinPirServer::CreateBSGS(params_.linpir_params, rlwe_contexts_[k].get(),
                             linpir_databases_ptrs,
                             prng_seed_linpir_ct_pads_[k],
                             prng_seed_linpir_gk_pad_baby_,
                             prng_seed_linpir_gk_pad_giant_));
    PrintStage0Timing("linpir_server_create_bsgs",
                      currentDateTime() - stage_start);

    stage_start = currentDateTime();
    RLWE_RETURN_IF_ERROR(linpir_server_mod_tk->PreprocessBSGS());
    PrintStage0Timing("linpir_server_preprocess_bsgs",
                      currentDateTime() - stage_start);

    linpir_databases_[k] = std::move(linpir_databases_mod_tk);
    linpir_servers_[k] = std::move(linpir_server_mod_tk);
  }

  PrintStage0Timing("global_main_preprocess_bsgs_total",
                    currentDateTime() - preprocess_start);

  return absl::OkStatus();
}

absl::Status Server::GrowRows(int64_t new_rows) {
  if (new_rows <= params_.db_rows) {
    return absl::OkStatus();
  }
  const double growth_start = currentDateTime();
  RLWE_RETURN_IF_ERROR(database_->GrowRows(new_rows));
  params_.db_rows = new_rows;
  params_.linpir_params.db_rows = new_rows;
  if (params_.offline_ring_log_n > 0) {
    const int64_t degree = int64_t{1} << params_.offline_ring_log_n;
    params_.offline_pad_block_count =
        (new_rows + degree - 1) / degree;
  }
  PrintUpdateTiming("row_growth", currentDateTime() - growth_start);
  return absl::OkStatus();
}

absl::Status Server::ApplyUpdateBatch(const UpdateBatch& batch) {
  if (main_preprocessor_ == nullptr) {
    return absl::FailedPreconditionError(
        "Server must be preprocessed before applying updates");
  }
  if (batch.version != version_ + 1) {
    return absl::InvalidArgumentError(
        "update batch version is not the next server version");
  }

  const int64_t db_cols = params_.db_cols;
  const int64_t rows_before = params_.db_rows;
  const double update_start = currentDateTime();

  // Insertions that run past the current physical end grow the database by
  // enough physical rows to hold all appended records. The new rows are zero
  // filled; the normal normalized insert updates then populate D/H/H2/LinPIR.
  int64_t insert_count = 0;
  for (const CellUpdate& op : batch.updates) {
    if (op.type == UpdateType::kInsert) {
      ++insert_count;
    }
  }
  const int64_t required_logical =
      static_cast<int64_t>(database_->NumRecords()) + insert_count;
  int64_t required_rows = params_.db_rows;
  if (insert_count > 0) {
    const int64_t stack_cells = params_.db_stack_cells;
    if (stack_cells <= 0) {
      return absl::InvalidArgumentError(
          "stack cell count must be positive");
    }
    const StackedCellCoordinate last =
        StackedCellAtOrder(required_logical - 1, db_cols, stack_cells);
    required_rows = ((last.row / stack_cells) + 1) * stack_cells;
  }
  if (required_rows > params_.db_rows) {
    RLWE_RETURN_IF_ERROR(GrowRows(required_rows));
  }

  // Collapse repeated writes to a cell into net deltas modulo 2^8. Without
  // this, a batch whose per-cell delta sum exceeds 255 updates H/H2/Z' by a
  // multiple of 256 that the database (stored mod 2^8) does not contain.
  const double normalize_start = currentDateTime();
  RLWE_ASSIGN_OR_RETURN(
      UpdateBatch normalized,
      NormalizeUpdateBatch(batch, static_cast<int64_t>(database_->NumRecords()),
                           params_.db_rows, db_cols,
                           params_.db_stack_cells));
  const double normalize_done = currentDateTime();
  PrintUpdateTiming("normalize", normalize_done - normalize_start);

  if (normalized.updates.empty()) {
    version_ = normalized.version;
    PrintUpdateTiming("total", currentDateTime() - update_start);
    return absl::OkStatus();
  }

  // Apply the data updates first.
  const double database_start = currentDateTime();
  for (const CellUpdate& op : normalized.updates) {
    if (op.type == UpdateType::kInsert) {
      RLWE_RETURN_IF_ERROR(
          database_->ApplyInsertCell(op.row, op.col, op.delta));
    } else {
      RLWE_RETURN_IF_ERROR(
          database_->ApplyCellDelta(op.row, op.col, op.delta));
    }
  }
  const double database_done = currentDateTime();
  PrintUpdateTiming("database_delta", database_done - database_start);

  // Accumulate H row deltas: H[row, :] += sum_c delta_c * A[col, :].
  const double hint_start = currentDateTime();
  std::map<int64_t, std::vector<int64_t>> row_deltas;
  for (const CellUpdate& op : normalized.updates) {
    RLWE_ASSIGN_OR_RETURN(lwe::Vector pad_row,
                          main_preprocessor_->PadRow(op.col));
    std::vector<int64_t>& delta = row_deltas[op.row];
    if (delta.empty()) {
      delta.assign(params_.lwe_secret_dim, 0);
    }
    const int64_t q = static_cast<int64_t>(SOL_NTT_PRIME);
    for (int64_t k = 0; k < params_.lwe_secret_dim; ++k) {
      delta[k] = (delta[k] + static_cast<int64_t>(op.delta) *
                              static_cast<int64_t>(pad_row(k))) %
                 q;
    }
  }
  for (const auto& [row, delta] : row_deltas) {
    RLWE_RETURN_IF_ERROR(database_->ApplyHintRowDelta(
        row, delta, SOL_NTT_PRIME));
  }
  const double hint_done = currentDateTime();
  PrintUpdateTiming("hint_row_delta", hint_done - hint_start);

  const double linpir_start = currentDateTime();
  const int64_t rows_per_block = params_.linpir_params.rows_per_block;
  std::set<int64_t> affected_blocks;
  if (rows_per_block > 0) {
    for (const auto& [row, delta] : row_deltas) {
      (void)delta;
      affected_blocks.insert(row / rows_per_block);
    }
  }
#ifdef BSGS
  const bool block_mode_requested =
      params_.linpir_rebuild_mode == LinPirRebuildMode::kBlock;
  const bool exact_mode_requested =
      params_.linpir_rebuild_mode == LinPirRebuildMode::kExact;
  const int64_t blocks_before =
      rows_per_block > 0
          ? (rows_before + rows_per_block - 1) / rows_per_block
          : 0;
  const int64_t blocks_after =
      rows_per_block > 0
          ? (params_.db_rows + rows_per_block - 1) / rows_per_block
          : 0;
  const bool geometry_unchanged =
      rows_per_block > 0 && blocks_before == blocks_after;
  const bool block_mode_effective = block_mode_requested && geometry_unchanged;
  // The exact path applies signed deltas directly in the LinPIR plaintext
  // ring; it is only equivalent when that ring's modulus is the hint modulus.
  const bool exact_modulus_matches =
      !linpir_servers_.empty() && !rlwe_contexts_.empty() &&
      rlwe_contexts_.front()->PlaintextModulus() == SOL_NTT_PRIME;
  const bool exact_mode_effective =
      exact_mode_requested && geometry_unchanged && exact_modulus_matches;
  const char* const requested_name = exact_mode_requested
                                         ? "exact"
                                         : (block_mode_requested ? "block"
                                                                 : "full");
  const bool effective_exact = exact_mode_effective;
  const bool effective_block = !effective_exact && block_mode_effective;
  std::cout << "linpir_rebuild_requested=" << requested_name << std::endl;
  std::cout << "linpir_rebuild_effective="
            << (effective_exact ? "exact"
                                : (effective_block ? "block" : "full"))
            << std::endl;
  std::cout << "linpir_rebuild_rows_before=" << rows_before << std::endl;
  std::cout << "linpir_rebuild_rows_after=" << params_.db_rows << std::endl;
  std::cout << "linpir_rebuild_count=1" << std::endl;
  if (effective_exact || effective_block) {
    std::cout << "linpir_blocks_updated=" << affected_blocks.size()
              << std::endl;
  } else {
    std::cout << "linpir_blocks_updated=all" << std::endl;
  }
  if ((block_mode_requested || exact_mode_requested) && !geometry_unchanged) {
    std::cout << "linpir_rebuild_fallback=block_count_change" << std::endl;
  } else if (exact_mode_requested && !exact_modulus_matches) {
    std::cout << "linpir_rebuild_fallback=plaintext_modulus_mismatch"
              << std::endl;
  }
  if (effective_exact) {
    RLWE_RETURN_IF_ERROR(ApplyLinPirExactUpdates(row_deltas));
  } else if (effective_block) {
    RLWE_RETURN_IF_ERROR(ApplyLinPirBlockUpdates(affected_blocks));
  } else {
    RLWE_RETURN_IF_ERROR(RebuildLinPirFromHints());
  }
#else
  // Non-BSGS builds already use the affected-block rebuild path.
  if (rows_per_block <= 0) {
    return absl::InvalidArgumentError("LinPIR rows_per_block must be positive");
  }
  if (linpir_servers_.empty() || linpir_databases_.empty()) {
    return absl::FailedPreconditionError("LinPIR state is not initialized");
  }

  const RlweInteger lwe_modulus = SOL_NTT_PRIME;
  const size_t num_shards = database_->NumShards();
  for (int64_t block : affected_blocks) {
    const int64_t start = block * rows_per_block;
    const int64_t end =
        std::min<int64_t>(params_.db_rows, start + rows_per_block);
    for (size_t shard = 0; shard < num_shards; ++shard) {
      if (linpir_databases_[0].size() <= shard) {
        return absl::InternalError("LinPIR database shard count mismatch");
      }
      Database::LweMatrix block_matrix(static_cast<size_t>(end - start));
      const Database::LweMatrix& hints = database_->Hints()[shard];
      for (int64_t row = start; row < end; ++row) {
        block_matrix[static_cast<size_t>(row - start)] = hints[row];
      }
      for (size_t k = 0; k < linpir_servers_.size(); ++k) {
        RlweInteger plaintext_modulus =
            rlwe_contexts_[k]->PlaintextModulus();
        std::vector<std::vector<RlweInteger>> encoded = EncodeLweMatrix(
            block_matrix, lwe_modulus, plaintext_modulus);
        RLWE_RETURN_IF_ERROR(linpir_servers_[k]->ApplyDatabaseBlockUpdate(
            shard, block, encoded));
      }
    }
  }
#endif

  const double linpir_done = currentDateTime();
  PrintUpdateTiming("linpir_refresh", linpir_done - linpir_start);
  version_ = normalized.version;
  PrintUpdateTiming("total", currentDateTime() - update_start);
  return absl::OkStatus();
}

absl::Status Server::RebuildLinPirFromHints() {
  const RlweInteger lwe_modulus = SOL_NTT_PRIME;
  const size_t num_shards = database_->NumShards();
  const double rebuild_start = currentDateTime();
  double encode_ms = 0;
  double database_create_ms = 0;
  double server_create_ms = 0;
  double preprocess_ms = 0;

  linpir_servers_.clear();
  linpir_servers_.resize(rlwe_contexts_.size());
  linpir_databases_.clear();
  linpir_databases_.resize(rlwe_contexts_.size());

  for (size_t k = 0; k < rlwe_contexts_.size(); ++k) {
    RlweInteger plaintext_modulus = rlwe_contexts_[k]->PlaintextModulus();
    std::vector<std::unique_ptr<LinPirDatabase>> databases;
    databases.reserve(num_shards);
    for (const Database::LweMatrix& hint : database_->Hints()) {
      double stage_start = currentDateTime();
      std::vector<std::vector<RlweInteger>> encoded =
          EncodeLweMatrix(hint, lwe_modulus, plaintext_modulus);
      encode_ms += currentDateTime() - stage_start;
      stage_start = currentDateTime();
      RLWE_ASSIGN_OR_RETURN(
          auto database,
          LinPirDatabase::CreateBSGS(params_.linpir_params,
                                     rlwe_contexts_[k].get(), encoded));
      database_create_ms += currentDateTime() - stage_start;
      databases.push_back(std::move(database));
    }
    std::vector<LinPirDatabase*> database_ptrs;
    database_ptrs.reserve(databases.size());
    for (auto& database : databases) {
      database_ptrs.push_back(database.get());
    }
    double stage_start = currentDateTime();
    RLWE_ASSIGN_OR_RETURN(
        auto linpir_server,
        LinPirServer::CreateBSGS(
            params_.linpir_params, rlwe_contexts_[k].get(), database_ptrs,
            prng_seed_linpir_ct_pads_[k], prng_seed_linpir_gk_pad_baby_,
            prng_seed_linpir_gk_pad_giant_));
    server_create_ms += currentDateTime() - stage_start;
    stage_start = currentDateTime();
    RLWE_RETURN_IF_ERROR(linpir_server->PreprocessBSGS());
    preprocess_ms += currentDateTime() - stage_start;
    linpir_databases_[k] = std::move(databases);
    linpir_servers_[k] = std::move(linpir_server);
  }
  PrintUpdateTiming("linpir_encode", encode_ms);
  PrintUpdateTiming("linpir_database_create", database_create_ms);
  PrintUpdateTiming("linpir_server_create", server_create_ms);
  PrintUpdateTiming("linpir_preprocess", preprocess_ms);
  PrintUpdateTiming("linpir_total", currentDateTime() - rebuild_start);
  return absl::OkStatus();
}

absl::Status Server::ApplyLinPirExactUpdates(
    const std::map<int64_t, std::vector<int64_t>>& row_deltas) {
  if (linpir_servers_.empty() || linpir_databases_.empty()) {
    return absl::FailedPreconditionError("LinPIR state is not initialized");
  }
  const int64_t rows_per_block = params_.linpir_params.rows_per_block;
  if (rows_per_block <= 0) {
    return absl::InvalidArgumentError("LinPIR rows_per_block must be positive");
  }
  const size_t num_shards = database_->NumShards();
  const double refresh_start = currentDateTime();
  double hint_encode_ms = 0;
  double diagonal_ms = 0;
  double baby_ms = 0;
  double giant_ms = 0;

  for (size_t k = 0; k < linpir_servers_.size(); ++k) {
    if (k >= rlwe_contexts_.size() || k >= linpir_databases_.size()) {
      return absl::InternalError("LinPIR instance mismatch");
    }
    const RlweInteger plaintext_modulus =
        rlwe_contexts_[k]->PlaintextModulus();
    // The encoding used by EncodeLweMatrix is a balanced reduction; applying a
    // signed delta in Z_t matches it because the LinPIR plaintext modulus is
    // the LWE modulus in the default profile.
    for (size_t shard = 0; shard < num_shards; ++shard) {
      if (linpir_databases_[k].size() <= shard) {
        return absl::InternalError("LinPIR database shard count mismatch");
      }
      std::vector<linpir::HintRowDelta<RlweInteger>> deltas;
      deltas.reserve(row_deltas.size());
      const double encode_start = currentDateTime();
      for (const auto& [row, delta] : row_deltas) {
        linpir::HintRowDelta<RlweInteger> entry;
        entry.row = row;
        entry.values.reserve(static_cast<size_t>(params_.lwe_secret_dim));
        for (int64_t col = 0; col < params_.lwe_secret_dim; ++col) {
          const int64_t value = delta[static_cast<size_t>(col)];
          entry.values.push_back(static_cast<RlweInteger>(
              (value % static_cast<int64_t>(plaintext_modulus) +
               static_cast<int64_t>(plaintext_modulus)) %
              static_cast<int64_t>(plaintext_modulus)));
        }
        deltas.push_back(std::move(entry));
      }
      hint_encode_ms += currentDateTime() - encode_start;

      linpir::BlockRebuildTiming timing;
      RLWE_RETURN_IF_ERROR(
          linpir_servers_[k]->ApplyDatabaseRowDeltasBSGS(
              shard, params_.db_rows, deltas, &timing));
      diagonal_ms += timing.diagonal_ms;
      baby_ms += timing.baby_pad_ms;
      giant_ms += timing.giant_pad_ms;
    }
  }

  PrintUpdateTiming("linpir_exact_hint_encode", hint_encode_ms);
  PrintUpdateTiming("linpir_exact_diagonal", diagonal_ms);
  PrintUpdateTiming("linpir_exact_baby", baby_ms);
  PrintUpdateTiming("linpir_exact_giant", giant_ms);
  const double exact_total = currentDateTime() - refresh_start;
  PrintUpdateTiming("linpir_exact_total", exact_total);
  PrintUpdateTiming("linpir_total", exact_total);
  return absl::OkStatus();
}

absl::Status Server::ApplyLinPirBlockUpdates(
    const std::set<int64_t>& affected_blocks) {
  if (linpir_servers_.empty() || linpir_databases_.empty()) {
    return absl::FailedPreconditionError("LinPIR state is not initialized");
  }
  const int64_t rows_per_block = params_.linpir_params.rows_per_block;
  if (rows_per_block <= 0) {
    return absl::InvalidArgumentError("LinPIR rows_per_block must be positive");
  }
  const size_t num_shards = database_->NumShards();
  const absl::Span<const Database::LweMatrix> hints = database_->Hints();
  const RlweInteger lwe_modulus = SOL_NTT_PRIME;
  const double refresh_start = currentDateTime();
  double hint_encode_ms = 0;
  double diagonal_ms = 0;
  double baby_ms = 0;
  double giant_ms = 0;

  for (int64_t block : affected_blocks) {
    const int64_t start = block * rows_per_block;
    const int64_t end =
        std::min<int64_t>(params_.db_rows, start + rows_per_block);
    if (start >= end) {
      continue;
    }
    for (size_t shard = 0; shard < num_shards; ++shard) {
      if (shard >= hints.size()) {
        return absl::InternalError("LinPIR hint shard count mismatch");
      }
      const Database::LweMatrix& hint = hints[shard];
      if (static_cast<int64_t>(hint.size()) < end) {
        return absl::InternalError("LinPIR hint rows are incomplete");
      }
      const double gather_start = currentDateTime();
      Database::LweMatrix block_matrix(static_cast<size_t>(end - start));
      for (int64_t row = start; row < end; ++row) {
        block_matrix[static_cast<size_t>(row - start)] = hint[row];
      }
      hint_encode_ms += currentDateTime() - gather_start;

      for (size_t k = 0; k < linpir_servers_.size(); ++k) {
        if (k >= rlwe_contexts_.size() ||
            k >= linpir_databases_.size() ||
            linpir_databases_[k].size() <= shard) {
          return absl::InternalError("LinPIR instance/shard mismatch");
        }
        const RlweInteger plaintext_modulus =
            rlwe_contexts_[k]->PlaintextModulus();
        const double encode_start = currentDateTime();
        std::vector<std::vector<RlweInteger>> encoded = EncodeLweMatrix(
            block_matrix, lwe_modulus, plaintext_modulus);
        hint_encode_ms += currentDateTime() - encode_start;

        linpir::BlockRebuildTiming timing;
        RLWE_RETURN_IF_ERROR(
            linpir_servers_[k]->ApplyDatabaseBlockUpdateBSGS(
                shard, block, params_.db_rows, encoded, &timing));
        diagonal_ms += timing.diagonal_ms;
        baby_ms += timing.baby_pad_ms;
        giant_ms += timing.giant_pad_ms;
      }
    }
  }

  PrintUpdateTiming("linpir_block_hint_encode", hint_encode_ms);
  PrintUpdateTiming("linpir_block_diagonal", diagonal_ms);
  PrintUpdateTiming("linpir_block_baby", baby_ms);
  PrintUpdateTiming("linpir_block_giant", giant_ms);
  const double block_total = currentDateTime() - refresh_start;
  PrintUpdateTiming("linpir_block_total", block_total);
  PrintUpdateTiming("linpir_total", block_total);
  return absl::OkStatus();
}

absl::StatusOr<HintlessPirResponse> Server::HandleRequest(
    const HintlessPirRequest& request, bool skip_pir_query) {
  if (!IsPreprocessed()) {
    return absl::FailedPreconditionError("Server has not been preprocessed.");
  }

  HintlessPirResponse response;
  double start_lwe, start_Rlwe, end_lwe, end_Rlwe;
  start_lwe = currentDateTime();
  // Handle the LWE part of the request.
  if (!skip_pir_query){
    std::cout<<"Deser LWE ciphertext"<<std::endl;
    Database::LweVector ct_query_vector =
        DeserializeLweCiphertext(request.ct_query_vector());
    RLWE_ASSIGN_OR_RETURN(std::vector<Database::LweVector> ct_records,
                          database_->InnerProductWith(ct_query_vector));

    //std::cout<<"Ser LWE ciphertext"<<std::endl;
    for (auto& ct_record : ct_records) {
      *response.add_ct_records() = SerializeLweCiphertext(ct_record);
    }
  }
  end_lwe = currentDateTime();
  std::cout << "[==> TIMER  <==] Server-only Online time for D*u (LWE): " << (end_lwe-start_lwe) << " ms | " << (end_lwe-start_lwe)/1000 << " sec" << std::endl;

  start_Rlwe = currentDateTime();
  // Handle the LinPIR requests.
  int num_linpir_requests = request.linpir_ct_bs_size();
  if (num_linpir_requests != linpir_servers_.size()) {
    return absl::InvalidArgumentError(
        "`request` contains unexpected number of LinPir requests.");
  }
  for (int k = 0; k < num_linpir_requests; ++k) {
    std::cout<<"LinPir handle request"<<std::endl;
    RLWE_ASSIGN_OR_RETURN(LinPirResponse linpir_response,
                          linpir_servers_[k]->HandleRequest(
                              request.linpir_ct_bs(k), request.linpir_gk_bs()));
    *response.add_linpir_responses() = std::move(linpir_response);
  }
  end_Rlwe = currentDateTime();
  std::cout << "[==> TIMER  <==] Server-only Online time for H*s (R-LWE): " << (end_Rlwe-start_Rlwe) << " ms | " << (end_Rlwe-start_Rlwe)/1000 << " sec" << std::endl;

  return response;
}

absl::StatusOr<HintlessPirResponse> Server::HandleRequestBSGS(
    const HintlessPirRequest& request, bool skip_pir_query) {
  if (!IsPreprocessed()) {
    return absl::FailedPreconditionError("Server has not been preprocessed.");
  }

  HintlessPirResponse response;
  double start_lwe, start_Rlwe, end_lwe, end_Rlwe;
  start_lwe = currentDateTime();
  // Handle the LWE part of the request.
  if (!skip_pir_query){
    //std::cout<<"Deser LWE ciphertext"<<std::endl;
    Database::LweVector ct_query_vector =
        DeserializeLweCiphertext(request.ct_query_vector());
    RLWE_ASSIGN_OR_RETURN(std::vector<Database::LweVector> ct_records,
                          database_->InnerProductWith(ct_query_vector));

    //std::cout<<"Ser LWE ciphertext"<<std::endl;
    for (auto& ct_record : ct_records) {
      *response.add_ct_records() = SerializeLweCiphertext(ct_record);
    }
  }
  end_lwe = currentDateTime();
  std::cout << BLUE << "[==> TIMER  <==] Server-only Online time for D*u (LWE): " << (end_lwe-start_lwe) << " ms | " << (end_lwe-start_lwe)/1000 << " sec" << END << std::endl;

  start_Rlwe = currentDateTime();
  // Handle the LinPIR requests.
  int num_linpir_requests = request.linpir_ct_bs_size();
  if (num_linpir_requests != linpir_servers_.size()) {
    return absl::InvalidArgumentError(
        "`request` contains unexpected number of LinPir requests.");
  }
  for (int k = 0; k < num_linpir_requests; ++k) {
    //std::cout<<"LinPir handle request"<<std::endl;
    RLWE_ASSIGN_OR_RETURN(LinPirResponse linpir_response,
                          linpir_servers_[k]->HandleRequestBSGS(
                              request.linpir_ct_bs(k), request.linpir_gk_bs_baby(), request.linpir_gk_bs_giant()));
    *response.add_linpir_responses() = std::move(linpir_response);
  }
  end_Rlwe = currentDateTime();
  std::cout << BLUE << "[==> TIMER  <==] Server-only Online time for H*s (R-LWE): " << (end_Rlwe-start_Rlwe) << " ms | " << (end_Rlwe-start_Rlwe)/1000 << " sec" << END << std::endl;

  return response;
}

absl::StatusOr<HintlessPirResponse> Server::HandlePrepareRequest(
    const HintlessPirRequest& request) {
  if (!IsPreprocessed()) {
    return absl::FailedPreconditionError("Server has not been preprocessed.");
  }
  HintlessPirResponse response;

  // Handle the LinPIR requests.
  int num_linpir_requests = request.linpir_ct_bs_size();
  if (num_linpir_requests != linpir_servers_.size()) {
    return absl::InvalidArgumentError(
        "`request` contains unexpected number of LinPir requests.");
  }
  for (int k = 0; k < num_linpir_requests; ++k) {
    //std::cout<<"LinPir handle request"<<std::endl;
    RLWE_ASSIGN_OR_RETURN(LinPirResponse linpir_response,
                          linpir_servers_[k]->HandleRequest(
                              request.linpir_ct_bs(k), request.linpir_gk_bs()));
    *response.add_linpir_responses() = std::move(linpir_response);
  }

  return response;
}

absl::StatusOr<HintlessPirResponse> Server::HandlePrepareRequestBSGS(
    const HintlessPirRequest& request) {
  if (!IsPreprocessed()) {
    return absl::FailedPreconditionError("Server has not been preprocessed.");
  }
  HintlessPirResponse response;

  // Handle the LinPIR requests.
  int num_linpir_requests = request.linpir_ct_bs_size();
  if (num_linpir_requests != linpir_servers_.size()) {
    return absl::InvalidArgumentError(
        "`request` contains unexpected number of LinPir requests.");
  }
  for (int k = 0; k < num_linpir_requests; ++k) {
    //std::cout<<"LinPir handle request"<<std::endl;
    RLWE_ASSIGN_OR_RETURN(LinPirResponse linpir_response,
                          linpir_servers_[k]->HandleRequestBSGS(
                              request.linpir_ct_bs(k), request.linpir_gk_bs_baby(), request.linpir_gk_bs_giant()));
    *response.add_linpir_responses() = std::move(linpir_response);
  }

  return response;
}

absl::StatusOr<HintlessPirResponse> Server::HandleRequestSkipLinPir(
    const HintlessPirRequest& request) {
  if (!IsPreprocessed()) {
    return absl::FailedPreconditionError("Server has not been preprocessed.");
  }

  HintlessPirResponse response;
  // Handle the LWE part of the request.

  //std::cout<<"Deser LWE ciphertext"<<std::endl;
  Database::LweVector ct_query_vector =
      DeserializeLweCiphertext(request.ct_query_vector());
  RLWE_ASSIGN_OR_RETURN(std::vector<Database::LweVector> ct_records,
                        database_->InnerProductWith(ct_query_vector));

  //std::cout<<"Ser LWE ciphertext"<<std::endl;
  for (auto& ct_record : ct_records) {
    *response.add_ct_records() = SerializeLweCiphertext(ct_record);
  }

  return response;
}

HintlessPirServerPublicParams Server::GetPublicParams() const {
  HintlessPirServerPublicParams output;
  output.set_prng_seed_lwe_query_pad(prng_seed_lwe_query_pad_);
  for (auto const& prng_seed : prng_seed_linpir_ct_pads_) {
    *output.add_prng_seed_linpir_ct_pads() = prng_seed;
  }
  output.set_prng_seed_linpir_gk_pad(prng_seed_linpir_gk_pad_);
  output.set_prng_seed_linpir_gk_pad_baby(prng_seed_linpir_gk_pad_baby_);
  output.set_prng_seed_linpir_gk_pad_giant(prng_seed_linpir_gk_pad_giant_);

  if (main_preprocessor_ != nullptr) {
    MainPreprocessorMetadata metadata = main_preprocessor_->Metadata();
    output.set_main_preprocessor_backend(
        metadata.backend == MainPreprocessorBackend::kYpirNtt
            ? MAIN_PREPROCESSOR_YPIR_NTT
            : MAIN_PREPROCESSOR_DENSE_LWE);
    output.set_main_ring_degree(metadata.ring_degree);
    output.set_main_pad_block_count(metadata.pad_block_count);
    output.set_structured_pad_version(metadata.structured_pad_version);
    output.set_main_modulus(metadata.modulus);
    output.set_main_secret_dimension(metadata.secret_dimension);
    output.set_main_prg_domain(metadata.prg_domain);
    output.set_main_security_status(metadata.security_status);
  }

  return output;
}

absl::StatusOr<std::vector<Database::LweMatrix>> Server::TransposeProduct(
    const Database::LweMatrix& A, bool secondary) {

  return database_->TransposeMatrixProduct(A, secondary);
}

absl::StatusOr<std::vector<Database::LweMatrix64>> Server::TransposeProduct64(
    const Database::LweMatrix64& A, bool secondary) {

  return database_->TransposeMatrixProduct64(A, secondary);
}

absl::StatusOr<std::vector<Database::LweMatrix>> Server::DirectProduct(
    const Database::LweMatrix& A, bool secondary) {

  return database_->DirectMatrixProduct(A, secondary);
}

std::vector<Database::LweMatrix> Server::TransposeProductFake() {

  return database_->TransposeMatrixProductFake();
}

std::vector<Database::LweMatrix64> Server::TransposeProductFake64() {

  return database_->TransposeMatrixProductFake64();
}

std::vector<Database::LweMatrix> Server::DirectProductFake() {

  return database_->DirectMatrixProductFake();
}

// Outermost layer is shards, then D^T * each ciphertext
absl::StatusOr<std::vector<std::vector<Database::LweVector>>> Server::TransposeProductCiphertexts(
    const std::vector<Database::LweVector>& cts) {

  return database_->TransposeMatrixCiphertextProducts(cts);
}

// Outermost layer is shards, then D^T * each ciphertext
absl::StatusOr<std::vector<std::vector<Database::LweVector64>>> Server::TransposeProductCiphertexts64(
    const std::vector<Database::LweVector64>& cts) {

  return database_->TransposeMatrixCiphertextProducts64(cts);
}

}  // namespace hintless_simplepir
}  // namespace hintless_pir
