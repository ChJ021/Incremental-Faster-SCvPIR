// Copyright 2026
// Licensed under the Apache License, Version 2.0.

#ifndef HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_PLAN_H_
#define HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_PLAN_H_

#include <cstdint>
#include <string>
#include <vector>

#include "absl/status/statusor.h"

namespace hintless_pir {
namespace hintless_simplepir {

enum class PlanOpType : int {
  kInsert = 0,
  kModify = 1,
  kDelete = 2,
  // Record-level operations for stacked layouts. The hex payload contains
  // exactly `db_stack_cells` bytes, one per cell of the stacked record.
  kInsertRecord = 3,
  kModifyRecord = 4,
  kDeleteRecord = 5,
};

// A human-readable update-plan entry:
//   insert <value>
//   modify <index> <value>
//   delete <index>
//   insert-record <hex>
//   modify-record <record_index> <hex>
//   delete-record <record_index>
// Values for the cell-level commands are in [0, 255]. Record-level commands
// carry one byte per stacked cell as an even-length hex string.
struct PlanOp {
  PlanOpType type;
  int64_t index = 0;
  int value = 0;
  std::vector<uint8_t> values;
};

// Parses a text update plan. Empty lines and lines starting with '#' are
// ignored.
absl::StatusOr<std::vector<PlanOp>> ReadUpdatePlan(
    const std::string& path);

}  // namespace hintless_simplepir
}  // namespace hintless_pir

#endif  // HINTLESS_PIR_HINTLESS_SIMPLEPIR_INCREMENTAL_PLAN_H_
