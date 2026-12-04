// Copyright 2026
// Licensed under the Apache License, Version 2.0.

#ifndef HINTLESS_PIR_HINTLESS_SIMPLEPIR_STACKED_LAYOUT_H_
#define HINTLESS_PIR_HINTLESS_SIMPLEPIR_STACKED_LAYOUT_H_

#include <cstdint>

namespace hintless_pir {
namespace hintless_simplepir {

// A stacked record occupies one column: the record's cells are stored in
// `stack_cells` consecutive physical rows of that column. Records are ordered
// row-major over (stack group, column), so record index i maps to
//   t = i / db_cols, c = i % db_cols,
// and the record's cells are (t * stack_cells + j, c) for j in [0, stack).
//
// The database's flat cell counter uses this same order: cell order
// `record * stack_cells + j` is the cell at row (t * stack_cells + j), column c.
// For stack_cells == 1 these helpers reduce exactly to the row-major flat
// index used before stacked updates were supported.
struct StackedCellCoordinate {
  int64_t row;
  int64_t col;
};

inline StackedCellCoordinate StackedCellAtOrder(int64_t order, int64_t db_cols,
                                                int64_t stack_cells) {
  const int64_t record = order / stack_cells;
  const int64_t offset = order % stack_cells;
  return StackedCellCoordinate{
      (record / db_cols) * stack_cells + offset, record % db_cols};
}

inline int64_t StackedCellOrder(int64_t row, int64_t col, int64_t db_cols,
                                int64_t stack_cells) {
  const int64_t record = (row / stack_cells) * db_cols + col;
  return record * stack_cells + (row % stack_cells);
}

// Returns the flat cell index (row * db_cols + col) of the first cell of the
// record, suitable for Database::RecordWithStacking().
inline int64_t StackedRecordStartCellIndex(int64_t record_index,
                                           int64_t db_cols,
                                           int64_t stack_cells) {
  const int64_t t = record_index / db_cols;
  const int64_t c = record_index % db_cols;
  return (t * stack_cells) * db_cols + c;
}

}  // namespace hintless_simplepir
}  // namespace hintless_pir

#endif  // HINTLESS_PIR_HINTLESS_SIMPLEPIR_STACKED_LAYOUT_H_
