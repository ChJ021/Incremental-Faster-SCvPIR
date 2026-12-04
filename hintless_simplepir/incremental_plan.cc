// Copyright 2026
// Licensed under the Apache License, Version 2.0.

#include "hintless_simplepir/incremental_plan.h"

#include <cctype>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_cat.h"

namespace hintless_pir {
namespace hintless_simplepir {
namespace {

std::string Trim(std::string value) {
  const size_t begin = value.find_first_not_of(" \t\r\n");
  if (begin == std::string::npos) {
    return "";
  }
  const size_t end = value.find_last_not_of(" \t\r\n");
  return value.substr(begin, end - begin + 1);
}

bool ParseInt64(const std::string& text, int64_t* out) {
  try {
    size_t consumed = 0;
    const long long value = std::stoll(text, &consumed, 10);
    if (consumed != text.size()) {
      return false;
    }
    *out = static_cast<int64_t>(value);
    return true;
  } catch (...) {
    return false;
  }
}

int HexDigit(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

bool ParseHexBytes(const std::string& text, std::vector<uint8_t>* out) {
  if (text.empty() || text.size() % 2 != 0) {
    return false;
  }
  out->clear();
  out->reserve(text.size() / 2);
  for (size_t i = 0; i < text.size(); i += 2) {
    const int high = HexDigit(text[i]);
    const int low = HexDigit(text[i + 1]);
    if (high < 0 || low < 0) {
      return false;
    }
    out->push_back(static_cast<uint8_t>((high << 4) | low));
  }
  return true;
}

}  // namespace

absl::StatusOr<std::vector<PlanOp>> ReadUpdatePlan(
    const std::string& path) {
  std::ifstream input(path);
  if (!input) {
    return absl::NotFoundError(absl::StrCat("cannot open update plan: ", path));
  }
  std::vector<PlanOp> ops;
  std::string line;
  int64_t line_number = 0;
  while (std::getline(input, line)) {
    ++line_number;
    line = Trim(line);
    if (line.empty() || line[0] == '#') {
      continue;
    }
    std::istringstream stream(line);
    std::string command;
    stream >> command;
    PlanOp op;
    if (command == "insert") {
      std::string value_text;
      if (!(stream >> value_text)) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number, ": insert requires a value"));
      }
      int64_t value = 0;
      if (!ParseInt64(value_text, &value) || value < 0 || value > 255) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number, ": value must be in [0, 255]"));
      }
      op.type = PlanOpType::kInsert;
      op.value = static_cast<int>(value);
    } else if (command == "modify") {
      std::string index_text;
      std::string value_text;
      if (!(stream >> index_text >> value_text)) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number,
                         ": modify requires an index and a value"));
      }
      int64_t index = 0;
      int64_t value = 0;
      if (!ParseInt64(index_text, &index) || index < 0 ||
          !ParseInt64(value_text, &value) || value < 0 || value > 255) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number,
                         ": modify requires index >= 0 and value in [0, 255]"));
      }
      op.type = PlanOpType::kModify;
      op.index = index;
      op.value = static_cast<int>(value);
    } else if (command == "delete") {
      std::string index_text;
      if (!(stream >> index_text)) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number, ": delete requires an index"));
      }
      int64_t index = 0;
      if (!ParseInt64(index_text, &index) || index < 0) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number, ": index must be >= 0"));
      }
      op.type = PlanOpType::kDelete;
      op.index = index;
    } else if (command == "insert-record") {
      std::string values_text;
      if (!(stream >> values_text)) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number,
                         ": insert-record requires a hex payload"));
      }
      if (!ParseHexBytes(values_text, &op.values)) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number,
                         ": insert-record payload must be non-empty even-length hex"));
      }
      op.type = PlanOpType::kInsertRecord;
    } else if (command == "modify-record") {
      std::string index_text;
      std::string values_text;
      if (!(stream >> index_text >> values_text)) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number,
                         ": modify-record requires a record index and a hex payload"));
      }
      int64_t index = 0;
      if (!ParseInt64(index_text, &index) || index < 0) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number,
                         ": modify-record requires index >= 0"));
      }
      if (!ParseHexBytes(values_text, &op.values)) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number,
                         ": modify-record payload must be non-empty even-length hex"));
      }
      op.type = PlanOpType::kModifyRecord;
      op.index = index;
    } else if (command == "delete-record") {
      std::string index_text;
      if (!(stream >> index_text)) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number,
                         ": delete-record requires a record index"));
      }
      int64_t index = 0;
      if (!ParseInt64(index_text, &index) || index < 0) {
        return absl::InvalidArgumentError(
            absl::StrCat("line ", line_number,
                         ": delete-record requires index >= 0"));
      }
      op.type = PlanOpType::kDeleteRecord;
      op.index = index;
    } else {
      return absl::InvalidArgumentError(
          absl::StrCat("line ", line_number, ": unknown command: ", command));
    }
    std::string extra;
    if (stream >> extra) {
      return absl::InvalidArgumentError(
          absl::StrCat("line ", line_number, ": unexpected trailing token"));
    }
    ops.push_back(op);
  }
  if (ops.empty()) {
    return absl::InvalidArgumentError("update plan contains no operations");
  }
  return ops;
}

}  // namespace hintless_simplepir
}  // namespace hintless_pir
