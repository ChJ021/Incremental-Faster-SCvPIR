# Copyright 2024 Google LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# An implementation of the Hintless SimplePIR scheme that uses RLWE-based
# homomorphic encryption to remove the database-dependent "hint" in SimplePIR.

load("@io_bazel_rules_go//proto:def.bzl", "go_proto_library")
load("@rules_cc//cc:defs.bzl", "cc_library")
load("@rules_proto//proto:defs.bzl", "proto_library")

package(
    default_visibility = ["//visibility:public"],
)

licenses(["notice"])

# SimplePIR implementation.
cc_library(
    name = "simplepir",
    hdrs = [
        "simplepir.h",
    ],
    deps = [
        "//lwe:encode",
        "//lwe:lwe_symmetric_encryption",
        "//lwe:sample_error",
        "//lwe:types",
        "@com_github_google_shell-encryption//shell_encryption:statusor_fork",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_hkdf_prng",
        "@com_gitlab_libeigen-eigen//:eigen3",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings",
    ],
)

# Hintless SimplePIR request and response types.
proto_library(
    name = "serialization_proto",
    srcs = ["serialization.proto"],
    deps = [
        "//linpir:serialization_proto",
        "@com_github_google_shell-encryption//shell_encryption/rns:serialization_proto",
    ],
)

cc_proto_library(
    name = "serialization_cc_proto",
    deps = [":serialization_proto"],
)

# Hintless SimplePIR parameters.
cc_library(
    name = "parameters",
    hdrs = ["parameters.h"],
    deps = [
        "//linpir:parameters",
        "//lwe:types",
        "@com_github_google_shell-encryption//shell_encryption:serialization_cc_proto",
    ],
)

# Utilities
cc_library(
    name = "utils",
    hdrs = ["utils.h"],
    deps = [
        ":parameters",
        ":serialization_cc_proto",
        "//lwe:types",
        "@com_gitlab_libeigen-eigen//:eigen3",
        "@com_google_absl//absl/strings:string_view",
        "@com_google_absl//absl/types:span",
        "//verisimplepir:verisimplepir_lib",
    ],
)

# Hintless SimplePIR database and the preprocessed hint states
cc_library(
    name = "database",
    srcs = ["database.cc"],
    hdrs = ["database.h"],
    deps = [
        ":parameters",
        ":utils",
        "//lwe:types",
        "@com_gitlab_libeigen-eigen//:eigen3",
        "@com_google_absl//absl/memory",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings:string_view",
        "@com_google_absl//absl/types:span",
    ],
)

# highway-based matrix-vector multiplication.
cc_library(
    name = "inner_product_hwy",
    srcs = ["inner_product_hwy.cc"],
    hdrs = ["inner_product_hwy.h"],
    deps = [
        "//lwe:types",
        "@com_github_google_highway//:hwy",
        "@com_google_absl//absl/base:core_headers",
        "@com_google_absl//absl/numeric:int128",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/types:span",
        "//verisimplepir:verisimplepir_lib",
    ],
)

# Build and test :inner_product_hwy on platforms without vector intrinsics.
cc_library(
    name = "inner_product_hwy_scalar",
    srcs = ["inner_product_hwy.cc"],
    hdrs = ["inner_product_hwy.h"],
    local_defines = ["HWY_COMPILE_ONLY_SCALAR"],
    deps = [
        "//lwe:types",
        "@com_github_google_highway//:hwy",
        "@com_google_absl//absl/base:core_headers",
        "@com_google_absl//absl/numeric:int128",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/types:span",
    ],
)

# Logical cell order for stacked records (stack_cells > 1).
cc_library(
    name = "stacked_layout",
    hdrs = ["stacked_layout.h"],
)

# highway-based database implementation.
cc_library(
    name = "database_hwy",
    srcs = ["database_hwy.cc"],
    hdrs = ["database_hwy.h"],
    deps = [
        ":inner_product_hwy",
        ":parameters",
        ":stacked_layout",
        ":utils",
        "//lwe:types",
        "@com_github_google_shell-encryption//shell_encryption:statusor_fork",
        "@com_gitlab_libeigen-eigen//:eigen3",
        "@com_google_absl//absl/memory",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings:string_view",
        "@com_google_absl//absl/types:span",
    ],
)

# Runtime-replaceable implementation of the main public preprocessing pad.
cc_library(
    name = "main_preprocessor",
    srcs = ["main_preprocessor.cc"],
    hdrs = ["main_preprocessor.h"],
    deps = [
        ":database_hwy",
        ":parameters",
        "//lwe:lwe_symmetric_encryption",
        "//lwe:matrix_conversion",
        "//lwe:negacyclic_ntt",
        "//lwe:types",
        "@com_github_google_shell-encryption//shell_encryption:statusor_fork",
        "@com_github_google_shell-encryption//shell_encryption/prng",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_chacha_prng",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_hkdf_prng",
        "@com_google_absl//absl/memory",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings",
        "//verisimplepir:verisimplepir_lib",
    ],
)

# Exact structured public pad for H_2 = D^T A_2 and offline challenges.
cc_library(
    name = "offline_preprocessor",
    srcs = ["offline_preprocessor.cc"],
    hdrs = ["offline_preprocessor.h"],
    deps = [
        ":database_hwy",
        ":parameters",
        "//lwe:negacyclic_ntt",
        "@com_github_google_shell-encryption//shell_encryption:statusor_fork",
        "@com_github_google_shell-encryption//shell_encryption/prng",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_chacha_prng",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_hkdf_prng",
        "@com_google_absl//absl/memory",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings",
        "//verisimplepir:verisimplepir_lib",
    ],
)

# Hintless SimplePIR server.
cc_library(
    name = "server",
    srcs = ["server.cc"],
    hdrs = ["server.h"],
    deps = [
        ":database_hwy",
        ":incremental_update",
        ":main_preprocessor",
        ":parameters",
        ":serialization_cc_proto",
        ":stacked_layout",
        ":utils",
        "//linpir:database",
        "//linpir:server",
        "//lwe:lwe_symmetric_encryption",
        "//lwe:types",
        "@com_github_google_shell-encryption//shell_encryption:montgomery",
        "@com_github_google_shell-encryption//shell_encryption:statusor_fork",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_chacha_prng",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_hkdf_prng",
        "@com_github_google_shell-encryption//shell_encryption/rns:rns_context",
        "@com_gitlab_libeigen-eigen//:eigen3",
        "@com_google_absl//absl/memory",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings",
        "@com_google_absl//absl/strings:string_view",
        "@com_google_absl//absl/types:span",
    ],
)

# Hintless SimplePIR client.
cc_library(
    name = "client",
    srcs = ["client.cc"],
    hdrs = ["client.h"],
    deps = [
        ":main_preprocessor",
        ":parameters",
        ":serialization_cc_proto",
        ":utils",
        "//linpir:client",
        "//lwe:encode",
        "//lwe:lwe_symmetric_encryption",
        "//lwe:types",
        "//lwe:matrix_conversion",
        "@com_github_google_shell-encryption//shell_encryption:int256",
        "@com_github_google_shell-encryption//shell_encryption:montgomery",
        "@com_github_google_shell-encryption//shell_encryption:statusor_fork",
        "@com_github_google_shell-encryption//shell_encryption/prng",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_chacha_prng",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_hkdf_prng",
        "@com_github_google_shell-encryption//shell_encryption/rns:crt_interpolation",
        "@com_github_google_shell-encryption//shell_encryption/rns:rns_context",
        "@com_github_google_shell-encryption//shell_encryption/rns:rns_modulus",
        "@com_gitlab_libeigen-eigen//:eigen3",
        "@com_google_absl//absl/memory",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings",
        "@com_google_absl//absl/strings:string_view",
        "//verisimplepir:verisimplepir_lib",
    ],
)

# Incremental v1 update types and execution helpers.
cc_library(
    name = "incremental_update",
    srcs = ["incremental_update.cc"],
    hdrs = ["incremental_update.h"],
    deps = [
        ":stacked_layout",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
    ],
)

cc_library(
    name = "incremental_plan",
    srcs = ["incremental_plan.cc"],
    hdrs = ["incremental_plan.h"],
    deps = [
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings",
    ],
)

cc_library(
    name = "incremental_state",
    srcs = ["incremental_state.cc"],
    hdrs = ["incremental_state.h"],
    deps = [
        ":incremental_update",
        "//verisimplepir:verisimplepir_lib",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/types:span",
    ],
)

cc_library(
    name = "incremental_h2",
    srcs = ["incremental_h2.cc"],
    hdrs = ["incremental_h2.h"],
    deps = [
        ":incremental_update",
        "//verisimplepir:verisimplepir_lib",
        "@com_google_absl//absl/numeric:int128",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings",
    ],
)

# Bridge connection VeriSimplePIR to HintlessPIR.
cc_test(
    name = "pir_experiment",
    srcs = ["pir_experiment.cc"],
    deps = [
        ":client",
        ":database_hwy",
        ":incremental_h2",
        ":incremental_plan",
        ":incremental_state",
        ":incremental_update",
        ":offline_preprocessor",
        ":parameters",
        ":server",
        ":stacked_layout",
        "//linpir:parameters",
        ":simplepir",
        "//lwe:types",
        "//lwe:matrix_conversion",
        "@com_github_google_googletest//:gtest",
        "@com_github_google_shell-encryption//shell_encryption/prng:single_thread_hkdf_prng",
        "@com_github_google_shell-encryption//shell_encryption/testing:matchers",
        "@com_github_google_shell-encryption//shell_encryption/testing:status_testing",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "//verisimplepir:verisimplepir_lib",
    ],
)
