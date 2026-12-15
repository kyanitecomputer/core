// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package proptest holds the Hegel property and model-based tests for core.
//
// Hegel drives its Rust engine through FFI and runs on host Linux, macOS and
// Windows only, so these tests live in a module of their own and hegel never
// enters core's module graph or a tamago build.
package proptest
