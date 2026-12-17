// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package testkit is the parent of the shared test helpers for Kyanite
// repositories. Import its subpackages from _test.go files only; production
// code must not depend on them.
//
//   - [src.kyanite.computer/core/testkit/golden] compares output with files
//     under testdata and rewrites them with -update.
//   - [src.kyanite.computer/core/testkit/leakcheck] fails a test that leaves a
//     supervised goroutine behind.
//   - [src.kyanite.computer/core/testkit/natstest] starts an in-process NATS
//     server for a test.
//
// The org-wide testing guide is TESTING.md in
// https://github.com/kyanitecomputer/.github.
package testkit
