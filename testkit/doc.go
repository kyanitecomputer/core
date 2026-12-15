// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package testkit is the parent of the shared test helpers for Kyanite
// repositories. Import its subpackages from _test.go files only; production
// code must not depend on them.
//
//   - [src.kyanite.computer/core/testkit/golden] compares output with files
//     under testdata and rewrites them with -update.
//
// The org-wide testing guide is TESTING.md in
// https://github.com/kyanitecomputer/.github.
package testkit
