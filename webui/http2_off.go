// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

//go:build nethttpomithttp2

package webui

// http2Compiled is whether net/http carries HTTP/2, which it does unless the
// build leaves it out with the nethttpomithttp2 tag.
const http2Compiled = false
