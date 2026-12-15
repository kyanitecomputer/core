// SPDX-License-Identifier: Apache-2.0 OR MIT

package webui

import "io"

// SetEntropy replaces the randomness source of a, to fail token generation.
func SetEntropy(a *AuthHandler, r io.Reader) { a.entropy = r }
