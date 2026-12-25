// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestOwnPasswordIsPaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		f.create(t, "low", pwAdmin, ReadOnly)
		n := 0
		change := func(name, by string) error {
			n++
			pw := fmt.Sprintf("password number %d", n)
			_, _, err := f.Update(name, Edit{Password: &pw}, Actor{Name: by})
			return err
		}
		allowed := func(name, by string, want bool) {
			t.Helper()
			if err := change(name, by); (err == nil) != want {
				t.Errorf("change %d of %s by %q: %v", n, name, by, err)
			}
		}
		for range OwnChangeBurst {
			allowed("low", "low", true)
		}
		err := change("low", "low")
		te, ok := errors.AsType[*ThrottledError](err)
		if !ok || te.RetryAfter != OwnChangeInterval || strings.Contains(err.Error(), "failed") {
			t.Fatalf("one more: %v, want to wait for %v", err, OwnChangeInterval)
		}

		// The others may, and what they do does not count.
		allowed("root", "root", true)
		for range 2 * OwnChangeBurst {
			allowed("low", "", true)
		}
		// The password an administrator sets must be changed, which is possible
		// at once; after that the account waits as before.
		for range 3 {
			allowed("low", "root", true)
			allowed("low", "low", true)
			allowed("low", "low", false)
		}

		time.Sleep(OwnChangeInterval)
		allowed("low", "low", true)
		allowed("low", "low", false)
		time.Sleep(24 * time.Hour)
		for range OwnChangeBurst {
			allowed("low", "low", true)
		}
		allowed("low", "low", false)

		if err := f.Delete("low", Actor{}); err != nil {
			t.Fatal(err)
		}
		f.create(t, "low", pwAdmin, ReadOnly)
		allowed("low", "low", true)
	})
}

// TestRefusedOwnPasswordCostsNothing checks that a change that comes too early
// is neither hashed nor written.
func TestRefusedOwnPasswordCostsNothing(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	f.create(t, "low", pwAdmin, ReadOnly)
	for i := range OwnChangeBurst + 3 {
		if i == OwnChangeBurst {
			f.hash.hashes.Store(0)
			f.audit.take()
		}
		pw := fmt.Sprintf("password number %d", i)
		_, _, err := f.Update("low", Edit{Password: &pw}, Actor{Name: "low"})
		if errors.Is(err, ErrThrottled) != (i >= OwnChangeBurst) {
			t.Fatalf("change %d: %v", i, err)
		}
	}
	if got := f.hash.hashes.Load(); got != 0 || len(f.audit.take()) != 0 {
		t.Errorf("%d hashes, or events, for refused changes", got)
	}
}
