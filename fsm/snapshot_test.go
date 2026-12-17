// SPDX-License-Identifier: Apache-2.0 OR MIT

package fsm

import (
	"context"
	"errors"
	"testing"
)

func TestSnapshotRestoreRoundtrip(t *testing.T) {
	var trace []string
	cfg := doorConfig(t, &trace)
	ctx := context.Background()

	m := cfg.Instance()
	_ = m.Fire(ctx, openT, ev{}) // -> open
	snap := m.Snapshot()
	if snap.State != open {
		t.Fatalf("snapshot state = %d, want open", snap.State)
	}

	restored := cfg.Instance()
	if restored.State() != closed {
		t.Fatalf("fresh instance state = %d, want closed", restored.State())
	}
	if err := restored.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restored.State() != open {
		t.Fatalf("restored state = %d, want open", restored.State())
	}
	// The restored instance behaves normally.
	if err := restored.Fire(ctx, closeT, ev{}); err != nil {
		t.Fatalf("fire after restore: %v", err)
	}
	if restored.State() != closed {
		t.Fatalf("state after close = %d, want closed", restored.State())
	}
}

func TestSnapshotRestoreDeferred(t *testing.T) {
	cfg := buildDefer(t, Settings{})
	ctx := context.Background()

	m := cfg.Instance()
	_ = m.Fire(ctx, activate, pev{}) // deferred in off
	snap := m.Snapshot()
	if len(snap.Deferred) != 1 || snap.Deferred[0] != uint8(activate) {
		t.Fatalf("snapshot deferred = %v, want [%d]", snap.Deferred, activate)
	}

	restored := cfg.Instance()
	if err := restored.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	// The restored deferred trigger is re-offered on the next state change.
	_ = restored.Fire(ctx, power, pev{})
	if restored.State() != active {
		t.Fatalf("state = %d, want active (deferred activate re-offered)", restored.State())
	}
}

func TestRestoreVersionMismatch(t *testing.T) {
	var trace []string
	door := doorConfig(t, &trace)

	// A different topology over the same state/trigger types.
	b := New[state, trigger, ev](closed)
	b.State(closed).Permit(openT, open)
	b.State(open).Permit(closeT, locked) // differs from door
	b.State(locked)
	other, err := b.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if door.version == other.version {
		t.Fatal("distinct topologies produced equal version hashes")
	}

	snap := door.Instance().Snapshot()
	if err := other.Instance().Restore(snap); !errors.Is(err, ErrSnapshotVersion) {
		t.Fatalf("Restore across topologies err = %v, want ErrSnapshotVersion", err)
	}
}

func TestRestoreUnknownState(t *testing.T) {
	var trace []string
	cfg := doorConfig(t, &trace)
	snap := cfg.Instance().Snapshot()
	snap.State = 99 // out of range
	if err := cfg.Instance().Restore(snap); !errors.Is(err, ErrUnknownState) {
		t.Fatalf("Restore out-of-range state err = %v, want ErrUnknownState", err)
	}
}

func TestVersionIgnoresFunctions(t *testing.T) {
	build := func(guard func(context.Context, ev) bool) *Config[state, trigger, ev] {
		b := New[state, trigger, ev](closed)
		g := Guard[ev]{Name: "g", Fn: guard}
		b.State(closed).Permit(lockT, locked, g, g).Permit(openT, open)
		b.State(open).Permit(closeT, closed)
		b.State(locked)
		cfg, err := b.Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		return cfg
	}
	always := func(context.Context, ev) bool { return true }
	never := func(context.Context, ev) bool { return false }

	a, b := build(always), build(never)
	if a.version != b.version {
		t.Fatalf("version differs with guard functions: %#x vs %#x", a.version, b.version)
	}

	// The same guard twice in one candidate is not a duplicate.
	if err := a.Instance().Fire(context.Background(), lockT, ev{}); err != nil {
		t.Fatalf("lock with always-true guards: %v", err)
	}
}

func TestVersionCoversGuardNames(t *testing.T) {
	build := func(names ...string) *Config[state, trigger, ev] {
		guards := make([]Guard[ev], len(names))
		for i, n := range names {
			guards[i] = Guard[ev]{Name: n, Fn: func(context.Context, ev) bool { return true }}
		}
		b := New[state, trigger, ev](closed)
		b.State(closed).Permit(lockT, locked, guards...).Permit(openT, open)
		b.State(open).Permit(closeT, closed)
		b.State(locked)
		cfg, err := b.Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		return cfg
	}

	base := build("a", "bc")
	tests := []struct {
		name  string
		names []string
		same  bool
	}{
		{name: "same names", names: []string{"a", "bc"}, same: true},
		{name: "renamed guard", names: []string{"a", "bd"}},
		{name: "swapped order", names: []string{"bc", "a"}},
		{name: "name boundary moved", names: []string{"ab", "c"}},
		{name: "unnamed guards", names: []string{"", ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := build(tt.names...).version == base.version; got != tt.same {
				t.Fatalf("version equal = %v, want %v", got, tt.same)
			}
		})
	}

	snap := base.Instance().Snapshot()
	if err := build("a", "renamed").Instance().Restore(snap); !errors.Is(err, ErrSnapshotVersion) {
		t.Fatalf("Restore after guard rename err = %v, want ErrSnapshotVersion", err)
	}
}
