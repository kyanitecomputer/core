// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"src.kyanite.computer/core/cfgstore"
	"src.kyanite.computer/core/ramnor"
	"src.kyanite.computer/scree"
	"src.kyanite.computer/scree/blkdev"
	"src.kyanite.computer/scree/driver"
)

// The tests here do for the account store what scree's own power cut tests do
// for the volume: they cut the power in the middle of every program and
// erase of a run of changes, at several points inside the operation, and
// check that the store mounts again with the accounts as the completed
// changes left them, or with the change that was in flight too, and nothing
// in between.

var (
	errPowerLost = errors.New("cutflash: power lost")
	errInjected  = errors.New("cutflash: injected failure")
)

// cut is a loss of power in the middle of a program or an erase.
type cut struct {
	// op is the program or erase to cut, counted from 1 after arming.
	op int
	// keep is how many bytes of it are done before the power goes, taken
	// modulo its length plus one.
	keep int
	// torn leaves the byte after them half programmed.
	torn bool
	// transient fails the operation while the power stays on.
	transient bool
}

// cutFlash is flash that loses power as a cut says. An erase is done or not,
// never half.
type cutFlash struct {
	inner *ramnor.Flash

	mu    sync.Mutex
	ops   int
	cut   *cut
	lost  bool
	fired bool
}

func (c *cutFlash) Geometry() driver.Geometry { return c.inner.Geometry() }

func (c *cutFlash) ReadAt(dst []byte, addr int64) (int, error) {
	c.mu.Lock()
	lost := c.lost
	c.mu.Unlock()
	if lost {
		return 0, errPowerLost
	}
	return c.inner.ReadAt(dst, addr)
}

// start counts an operation of size bytes and returns how much of it happens,
// whether the byte after is half done, and the error it ends with.
func (c *cutFlash) start(size int) (keep int, torn bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lost {
		return 0, false, errPowerLost
	}
	c.ops++
	if c.cut == nil || c.ops != c.cut.op {
		return size, false, nil
	}
	c.fired = true
	err = errInjected
	if !c.cut.transient {
		c.lost, err = true, errPowerLost
	}
	return c.cut.keep % (size + 1), c.cut.torn, err
}

func (c *cutFlash) WriteAt(src []byte, addr int64) (int, error) {
	keep, torn, err := c.start(len(src))
	if err == nil {
		return c.inner.WriteAt(src, addr)
	}
	if errors.Is(err, errPowerLost) && keep == 0 && !torn && c.ops == 0 {
		return 0, err
	}
	part := slices.Repeat([]byte{0xff}, len(src))
	copy(part, src[:keep])
	if torn && keep < len(src) {
		part[keep] = src[keep] | 0xf0
	}
	_, _ = c.inner.WriteAt(part, addr)
	return 0, err
}

func (c *cutFlash) EraseBlock(addr int64) error {
	keep, _, err := c.start(c.Geometry().EraseBlockSize)
	if err == nil || keep == c.Geometry().EraseBlockSize {
		if err := c.inner.EraseBlock(addr); err != nil {
			return err
		}
	}
	return err
}

func (c *cutFlash) arm(k cut) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ops, c.cut, c.lost, c.fired = 0, &k, false, false
}

func (c *cutFlash) powerOn() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cut, c.lost = nil, false
}

func (c *cutFlash) state() (lost, fired bool, ops int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lost, c.fired, c.ops
}

const (
	cutBlocks        = 32
	cutJournalBlocks = 24
)

// device is a Scree volume on flash that can lose power.
type device struct {
	flash *cutFlash
}

func newDevice(t testing.TB) *device {
	t.Helper()
	ram, err := ramnor.New(driver.Geometry{TotalSize: cutBlocks * 4096, EraseBlockSize: 4096, PageSize: 4096, EraseValue: 0xff})
	if err != nil {
		t.Fatal(err)
	}
	d := &device{flash: &cutFlash{inner: ram}}
	dev := d.block(t)
	if err := scree.Format(dev, scree.FormatOptions{JournalBlocks: cutJournalBlocks}); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *device) block(t testing.TB) blkdev.BlockDevice {
	t.Helper()
	dev, err := blkdev.NewNOR(d.flash)
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

// mount opens the store of the volume, as a boot does.
func (d *device) mount(t testing.TB) *Store {
	t.Helper()
	kv, err := cfgstore.Open(d.block(t))
	if err != nil {
		t.Fatalf("the volume does not mount: %v", err)
	}
	ns, err := kv.Namespace("identity")
	if err != nil {
		t.Fatalf("namespace: %v", err)
	}
	cfg := DefaultConfig()
	cfg.Storage, cfg.Hasher, cfg.Now = NewKVStorage(ns), cheap(t, 1, 8), tick()
	cfg.AccountBackoff = Backoff{Free: 1 << 20, Base: time.Second, Max: time.Second}
	cfg.SourceBackoff = cfg.AccountBackoff
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("the store does not open: %v", err)
	}
	if d := s.Damaged(); len(d) > 0 {
		t.Fatalf("records are unreadable after a power cut: %v", d)
	}
	return s
}

var (
	cutNames     = []string{"root", "ops", "Reader One"}
	cutPasswords = []string{"first passphrase here", "second passphrase here", "third passphrase here"}
)

// account is what the model holds of an account.
type account struct {
	Role       Role
	Enabled    bool
	MustChange bool
	Password   int
}

// snapshot is the content of a store as the tests compare it.
type snapshot struct {
	Accounts  map[string]account
	MinLength int
}

type modelOp uint8

const (
	opCreate modelOp = iota
	opDelete
	opPassword
	opRole
	opEnabled
	opMustChange
	opPolicy
	numModelOps
)

type operation struct {
	kind    modelOp
	who     uint8
	a       uint8
	variant uint8
}

func (s snapshot) clone() snapshot {
	return snapshot{Accounts: maps.Clone(s.Accounts), MinLength: s.MinLength}
}

func (s snapshot) admins(without string, as *account) int {
	n := 0
	for name, a := range s.Accounts {
		if name == without {
			if as == nil {
				continue
			}
			a = *as
		}
		if a.Enabled && a.Role == Administrator {
			n++
		}
	}
	return n
}

// resolve returns the call of o on a store in the state m, and the change it
// makes to the model; a nil call means o does nothing in that state.
func (o operation) resolve(m snapshot) (call func(*Store) error, apply func(*snapshot)) {
	name := cutNames[int(o.who)%len(cutNames)]
	cur, exists := m.Accounts[name]
	roles := Roles()
	switch o.kind % numModelOps {
	case opCreate:
		if exists || len(m.Accounts) >= 3 {
			return nil, nil
		}
		role, pw := roles[int(o.a)%3], int(o.variant)%len(cutPasswords)
		return func(s *Store) error {
				_, err := s.Create(NewAccount{Name: name, Password: cutPasswords[pw], Role: role}, Actor{})
				return err
			}, func(m *snapshot) {
				m.Accounts[name] = account{Role: role, Enabled: true, Password: pw}
			}
	case opDelete:
		if !exists || m.admins(name, nil) == 0 && m.admins("", nil) > 0 {
			return nil, nil
		}
		return func(s *Store) error { return s.Delete(name, Actor{}) }, func(m *snapshot) { delete(m.Accounts, name) }
	case opPassword:
		if !exists {
			return nil, nil
		}
		pw := int(o.variant) % len(cutPasswords)
		return func(s *Store) error {
				_, _, err := s.Update(name, Edit{Password: &cutPasswords[pw]}, Actor{})
				return err
			}, func(m *snapshot) {
				a := m.Accounts[name]
				a.Password, a.MustChange = pw, false
				m.Accounts[name] = a
			}
	case opRole:
		role := roles[int(o.a)%3]
		next := cur
		next.Role = role
		if !exists || m.admins("", nil) > 0 && m.admins(name, &next) == 0 {
			return nil, nil
		}
		return func(s *Store) error { _, _, err := s.Update(name, Edit{Role: &role}, Actor{}); return err },
			func(m *snapshot) { a := m.Accounts[name]; a.Role = role; m.Accounts[name] = a }
	case opEnabled:
		on := o.a%2 == 0
		next := cur
		next.Enabled = on
		if !exists || m.admins("", nil) > 0 && m.admins(name, &next) == 0 {
			return nil, nil
		}
		return func(s *Store) error { _, _, err := s.Update(name, Edit{Enabled: &on}, Actor{}); return err },
			func(m *snapshot) { a := m.Accounts[name]; a.Enabled = on; m.Accounts[name] = a }
	case opMustChange:
		on := o.a%2 == 0
		if !exists {
			return nil, nil
		}
		return func(s *Store) error { _, _, err := s.Update(name, Edit{MustChange: &on}, Actor{}); return err },
			func(m *snapshot) { a := m.Accounts[name]; a.MustChange = on; m.Accounts[name] = a }
	default:
		n := MinPasswordFloor + int(o.a)%4
		return func(s *Store) error { return s.UpdatePolicy(func(p *Policy) { p.MinPasswordLength = n }, Actor{}) },
			func(m *snapshot) { m.MinLength = n }
	}
}

// dump reads what the tests compare from a store, and checks that every
// account has a password of the tests.
func dump(t testing.TB, s *Store) snapshot {
	t.Helper()
	out := snapshot{Accounts: map[string]account{}, MinLength: s.Policy().MinPasswordLength}
	for _, a := range s.List() {
		pw := -1
		for i, p := range cutPasswords {
			if _, err := s.Authenticate(a.Name, p, ""); err == nil || a.Enabled == false && s.matches(a.Name, p) {
				pw = i
			}
		}
		out.Accounts[a.Name] = account{Role: a.Role, Enabled: a.Enabled, MustChange: a.MustChange, Password: pw}
	}
	return out
}

// matches reports whether password is the password of the account, whether
// or not it is enabled.
func (s *Store) matches(name, password string) bool {
	s.mu.Lock()
	a := s.accts[name]
	s.mu.Unlock()
	return a != nil && s.cfg.Hasher.Verify(a.hash, password)
}

func describe(s snapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n  min length %d", s.MinLength)
	for _, name := range slices.Sorted(maps.Keys(s.Accounts)) {
		fmt.Fprintf(&b, "\n  %q %+v", name, s.Accounts[name])
	}
	return b.String()
}

// runCut runs ops on a new store whose flash fails as k says. After a power
// loss it checks that the volume mounts with the accounts of the completed
// operations, or of those and the one in flight. After a transient failure
// the store must go on as if the failed operation had not been called, and a
// remount shows the same. It reports whether the failure happened.
func runCut(t testing.TB, ops []operation, k cut) (fired bool) {
	t.Helper()
	d := newDevice(t)
	s := d.mount(t)
	d.flash.arm(k)

	want := snapshot{Accounts: map[string]account{}, MinLength: MinPasswordFloor}
	var inFlight *snapshot
	failed := false
	for i, o := range ops {
		call, apply := o.resolve(want)
		if call == nil {
			continue
		}
		err := call(s)
		lost, _, _ := d.flash.state()
		switch {
		case lost:
			c := want.clone()
			apply(&c)
			inFlight = &c
		case err != nil && k.transient && !failed:
			failed = true
		case err != nil:
			t.Fatalf("cut %+v: operation %d %+v: %v", k, i, o, err)
		default:
			apply(&want)
		}
		if inFlight != nil {
			break
		}
	}
	if _, fired, _ := d.flash.state(); !fired {
		return false
	}
	if failed {
		if got := dump(t, s); !reflect.DeepEqual(got, want) {
			t.Fatalf("cut %+v: the accounts after a failed operation differ\ngot:%s\nwant:%s", k, describe(got), describe(want))
		}
	}

	d.flash.powerOn()
	s = d.mount(t)
	got := dump(t, s)
	switch {
	case reflect.DeepEqual(got, want):
	case inFlight != nil && reflect.DeepEqual(got, *inFlight):
		want = *inFlight
	default:
		t.Fatalf("cut %+v: the accounts after the power cut are neither those of the completed operations nor those with the one in flight\ngot:%s\nwant:%s", k, describe(got), describe(want))
	}

	resume(t, s, want, k)
	return true
}

// resume makes changes on a recovered store, which must accept them, and
// checks a remount.
func resume(t testing.TB, s *Store, want snapshot, k cut) {
	t.Helper()
	const name = "after the cut"
	if _, err := s.Create(NewAccount{Name: name, Password: cutPasswords[0], Role: Operator}, Actor{}); err != nil && !errors.Is(err, ErrLimit) {
		t.Fatalf("cut %+v: a recovered store refuses an account: %v", k, err)
	} else if err == nil {
		want.Accounts[name] = account{Role: Operator, Enabled: true, Password: 0}
	}
	if got := dump(t, s); !reflect.DeepEqual(got, want) {
		t.Fatalf("cut %+v: the accounts after more changes differ\ngot:%s\nwant:%s", k, describe(got), describe(want))
	}
}

// cutVariants are the points inside an operation at which the tests cut
// power, with and without a half programmed byte after them, and with a
// failure that leaves the power on. A record is a 4096-byte program with its
// header and checksum in the first 16 bytes and the record after them.
var cutVariants = []cut{
	{keep: 0}, {keep: 12}, {keep: 100}, {keep: 2048}, {keep: 4095}, {keep: 4096},
	{keep: 0, torn: true}, {keep: 11, torn: true}, {keep: 200, torn: true}, {keep: 4000, torn: true},
	{keep: 0, transient: true}, {keep: 4095, transient: true},
}

// scriptOps returns n operations drawn from seed, after one that creates an
// administrator.
func scriptOps(seed uint64, n int) []operation {
	rng := rand.New(rand.NewPCG(seed, seed))
	ops := []operation{{kind: opCreate, who: 0, a: 0, variant: 0}}
	for range n {
		ops = append(ops, operation{
			kind: modelOp(rng.IntN(int(numModelOps))), who: uint8(rng.IntN(3)), a: uint8(rng.IntN(256)), variant: uint8(rng.IntN(256)),
		})
	}
	return ops
}

// countOps runs ops without failures and returns how many programs and
// erases they take.
func countOps(t testing.TB, ops []operation) int {
	t.Helper()
	d := newDevice(t)
	s := d.mount(t)
	d.flash.arm(cut{op: 1 << 30})
	want := snapshot{Accounts: map[string]account{}, MinLength: MinPasswordFloor}
	for _, o := range ops {
		call, apply := o.resolve(want)
		if call == nil {
			continue
		}
		if err := call(s); err != nil {
			t.Fatalf("operation %+v without a failure: %v", o, err)
		}
		apply(&want)
	}
	_, _, n := d.flash.state()
	return n
}

func TestPowerCut(t *testing.T) {
	for _, seed := range []uint64{1, 2} {
		ops := scriptOps(seed, 45)
		n := countOps(t, ops)
		if n < 20 {
			t.Fatalf("seed %d: the script makes only %d programs and erases", seed, n)
		}
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			t.Parallel()
			fired := 0
			for op := 1; op <= n; op++ {
				for _, v := range cutVariants {
					v.op = op
					if runCut(t, ops, v) {
						fired++
					}
				}
			}
			if fired < n*len(cutVariants)/2 {
				t.Errorf("only %d of %d cuts happened", fired, n*len(cutVariants))
			}
		})
	}
}

// TestPowerCutCompacts cuts a script that fills the journal over and over, so
// that the compaction of the volume is cut too.
func TestPowerCutCompacts(t *testing.T) {
	var ops []operation
	ops = append(ops, operation{kind: opCreate, who: 0})
	for i := range 40 {
		ops = append(ops, operation{kind: opPassword, who: 0, variant: uint8(i)}, operation{kind: opPolicy, a: uint8(i)})
	}
	n := countOps(t, ops)
	erases := 0
	for op := 1; op <= n; op += 9 {
		for _, v := range cutVariants[:4] {
			v.op = op
			if runCut(t, ops, v) {
				erases++
			}
		}
	}
	if erases == 0 {
		t.Error("no cut happened")
	}
}

func FuzzPowerCut(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 2, 0, 0, 1, 5, 0, 0, 0}, uint16(3), uint16(100), false, false)
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 0, 5, 0, 1, 0, 6, 1, 0, 0}, uint16(8), uint16(4000), true, false)
	f.Add([]byte{0, 0, 0, 0, 6, 0, 1, 0, 3, 0, 0, 0}, uint16(2), uint16(16), false, true)
	f.Fuzz(func(t *testing.T, script []byte, op, keep uint16, torn, transient bool) {
		ops := []operation{{kind: opCreate}}
		for i := 0; i+4 <= len(script) && len(ops) < 40; i += 4 {
			ops = append(ops, operation{kind: modelOp(script[i]), who: script[i+1], a: script[i+2], variant: script[i+3]})
		}
		n := countOps(t, ops)
		k := cut{op: int(op)%n + 1, keep: int(keep), torn: torn, transient: transient}
		runCut(t, ops, k)
	})
}
