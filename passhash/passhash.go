// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package passhash hashes the passwords of local accounts with argon2id,
// with the cost sized for a BMC rather than for a server: a slow core, where
// one hash takes about two seconds and holds 19 MiB of heap while it runs.
//
// [Argon2id] has the method set of the Hasher of core/identity and of
// redfish's auth package, so that every surface that checks local accounts
// (Redfish, SSH, the web UI) shares one hash format. Hashes are PHC strings,
//
//	$argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt>$<key>
//
// with the salt and key in unpadded base64, and carry their own parameters:
// a hash made under older settings stays valid and is replaced at the next
// login with the right password.
package passhash

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Defaults of [Config]: 19 MiB and two passes, the minimum that OWASP asks of
// argon2id, which one hash on the AST2500 takes about 2.0 s for (measured with
// hashbench on the board). Callers run at most two hashes at once, so the
// passwords cost at most 38 MiB of heap. Passwords are at least 12 characters
// and failed logins back off, which carries the rest. A hash made under a
// lower cost, as the 8 MiB one of earlier images, still verifies and is
// replaced at the next login.
const (
	DefaultTime      = 2
	DefaultMemoryKiB = 19456
	DefaultThreads   = 1
	DefaultSaltLen   = 16
	DefaultKeyLen    = 32
)

// Limits of a stored hash, so that a tampered database cannot make a login
// allocate or compute without bound.
const (
	maxTime      = 16
	maxMemoryKiB = 64 << 10
	maxThreads   = 4
	minMemoryKiB = 8
	minSaltLen   = 8
	maxSaltLen   = 64
	minKeyLen    = 16
	maxKeyLen    = 64
)

// Errors returned by [Config.Normalize].
var (
	ErrBadTime    = errors.New("passhash: passes out of range")
	ErrBadMemory  = errors.New("passhash: memory out of range")
	ErrBadThreads = errors.New("passhash: lanes out of range")
	ErrBadLengths = errors.New("passhash: salt or key length out of range")
)

// Config sets the cost of new hashes.
type Config struct {
	// Time is the number of passes over the memory. Default
	// [DefaultTime].
	Time uint32
	// MemoryKiB is the memory of one hash in KiB, allocated from the heap
	// for as long as the hash takes. Default [DefaultMemoryKiB].
	MemoryKiB uint32
	// Threads is the number of lanes, which x/crypto computes in parallel
	// goroutines; the AST2500 has one core, so more only adds overhead.
	// Default [DefaultThreads].
	Threads uint8
	// SaltLen and KeyLen are the sizes in bytes of the salt and the key.
	// Defaults [DefaultSaltLen] and [DefaultKeyLen].
	SaltLen, KeyLen int
}

// DefaultConfig returns the default cost.
func DefaultConfig() Config {
	var c Config
	_ = c.Normalize()
	return c
}

// Normalize fills unset fields with their defaults and reports whether the
// configuration is usable.
func (c *Config) Normalize() error {
	if c.Time == 0 {
		c.Time = DefaultTime
	}
	if c.MemoryKiB == 0 {
		c.MemoryKiB = DefaultMemoryKiB
	}
	if c.Threads == 0 {
		c.Threads = DefaultThreads
	}
	if c.SaltLen == 0 {
		c.SaltLen = DefaultSaltLen
	}
	if c.KeyLen == 0 {
		c.KeyLen = DefaultKeyLen
	}
	switch {
	case c.Time > maxTime:
		return fmt.Errorf("%w: %d, want 1 to %d", ErrBadTime, c.Time, maxTime)
	case c.MemoryKiB < minMemoryKiB*uint32(c.Threads) || c.MemoryKiB > maxMemoryKiB:
		return fmt.Errorf("%w: %d KiB, want %d to %d", ErrBadMemory, c.MemoryKiB, minMemoryKiB*uint32(c.Threads), maxMemoryKiB)
	case c.Threads > maxThreads:
		return fmt.Errorf("%w: %d, want 1 to %d", ErrBadThreads, c.Threads, maxThreads)
	case c.SaltLen < minSaltLen || c.SaltLen > maxSaltLen || c.KeyLen < minKeyLen || c.KeyLen > maxKeyLen:
		return ErrBadLengths
	}
	return nil
}

// Argon2id makes and checks argon2id password hashes. It is safe for
// concurrent use; the caller limits how many hashes run at once, as each
// holds MemoryKiB of heap.
type Argon2id struct {
	cfg Config
}

// New returns the hasher for cfg, which it normalizes first.
func New(cfg Config) (*Argon2id, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	return &Argon2id{cfg: cfg}, nil
}

// Config returns the cost of new hashes.
func (a *Argon2id) Config() Config { return a.cfg }

func random(n int) []byte {
	b := make([]byte, n)
	// crypto/rand does not return an error on the supported platforms; a
	// failure there is fatal in the runtime.
	_, _ = rand.Read(b)
	return b
}

func (a *Argon2id) encode(salt, key []byte, t, m uint32, p uint8) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, m, t, p, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// Hash returns the hash of password under a new random salt.
func (a *Argon2id) Hash(password string) (string, error) {
	salt := random(a.cfg.SaltLen)
	key := argon2.IDKey([]byte(password), salt, a.cfg.Time, a.cfg.MemoryKiB, a.cfg.Threads, uint32(a.cfg.KeyLen))
	return a.encode(salt, key, a.cfg.Time, a.cfg.MemoryKiB, a.cfg.Threads), nil
}

// Verify reports whether password matches hash, a hash that Inspect accepts.
func (a *Argon2id) Verify(hash, password string) bool {
	p, ok := parse(hash)
	if !ok {
		return false
	}
	got := argon2.IDKey([]byte(password), p.salt, p.time, p.memory, p.threads, uint32(len(p.key)))
	return subtle.ConstantTimeCompare(got, p.key) == 1
}

// Fake returns a hash that no password matches, as costly to check as a new
// one.
func (a *Argon2id) Fake() string {
	return a.encode(random(a.cfg.SaltLen), random(a.cfg.KeyLen), a.cfg.Time, a.cfg.MemoryKiB, a.cfg.Threads)
}

// Cost returns the work of a new hash: block compressions, which is passes
// times KiB of memory.
func (a *Argon2id) Cost() (int, error) {
	return int(a.cfg.Time) * int(a.cfg.MemoryKiB), nil
}

// Inspect reports whether hash is an argon2id hash within the limits, its
// work, and whether it is weaker than a new hash in passes, memory or lanes.
func (a *Argon2id) Inspect(hash string) (work int, stale, ok bool) {
	p, ok := parse(hash)
	if !ok {
		return 0, false, false
	}
	stale = p.time < a.cfg.Time || p.memory < a.cfg.MemoryKiB || p.threads != a.cfg.Threads
	return int(p.time) * int(p.memory), stale, true
}

// parsed is a stored hash, split.
type parsed struct {
	time, memory uint32
	threads      uint8
	salt, key    []byte
}

func parse(h string) (parsed, bool) {
	f := strings.Split(h, "$")
	if len(f) != 6 || f[0] != "" || f[1] != "argon2id" || f[2] != "v="+strconv.Itoa(argon2.Version) {
		return parsed{}, false
	}
	var p parsed
	var m, t, l uint64
	var err error
	params := strings.Split(f[3], ",")
	if len(params) != 3 {
		return parsed{}, false
	}
	for i, want := range []string{"m=", "t=", "p="} {
		v, ok := strings.CutPrefix(params[i], want)
		if !ok {
			return parsed{}, false
		}
		n, e := strconv.ParseUint(v, 10, 32)
		if e != nil {
			err = e
		}
		switch i {
		case 0:
			m = n
		case 1:
			t = n
		default:
			l = n
		}
	}
	if err != nil || t < 1 || t > maxTime || l < 1 || l > maxThreads || m < minMemoryKiB*l || m > maxMemoryKiB {
		return parsed{}, false
	}
	b64 := base64.RawStdEncoding
	salt, err1 := b64.DecodeString(f[4])
	key, err2 := b64.DecodeString(f[5])
	if err1 != nil || err2 != nil || len(salt) < minSaltLen || len(salt) > maxSaltLen || len(key) < minKeyLen || len(key) > maxKeyLen {
		return parsed{}, false
	}
	p.time, p.memory, p.threads, p.salt, p.key = uint32(t), uint32(m), uint8(l), salt, key
	return p, true
}

// Pad spends work for nothing: passes over as much memory as a new hash
// uses, so that it takes as long as checking a hash of that work.
func (a *Argon2id) Pad(work int) {
	if work <= 0 {
		return
	}
	m := int(a.cfg.MemoryKiB)
	t := (work + m - 1) / m
	m = max((work+t-1)/t, minMemoryKiB*int(a.cfg.Threads))
	argon2.IDKey(nil, make([]byte, minSaltLen), uint32(t), uint32(m), a.cfg.Threads, minKeyLen)
}
