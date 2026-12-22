// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"maps"
	"slices"
	"strings"
	"sync"
)

// Storage keeps the records of the store: one per account and one for the
// policy. Each call is atomic: a record is replaced or removed whole or not at
// all, and a call that returns an error has left the record as it was.
type Storage interface {
	// Load returns every record.
	Load() (map[string][]byte, error)
	// Put replaces the record with key, or adds it.
	Put(key string, value []byte) error
	// Delete removes the record with key, if it exists.
	Delete(key string) error
}

// KV is the key-value store that NewKVStorage keeps records in, such as the
// namespace of a cfgstore.Store. A record must fit one value, which on flash
// is a page: Config.MaxRecord is the limit.
type KV interface {
	Get(key string) ([]byte, error)
	Set(key string, val []byte) error
	Delete(key string) error
	Keys() ([]string, error)
}

type kvStorage struct{ kv KV }

// NewKVStorage returns the Storage that keeps its records in kv, which it
// should have to itself: a namespace of the Scree volume of the device
// (cfgstore.Store.Namespace("identity")) does, and its records survive a loss
// of power, as Scree writes each one with a checksum in a single unit.
func NewKVStorage(kv KV) Storage { return kvStorage{kv} }

func (s kvStorage) Load() (map[string][]byte, error) {
	keys, err := s.kv.Keys()
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(keys))
	for _, k := range keys {
		v, err := s.kv.Get(k)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func (s kvStorage) Put(key string, value []byte) error { return s.kv.Set(key, value) }
func (s kvStorage) Delete(key string) error            { return s.kv.Delete(key) }

// Memory is a Storage that keeps the records in RAM, for tests and for hosts
// that keep nothing. It also fails on request, to test callers.
type Memory struct {
	mu   sync.Mutex
	recs map[string][]byte
	fail error
}

// FailWith makes Put and Delete return err without changing anything, until
// it is called with nil.
func (m *Memory) FailWith(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = err
}

// Load implements Storage.
func (m *Memory) Load() (map[string][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string][]byte, len(m.recs))
	for k, v := range m.recs {
		out[k] = slices.Clone(v)
	}
	return out, nil
}

// Put implements Storage.
func (m *Memory) Put(key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	if m.recs == nil {
		m.recs = map[string][]byte{}
	}
	m.recs[key] = slices.Clone(value)
	return nil
}

// Delete implements Storage.
func (m *Memory) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	delete(m.recs, key)
	return nil
}

// Keys returns the keys of the records, sorted.
func (m *Memory) Keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Sorted(maps.Keys(m.recs))
}

// PolicyKey is the key of the record of the policy, as Damaged lists it.
const PolicyKey = "policy"

const accountDir = "acct/"

// accountKey returns the key of the record of the account named name: the
// hash of the name, as a name may be 256 bytes and any character, and a key
// is short and plain. The record holds the name.
func accountKey(name string) string {
	return accountDir + nameHash(name)
}

func isAccountKey(key string) bool { return strings.HasPrefix(key, accountDir) }
