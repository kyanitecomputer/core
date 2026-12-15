// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package telemetry

import (
	"errors"
	"sync"
)

// ErrDropped is returned by the console writer when its queue was full and the
// text was discarded.
var ErrDropped = errors.New("telemetry: console queue full, text dropped")

// Journal is the persistent log. The store-backed implementation will append
// each record durably, rate-limited, and serve the Redfish log service and
// the facet history from it. Append may be slow (flash); the logger calls it
// from behind a bounded queue, so a slow journal drops records and counts
// them instead of delaying callers. Records are appended in order.
type Journal interface {
	// Append stores one record. An error is counted; the record is not
	// retried.
	Append(e Entry) error
}

// journalSink adapts a Journal to a queued Sink.
type journalSink struct{ j Journal }

func (journalSink) Name() string          { return "journal" }
func (s journalSink) Write(e Entry) error { return s.j.Append(e) }

// DiscardJournal is a Journal that drops every record.
var DiscardJournal Journal = discardJournal{}

type discardJournal struct{}

func (discardJournal) Append(Entry) error { return nil }

// MemoryJournal is a Journal that keeps the last records in RAM. It stands in
// for the store-backed journal until that exists, and in tests.
type MemoryJournal struct {
	mu   sync.Mutex
	buf  []Entry
	head int
	used int
}

// NewMemoryJournal returns a journal holding the last size records. A size
// below 1 holds one.
func NewMemoryJournal(size int) *MemoryJournal {
	return &MemoryJournal{buf: make([]Entry, max(size, 1))}
}

// Append implements [Journal].
func (j *MemoryJournal) Append(e Entry) error {
	j.mu.Lock()
	j.buf[j.head] = e
	j.head = (j.head + 1) % len(j.buf)
	if j.used < len(j.buf) {
		j.used++
	}
	j.mu.Unlock()
	return nil
}

// Entries returns the kept records, oldest first.
func (j *MemoryJournal) Entries() []Entry {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]Entry, j.used)
	start := (j.head - j.used + len(j.buf)) % len(j.buf)
	for i := range out {
		out[i] = j.buf[(start+i)%len(j.buf)]
	}
	return out
}
