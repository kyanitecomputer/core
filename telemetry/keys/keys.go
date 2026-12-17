// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package keys defines the single, shared attribute-key vocabulary used across
// the Kyanite telemetry surface — structured logs (log/slog) and, later, trace
// spans and span events. Divergent key names between logs and spans silently
// break cross-correlation queries, so both must draw from this one package.
//
// Keys follow OpenTelemetry semantic conventions where an established name
// exists, and a project-local hw.* namespace for hardware-access attributes
// that have no upstream convention. Keys are plain strings (type [Key], an
// alias for string) so they can be used directly with slog.String(key, …) and
// with attribute.String(key, …)/attribute.Key(key).Int(…) without this
// foundational package depending on the OpenTelemetry module — keeping it
// stdlib-only and TamaGo-clean.
package keys

// Key is an attribute key. It is an alias for string so a Key value is usable
// wherever either a slog attribute key or an OpenTelemetry attribute key is
// expected.
type Key = string

// Trace-correlation keys stamped onto log records from the active span context.
const (
	// TraceID is the W3C trace id of the record's span context.
	TraceID Key = "trace_id"
	// SpanID is the span id of the record's span context.
	SpanID Key = "span_id"
	// LogSeverity is the slog level recorded on a span event escalated from a
	// log record.
	LogSeverity Key = "log.severity"
)

// Hardware-access keys (project-local hw.* namespace). Values must be bounded,
// low-cardinality identities (bus number, device address, register offset,
// chip/block name) — never payload bytes or formatted strings.
const (
	// HWBus is the bus index (e.g. I2C/SPI controller number).
	HWBus Key = "hw.bus"
	// HWAddr is the device address on a bus.
	HWAddr Key = "hw.addr"
	// HWReg is a register offset within a device or block.
	HWReg Key = "hw.reg"
	// HWChip identifies a chip or on-die block.
	HWChip Key = "hw.chip"
	// HWOp is the operation name (e.g. "read", "write", "erase").
	HWOp Key = "hw.op"
)

// Service/identity keys (set once on the telemetry Resource, not per record).
const (
	// ServiceName is the emitting service/runtime name (e.g. "vein", "cairn").
	ServiceName Key = "service.name"
	// Component names the subsystem a record comes from (e.g. "cfg", "net").
	// The console prints it as a "[component]" prefix.
	Component Key = "component"
)

// Supervision keys. SupervisePath is both the pprof label supervise puts on every
// goroutine it starts and the attribute under which logs and spans name the
// owning child, so a crash traceback and a log record carry the same path.
const (
	// SupervisePath is the slash-separated supervisor path of a child, for
	// example "cairn/net/dhcp".
	SupervisePath Key = "supervise.path"
)

// Boot, reset and crash keys. A crash record is reported with the OpenTelemetry
// exception.stacktrace attribute, which is too long for a console line: the
// console sink leaves it out, the journal and the OTLP export keep it.
const (
	// BootCount is the number of boots since the retained RAM was last empty.
	BootCount Key = "boot.count"
	// ResetReason is why the system started: power-on, external, watchdog,
	// software or unknown.
	ResetReason Key = "reset.reason"
	// ResetSource names the hardware behind the reset, for example "wdt1".
	ResetSource Key = "reset.source"
	// ResetStatus is the raw reset status register, in hexadecimal.
	ResetStatus Key = "reset.status"
	// ExceptionStacktrace is the traceback of a crash.
	ExceptionStacktrace Key = "exception.stacktrace"
)

// State-machine keys (project-local fsm.* namespace) for transition span events
// and structured logs. All values are low-cardinality by construction: states
// and triggers are enums with generated names, and kind is a fixed small set.
const (
	// FSMName identifies the machine (e.g. "ipmi.session", "port.link").
	FSMName Key = "fsm.name"
	// FSMFrom is the source state name of a transition.
	FSMFrom Key = "fsm.from"
	// FSMTo is the destination (resting leaf) state name of a transition.
	FSMTo Key = "fsm.to"
	// FSMTrigger is the trigger name that drove the transition.
	FSMTrigger Key = "fsm.trigger"
	// FSMKind is the transition kind (external, internal, reentry, timeout).
	FSMKind Key = "fsm.kind"
)
