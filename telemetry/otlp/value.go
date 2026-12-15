// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp

import "math"

// Kind is the type held by a [Value].
type Kind uint8

// Value kinds. They correspond to the members of the OTLP AnyValue oneof.
const (
	KindEmpty Kind = iota
	KindString
	KindInt
	KindBool
	KindDouble
	KindBytes
	KindArray
	KindKVList
)

// Value is an OTLP AnyValue: a string, a 64-bit integer, a bool, a double,
// bytes, an array of values or a list of key-value pairs. The zero Value is
// an empty AnyValue.
//
// Scalars do not allocate. Bytes, arrays and key-value lists keep their
// slice in an interface, which costs one allocation to construct.
// The slice is not copied: it must not change until the value is encoded.
type Value struct {
	kind Kind
	num  uint64
	str  string
	ref  any // []byte, []Value or []KeyValue
}

// StringValue returns a string Value. Invalid UTF-8 is replaced with U+FFFD
// when the value is encoded.
func StringValue(s string) Value { return Value{kind: KindString, str: s} }

// IntValue returns an integer Value.
func IntValue(v int64) Value { return Value{kind: KindInt, num: uint64(v)} }

// BoolValue returns a bool Value.
func BoolValue(v bool) Value {
	x := Value{kind: KindBool}
	if v {
		x.num = 1
	}
	return x
}

// DoubleValue returns a double Value.
func DoubleValue(v float64) Value { return Value{kind: KindDouble, num: math.Float64bits(v)} }

// BytesValue returns a bytes Value.
func BytesValue(p []byte) Value { return Value{kind: KindBytes, ref: p} }

// ArrayValue returns an array Value.
func ArrayValue(vs []Value) Value { return Value{kind: KindArray, ref: vs} }

// KVListValue returns a key-value list Value.
func KVListValue(kvs []KeyValue) Value { return Value{kind: KindKVList, ref: kvs} }

// Kind returns the kind of v.
func (v Value) Kind() Kind { return v.kind }

// String returns the string held by a KindString value, or "".
func (v Value) String() string {
	if v.kind != KindString {
		return ""
	}
	return v.str
}

// Int returns the integer held by a KindInt value, or 0.
func (v Value) Int() int64 {
	if v.kind != KindInt {
		return 0
	}
	return int64(v.num)
}

// Bool returns the bool held by a KindBool value, or false.
func (v Value) Bool() bool { return v.kind == KindBool && v.num != 0 }

// Double returns the double held by a KindDouble value, or 0.
func (v Value) Double() float64 {
	if v.kind != KindDouble {
		return 0
	}
	return math.Float64frombits(v.num)
}

// Bytes returns the bytes held by a KindBytes value, or nil.
func (v Value) Bytes() []byte {
	p, _ := v.ref.([]byte)
	if v.kind != KindBytes {
		return nil
	}
	return p
}

// Array returns the values of a KindArray value, or nil.
func (v Value) Array() []Value {
	vs, _ := v.ref.([]Value)
	if v.kind != KindArray {
		return nil
	}
	return vs
}

// KVList returns the pairs of a KindKVList value, or nil.
func (v Value) KVList() []KeyValue {
	kvs, _ := v.ref.([]KeyValue)
	if v.kind != KindKVList {
		return nil
	}
	return kvs
}

// KeyValue is an attribute: a key and its value.
type KeyValue struct {
	Key   string
	Value Value
}

// String returns a string attribute.
func String(key, v string) KeyValue { return KeyValue{key, StringValue(v)} }

// Int returns an integer attribute.
func Int(key string, v int64) KeyValue { return KeyValue{key, IntValue(v)} }

// Bool returns a bool attribute.
func Bool(key string, v bool) KeyValue { return KeyValue{key, BoolValue(v)} }

// Double returns a double attribute.
func Double(key string, v float64) KeyValue { return KeyValue{key, DoubleValue(v)} }

// Bytes returns a bytes attribute.
func Bytes(key string, p []byte) KeyValue { return KeyValue{key, BytesValue(p)} }

// Array returns an array attribute.
func Array(key string, vs ...Value) KeyValue { return KeyValue{key, ArrayValue(vs)} }

// KVList returns a key-value list attribute.
func KVList(key string, kvs ...KeyValue) KeyValue { return KeyValue{key, KVListValue(kvs)} }

// TraceID is a 16-byte trace identifier. The all-zero ID is invalid and
// omitted from encoded messages. It converts directly from and to
// go.opentelemetry.io/otel/trace.TraceID.
type TraceID [16]byte

// SpanID is an 8-byte span identifier. The all-zero ID is invalid and
// omitted from encoded messages.
type SpanID [8]byte

// IsZero reports whether id is the invalid all-zero ID.
func (id TraceID) IsZero() bool { return id == TraceID{} }

// IsZero reports whether id is the invalid all-zero ID.
func (id SpanID) IsZero() bool { return id == SpanID{} }

// Resource describes the entity that produces telemetry, for example
// service.name and host.name.
type Resource struct {
	Attrs        []KeyValue
	DroppedAttrs uint32
}

// Scope is the instrumentation scope (library) that produced the telemetry.
type Scope struct {
	Name         string
	Version      string
	Attrs        []KeyValue
	DroppedAttrs uint32
}

func (w *writer) value(v Value) {
	switch v.kind {
	case KindString:
		w.strAlways(1, v.str)
	case KindBool:
		w.uvarintAlways(2, v.num)
	case KindInt:
		w.uvarintAlways(3, v.num)
	case KindDouble:
		w.fixed64Always(4, v.num)
	case KindBytes:
		p, _ := v.ref.([]byte)
		w.bytesAlways(7, p)
	case KindArray:
		vs, _ := v.ref.([]Value)
		m := w.begin(5)
		for _, e := range vs {
			x := w.begin(1)
			w.value(e)
			w.end(x)
		}
		w.end(m)
	case KindKVList:
		kvs, _ := v.ref.([]KeyValue)
		m := w.begin(6)
		for _, kv := range kvs {
			w.keyValue(1, kv)
		}
		w.end(m)
	}
}

// keyValue writes kv as a repeated KeyValue field.
func (w *writer) keyValue(field int, kv KeyValue) {
	m := w.begin(field)
	w.str(1, kv.Key)
	x := w.begin(2)
	w.value(kv.Value)
	w.end(x)
	w.end(m)
}

func (w *writer) attrs(field int, kvs []KeyValue) {
	for _, kv := range kvs {
		w.keyValue(field, kv)
	}
}

func (w *writer) resource(field int, r *Resource) {
	m := w.begin(field)
	w.attrs(1, r.Attrs)
	w.uvarint(2, uint64(r.DroppedAttrs))
	w.end(m)
}

func (w *writer) scope(field int, s *Scope) {
	m := w.begin(field)
	w.str(1, s.Name)
	w.str(2, s.Version)
	w.attrs(3, s.Attrs)
	w.uvarint(4, uint64(s.DroppedAttrs))
	w.end(m)
}
