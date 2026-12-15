// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp

import "math"

// MetricKind selects the data type of a [Metric].
type MetricKind uint8

// Metric kinds. The zero value is invalid and the metric is not encoded.
const (
	MetricInvalid MetricKind = iota
	// MetricGauge is a sampled value. It uses Metric.Numbers.
	MetricGauge
	// MetricSum is a counter or an up-down counter. It uses Metric.Numbers,
	// Temporality and Monotonic.
	MetricSum
	// MetricHistogram is a histogram with explicit bounds. It uses
	// Metric.Histograms and Temporality.
	MetricHistogram
)

// Temporality is the AggregationTemporality of a sum or histogram.
type Temporality uint8

// Temporalities. The zero value is unspecified.
const (
	TemporalityUnspecified Temporality = iota
	// TemporalityDelta reports the change since the previous point.
	TemporalityDelta
	// TemporalityCumulative reports the total since Start.
	TemporalityCumulative
)

// NoRecordedValue is the data point flag that marks a point without a value.
const NoRecordedValue uint32 = 1

// NumberPoint is a gauge or sum data point. Set Int for an integer value, or
// leave it false for Double.
type NumberPoint struct {
	Attrs []KeyValue
	// Start is the beginning of the interval of a cumulative or delta sum,
	// nanoseconds since the Unix epoch. Zero omits it.
	Start  uint64
	Time   uint64
	Int    bool
	IntVal int64
	Double float64
	Flags  uint32
}

// HistogramPoint is a histogram data point. BucketCounts has one more
// element than Bounds: the last one counts values above the last bound.
// Bounds and BucketCounts are written as given, and the receiver checks that
// their lengths match.
type HistogramPoint struct {
	Attrs        []KeyValue
	Start        uint64
	Time         uint64
	Count        uint64
	Sum          float64
	HasSum       bool
	Min, Max     float64
	HasMinMax    bool
	BucketCounts []uint64
	Bounds       []float64
	Flags        uint32
}

// Metric is one named metric and its data points.
type Metric struct {
	Name        string
	Description string
	Unit        string
	Kind        MetricKind
	// Temporality and Monotonic apply to MetricSum, and Temporality to
	// MetricHistogram.
	Temporality Temporality
	Monotonic   bool
	Numbers     []NumberPoint
	Histograms  []HistogramPoint
}

// ScopeMetrics holds the metrics of one instrumentation scope.
type ScopeMetrics struct {
	Scope     Scope
	SchemaURL string
	Metrics   []Metric
}

// ResourceMetrics holds the scopes of one resource.
type ResourceMetrics struct {
	Resource  Resource
	SchemaURL string
	Scopes    []ScopeMetrics
}

// MetricsRequest is an OTLP ExportMetricsServiceRequest.
type MetricsRequest struct {
	Resources []ResourceMetrics
}

// AppendMetricsRequest appends the protobuf encoding of req to dst, the body
// of an OTLP/HTTP POST to /v1/metrics with Content-Type
// application/x-protobuf.
func AppendMetricsRequest(dst []byte, req *MetricsRequest) []byte {
	w := writer{dst}
	for i := range req.Resources {
		rm := &req.Resources[i]
		m := w.begin(1)
		w.resource(1, &rm.Resource)
		for j := range rm.Scopes {
			sm := &rm.Scopes[j]
			s := w.begin(2)
			w.scope(1, &sm.Scope)
			for k := range sm.Metrics {
				w.metric(2, &sm.Metrics[k])
			}
			w.str(3, sm.SchemaURL)
			w.end(s)
		}
		w.str(3, rm.SchemaURL)
		w.end(m)
	}
	return w.b
}

func (w *writer) metric(field int, mt *Metric) {
	if mt.Kind < MetricGauge || mt.Kind > MetricHistogram {
		return
	}
	m := w.begin(field)
	w.str(1, mt.Name)
	w.str(2, mt.Description)
	w.str(3, mt.Unit)
	switch mt.Kind {
	case MetricGauge:
		g := w.begin(5)
		for i := range mt.Numbers {
			w.numberPoint(1, &mt.Numbers[i])
		}
		w.end(g)
	case MetricSum:
		s := w.begin(7)
		for i := range mt.Numbers {
			w.numberPoint(1, &mt.Numbers[i])
		}
		w.uvarint(2, uint64(mt.Temporality))
		if mt.Monotonic {
			w.uvarintAlways(3, 1)
		}
		w.end(s)
	case MetricHistogram:
		h := w.begin(9)
		for i := range mt.Histograms {
			w.histogramPoint(1, &mt.Histograms[i])
		}
		w.uvarint(2, uint64(mt.Temporality))
		w.end(h)
	}
	w.end(m)
}

func (w *writer) numberPoint(field int, p *NumberPoint) {
	m := w.begin(field)
	w.fixed64(2, p.Start)
	w.fixed64(3, p.Time)
	w.attrs(7, p.Attrs)
	w.uvarint(8, uint64(p.Flags))
	// The value is a oneof, written after the other fields as protobuf-go
	// does, so that the tests can compare bytes with its output.
	if p.Int {
		w.fixed64Always(6, uint64(p.IntVal))
	} else {
		w.double(4, p.Double)
	}
	w.end(m)
}

func (w *writer) histogramPoint(field int, p *HistogramPoint) {
	m := w.begin(field)
	w.fixed64(2, p.Start)
	w.fixed64(3, p.Time)
	w.fixed64(4, p.Count)
	if p.HasSum {
		w.double(5, p.Sum)
	}
	if len(p.BucketCounts) > 0 {
		x := w.begin(6)
		for _, c := range p.BucketCounts {
			w.raw64(c)
		}
		w.end(x)
	}
	if len(p.Bounds) > 0 {
		x := w.begin(7)
		for _, f := range p.Bounds {
			w.raw64(math.Float64bits(f))
		}
		w.end(x)
	}
	w.attrs(9, p.Attrs)
	w.uvarint(10, uint64(p.Flags))
	if p.HasMinMax {
		w.double(11, p.Min)
		w.double(12, p.Max)
	}
	w.end(m)
}
