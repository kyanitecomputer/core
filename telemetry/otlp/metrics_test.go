// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp_test

import (
	"encoding/hex"
	"math"
	"testing"

	"src.kyanite.computer/core/telemetry/otlp"
	"src.kyanite.computer/core/testkit/golden"
)

func oneScopeMetrics(ms ...otlp.Metric) *otlp.MetricsRequest {
	return &otlp.MetricsRequest{Resources: []otlp.ResourceMetrics{{
		Resource: testResource,
		Scopes:   []otlp.ScopeMetrics{{Scope: otlp.Scope{Name: "cairn"}, Metrics: ms}},
	}}}
}

func TestMetricsRequest(t *testing.T) {
	attrs := []otlp.KeyValue{otlp.String("sensor", "cpu0"), otlp.Int("id", 0)}
	tests := []struct {
		name string
		req  *otlp.MetricsRequest
	}{
		{name: "no resources", req: &otlp.MetricsRequest{}},
		{name: "invalid kind is skipped", req: oneScopeMetrics(otlp.Metric{Name: "x"}, otlp.Metric{Name: "y", Kind: 99})},
		{name: "empty gauge", req: oneScopeMetrics(otlp.Metric{Name: "g", Kind: otlp.MetricGauge})},
		{name: "double gauge", req: oneScopeMetrics(otlp.Metric{
			Name: "temperature", Description: "CPU temperature", Unit: "Cel", Kind: otlp.MetricGauge,
			Numbers: []otlp.NumberPoint{{Time: 5, Double: 61.5, Attrs: attrs}, {Time: 6, Double: 0}},
		})},
		{name: "integer gauge", req: oneScopeMetrics(otlp.Metric{
			Name: "fan.rpm", Kind: otlp.MetricGauge,
			Numbers: []otlp.NumberPoint{{Time: 5, Int: true, IntVal: 4200}, {Time: 6, Int: true, IntVal: 0}, {Time: 7, Int: true, IntVal: -1}},
		})},
		{name: "extreme gauge values", req: oneScopeMetrics(otlp.Metric{
			Name: "g", Kind: otlp.MetricGauge,
			Numbers: []otlp.NumberPoint{
				{Int: true, IntVal: math.MinInt64}, {Int: true, IntVal: math.MaxInt64},
				{Double: math.NaN()}, {Double: math.Inf(1)}, {Double: -math.MaxFloat64}, {Double: math.SmallestNonzeroFloat64},
				{Double: math.Copysign(0, -1)},
			},
		})},
		{name: "monotonic cumulative sum", req: oneScopeMetrics(otlp.Metric{
			Name: "requests", Unit: "{request}", Kind: otlp.MetricSum, Temporality: otlp.TemporalityCumulative, Monotonic: true,
			Numbers: []otlp.NumberPoint{{Start: 1, Time: 9, Int: true, IntVal: 7, Attrs: attrs}},
		})},
		{name: "delta up-down sum", req: oneScopeMetrics(otlp.Metric{
			Name: "queue.depth", Kind: otlp.MetricSum, Temporality: otlp.TemporalityDelta,
			Numbers: []otlp.NumberPoint{{Start: 1, Time: 9, Double: -2.5, Flags: otlp.NoRecordedValue}},
		})},
		{name: "unspecified temporality sum", req: oneScopeMetrics(otlp.Metric{Name: "s", Kind: otlp.MetricSum, Numbers: []otlp.NumberPoint{{Time: 1}}})},
		{name: "histogram", req: oneScopeMetrics(otlp.Metric{
			Name: "latency", Unit: "s", Kind: otlp.MetricHistogram, Temporality: otlp.TemporalityCumulative,
			Histograms: []otlp.HistogramPoint{{
				Start: 1, Time: 9, Count: 6, Sum: 12.5, HasSum: true, Min: 0.5, Max: 7, HasMinMax: true,
				BucketCounts: []uint64{1, 2, 3}, Bounds: []float64{1, 5}, Attrs: attrs,
			}},
		})},
		{name: "histogram without sum, min or max", req: oneScopeMetrics(otlp.Metric{
			Name: "h", Kind: otlp.MetricHistogram, Temporality: otlp.TemporalityDelta,
			Histograms: []otlp.HistogramPoint{
				{Time: 9, Count: 0, BucketCounts: []uint64{0}},
				{Time: 9, Count: 1, HasSum: true, Sum: 0, HasMinMax: true},
				{Time: 9, Flags: otlp.NoRecordedValue},
			},
		})},
		{name: "scopes and metrics", req: &otlp.MetricsRequest{Resources: []otlp.ResourceMetrics{
			{Resource: testResource, SchemaURL: "https://example.com/s", Scopes: []otlp.ScopeMetrics{
				{Scope: otlp.Scope{Name: "a", Version: "2"}, SchemaURL: "https://example.com/t", Metrics: []otlp.Metric{
					{Name: "m1", Kind: otlp.MetricGauge, Numbers: []otlp.NumberPoint{{Time: 1}}},
					{Name: "m2", Kind: otlp.MetricGauge, Numbers: []otlp.NumberPoint{{Time: 2}}},
				}},
				{Scope: otlp.Scope{Name: "b"}, Metrics: []otlp.Metric{{Name: "m3", Kind: otlp.MetricSum, Numbers: []otlp.NumberPoint{{Time: 3}}}}},
			}},
			{Scopes: []otlp.ScopeMetrics{{}}},
		}}},
		{name: "invalid utf-8", req: oneScopeMetrics(otlp.Metric{
			Name: "n\xff", Description: "d\xfe", Unit: "\xc3", Kind: otlp.MetricGauge,
			Numbers: []otlp.NumberPoint{{Attrs: []otlp.KeyValue{otlp.String("\xff", "\xff")}}},
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := otlp.AppendMetricsRequest(nil, tt.req)
			checkWire(t, got, expectedMetrics(tt.req))
		})
	}
}

func TestMetricsGolden(t *testing.T) {
	req := oneScopeMetrics(
		otlp.Metric{Name: "temperature", Unit: "Cel", Kind: otlp.MetricGauge,
			Numbers: []otlp.NumberPoint{{Time: 1_700_000_000_000_000_000, Double: 61.5, Attrs: []otlp.KeyValue{otlp.String("sensor", "cpu0")}}}},
		otlp.Metric{Name: "requests", Kind: otlp.MetricSum, Temporality: otlp.TemporalityCumulative, Monotonic: true,
			Numbers: []otlp.NumberPoint{{Start: 1_699_999_000_000_000_000, Time: 1_700_000_000_000_000_000, Int: true, IntVal: 42}}},
		otlp.Metric{Name: "latency", Unit: "s", Kind: otlp.MetricHistogram, Temporality: otlp.TemporalityDelta,
			Histograms: []otlp.HistogramPoint{{Time: 1_700_000_000_000_000_000, Count: 3, Sum: 1.5, HasSum: true,
				BucketCounts: []uint64{1, 1, 1}, Bounds: []float64{0.1, 1}}}},
	)
	got := otlp.AppendMetricsRequest(nil, req)
	checkWire(t, got, expectedMetrics(req))
	golden.CheckString(t, "metrics_request", hex.Dump(got))
}
