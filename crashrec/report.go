// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package crashrec

import (
	"context"
	"io"
	"log/slog"
	"strconv"
	"strings"

	"src.kyanite.computer/core/telemetry/keys"
)

// component is the console prefix of the records [Store.Report] writes.
const component = "boot"

// Report tells the logger how this boot started and what the previous one
// left behind: the reset reason, a software restart that was asked for, and the
// crash record with its traceback. Call it once, after the logger runs, with
// the [Previous] that [Open] returned.
//
// The traceback is an attribute of the record, for the journal and the OTLP
// export; the console sink leaves it out. If console is not nil the traceback
// is written there as plain text as well.
func (s *Store) Report(ctx context.Context, l *slog.Logger, console io.Writer, prev Previous) {
	reset := s.reset
	level := slog.LevelInfo
	if reset.Reason == ReasonWatchdog {
		level = slog.LevelWarn
	}
	attrs := []slog.Attr{
		slog.String(keys.Component, component),
		slog.Uint64(keys.BootCount, uint64(s.boot)),
		slog.String(keys.ResetReason, reset.Reason.String()),
		slog.String(keys.ResetStatus, "0x"+strconv.FormatUint(uint64(reset.Raw), 16)),
	}
	if reset.Source != "" {
		attrs = append(attrs, slog.String(keys.ResetSource, reset.Source))
	}
	if prev.Boot == 0 {
		attrs = append(attrs, slog.Bool("first", true))
	}
	l.LogAttrs(ctx, level, "reset reason: "+reset.Reason.String(), attrs...)

	switch {
	case prev.Record != nil:
		reportRecord(ctx, l, console, prev.Record)
	case prev.Err != nil:
		l.LogAttrs(ctx, slog.LevelWarn, "crash record damaged",
			slog.String(keys.Component, component),
			slog.Uint64(keys.BootCount, uint64(prev.Boot)),
			slog.String("err", prev.Err.Error()),
			slog.Int("bytes", len(prev.Salvaged)),
			slog.String(keys.ExceptionStacktrace, prev.Salvaged))
		writeText(console, prev.Salvaged)
	}
}

func reportRecord(ctx context.Context, l *slog.Logger, console io.Writer, r *Record) {
	l.LogAttrs(ctx, slog.LevelError, "previous boot crashed",
		slog.String(keys.Component, component),
		slog.Uint64(keys.BootCount, uint64(r.Boot)),
		slog.Duration("uptime", r.Uptime),
		slog.String(keys.ResetReason, r.Reason.String()),
		slog.Int("bytes", len(r.Text)),
		slog.Bool("truncated", r.Truncated),
		slog.String(keys.ExceptionStacktrace, r.Text))
	writeText(console, r.Text)
}

// writeText writes text to w, ending with a line feed.
func writeText(w io.Writer, text string) {
	if w == nil || text == "" {
		return
	}
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	_, _ = io.WriteString(w, text)
}
