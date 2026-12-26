// SPDX-License-Identifier: Apache-2.0 OR MIT

package mgmt

import (
	"testing"
	"time"

	"src.kyanite.computer/core/natscore"
)

func TestConfigNormalize(t *testing.T) {
	tests := []struct {
		name string
		in   time.Duration
		want time.Duration
	}{
		{name: "zero selects the default", in: 0, want: DefaultWriteDeadline},
		{name: "negative selects the default", in: -time.Second, want: DefaultWriteDeadline},
		{name: "set value is kept", in: 500 * time.Millisecond, want: 500 * time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{WriteDeadline: tt.in}
			cfg.Normalize()
			if cfg.WriteDeadline != tt.want {
				t.Fatalf("WriteDeadline = %v, want %v", cfg.WriteDeadline, tt.want)
			}
			again := cfg
			again.Normalize()
			if again != cfg {
				t.Fatalf("Normalize is not idempotent: %+v then %+v", cfg, again)
			}
		})
	}
}

func TestServerOptions(t *testing.T) {
	callout := natscore.AuthCallout{IssuerPublicKey: "issuer", ServicePublicKey: "service"}
	tests := []struct {
		name         string
		cfg          Config
		callout      natscore.AuthCallout
		wantDeadline time.Duration
		wantErr      bool
	}{
		{
			name:         "default write deadline is far below natscore's",
			cfg:          Config{StoreDir: "/store"},
			callout:      callout,
			wantDeadline: DefaultWriteDeadline,
		},
		{
			name:         "configured write deadline",
			cfg:          Config{StoreDir: "/store", WriteDeadline: 750 * time.Millisecond},
			callout:      callout,
			wantDeadline: 750 * time.Millisecond,
		},
		{
			name:    "incomplete callout",
			cfg:     Config{StoreDir: "/store"},
			wantErr: true,
		},
		{
			name:         "no JetStream without a store directory",
			callout:      callout,
			wantDeadline: DefaultWriteDeadline,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Normalize()
			opts, err := serverOptions(tt.cfg, tt.callout)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if opts.WriteDeadline != tt.wantDeadline {
				t.Errorf("WriteDeadline = %v, want %v", opts.WriteDeadline, tt.wantDeadline)
			}
			if want := tt.cfg.StoreDir != ""; opts.JetStream != want {
				t.Errorf("JetStream = %v, want %v", opts.JetStream, want)
			}
			if !opts.DontListen || opts.Websocket.Port != 0 {
				t.Errorf("DontListen=%v websocket port=%d, want in-process only", opts.DontListen, opts.Websocket.Port)
			}
			if opts.StoreDir != tt.cfg.StoreDir || opts.AuthCallout == nil {
				t.Errorf("StoreDir=%q AuthCallout=%v, want %q and the callout", opts.StoreDir, opts.AuthCallout, tt.cfg.StoreDir)
			}
		})
	}
}
