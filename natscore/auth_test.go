// SPDX-License-Identifier: Apache-2.0 OR MIT

package natscore_test

import (
	"testing"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"src.kyanite.computer/core/natscore"
	"src.kyanite.computer/core/testkit/natstest"
)

func TestEnableAuthCalloutBypassConnects(t *testing.T) {
	svcKP, err := nkeys.CreateUser()
	if err != nil {
		t.Fatalf("create service user: %v", err)
	}
	svcPub, _ := svcKP.PublicKey()
	issKP, err := nkeys.CreateAccount()
	if err != nil {
		t.Fatalf("create issuer: %v", err)
	}
	issPub, _ := issKP.PublicKey()

	srv := natstest.Start(t, natstest.Config{
		Callout: &natscore.AuthCallout{IssuerPublicKey: issPub, ServicePublicKey: svcPub},
	})

	// The auth_users bypass identity connects in-process without a callout.
	nc := srv.Connect(t, nats.Nkey(svcPub, svcKP.Sign))
	if !nc.IsConnected() {
		t.Fatal("bypass user not connected")
	}
}

func TestEnableAuthCalloutValidation(t *testing.T) {
	opts := natscore.Options(t.TempDir())
	if err := natscore.EnableAuthCallout(opts, natscore.AuthCallout{}); err == nil {
		t.Fatal("expected error for missing keys")
	}
}
