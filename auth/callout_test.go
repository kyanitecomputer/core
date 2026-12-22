// SPDX-License-Identifier: Apache-2.0 OR MIT

package auth_test

import (
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"src.kyanite.computer/core/auth"
)

// authRequest builds a server-signed authorization request for a connection
// presenting the public key of actor and a nonce signed by signer, mirroring
// what the embedded server sends on $SYS.REQ.USER.AUTH. The edits run before
// the request is encoded.
func authRequest(t *testing.T, srv nkeys.KeyPair, serverID, userNKey string, actor, signer nkeys.KeyPair, edits ...func(*jwt.AuthorizationRequestClaims)) string {
	t.Helper()
	connNKey, err := actor.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	const nonce = "a nonce"
	sig, err := signer.Sign([]byte(nonce))
	if err != nil {
		t.Fatal(err)
	}
	rc := jwt.NewAuthorizationRequestClaims(userNKey)
	rc.UserNkey = userNKey
	rc.Server.ID = serverID
	rc.ConnectOptions.Nkey = connNKey
	rc.ConnectOptions.SignedNonce = base64.RawURLEncoding.EncodeToString(sig)
	rc.ClientInformation.Nonce = nonce
	for _, edit := range edits {
		edit(rc)
	}
	token, err := rc.Encode(srv)
	if err != nil {
		t.Fatalf("encode auth request: %v", err)
	}
	return token
}

func newCallout(t *testing.T, reg *auth.LocalRegistry, trusted string) *auth.Callout {
	t.Helper()
	pb := auth.NewPolicy().DenySystem()
	pb.Capability("telemetry.publish").Publish("kyanite.{domain}.{device}.telemetry.>")
	policy, err := pb.Build()
	if err != nil {
		t.Fatalf("policy build: %v", err)
	}
	issKP, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatalf("issuer key: %v", err)
	}
	c, err := auth.NewCallout(auth.CalloutConfig{
		Registry:      reg,
		Policy:        policy,
		Issuer:        auth.NewIssuer(issKP),
		TrustedServer: trusted,
	})
	if err != nil {
		t.Fatalf("NewCallout: %v", err)
	}
	return c
}

func TestCalloutMintsForRegisteredLocalActor(t *testing.T) {
	srv, _ := nkeys.CreateServer()
	srvPub, _ := srv.PublicKey()

	reg := auth.NewLocalRegistry()
	child, _ := nkeys.CreateUser()
	childPub, _ := child.PublicKey()
	if err := reg.Register(childPub, auth.Principal{
		Name:         "thermal",
		Domain:       "r1",
		Device:       "bmc07",
		InboxPrefix:  "_INBOX_thermal",
		Capabilities: []auth.Capability{"telemetry.publish"},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	c := newCallout(t, reg, srvPub)

	_, userNKey, _ := auth.GenerateUserKey()
	respJWT, err := c.Handle(authRequest(t, srv, "NID1", userNKey, child, child))
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}

	rc, err := jwt.DecodeAuthorizationResponseClaims(respJWT)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if rc.Error != "" {
		t.Fatalf("expected mint, got error %q", rc.Error)
	}
	uc, err := jwt.DecodeUserClaims(rc.Jwt)
	if err != nil {
		t.Fatalf("decode user jwt: %v", err)
	}
	if uc.Subject != userNKey {
		t.Fatalf("user sub = %q, want %q", uc.Subject, userNKey)
	}
	if uc.Audience != "LOCAL" {
		t.Fatalf("user aud = %q, want LOCAL", uc.Audience)
	}
	if !slices.Contains([]string(uc.Permissions.Pub.Allow), "kyanite.r1.bmc07.telemetry.>") {
		t.Fatalf("permissions missing telemetry subject: %v", uc.Permissions.Pub.Allow)
	}
	if !slices.Contains([]string(uc.Permissions.Sub.Allow), "_INBOX_thermal.>") {
		t.Fatalf("permissions missing private inbox: %v", uc.Permissions.Sub.Allow)
	}
}

func TestCalloutDeniesUnknownPrincipal(t *testing.T) {
	srv, _ := nkeys.CreateServer()
	srvPub, _ := srv.PublicKey()
	reg := auth.NewLocalRegistry()
	c := newCallout(t, reg, srvPub)

	_, userNKey, _ := auth.GenerateUserKey()
	stranger, _ := nkeys.CreateUser()
	respJWT, err := c.Handle(authRequest(t, srv, "NID1", userNKey, stranger, stranger))
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	rc, err := jwt.DecodeAuthorizationResponseClaims(respJWT)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rc.Error != "unknown principal" {
		t.Fatalf("denial = %q, want unknown principal", rc.Error)
	}
	if rc.Jwt != "" {
		t.Fatal("denial should carry no user jwt")
	}
}

func TestCalloutRequiresTheSignedNonce(t *testing.T) {
	srv, _ := nkeys.CreateServer()
	child, _ := nkeys.CreateUser()
	childPub, _ := child.PublicKey()
	other, _ := nkeys.CreateUser()
	reg := auth.NewLocalRegistry()
	if err := reg.Register(childPub, auth.Principal{Name: "thermal", Domain: "r1", Device: "bmc07"}); err != nil {
		t.Fatal(err)
	}
	c := newCallout(t, reg, "")

	const denied = "invalid nkey signature"
	tests := []struct {
		name   string
		signer nkeys.KeyPair
		edit   func(*jwt.AuthorizationRequestClaims)
		want   string
	}{
		{name: "signed by the holder", signer: child},
		{name: "signed by another key", signer: other, want: denied},
		{name: "no signature", signer: child, want: denied, edit: func(rc *jwt.AuthorizationRequestClaims) {
			rc.ConnectOptions.SignedNonce, rc.ClientInformation.Nonce = "", ""
		}},
		{name: "no nonce", signer: child, want: denied, edit: func(rc *jwt.AuthorizationRequestClaims) {
			rc.ClientInformation.Nonce = ""
		}},
		{name: "signature of another nonce", signer: child, want: denied, edit: func(rc *jwt.AuthorizationRequestClaims) {
			rc.ClientInformation.Nonce = "another nonce"
		}},
		{name: "malformed signature", signer: child, want: denied, edit: func(rc *jwt.AuthorizationRequestClaims) {
			rc.ConnectOptions.SignedNonce = "?"
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var edits []func(*jwt.AuthorizationRequestClaims)
			if tt.edit != nil {
				edits = append(edits, tt.edit)
			}
			_, userNKey, _ := auth.GenerateUserKey()
			resp, err := c.Handle(authRequest(t, srv, "NID1", userNKey, child, tt.signer, edits...))
			if err != nil {
				t.Fatal(err)
			}
			rc, err := jwt.DecodeAuthorizationResponseClaims(resp)
			if err != nil {
				t.Fatal(err)
			}
			if rc.Error != tt.want || (rc.Jwt == "") != (tt.want != "") {
				t.Errorf("denial = %q, has user JWT = %v; want denial %q", rc.Error, rc.Jwt != "", tt.want)
			}
		})
	}
}

func TestCalloutRejectsUntrustedServer(t *testing.T) {
	trusted, _ := nkeys.CreateServer()
	trustedPub, _ := trusted.PublicKey()
	rogue, _ := nkeys.CreateServer()

	reg := auth.NewLocalRegistry()
	c := newCallout(t, reg, trustedPub)

	_, userNKey, _ := auth.GenerateUserKey()
	child, _ := nkeys.CreateUser()
	// Signed by a server key other than the pinned one.
	_, err := c.Handle(authRequest(t, rogue, "NID1", userNKey, child, child))
	if err == nil {
		t.Fatal("expected error for untrusted server signature")
	}
}

func TestNewCalloutValidation(t *testing.T) {
	if _, err := auth.NewCallout(auth.CalloutConfig{}); !errors.Is(err, auth.ErrCalloutIncomplete) {
		t.Fatalf("err = %v, want ErrCalloutIncomplete", err)
	}
}
