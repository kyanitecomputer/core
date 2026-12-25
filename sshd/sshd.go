// Package sshd implements an SSH management server shared by the Kyanite
// device runtimes (vein, cairn).
//
// It wraps golang.org/x/crypto/ssh and bridges net.Conn connections to the
// SSH protocol, providing the same interactive shell as the serial console
// (core/console) over an encrypted channel.
//
// # Algorithms
//
// The server is post-quantum by default (see [Config]): at the default level
// key exchange is mlkem768x25519-sha256 only, so a client without a hybrid key
// exchange is refused, and the ciphers are AEAD only. The build lists what is
// allowed; [Server.SetLevel] lets an operator open the weaker tiers at runtime
// and never more than the build lists. The host keys are ECDSA P-384, the ssh-mldsa44-ed25519 composite and
// ssh-mldsa-65; OpenSSH 10.6 and later can verify the first two, older
// releases the first. The fingerprint of a device that was on an earlier
// release (Ed25519 host key) changes once, and clients must accept it.
//
// # Key exchange: mlkem1024nistp384-sha384
//
// NOTE: the P-384 ML-KEM-1024 exchange of RFC 10042 is not carried here.
// x/crypto/ssh has no way to register a key exchange (its table is private and
// its interface unexported), so carrying it needs a fork of x/crypto. The
// upstream change is CL 870422 (https://go-review.googlesource.com/c/crypto/+/870422,
// golang/crypto#394), still open. [KeyExchangeMLKEM1024P384] is already
// validated against x/crypto and joins [DefaultKeyExchanges] by itself as
// soon as a release with it is the one in go.mod; until then a [Config] that
// lists it is rejected. See also golang/go#83733 for the composite host key
// of the same author.
//
// # Host Keys
//
// On first boot each configured host key is generated using crypto/rand and
// stored in the KV store ("ssh.host_key_ecdsa_p384" as PKCS#8,
// "ssh.host_key_mldsa44_ed25519" as the 64 byte composite private key, and
// "ssh.host_key_mldsa65" as PKCS#8). On subsequent boots the keys
// are loaded from the store, providing a stable server identity.
//
// # Authentication
//
// Two auth methods are supported:
//
//   - Password: stored under "ssh.password" (default: "admin").
//   - Public key: authorized keys stored as newline-separated OpenSSH wire
//     format (base64-encoded marshalled public key bytes) under
//     "ssh.authorized_keys".  Each line is one key. The accepted algorithms
//     are [Config.PublicKeyAlgorithms].
//
// # Limits
//
// A client has to log in within [Config.LoginTimeout], and one that is logged in
// has to answer keepalive@openssh.com. [Config.MaxConns] and [Config.MaxLogins]
// bound the connections, so that clients without a password cannot take every
// socket of the device.
//
// # Architecture
//
// ListenAndServe accepts TCP connections through Go's net package, then hands
// them off to golang.org/x/crypto/ssh for protocol handling.
//
// Each SSH session spawns the provided ShellFunc.  The ShellFunc receives the
// ssh.Channel as an io.ReadWriter; a fresh core/console.Shell per call is the
// intended callee (the shell carries per-session line/history state and is not
// safe to share across concurrent sessions).
//
// The package is stdlib + golang.org/x/crypto only and host-testable; it is
// used on GOOS=tamago targets where a net.SocketFunc is installed.
package sshd

import (
	"bytes"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"src.kyanite.computer/core/cfgstore"
	"src.kyanite.computer/core/cryptopolicy"
)

// KeyStore is the minimal interface required to persist SSH keys.
// cfgstore.Store satisfies this interface directly.
type KeyStore interface {
	// Get returns the value of key. Only an error that wraps
	// [cfgstore.ErrNotFound] says that there is none.
	Get(key string) ([]byte, error)
	Set(key string, val []byte) error
}

// ShellFunc is called with the accepted SSH channel to run an interactive
// session.  It should block until the session ends.
type ShellFunc func(rw io.ReadWriter)

// KV keys used by this package. The host key slots are in hostKeyKinds.
const (
	keyPassword     = "ssh.password"        // plaintext password (default "admin")
	keyAuthorizedKs = "ssh.authorized_keys" // newline-separated base64 public keys
)

// Server is the SSH management server.
type Server struct {
	// cfgs has one configuration per level; a connection takes the one of
	// the level at its start.
	cfgs    []*gossh.ServerConfig
	dial    *cryptopolicy.Dial
	shellFn ShellFunc

	loginTimeout time.Duration
	keepAlive    time.Duration
	keepAliveMax int
	conns        chan struct{} // holds a value per connection
	logins       chan struct{} // and per connection without a login
}

// New creates a Server with the strict [DefaultConfig].
//
//   - store is used to persist the host keys, password, and authorized keys.
//   - shellFn is called for each accepted interactive session.
//
// If the store cannot be read or host key generation fails (e.g. crypto/rand
// not seeded on first boot), New returns an error and the caller should retry
// or fall back to serial console only.
func New(store KeyStore, shellFn ShellFunc) (*Server, error) {
	return NewWithConfig(store, shellFn, DefaultConfig())
}

// NewWithConfig is [New] with the algorithms and limits of cfg.
func NewWithConfig(store KeyStore, shellFn ShellFunc, cfg Config) (*Server, error) {
	cfg.Normalize()
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	signers := make(map[string]gossh.Signer, len(cfg.HostKeys.Allowed()))
	for _, algo := range cfg.HostKeys.Allowed() {
		signer, err := loadOrGenHostKey(store, algo)
		if err != nil {
			return nil, fmt.Errorf("sshd: host key: %w", err)
		}
		signers[algo] = signer
	}

	password, err := loadPassword(store)
	if err != nil {
		return nil, fmt.Errorf("sshd: password: %w", err)
	}
	authorizedKeys, err := loadAuthorizedKeys(store)
	if err != nil {
		return nil, fmt.Errorf("sshd: authorized keys: %w", err)
	}

	base := gossh.ServerConfig{
		PublicKeyAuthAlgorithms: cfg.PublicKeyAlgorithms,
		// Password authentication.
		PasswordCallback: func(_ gossh.ConnMetadata, pass []byte) (*gossh.Permissions, error) {
			if string(pass) == password {
				return nil, nil
			}
			return nil, fmt.Errorf("sshd: invalid password")
		},
	}

	// Public-key authentication (optional; only if any keys are stored).
	if len(authorizedKeys) > 0 {
		base.PublicKeyCallback = func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if bits := rsaBits(key); bits != 0 && bits < RSAMinBits {
				return nil, fmt.Errorf("sshd: RSA key shorter than %d bits", RSAMinBits)
			}
			keyBytes := key.Marshal()
			for _, ak := range authorizedKeys {
				if bytes.Equal(ak.Marshal(), keyBytes) {
					return &gossh.Permissions{}, nil
				}
			}
			return nil, fmt.Errorf("sshd: unauthorized key")
		}
	}

	s := &Server{
		dial:    cryptopolicy.NewDial(cfg.KeyExchanges.Len(), cfg.Ciphers.Len(), cfg.MACs.Len(), cfg.HostKeys.Len()),
		shellFn: shellFn,

		loginTimeout: cfg.LoginTimeout,
		keepAlive:    cfg.KeepAlive,
		keepAliveMax: cfg.KeepAliveMax,
		conns:        make(chan struct{}, cfg.MaxConns),
		logins:       make(chan struct{}, cfg.MaxLogins),
	}
	for l := range cryptopolicy.Level(s.dial.Levels()) {
		lc := base
		lc.KeyExchanges = cfg.KeyExchanges.Enabled(l)
		lc.Ciphers = cfg.Ciphers.Enabled(l)
		lc.MACs = cfg.MACs.Enabled(l)
		for _, algo := range cfg.HostKeys.Enabled(l) {
			lc.AddHostKey(signers[algo])
		}
		s.cfgs = append(s.cfgs, &lc)
	}
	return s, nil
}

// Levels returns the number of policy levels the build allows, 0 to
// Levels()-1.
func (s *Server) Levels() int { return s.dial.Levels() }

// Level returns the current policy level.
func (s *Server) Level() cryptopolicy.Level { return s.dial.Level() }

// SetLevel makes l the policy of the connections that start afterwards; a
// connection in progress is not affected. A level the build does not allow is
// refused with [cryptopolicy.ErrOutsideAllowed].
func (s *Server) SetLevel(l cryptopolicy.Level) error { return s.dial.Set(l) }

// config returns the configuration of the current level.
func (s *Server) config() *gossh.ServerConfig { return s.cfgs[s.dial.Level()] }

// rsaBits returns the modulus size of an RSA key, and 0 for any other key.
func rsaBits(key gossh.PublicKey) int {
	if ck, ok := key.(gossh.CryptoPublicKey); ok {
		if pub, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok {
			return pub.N.BitLen()
		}
	}
	return 0
}

// ListenAndServe accepts TCP connections on the given port and handles each as
// an SSH session. It runs forever; call from a goroutine.
func (s *Server) ListenAndServe(port uint16) {
	println("[ssh] listening on port", int(port))
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		println("[ssh] listen error:", err.Error())
		return
	}
	s.serve(ln)
}

// serve handles the connections of ln until it is closed.
func (s *Server) serve(ln net.Listener) {
	defer ln.Close()
	refusing := false
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			println("[ssh] accept error:", err.Error())
			continue
		}
		if !s.admit() {
			if !refusing { // Once, as refused clients come back at will.
				println("[ssh] too many connections, refusing", conn.RemoteAddr().String())
			}
			refusing = true
			_ = conn.Close()
			continue
		}
		refusing = false
		go s.handleConn(conn)
	}
}

// admit takes a place for a connection that is not logged in yet, and reports
// whether there was one.
func (s *Server) admit() bool {
	select {
	case s.conns <- struct{}{}:
	default:
		return false
	}
	select {
	case s.logins <- struct{}{}:
		return true
	default:
		<-s.conns
		return false
	}
}

// login runs the handshake and the authentication on c, and gives back the place
// of a connection without a login.
func (s *Server) login(c net.Conn) (*gossh.ServerConn, <-chan gossh.NewChannel, <-chan *gossh.Request, error) {
	defer func() { <-s.logins }()
	if err := c.SetDeadline(time.Now().Add(s.loginTimeout)); err != nil {
		return nil, nil, nil, err
	}
	conn, chans, reqs, err := gossh.NewServerConn(c, s.config())
	if err != nil {
		return nil, nil, nil, err
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	return conn, chans, reqs, nil
}

// watch asks the client from time to time whether it is still there, until done
// is closed. While an answer is missing, c has a deadline. That ends the
// connection also if a write is blocked, for which Close waits on lneto.
func (s *Server) watch(c net.Conn, conn gossh.Conn, done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		case <-time.After(s.keepAlive):
		}
		if c.SetDeadline(time.Now().Add(time.Duration(s.keepAliveMax)*s.keepAlive)) != nil {
			return
		}
		// Any answer counts: clients refuse the request, as they do not know it.
		if _, _, err := conn.SendRequest("keepalive@openssh.com", true, nil); err != nil {
			return
		}
		if c.SetDeadline(time.Time{}) != nil {
			return
		}
	}
}

// handleConn runs the SSH protocol handshake and session loop for one TCP
// connection that [Server.admit] let in.
func (s *Server) handleConn(c net.Conn) {
	defer func() { <-s.conns }()
	defer c.Close()
	sshConn, chans, reqs, err := s.login(c)
	if err != nil {
		println("[ssh] handshake error:", err.Error())
		return
	}
	defer sshConn.Close()
	done := make(chan struct{})
	defer close(done)
	go s.watch(c, sshConn, done)
	println("[ssh] connection from", sshConn.RemoteAddr().String(), "user:", string(sshConn.User()))

	// Discard global requests (keepalive etc.).
	go gossh.DiscardRequests(reqs)

	// One goroutine per session channel supports concurrent sessions; each
	// ShellFunc call builds its own shell instance (no shared state).
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(gossh.UnknownChannelType, "unsupported channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			println("[ssh] channel accept error:", err.Error())
			return
		}
		go s.handleSession(ch, requests)
	}
}

// handleSession services one SSH "session" channel.  It processes channel
// requests (pty-req, shell, exec) and runs the shell for interactive sessions.
func (s *Server) handleSession(ch gossh.Channel, reqs <-chan *gossh.Request) {
	defer ch.Close()

	// Reply errors are ignored: a dead connection also closes reqs.
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			// Accept PTY requests (the client asked for a terminal emulator).
			// We don't actually set up a PTY — the shell does its own VT100
			// handling — but we must reply true so the client continues.
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "shell":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			// Run the shell; this blocks until the session ends.
			s.shellFn(ch)
			return

		case "exec":
			// Run a command directly (non-interactive).  For now route exec
			// through the shell too (the user sees output but no prompt).
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			s.shellFn(ch)
			return

		case "window-change":
			// Terminal resize — ignore; our shell has no concept of width.
			if req.WantReply {
				_ = req.Reply(false, nil)
			}

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// --- key management ---------------------------------------------------------

// load returns the value of key, or nil if the store has none.
func load(store KeyStore, key string) ([]byte, error) {
	v, err := store.Get(key)
	if errors.Is(err, cfgstore.ErrNotFound) {
		return nil, nil
	}
	return v, err
}

// loadPassword returns the stored SSH password or the default "admin".
func loadPassword(store KeyStore) (string, error) {
	v, err := load(store, keyPassword)
	if err != nil {
		return "", err
	}
	if len(v) == 0 {
		return "admin", nil
	}
	return string(v), nil
}

// loadAuthorizedKeys returns the list of authorized public keys from the store.
// Keys are stored one per line, base64-encoded (ssh.PublicKey.Marshal() output).
func loadAuthorizedKeys(store KeyStore) ([]gossh.PublicKey, error) {
	raw, err := load(store, keyAuthorizedKs)
	if err != nil {
		return nil, err
	}
	var keys []gossh.PublicKey
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Stored as base64(key.Marshal()) — decode and parse.
		decoded, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			println("[ssh] skipping malformed authorized key:", err.Error())
			continue
		}
		key, err := gossh.ParsePublicKey(decoded)
		if err != nil {
			println("[ssh] skipping invalid authorized key:", err.Error())
			continue
		}
		keys = append(keys, key)
	}
	return keys, nil
}
