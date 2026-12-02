package smtprelay_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/citadel-ai-apps/citadel/internal/smtprelay"
)

// fakeSender records what would have gone upstream.
type fakeSender struct {
	mu   sync.Mutex
	sent []sent
	err  error
}

type sent struct {
	from  string
	rcpts []string
	msg   string
}

func (f *fakeSender) Send(_ context.Context, _ smtprelay.Upstream, _, _, from string, rcpts []string, msg []byte) error {

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {

		return f.err
	}
	f.sent = append(f.sent, sent{from, append([]string(nil), rcpts...), string(msg)})
	return nil
}

func (f *fakeSender) count() int {

	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func config(t *testing.T, tenantIP string, senders []string, mut func(*smtprelay.Config)) *smtprelay.Loaded {

	t.Helper()
	c := smtprelay.Config{
		Hostname: "relay.test", Listen: "127.0.0.1:0",
		Upstream: smtprelay.Upstream{Host: "upstream.test", Port: 587, TLS: smtprelay.TLSStartTLS},
		Limits:   smtprelay.Limits{RecipientsPerHour: 10, MaxRecipients: 3, MaxMessageBytes: 4096, MaxConnsPerTenant: 2},
		Tenants:  []smtprelay.Tenant{{TenantID: "t-acme", IP: tenantIP, Senders: senders, GrantIDs: []string{"g-1"}}},
	}
	if mut != nil {

		mut(&c)
	}
	raw, _ := json.Marshal(c)
	l, err := smtprelay.Parse(raw)
	if err != nil {

		t.Fatal(err)
	}
	return l
}

func start(t *testing.T, l *smtprelay.Loaded, s smtprelay.Sender) (*smtprelay.Server, string) {

	t.Helper()
	srv := smtprelay.NewServer(l, s, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {

		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go srv.Serve(ln)
	return srv, ln.Addr().String()
}

func message(from, to string) []byte {

	return []byte("From: " + from + "\r\nTo: " + to + "\r\nSubject: hi\r\n\r\nhello\r\n.leading dot\r\n")
}

// send is what PocketBase's mailer does with an empty username: no AUTH, and
// STARTTLS only if offered (it is not).
func send(addr, from string, to []string, msg []byte) error {

	return smtp.SendMail(addr, nil, from, to, msg)
}

func TestAGrantedSenderIsRelayedWithTheTenantHeader(t *testing.T) {

	f := &fakeSender{}
	_, addr := start(t, config(t, "127.0.0.1", []string{"noreply@acme.com"}, nil), f)

	if err := send(addr, "noreply@acme.com", []string{"user@example.org"}, message("Acme <noreply@acme.com>", "user@example.org")); err != nil {

		t.Fatal(err)
	}
	if f.count() != 1 {

		t.Fatalf("sent %d messages, want 1", f.count())
	}
	got := f.sent[0]
	if got.from != "noreply@acme.com" || len(got.rcpts) != 1 {

		t.Errorf("envelope = %q %v", got.from, got.rcpts)
	}
	if !strings.HasPrefix(got.msg, "X-Citadel-Tenant: t-acme\r\n") {

		t.Errorf("message does not start with the tenant header: %q", got.msg[:40])
	}
	if !strings.Contains(got.msg, "\r\n.leading dot\r\n") {

		t.Errorf("dot-stuffing was not undone: %q", got.msg)
	}
}

func TestADomainGrantAdmitsAnyMailboxOnIt(t *testing.T) {

	f := &fakeSender{}
	_, addr := start(t, config(t, "127.0.0.1", []string{"@acme.com"}, nil), f)

	if err := send(addr, "billing@acme.com", []string{"u@example.org"}, message("billing@acme.com", "u@example.org")); err != nil {

		t.Fatal(err)
	}
	if err := send(addr, "x@mail.acme.com", []string{"u@example.org"}, message("x@mail.acme.com", "u@example.org")); err == nil {

		t.Error("a subdomain sender was relayed under a domain grant")
	}
}

func TestEveryRefusalIsCountedAndNothingGoesUpstream(t *testing.T) {

	big := append(message("noreply@acme.com", "u@example.org"), []byte(strings.Repeat(strings.Repeat("y", 70)+"\r\n", 80))...)

	cases := []struct {
		name   string
		from   string
		to     []string
		msg    []byte
		reason string
		code   string
	}{
		{"envelope sender not granted", "ceo@bank.com", []string{"u@example.org"}, message("ceo@bank.com", "u@example.org"), smtprelay.ReasonSender, "550"},
		{"header From spoofed", "noreply@acme.com", []string{"u@example.org"}, message("CEO <ceo@bank.com>", "u@example.org"), smtprelay.ReasonHeaderFrom, "550"},
		{"Sender header spoofed", "noreply@acme.com", []string{"u@example.org"},
			[]byte("From: noreply@acme.com\r\nSender: ceo@bank.com\r\n\r\nx\r\n"), smtprelay.ReasonHeaderFrom, "550"},
		{"two From headers", "noreply@acme.com", []string{"u@example.org"},
			[]byte("From: noreply@acme.com\r\nFrom: ceo@bank.com\r\n\r\nx\r\n"), smtprelay.ReasonMalformed, "550"},
		{"forged tenant header", "noreply@acme.com", []string{"u@example.org"},
			[]byte("X-Citadel-Tenant: t-other\r\nFrom: noreply@acme.com\r\n\r\nx\r\n"), smtprelay.ReasonMalformed, "550"},
		{"too many recipients", "noreply@acme.com", []string{"a@x.org", "b@x.org", "c@x.org", "d@x.org"}, message("noreply@acme.com", "a@x.org"), smtprelay.ReasonRecipients, "452"},
		{"too large", "noreply@acme.com", []string{"u@example.org"}, big, smtprelay.ReasonSize, "552"},
	}

	for _, c := range cases {

		t.Run(c.name, func(t *testing.T) {

			f := &fakeSender{}
			srv, addr := start(t, config(t, "127.0.0.1", []string{"noreply@acme.com"}, nil), f)
			err := send(addr, c.from, c.to, c.msg)
			if err == nil || !strings.HasPrefix(err.Error(), c.code) {

				t.Fatalf("err = %v, want a %s reply", err, c.code)
			}
			if f.count() != 0 {

				t.Fatal("a refused message reached the upstream")
			}
			if got := srv.Stats()["t-acme"].Refused[c.reason]; got != 1 {

				t.Errorf("refused[%s] = %d, want 1 (%v)", c.reason, got, srv.Stats())
			}
		})
	}
}

func TestAnUnknownSourceIsRefusedAtTheGreeting(t *testing.T) {

	f := &fakeSender{}
	_, addr := start(t, config(t, "10.214.0.9", []string{"noreply@acme.com"}, nil), f)

	c, err := net.Dial("tcp", addr)
	if err != nil {

		t.Fatal(err)
	}
	defer c.Close()
	line, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.HasPrefix(line, "554 ") {

		t.Fatalf("greeting = %q, want 554", line)
	}
}

func TestAuthAndStartTLSAreNotOffered(t *testing.T) {

	_, addr := start(t, config(t, "127.0.0.1", []string{"noreply@acme.com"}, nil), &fakeSender{})
	c, err := smtp.Dial(addr)
	if err != nil {

		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Hello("tenant"); err != nil {

		t.Fatal(err)
	}
	for _, ext := range []string{"STARTTLS", "AUTH"} {

		if ok, _ := c.Extension(ext); ok {

			t.Errorf("%s is advertised", ext)
		}
	}
}

func TestTheHourlyRecipientLimitTrips(t *testing.T) {

	f := &fakeSender{}
	srv, addr := start(t, config(t, "127.0.0.1", []string{"noreply@acme.com"}, func(c *smtprelay.Config) {

		c.Limits.RecipientsPerHour = 4
	}), f)

	to := []string{"a@x.org", "b@x.org", "c@x.org"}
	if err := send(addr, "noreply@acme.com", to, message("noreply@acme.com", "a@x.org")); err != nil {

		t.Fatal(err)
	}
	err := send(addr, "noreply@acme.com", to[:2], message("noreply@acme.com", "a@x.org"))
	if err == nil || !strings.HasPrefix(err.Error(), "450") {

		t.Fatalf("err = %v, want 450", err)
	}
	if err := send(addr, "noreply@acme.com", to[:1], message("noreply@acme.com", "a@x.org")); err != nil {

		t.Fatalf("one more recipient within the limit: %v", err)
	}
	if srv.Stats()["t-acme"].Refused[smtprelay.ReasonRate] != 1 || f.count() != 2 {

		t.Errorf("stats = %+v, sent = %d", srv.Stats(), f.count())
	}
}

func TestAReloadRevokesASenderForTheNextTransaction(t *testing.T) {

	f := &fakeSender{}
	srv, addr := start(t, config(t, "127.0.0.1", []string{"noreply@acme.com"}, nil), f)
	srv.Reload(config(t, "127.0.0.1", []string{"other@acme.com"}, nil))

	if err := send(addr, "noreply@acme.com", []string{"u@x.org"}, message("noreply@acme.com", "u@x.org")); err == nil {

		t.Fatal("a revoked sender was relayed after reload")
	}
	srv.Reload(config(t, "10.0.0.9", []string{"noreply@acme.com"}, nil))
	if err := send(addr, "noreply@acme.com", []string{"u@x.org"}, message("noreply@acme.com", "u@x.org")); err == nil {

		t.Fatal("a tenant removed from the config was relayed after reload")
	}
}

func TestUpstreamRefusalsReachTheTenant(t *testing.T) {

	f := &fakeSender{err: &smtprelay.UpstreamError{Code: 550, Msg: "sender domain not verified", Permanent: true}}
	_, addr := start(t, config(t, "127.0.0.1", []string{"noreply@acme.com"}, nil), f)
	err := send(addr, "noreply@acme.com", []string{"u@x.org"}, message("noreply@acme.com", "u@x.org"))
	if err == nil || !strings.HasPrefix(err.Error(), "554") || !strings.Contains(err.Error(), "not verified") {

		t.Fatalf("err = %v", err)
	}

	f.err = fmt.Errorf("dial upstream: connection refused")
	err = send(addr, "noreply@acme.com", []string{"u@x.org"}, message("noreply@acme.com", "u@x.org"))
	if err == nil || !strings.HasPrefix(err.Error(), "451") {

		t.Fatalf("err = %v, want 451", err)
	}
}

func TestConcurrentSessionsPerTenantAreCapped(t *testing.T) {

	_, addr := start(t, config(t, "127.0.0.1", []string{"noreply@acme.com"}, nil), &fakeSender{})
	var held []net.Conn
	defer func() {

		for _, c := range held {

			c.Close()
		}
	}()
	for i := range 2 {

		c, err := net.Dial("tcp", addr)
		if err != nil {

			t.Fatal(err)
		}
		held = append(held, c)
		if line, _ := bufio.NewReader(c).ReadString('\n'); !strings.HasPrefix(line, "220") {

			t.Fatalf("session %d greeting = %q", i, line)
		}
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {

		t.Fatal(err)
	}
	defer c.Close()
	if line, _ := bufio.NewReader(c).ReadString('\n'); !strings.HasPrefix(line, "421") {

		t.Fatalf("third session greeting = %q, want 421", line)
	}
}

func TestTheParserRefusesUnsafeConfigs(t *testing.T) {

	base := `{"hostname":"r","listen":":2525","upstream":{"host":"u","port":587,"tls":"%s"%s},
	  "limits":{"recipients_per_hour":1,"max_recipients":1,"max_message_bytes":1},"tenants":[%s]}`
	bad := map[string]string{
		"credentials without TLS": fmt.Sprintf(base, "none", `,"username":"x"`, ""),
		"unknown tls mode":        fmt.Sprintf(base, "maybe", "", ""),
		"duplicate address": fmt.Sprintf(base, "starttls", "",
			`{"tenant_id":"a","ip":"10.0.0.3","senders":["@a.com"]},{"tenant_id":"b","ip":"10.0.0.3","senders":["@b.com"]}`),
		"tenant with no sender": fmt.Sprintf(base, "starttls", "", `{"tenant_id":"a","ip":"10.0.0.3","senders":[]}`),
		"unknown field":         strings.Replace(fmt.Sprintf(base, "starttls", "", ""), `"hostname"`, `"open_relay":true,"hostname"`, 1),
	}
	for name, raw := range bad {

		if _, err := smtprelay.Parse([]byte(raw)); err == nil {

			t.Errorf("%s: parsed", name)
		}
	}
}

func TestTheManagerAnswersOnlyItsAllowedSource(t *testing.T) {

	srv := smtprelay.NewServer(config(t, "127.0.0.1", []string{"noreply@acme.com"}, nil), &fakeSender{}, nil)
	h := smtprelay.NewManager(srv, netip.MustParseAddr("10.214.0.1"), time.Now)

	req := httptest.NewRequest(http.MethodGet, "/config", nil)
	req.RemoteAddr = "10.214.0.5:4000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {

		t.Fatalf("tenant source: %d, want 403", rec.Code)
	}

	req.RemoteAddr = "10.214.0.1:4000"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var live smtprelay.LiveConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &live); err != nil || len(live.Tenants) != 1 || live.SHA256 == "" {

		t.Fatalf("config = %s (%v)", rec.Body, err)
	}
	if strings.Contains(rec.Body.String(), "password") {

		t.Error("the manager serves a password field")
	}
}

// TestNetSenderStartTLSAndAuth runs the real upstream client against a sink
// that offers STARTTLS and AUTH PLAIN, and one that does not offer STARTTLS.
func TestNetSenderStartTLSAndAuth(t *testing.T) {

	cert, pool := selfSigned(t)
	sink := startSink(t, &tls.Config{Certificates: []tls.Certificate{cert}})

	_, port, _ := net.SplitHostPort(sink.addr)
	up := smtprelay.Upstream{Host: "localhost", TLS: smtprelay.TLSStartTLS, Username: "relay"}
	fmt.Sscan(port, &up.Port)

	ns := smtprelay.NetSender{RootCAs: pool}
	err := ns.Send(context.Background(), up, "s3cret", "relay.test", "noreply@acme.com", []string{"u@x.org"}, []byte("From: noreply@acme.com\r\n\r\nhi\r\n"))
	if err != nil {

		t.Fatal(err)
	}
	if !sink.sawTLS || sink.auth == "" || !strings.Contains(sink.data, "hi") {

		t.Errorf("sink: tls=%v auth=%q data=%q", sink.sawTLS, sink.auth, sink.data)
	}

	plain := startSink(t, nil)
	_, port, _ = net.SplitHostPort(plain.addr)
	fmt.Sscan(port, &up.Port)
	if err := ns.Send(context.Background(), up, "s3cret", "relay.test", "noreply@acme.com", []string{"u@x.org"}, []byte("x\r\n")); err == nil {

		t.Fatal("credentials were sent to an upstream that offers no STARTTLS")
	}
	if plain.auth != "" {

		t.Fatal("the password crossed a plaintext session")
	}
}

type sink struct {
	addr   string
	mu     sync.Mutex
	sawTLS bool
	auth   string
	data   string
}

// startSink is a minimal upstream: enough SMTP for net/smtp's client.
func startSink(t *testing.T, tlsConf *tls.Config) *sink {

	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {

		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &sink{addr: ln.Addr().String()}
	go func() {

		for {

			c, err := ln.Accept()
			if err != nil {

				return
			}
			go s.serve(c, tlsConf)
		}
	}()
	return s
}

func (s *sink) serve(c net.Conn, tlsConf *tls.Config) {

	defer c.Close()
	r, w := bufio.NewReader(c), c
	fmt.Fprint(w, "220 sink\r\n")
	secure := false
	for {

		line, err := r.ReadString('\n')
		if err != nil {

			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch verb {

		case "EHLO":
			fmt.Fprint(w, "250-sink\r\n")
			if tlsConf != nil && !secure {

				fmt.Fprint(w, "250-STARTTLS\r\n")
			}
			fmt.Fprint(w, "250 AUTH PLAIN\r\n")
		case "STARTTLS":
			fmt.Fprint(w, "220 go\r\n")
			tc := tls.Server(c, tlsConf)
			if err := tc.Handshake(); err != nil {

				return
			}
			c, w, r, secure = tc, tc, bufio.NewReader(tc), true
			s.mu.Lock()
			s.sawTLS = true
			s.mu.Unlock()
		case "AUTH":
			s.mu.Lock()
			s.auth = line
			s.mu.Unlock()
			fmt.Fprint(w, "235 ok\r\n")
		case "MAIL", "RCPT":
			fmt.Fprint(w, "250 ok\r\n")
		case "DATA":
			fmt.Fprint(w, "354 go\r\n")
			var b strings.Builder
			for {

				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {

					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.data = b.String()
			s.mu.Unlock()
			fmt.Fprint(w, "250 queued\r\n")
		case "QUIT":
			fmt.Fprint(w, "221 bye\r\n")
			return
		default:
			fmt.Fprint(w, "250 ok\r\n")
		}
	}
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {

	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {

		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {

		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}
