package smtprelay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/citadel-ai-apps/citadel/internal/pkgvalidate"
)

// TenantHeader is added to every relayed message so an abuse report that
// reaches the platform names the tenant. A message that already carries it is
// refused rather than edited: a forged copy would point the report elsewhere.
const TenantHeader = "X-Citadel-Tenant"

// maxDataLine bounds one line of message content. RFC 5322 says 998; a little
// slack for mailers that fold late, none for a line meant to exhaust memory.
const maxDataLine = 8192

var errLineTooLong = errors.New("line too long")

type session struct {
	srv      *Server
	tenantID string
	src      netip.Addr
	conn     net.Conn
	r        *bufio.Reader
	w        *bufio.Writer

	greeted bool
	from    string
	rcpts   []string
}

func (s *session) reply(code int, msg string) {

	fmt.Fprintf(s.w, "%d %s\r\n", code, msg)
	_ = s.w.Flush()
}

func (s *session) reset() {

	s.from, s.rcpts = "", nil
}

// tenant re-resolves this session's source in the config now in force, so a
// revocation that lands mid-session takes effect on the next transaction.
func (s *session) tenant() (*Tenant, *Loaded, bool) {

	l := s.srv.cfg.Load()
	t, ok := l.Lookup(s.src)
	if !ok || t.TenantID != s.tenantID {

		return nil, l, false
	}
	return t, l, true
}

func (s *session) run(hostname string) {

	s.reply(220, hostname+" ESMTP citadel relay")
	for {

		_ = s.conn.SetReadDeadline(s.srv.now().Add(commandTimeout))
		line, err := readLine(s.r, maxLineBytes)
		if err != nil {

			if errors.Is(err, errLineTooLong) {

				s.reply(500, "5.5.2 line too long")
			}
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {

		case "EHLO":
			s.greeted = true
			s.reset()
			_, l, _ := s.tenant()
			fmt.Fprintf(s.w, "250-%s\r\n250-SIZE %d\r\n250-8BITMIME\r\n250 ENHANCEDSTATUSCODES\r\n", hostname, l.Limits.MaxMessageBytes)
			_ = s.w.Flush()
		case "HELO":
			s.greeted = true
			s.reset()
			s.reply(250, hostname)
		case "MAIL":
			s.mail(arg)
		case "RCPT":
			s.rcpt(arg)
		case "DATA":
			if !s.data() {

				return
			}
		case "RSET":
			s.reset()
			s.reply(250, "2.0.0 ok")
		case "NOOP":
			s.reply(250, "2.0.0 ok")
		case "QUIT":
			s.reply(221, "2.0.0 bye")
			return
		case "VRFY":
			s.reply(252, "2.5.0 cannot verify")
		case "STARTTLS", "AUTH":
			// Not offered. The tenant is identified by its address on a bridge
			// only it and the relay share a rule for; a credential would be one
			// more secret inside a container that runs hostile code.
			s.reply(502, "5.5.1 not offered: the relay identifies tenants by address")
		default:
			s.reply(500, "5.5.1 command not recognised")
		}
	}
}

func (s *session) mail(arg string) {

	if !s.greeted {

		s.reply(503, "5.5.1 say EHLO first")
		return
	}
	if s.from != "" {

		s.reply(503, "5.5.1 sender already given")
		return
	}
	t, l, ok := s.tenant()
	if !ok {

		s.srv.refuse(s.tenantID, ReasonUnknownSource, "revoked mid-session")
		s.reply(554, "5.7.1 this address may not use the relay")
		return
	}
	addr, params, ok := parsePath(arg, "FROM:")
	if !ok {

		s.reply(501, "5.5.4 syntax: MAIL FROM:<address>")
		return
	}
	for _, p := range params {

		k, v, _ := strings.Cut(p, "=")
		if strings.EqualFold(k, "SIZE") {

			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > l.Limits.MaxMessageBytes {

				s.srv.refuse(s.tenantID, ReasonSize, v)
				s.reply(552, "5.3.4 message exceeds the relay's size limit")
				return
			}
		}
	}
	if !senderAllowed(t, addr) {

		s.srv.refuse(s.tenantID, ReasonSender, addr)
		s.reply(550, fmt.Sprintf("5.7.1 %s is not a sender this tenant holds an smtp_relay grant for", printable(addr)))
		return
	}
	s.from = addr
	s.reply(250, "2.1.0 sender ok")
}

func (s *session) rcpt(arg string) {

	if s.from == "" {

		s.reply(503, "5.5.1 need MAIL first")
		return
	}
	_, l, _ := s.tenant()
	addr, _, ok := parsePath(arg, "TO:")
	if !ok || addr == "" {

		s.reply(501, "5.5.4 syntax: RCPT TO:<address>")
		return
	}
	if len(s.rcpts) >= l.Limits.MaxRecipients {

		s.srv.refuse(s.tenantID, ReasonRecipients, strconv.Itoa(len(s.rcpts)+1))
		s.reply(452, fmt.Sprintf("4.5.3 at most %d recipients per message", l.Limits.MaxRecipients))
		return
	}
	s.rcpts = append(s.rcpts, addr)
	s.reply(250, "2.1.5 recipient ok")
}

// data reads and relays one message. It returns false when the session must
// end (the stream is no longer in a known state).
func (s *session) data() bool {

	if s.from == "" || len(s.rcpts) == 0 {

		s.reply(503, "5.5.1 need MAIL and RCPT first")
		return true
	}
	defer s.reset()

	t, l, ok := s.tenant()
	if !ok {

		s.srv.refuse(s.tenantID, ReasonUnknownSource, "revoked mid-session")
		s.reply(554, "5.7.1 this address may not use the relay")
		return false
	}
	s.reply(354, "end data with <CR><LF>.<CR><LF>")
	_ = s.conn.SetReadDeadline(s.srv.now().Add(sessionTimeout))

	msg, tooBig, err := readData(s.r, l.Limits.MaxMessageBytes)
	if err != nil {

		if errors.Is(err, errLineTooLong) {

			s.srv.refuse(s.tenantID, ReasonMalformed, "line too long")
			s.reply(500, "5.5.2 line too long")
		}
		return false
	}
	if tooBig {

		s.srv.refuse(s.tenantID, ReasonSize, "")
		s.reply(552, "5.3.4 message exceeds the relay's size limit")
		return true
	}
	if reason, detail := checkHeaders(t, msg); reason != "" {

		s.srv.refuse(s.tenantID, reason, detail)
		if reason == ReasonHeaderFrom {

			s.reply(550, fmt.Sprintf("5.7.1 header address %s is not a sender this tenant holds an smtp_relay grant for", printable(detail)))

		} else {

			s.reply(550, "5.6.0 "+detail)
		}
		return true
	}
	if !s.srv.rate.reserve(s.tenantID, len(s.rcpts), l.Limits.RecipientsPerHour, s.srv.now()) {

		s.srv.refuse(s.tenantID, ReasonRate, strconv.Itoa(len(s.rcpts)))
		s.reply(450, fmt.Sprintf("4.7.0 over the relay's limit of %d recipients per hour", l.Limits.RecipientsPerHour))
		return true
	}

	out := make([]byte, 0, len(msg)+64)
	out = append(out, TenantHeader+": "+s.tenantID+"\r\n"...)
	out = append(out, msg...)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := s.srv.sender.Send(ctx, l.Upstream, l.Password, l.Hostname, s.from, s.rcpts, out); err != nil {

		s.srv.refuse(s.tenantID, ReasonUpstream, err.Error())
		var ue *UpstreamError
		if errors.As(err, &ue) && ue.Permanent {

			s.reply(554, "5.0.0 upstream refused the message: "+printable(ue.Msg))

		} else {

			s.reply(451, "4.4.0 upstream unavailable, try again later")
		}
		return true
	}
	s.srv.delivered(s.tenantID, s.from, len(s.rcpts), len(msg))
	s.reply(250, "2.0.0 accepted by the upstream")
	return true
}

func senderAllowed(t *Tenant, addr string) bool {

	for _, g := range t.Senders {

		if pkgvalidate.SMTPSenderAllows(g, addr) {

			return true
		}
	}
	return false
}

// checkHeaders holds the visible sender to the same grants as the envelope.
// The envelope is what the upstream authorises; the From: header is what the
// recipient reads, so a relay that checked only the envelope would let any
// tenant sign mail as anyone.
func checkHeaders(t *Tenant, msg []byte) (reason, detail string) {

	m, err := mail.ReadMessage(bytes.NewReader(msg))
	if err != nil {

		return ReasonMalformed, "message headers do not parse"
	}
	h := m.Header
	if len(h[TenantHeader]) > 0 {

		return ReasonMalformed, "message already carries " + TenantHeader
	}
	if len(h["From"]) != 1 {

		return ReasonMalformed, "message must carry exactly one From: header"
	}
	for _, field := range []string{"From", "Sender", "Resent-From", "Resent-Sender"} {

		if len(h[field]) == 0 {

			continue
		}
		if len(h[field]) > 1 {

			return ReasonMalformed, "message carries more than one " + field + ": header"
		}
		list, err := h.AddressList(field)
		if err != nil || len(list) == 0 {

			return ReasonMalformed, field + ": header does not parse"
		}
		for _, a := range list {

			addr := strings.ToLower(a.Address)
			if !senderAllowed(t, addr) {

				return ReasonHeaderFrom, addr
			}
		}
	}
	return "", ""
}

// parsePath reads "FROM:<a@b> PARAM=x" (or TO:). Source routes and anything
// but a plain mailbox are refused: the relay compares addresses as strings,
// and every alternative spelling of one is a way past that comparison.
func parsePath(arg, prefix string) (addr string, params []string, ok bool) {

	if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {

		return "", nil, false
	}
	rest := strings.TrimLeft(arg[len(prefix):], " ")
	if !strings.HasPrefix(rest, "<") {

		return "", nil, false
	}
	end := strings.IndexByte(rest, '>')
	if end < 0 {

		return "", nil, false
	}
	addr = strings.ToLower(rest[1:end])
	params = strings.Fields(rest[end+1:])
	if addr == "" {

		// The null reverse-path. Never a grantable sender; RCPT rejects it.
		return "", params, true
	}
	if strings.ContainsAny(addr, " \t\"\\:;,<>()[]") || strings.Count(addr, "@") != 1 ||
		strings.HasPrefix(addr, "@") || strings.HasSuffix(addr, "@") || len(addr) > 254 {

		return "", nil, false
	}
	return addr, params, true
}

// readLine reads one CRLF- (or LF-) terminated line without the terminator.
func readLine(r *bufio.Reader, max int) (string, error) {

	var buf []byte
	for {

		chunk, isPrefix, err := r.ReadLine()
		if err != nil {

			return "", err
		}
		buf = append(buf, chunk...)
		if len(buf) > max {

			// Drain the rest so the stream stays aligned if the caller goes on.
			for isPrefix {

				if _, isPrefix, err = r.ReadLine(); err != nil {

					break
				}
			}
			return "", errLineTooLong
		}
		if !isPrefix {

			return string(buf), nil
		}
	}
}

// readData reads a DATA body up to the terminating dot, undoing dot-stuffing
// and normalising line ends to CRLF. Past max bytes it keeps reading (so the
// session stays in step) but discards, and reports tooBig.
func readData(r *bufio.Reader, max int64) (msg []byte, tooBig bool, err error) {

	var out bytes.Buffer
	for {

		line, err := readLine(r, maxDataLine)
		if err != nil {

			return nil, false, err
		}
		if line == "." {

			break
		}
		if strings.HasPrefix(line, ".") {

			line = line[1:]
		}
		if tooBig {

			continue
		}
		if int64(out.Len()+len(line)+2) > max {

			tooBig = true
			out.Reset()
			continue
		}
		out.WriteString(line)
		out.WriteString("\r\n")
	}
	return out.Bytes(), tooBig, nil
}

// printable keeps a tenant-supplied string from injecting a second reply line.
func printable(s string) string {

	s = strings.Map(func(r rune) rune {

		if r < 0x20 || r == 0x7f {

			return -1
		}
		return r
	}, s)
	if len(s) > 200 {

		s = s[:200]
	}
	return s
}
