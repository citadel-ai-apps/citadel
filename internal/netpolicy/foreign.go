package netpolicy

import (
	"fmt"
	"sort"
	"strings"
)

// Foreign is a live rule the platform did not write: untagged in a chain the
// platform owns the meaning of, or one copy too many of a rule it did write.
type Foreign struct {
	Chain  string `json:"chain"`
	V6     bool   `json:"v6"`
	Spec   string `json:"spec"`
	Reason string `json:"reason"`
}

func (f Foreign) String() string {

	fam := "v4"
	if f.V6 {

		fam = "v6"
	}
	return fmt.Sprintf("%s (%s): %s", f.Reason, fam, f.Spec)
}

// dockerDefaultReturn is the one untagged rule Docker itself writes into
// DOCKER-USER (releases before 28 append it; later ones leave the chain empty).
const dockerDefaultReturn = "-A " + ChainDockerUser + " -j RETURN"

// ForeignRules reports rules nobody accountable wrote (§14.5, INV-19).
//
// Every other check is blind to them. Observe and UnbackedRules read only
// tagged rules; EnsurePlatformRules and EnsureTenantRules ask `-C` whether the
// platform's own spec is present, which a second, wider copy under the same
// comment does not disturb; AssertOrder skips untagged rules. So an untagged
// `-s <relay> -j ACCEPT` above the relay's out-denies, or a tenant accept
// re-written with no destination, would be in force with nothing noticing.
//
// Reported:
//
//   - any untagged rule in DOCKER-USER except Docker's own bare RETURN. Every
//     rule in that chain decides what a container may reach;
//   - an untagged INPUT rule that admits traffic arriving on a platform bridge
//     (INV-13): the host-protection drop is only as good as what sits above it.
//     Other untagged INPUT rules are the host's business (ufw, cloud images);
//   - a platform comment present more often than this release writes it, or
//     one it does not write at all;
//   - a tenant or rehearsal comment present more than once: each is written
//     once, so the other copy is somebody else's.
//
// Never removed. Like an unbacked rule, it is evidence; a self-healing loop
// would hide a recurring intrusion. Call after EnsurePlatformRules, which
// removes the duplicates it can account for itself.
func (m *Manager) ForeignRules() ([]Foreign, error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	want, err := platformCounts(m)
	if err != nil {

		return nil, err
	}
	var out []Foreign
	for _, chain := range []string{ChainDockerUser, ChainInput} {

		for _, v6 := range []bool{false, true} {

			specs, err := m.ipt.specs(chain, v6)
			if err != nil {

				if v6 {

					continue // best-effort, as everywhere else on the v6 path
				}
				return nil, err
			}
			out = append(out, foreignIn(chain, v6, specs, want, m.cfg.EgressBridge)...)
		}
	}
	return out, nil
}

type ruleKey struct {
	chain   string
	v6      bool
	comment string
}

// platformCounts is how many times this release writes each platform comment,
// per chain and family.
func platformCounts(m *Manager) (map[ruleKey]int, error) {

	host, err := hostProtectRules(m.cfg)
	if err != nil {

		return nil, err
	}
	du, err := dockerUserRules(m.cfg)
	if err != nil {

		return nil, err
	}
	rules := append(host, du...)
	if relay, enabled, err := smtpRelayAddr(m.cfg); err != nil {

		return nil, err

	} else if enabled {

		rules = append(rules, smtpRelayReplyRule(m.cfg, relay))
	}
	want := map[ruleKey]int{}
	for _, r := range rules {

		want[ruleKey{r.Chain, r.V6, r.Comment}]++
	}
	return want, nil
}

func foreignIn(chain string, v6 bool, specs []string, want map[ruleKey]int, egressBridge string) []Foreign {

	var out []Foreign
	byComment := map[string][]string{}
	for _, s := range specs {

		comment := specComment(s)
		_, ours := ParseTag(comment)
		if !ours {

			if reason := untaggedReason(chain, s, egressBridge); reason != "" {

				out = append(out, Foreign{Chain: chain, V6: v6, Spec: s, Reason: reason})
			}
			continue
		}
		byComment[comment] = append(byComment[comment], s)
	}
	comments := make([]string, 0, len(byComment))
	for c := range byComment {

		comments = append(comments, c)
	}
	sort.Strings(comments)
	for _, c := range comments {

		lines := byComment[c]
		fields, _ := ParseTag(c)
		limit := 1
		if _, platform := fields["platform"]; platform {

			limit = want[ruleKey{chain, v6, c}]

		} else if fields["tenant"] == "" && fields["rehearsal"] == "" {

			limit = 0
		}
		if len(lines) <= limit {

			continue
		}
		reason := fmt.Sprintf("%d rules carry %q; the platform writes %d", len(lines), c, limit)
		if limit == 0 {

			reason = fmt.Sprintf("tagged %q, which this release never writes", c)
		}
		for _, s := range lines {

			out = append(out, Foreign{Chain: chain, V6: v6, Spec: s, Reason: reason})
		}
	}
	return out
}

// untaggedReason says why an untagged rule matters, or "" when it does not.
func untaggedReason(chain, spec, egressBridge string) string {

	switch chain {

	case ChainDockerUser:
		if spec == dockerDefaultReturn {

			return ""
		}
		return "untagged rule in " + ChainDockerUser
	case ChainInput:
		in, negated := specValue(spec, "-i")
		if in == "" || negated {

			return ""
		}
		if !strings.HasPrefix(in, "br-t-") && (egressBridge == "" || in != egressBridge) {

			return ""
		}
		if t, _ := specValue(spec, "-j"); t == "DROP" || t == "REJECT" {

			return ""
		}
		return "untagged INPUT rule admitting traffic from platform bridge " + in
	}
	return ""
}

// specValue returns the value after flag in an `iptables -S` line, and whether
// the flag was negated.
func specValue(spec, flag string) (string, bool) {

	f := strings.Fields(spec)
	for i := 0; i+1 < len(f); i++ {

		if f[i] == flag {

			return f[i+1], i > 0 && f[i-1] == "!"
		}
	}
	return "", false
}

// specComment extracts the --comment of an `iptables -S` line. iptables quotes
// a comment containing spaces and escapes quotes inside it.
func specComment(spec string) string {

	const flag = "--comment "
	i := strings.Index(spec, flag)
	if i < 0 {

		return ""
	}
	rest := spec[i+len(flag):]
	if !strings.HasPrefix(rest, `"`) {

		if j := strings.IndexByte(rest, ' '); j >= 0 {

			return rest[:j]
		}
		return rest
	}
	var b strings.Builder
	for k := 1; k < len(rest); k++ {

		switch rest[k] {

		case '\\':
			if k+1 < len(rest) {

				k++
				b.WriteByte(rest[k])
			}
		case '"':
			return b.String()
		default:
			b.WriteByte(rest[k])
		}
	}
	return b.String()
}
