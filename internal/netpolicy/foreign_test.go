package netpolicy

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// specLine renders a Rule the way `iptables -S` prints it, closely enough for
// the comment and flag parsing ForeignRules relies on.
func specLine(r Rule) string {

	return "-A " + r.Chain + " " + strings.Join(r.Spec, " ") + " -m comment --comment " + strconv.Quote(r.Comment)
}

// cleanHost is a fake whose chains hold exactly what this release writes.
func cleanHost(t *testing.T) (*fakeIpt, *Manager) {

	t.Helper()
	f := &fakeIpt{specOut: map[string]string{}}
	m := testManager(t, f)
	m.cfg = relayConfig()
	host, err := hostProtectRules(m.cfg)
	if err != nil {

		t.Fatal(err)
	}
	du, err := dockerUserRules(m.cfg)
	if err != nil {

		t.Fatal(err)
	}
	relay, _, _ := smtpRelayAddr(m.cfg)
	for _, r := range append(append(host, du...), smtpRelayReplyRule(m.cfg, relay)) {

		bin := "iptables"
		if r.V6 {

			bin = "ip6tables"
		}
		f.specOut[bin+" "+r.Chain] += specLine(r) + "\n"
	}
	return f, m
}

func add(f *fakeIpt, chain string, lines ...string) {

	for _, l := range lines {

		f.specOut["iptables "+chain] += l + "\n"
	}
}

func TestAHostWithOnlyThePlatformsRulesHasNoForeignRules(t *testing.T) {

	f, m := cleanHost(t)
	add(f, ChainDockerUser, dockerDefaultReturn)
	add(f, ChainInput, "-A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT", "-A INPUT ! -i br-t-+ -j ACCEPT")
	tenant := SMTPAcceptRule("demo", "g-1", mustAddr("10.214.0.3"), mustAddr("10.214.0.254"), 2525)
	add(f, ChainDockerUser, specLine(tenant))
	got, err := m.ForeignRules()
	if err != nil || len(got) != 0 {

		t.Fatalf("foreign = %v, %v; want none", got, err)
	}
}

// The case that motivated the check: nothing else reads an untagged rule, and
// this one gives the relay every destination, private ranges included.
func TestAnUntaggedAcceptInDockerUserIsForeign(t *testing.T) {

	f, m := cleanHost(t)
	add(f, ChainDockerUser, "-A DOCKER-USER -s 10.214.0.254/32 -j ACCEPT")
	got, err := m.ForeignRules()
	if err != nil || len(got) != 1 || got[0].Spec != "-A DOCKER-USER -s 10.214.0.254/32 -j ACCEPT" {

		t.Fatalf("foreign = %v, %v", got, err)
	}
}

// -C finds the platform's own copy and is satisfied; the wider one beside it
// under the same comment is what nobody else would see.
func TestASecondCopyOfATenantRuleIsForeign(t *testing.T) {

	f, m := cleanHost(t)
	tenant := SMTPAcceptRule("demo", "g-1", mustAddr("10.214.0.3"), mustAddr("10.214.0.254"), 2525)
	wide := Rule{Chain: ChainDockerUser, Spec: []string{"-s", "10.214.0.3/32", "-j", "ACCEPT"}, Comment: tenant.Comment}
	add(f, ChainDockerUser, specLine(tenant), specLine(wide))
	got, err := m.ForeignRules()
	if err != nil || len(got) != 2 {

		t.Fatalf("foreign = %v, %v; want both copies", got, err)
	}
}

func TestAnExtraCopyOfAPlatformDenyIsForeign(t *testing.T) {

	f, m := cleanHost(t)
	forged := Rule{Chain: ChainDockerUser, Spec: []string{"-s", "10.214.0.254/32", "-j", "ACCEPT"}, Comment: tagSMTPRelayOut}
	add(f, ChainDockerUser, specLine(forged))
	got, err := m.ForeignRules()
	if err != nil || len(got) != 4 {

		t.Fatalf("foreign = %v, %v; want the 4 relay-out lines", got, err)
	}
	if !strings.Contains(got[0].Reason, "the platform writes 3") {

		t.Fatalf("reason = %q", got[0].Reason)
	}
}

func TestAnUnknownPlatformTagIsForeign(t *testing.T) {

	f, m := cleanHost(t)
	add(f, ChainDockerUser, `-A DOCKER-USER -j ACCEPT -m comment --comment "v2p platform allow=everything"`)
	got, err := m.ForeignRules()
	if err != nil || len(got) != 1 || !strings.Contains(got[0].Reason, "never writes") {

		t.Fatalf("foreign = %v, %v", got, err)
	}
}

// INV-13: an accept above the host-protection drop for a platform bridge.
func TestAnUntaggedInputAcceptForAPlatformBridgeIsForeign(t *testing.T) {

	f, m := cleanHost(t)
	add(f, ChainInput, "-A INPUT -i br-t-demo -j ACCEPT", "-A INPUT -i br-v2p-egr -p udp -j ACCEPT", "-A INPUT -i br-t-demo -j DROP")
	got, err := m.ForeignRules()
	if err != nil || len(got) != 2 {

		t.Fatalf("foreign = %v, %v; want the two accepts", got, err)
	}
}

func TestSpecComment(t *testing.T) {

	for in, want := range map[string]string{
		`-A X -j DROP -m comment --comment "v2p platform conntrack"`: "v2p platform conntrack",
		`-A X -m comment --comment plain -j DROP`:                    "plain",
		`-A X -m comment --comment "a \"q\" b" -j DROP`:              `a "q" b`,
		`-A X -j DROP`: "",
	} {

		if got := specComment(in); got != want {

			t.Fatalf("specComment(%q) = %q, want %q", in, got, want)
		}
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
