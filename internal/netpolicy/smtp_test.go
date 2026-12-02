package netpolicy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/citadel-ai-apps/citadel/internal/config"
)

func relayConfig() config.Config {

	cfg := egressConfig()
	cfg.SMTPRelay = config.SMTPRelay{UpstreamHost: "smtp.mailer.example", UpstreamPort: 587, ListenPort: 2525, ManagerPort: 2526}
	return cfg
}

// The relay takes the top of the subnet so that turning it on moved no tenant
// already holding an address at the bottom, and the allocator never hands it
// out, whether or not the relay is on.
func TestTheRelayAddressIsReservedAtTheTop(t *testing.T) {

	pool := netip.MustParsePrefix("10.214.0.0/24")
	relay, err := SMTPRelayIP(pool)
	if err != nil || relay != netip.MustParseAddr("10.214.0.254") {

		t.Fatalf("relay = %s, %v", relay, err)
	}

	small := netip.MustParsePrefix("10.214.0.0/29") // .3–.5 tenants, .6 relay
	var taken []netip.Addr
	for {

		a, err := AllocateEgressIP(small, taken)
		if err != nil {

			break
		}
		if a == netip.MustParseAddr("10.214.0.6") {

			t.Fatal("the relay's address was allocated to a tenant")
		}
		taken = append(taken, a)
	}
	if len(taken) != 3 {

		t.Fatalf("allocated %v, want three tenant addresses", taken)
	}
}

func TestWithTheRelayOnTheBypassExemptsItAndItsOutRulesAreDenies(t *testing.T) {

	rules, err := dockerUserRules(relayConfig())
	if err != nil {

		t.Fatal(err)
	}
	bypass, firstCIDR := -1, -1
	var outs []int
	for i, r := range rules {

		switch {

		case r.Comment == tagEgressBypass:
			bypass = i
		case r.Comment == tagSMTPRelayOut:
			outs = append(outs, i)
			if !r.IsDrop() {

				t.Fatalf("relay out rule %v is not a deny; an accept would skip the private-range denies", r.Spec)
			}
		case strings.Contains(r.Comment, "deny=") && firstCIDR < 0:
			firstCIDR = i
		}
	}
	want := "-i br-v2p-egr ! -o br-v2p-egr ! -s 10.214.0.2 -m iprange ! --src-range 10.214.0.254-10.214.0.254 -j DROP"
	if got := strings.Join(rules[bypass].Spec, " "); got != want {

		t.Fatalf("bypass = %q, want %q", got, want)
	}
	if len(outs) != 3 || outs[0] < bypass || outs[len(outs)-1] > firstCIDR {

		t.Fatalf("relay out rules at %v, bypass %d, first CIDR deny %d", outs, bypass, firstCIDR)
	}
	// DNS stays open (Docker's embedded resolver forwards from the relay's
	// netns), TCP only to DNS and the upstream, nothing that is neither.
	for i, want := range []string{
		"-s 10.214.0.254 -p udp ! --dport 53 -j DROP",
		"-s 10.214.0.254 -p tcp -m multiport ! --dports 53,587 -j DROP",
		"-s 10.214.0.254 ! -p tcp -m conntrack ! --ctproto udp -j DROP",
	} {

		if joined := strings.Join(rules[outs[i]].Spec, " "); !strings.HasSuffix(joined, want) {

			t.Fatalf("relay out rule %d = %q, want suffix %q", i, joined, want)
		}
	}
	for _, r := range rules {

		if !r.IsDrop() && strings.Contains(strings.Join(r.Spec, " "), "10.214.0.254") {

			t.Fatalf("an accept names the relay: %v", r.Spec)
		}
	}
}

func TestWithTheRelayOffNothingChanges(t *testing.T) {

	rules, err := dockerUserRules(egressConfig())
	if err != nil {

		t.Fatal(err)
	}
	for _, r := range rules {

		if r.Comment == tagSMTPRelayOut || strings.Contains(strings.Join(r.Spec, " "), "iprange") {

			t.Fatalf("relay off, but %v was rendered", r)
		}
	}
	stale, err := staleSMTPRules(egressConfig())
	if err != nil || len(stale) != 1 || !strings.Contains(strings.Join(stale[0].Spec, " "), "iprange") {

		t.Fatalf("relay off: stale = %v, %v; want the relay-exempting bypass", stale, err)
	}
	stale, _ = staleSMTPRules(relayConfig())
	if len(stale) != 1 || strings.Contains(strings.Join(stale[0].Spec, " "), "iprange") {

		t.Fatalf("relay on: stale = %v; want the plain bypass", stale)
	}
}

func TestTenantRulesCarryOneRelayAcceptPerSMTPGrant(t *testing.T) {

	in := Ingress{EdgeIP: netip.MustParseAddr("10.213.1.2"), TenantIP: netip.MustParseAddr("10.213.1.3")}
	eg := &EgressBinding{
		TenantIP: netip.MustParseAddr("10.214.0.3"), ProxyIP: netip.MustParseAddr("10.214.0.2"), Port: 3128,
		RelayIP: netip.MustParseAddr("10.214.0.254"), RelayPort: 2525, SMTPGrantIDs: []string{"g-m1", "g-m2"},
	}
	rules := TenantRules("t-1", "acme", in, eg)
	var accepts []Rule
	for _, r := range rules {

		if strings.Contains(r.Comment, "via=smtp") {

			accepts = append(accepts, r)
		}
	}
	if len(accepts) != 2 {

		t.Fatalf("relay accepts = %v", accepts)
	}
	if got := strings.Join(accepts[0].Spec, " "); got != "-s 10.214.0.3 -d 10.214.0.254 -p tcp --dport 2525 -j ACCEPT" {

		t.Fatalf("relay accept = %q", got)
	}
	fields, _ := ParseTag(accepts[0].Comment)
	if fields["grant"] != "g-m1" || fields["tenant"] != "t-1" {

		t.Fatalf("tag fields = %v", fields)
	}
	if last := rules[len(rules)-1]; !last.IsDrop() {

		t.Fatalf("the tenant's default deny is not last: %v", last)
	}
	// SMTP grants alone still put the tenant behind its default deny.
	eg.GrantIDs = nil
	if rules := TenantRules("t-1", "acme", in, eg); !rules[len(rules)-1].IsDrop() {

		t.Fatal("a tenant with only smtp grants has no default deny")
	}
}

func TestTheRelayReplyAcceptLandsAboveTheEgressDrop(t *testing.T) {

	f := &fakeIpt{}
	m := testManager(t, f)
	m.cfg = relayConfig()
	if _, err := m.EnsurePlatformRules(true); err != nil {

		t.Fatal(err)
	}
	input := parseListing(f.listings["iptables INPUT"])
	accept, drop := -1, -1
	for i, l := range input {

		if strings.Contains(l, tagHostProtectSMTPReplies) && accept < 0 {

			accept = i
		}
		if strings.Contains(l, tagHostProtectEgress) && drop < 0 {

			drop = i
		}
	}
	if accept < 0 || drop < 0 || accept > drop {

		t.Fatalf("INPUT: accept at %d, egress drop at %d:\n%s", accept, drop, strings.Join(input, "\n"))
	}
}

// An upgrade from the two-rule shape (non-TCP, TCP off the upstream port) must
// not leave the old non-TCP deny in place: it drops the relay's DNS.
func TestOldRelayOutRulesAreReplacedOnUpgrade(t *testing.T) {

	f := &fakeIpt{}
	m := testManager(t, f)
	m.cfg = relayConfig()
	old := fmt.Sprintf("%-10s all  --  *      *       0.0.0.0/0            0.0.0.0/0            /* %s */", "DROP", tagSMTPRelayOut)
	f.listings = map[string]string{"iptables " + ChainDockerUser: listing(ChainDockerUser, old, old)}
	changes, err := m.EnsurePlatformRules(false)
	if err != nil {

		t.Fatal(err)
	}
	extra := false
	for _, c := range changes {

		extra = extra || (c.Extra && c.Rule.Comment == tagSMTPRelayOut)
	}
	if !extra {

		t.Fatalf("the rewrite was not reported as an Extra change: %+v", changes)
	}
	n := 0
	for _, l := range parseListing(f.listings["iptables "+ChainDockerUser]) {

		if strings.Contains(l, tagSMTPRelayOut) {

			n++
		}
	}
	if n != 3 {

		t.Fatalf("relay out rules after upgrade = %d, want 3", n)
	}
}
