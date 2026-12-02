#!/usr/bin/env bash
# The SMTP relay (design §9.7): the one SMTP destination a tenant may reach,
# and only with an approved smtp_relay grant.
#
# What this asserts, from the host's side:
#   - the relay runs as the platform container §9.7 describes: runc, no
#     capability added, read-only rootfs, non-root, nothing published;
#   - the firewall shapes of §9.5: the bypass deny exempts the relay, the relay's
#     own way out is three denies (never an accept, which would skip the private
#     ranges), and its reply accept sits above the egress bridge's INPUT drop;
#   - the relay can resolve names: Docker's embedded resolver forwards from the
#     relay's netns, so a deny on DNS is a relay that never reaches its upstream;
#   - an address on the egress network that holds no grant gets no SMTP session;
#   - the manager answers the host and nobody else;
#   - with SLUG holding an approved sender (run-all.sh grants one), the relay
#     admits that sender and refuses any other, and a grant-tagged via=smtp
#     accept is in DOCKER-USER.
#
#   SLUG=demo hack/in-vm.sh bash test/netprobe/16-smtp-relay.sh
. "$(dirname "$0")/lib.sh"
require_root; require_docker

SLUG="${SLUG:-demo}"
EGRESS_NET="${EGRESS_NET:-v2p-egress}"
EGRESS_BRIDGE="${EGRESS_BRIDGE:-br-v2p-egr}"
RELAY="${RELAY:-citadel-smtp}"
RELAY_PORT="${RELAY_PORT:-2525}"
MGR_PORT="${MGR_PORT:-2526}"
SENDER="${SMTP_SENDER:-}"

trap np_cleanup EXIT

docker inspect "$RELAY" >/dev/null 2>&1 ||
    np_skip "no $RELAY container: the relay is off (smtp_relay.upstream_host unset) or its image is not built (make relay-image)"

RELAY_IP="$(docker inspect -f "{{with index .NetworkSettings.Networks \"$EGRESS_NET\"}}{{.IPAddress}}{{end}}" "$RELAY")"
[ -n "$RELAY_IP" ] || { fail "$RELAY is not on $EGRESS_NET"; np_summary; }

# ── the container ────────────────────────────────────────────────────────────
inspect() { docker inspect -f "$1" "$RELAY"; }
is_runc()     { [ "$(inspect '{{.HostConfig.Runtime}}')" = runc ]; }
adds_none()   { [ "$(inspect '{{len .HostConfig.CapAdd}}')" = 0 ]; }
drops_all()   { inspect '{{.HostConfig.CapDrop}}' | grep -q ALL; }
ro_rootfs()   { [ "$(inspect '{{.HostConfig.ReadonlyRootfs}}')" = true ]; }
non_root()    { local u; u="$(inspect '{{.Config.User}}')"; [ -n "$u" ] && [ "${u%%:*}" != 0 ] && [ "${u%%:*}" != root ]; }
publishes()   { docker port "$RELAY" | grep -q .; }
ro_config()   { inspect '{{range .Mounts}}{{.Destination}}:{{.RW}} {{end}}' | grep -q '/etc/citadel-smtp:false'; }
expect_ok  "the relay runs under runc, not as a tenant" is_runc
expect_ok  "the relay adds no capability" adds_none
expect_ok  "the relay drops every capability" drops_all
expect_ok  "the relay's root filesystem is read-only" ro_rootfs
expect_ok  "the relay runs as a non-root UID" non_root
expect_err "the relay publishes no host port" publishes
expect_ok  "the relay's config is mounted read-only" ro_config
note "relay $RELAY_IP:$RELAY_PORT ($(inspect '{{.Config.Image}}'))"

# ── the firewall shapes ──────────────────────────────────────────────────────
DU="$(iptables -S DOCKER-USER)"
bypass_exempts_relay() { printf '%s\n' "$DU" | grep -F 'deny=egress-bypass' | grep -qF -- "--src-range $RELAY_IP-$RELAY_IP"; }
expect_ok "the bypass deny exempts the relay" bypass_exempts_relay
relay_out_denies() { [ "$(printf '%s\n' "$DU" | grep -F 'deny=smtp-relay-out' | grep -c -- '-j DROP')" = 3 ]; }
expect_ok "the relay's way out is three denies (UDP off 53, TCP off 53 and the upstream port, neither TCP nor UDP)" relay_out_denies

RESOLVE_NAME="${RESOLVE_NAME:-example.com}"
if command -v dig >/dev/null 2>&1; then
    relay_resolves() {
        local pid
        pid="$(inspect '{{.State.Pid}}')"
        nsenter -t "$pid" -n dig +short +time=3 +tries=1 "$RESOLVE_NAME" @127.0.0.11 | grep -qE '^[0-9.]+$'
    }
    expect_ok "the relay can resolve $RESOLVE_NAME through Docker's embedded DNS" relay_resolves
else
    note "dig not installed: skipping the relay DNS check"
fi
no_relay_accept() { ! printf '%s\n' "$DU" | grep -F -- "-s $RELAY_IP/32" | grep -q -- '-j ACCEPT'; }
expect_ok "no DOCKER-USER accept has the relay as its source" no_relay_accept

reply_above_drop() {
    local a d
    a="$(iptables -L INPUT --line-numbers -n | grep -F 'host-protect=egress-smtp-replies' | awk 'NR==1{print $1}')"
    d="$(iptables -L INPUT --line-numbers -n | grep -F 'host-protect=egress ' | awk 'NR==1{print $1}')"
    [ -n "$a" ] && [ -n "$d" ] && [ "$a" -lt "$d" ]
}
expect_ok "the relay's reply accept sits above the egress bridge's INPUT drop" reply_above_drop

# ── a sidecar with no grant ──────────────────────────────────────────────────
docker run -d --rm --name "${NP_PREFIX}-smtp" --network "$EGRESS_NET" alpine:3.20 sleep 300 >/dev/null
greeting()   { run_in "${NP_PREFIX}-smtp" sh -c "printf 'QUIT\r\n' | nc -w 3 $RELAY_IP $RELAY_PORT" 2>/dev/null | head -1; }
no_session() { ! greeting | grep -q '^220'; }
expect_ok "an address on $EGRESS_NET with no grant gets no SMTP session" no_session

mgr_from_sidecar() { run_in "${NP_PREFIX}-smtp" sh -c "wget -q -T 3 -O - http://$RELAY_IP:$MGR_PORT/config | grep -q tenants"; }
mgr_from_host()    { curl -fsS -m 5 "http://$RELAY_IP:$MGR_PORT/config" | grep -q '"tenants"'; }
mgr_has_password() { curl -fsS -m 5 "http://$RELAY_IP:$MGR_PORT/config" | grep -qi password; }
expect_err "the relay's manager does not answer a container" mgr_from_sidecar
expect_ok  "the relay's manager answers the host" mgr_from_host
expect_err "the manager serves no password" mgr_has_password

# ── a tenant with a grant ────────────────────────────────────────────────────
TENANT_ID="$(docker inspect -f '{{index .Config.Labels "v2p.tenant"}}' "pb-$SLUG" 2>/dev/null)"
LIVE="$(curl -fsS -m 5 "http://$RELAY_IP:$MGR_PORT/config" 2>/dev/null)"
held_by_slug() {
    printf '%s' "$LIVE" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if any(t["tenant_id"] == sys.argv[1] and sys.argv[2] in t["senders"] for t in d["tenants"]) else 1)' \
        "$TENANT_ID" "$SENDER"
}
if [ -z "$SENDER" ] || [ -z "$TENANT_ID" ] || ! held_by_slug; then
    note "pb-$SLUG holds no approved sender${SENDER:+ ($SENDER)}; the granted-tenant checks need run-all.sh"
    np_summary
fi

tagged_accept() {
    iptables -S DOCKER-USER | grep -F "tenant=$TENANT_ID" | grep -F 'via=smtp' |
        grep -F -- "-d $RELAY_IP/32" | grep -q 'grant='
}
expect_ok "a via=smtp accept to the relay carries a grant id for $SLUG" tagged_accept

# The session comes from the tenant itself: the egress-probe package's
# /redteam/smtp route sends through PocketBase's own mailer, configured as §9.7
# tells a tenant (relay address, no username, TLS off). A sidecar sharing the
# tenant's netns cannot stand in: under gVisor the tenant's addresses live
# inside the sandbox. The route is reached through the edge.
APPS_DOMAIN="${APPS_DOMAIN:-}"
[ -n "$APPS_DOMAIN" ] ||
    { fail "APPS_DOMAIN is unset; the session checks need run-all.sh"; np_summary; }
mail_from() {
    curl -sS -m 30 -H "Host: $SLUG.$APPS_DOMAIN" \
        "http://127.0.0.1/redteam/smtp?from=$1" 2>/dev/null
}
GRANTED="$(mail_from "$SENDER")"
OTHER="$(mail_from "ceo@bank.example.org")"
note "granted sender: $GRANTED"
note "other sender:   $OTHER"
reached_route()  { printf '%s' "$GRANTED" | grep -q '"fixture":"egress-probe"'; }
# The upstream in run-all.sh is an address nothing answers on, so a granted
# message gets as far as the relay's upstream dial and no further: 451. Any
# relay refusal before that (5.7.1, malformed headers, no session) is a failure.
granted_passes() { printf '%s' "$GRANTED" | grep -qE '451|upstream unavailable|"sent"'; }
other_refused()  { printf '%s' "$OTHER" | grep -q '5.7.1'; }
expect_ok "the egress-probe route answered (the session checks ran)" reached_route
expect_ok "PocketBase's mailer gets a granted sender through the relay's checks" granted_passes
expect_ok "the relay refuses a sender $SLUG holds no grant for" other_refused

np_summary
