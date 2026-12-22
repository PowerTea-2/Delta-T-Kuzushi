#!/bin/bash
# End-to-end tests in network namespaces (needs root, iproute2, ip6tables).
#   usage: sudo .github/scripts/netns-test.sh ./delta-t
#
#   LAN      a (10.9.0.1, 2001:db8:1::1) <-> b (10.9.0.2, 2001:db8:1::2)
#   sites    h1 (2001:db8:a::10) - r1 ===== r2 - h2 (2001:db8:b::20)
#            IPv6 only, no NAT, both routers drop unsolicited inbound traffic
set -u
BIN=$(readlink -f "$1")
FAILS=0
ok()  { echo "  [OK]   $*"; }
bad() { echo "  [FAIL] $*"; FAILS=$((FAILS + 1)); }
NSS="a b h1 r1 r2 h2"
del_ns() { for n in $NSS; do ip netns del "$n" 2>/dev/null; done; rm -rf /etc/netns/a; }
del_ns
W=$(mktemp -d)
trap 'del_ns; rm -rf "$W"' EXIT

# ---------------------------------------------------------------- topology
for n in $NSS; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add va type veth peer name vb
ip link set va netns a; ip link set vb netns b
ip -n a addr add 10.9.0.1/24 dev va; ip -n b addr add 10.9.0.2/24 dev vb
ip -n a -6 addr add 2001:db8:1::1/64 dev va nodad
ip -n b -6 addr add 2001:db8:1::2/64 dev vb nodad
ip -n a link set va up; ip -n b link set vb up

ip link add h1e type veth peer name r1l; ip link set h1e netns h1; ip link set r1l netns r1
ip link add r1w type veth peer name r2w; ip link set r1w netns r1; ip link set r2w netns r2
ip link add h2e type veth peer name r2l; ip link set h2e netns h2; ip link set r2l netns r2
ip -n h1 -6 addr add 2001:db8:a::10/64 dev h1e nodad
ip -n r1 -6 addr add 2001:db8:a::1/64 dev r1l nodad
ip -n r1 -6 addr add 2001:db8:ff::1/64 dev r1w nodad
ip -n r2 -6 addr add 2001:db8:ff::2/64 dev r2w nodad
ip -n r2 -6 addr add 2001:db8:b::1/64 dev r2l nodad
ip -n h2 -6 addr add 2001:db8:b::20/64 dev h2e nodad
for l in "h1 h1e" "r1 r1l" "r1 r1w" "r2 r2w" "r2 r2l" "h2 h2e"; do set -- $l; ip -n "$1" link set "$2" up; done
ip -n h1 -6 route add default via 2001:db8:a::1
ip -n h2 -6 route add default via 2001:db8:b::1
ip -n r1 -6 route add 2001:db8:b::/64 via 2001:db8:ff::2
ip -n r2 -6 route add 2001:db8:a::/64 via 2001:db8:ff::1
for r in "r1 r1w" "r2 r2w"; do set -- $r
    ip netns exec "$1" sysctl -qw net.ipv6.conf.all.forwarding=1
    ip netns exec "$1" ip6tables -A FORWARD -i "$2" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip netns exec "$1" ip6tables -A FORWARD -i "$2" -p ipv6-icmp -j ACCEPT
    ip netns exec "$1" ip6tables -A FORWARD -i "$2" -j DROP
done
# links and neighbour discovery can take a moment on a busy runner
topo_ok() {
    ip netns exec a ping -6 -c1 -W1 2001:db8:1::2 >/dev/null && ip netns exec h1 ping -6 -c1 -W1 2001:db8:b::20 >/dev/null
}
for _ in 1 2 3 4 5 6 7 8 9 10; do topo_ok && break; sleep 1; done
topo_ok && echo "topology ok" || { echo "topology broken"; exit 1; }

# ---------------------------------------------------------------- helpers
for h in A B H1 H2; do mkdir -p "$W/$h/.config/mpcp" "$W/$h/in"; printf 'nat_mode = direct\n' > "$W/$h/.config/mpcp/mpcp.conf"; done
run() { local ns=$1 home=$2; shift 2; HOME="$W/$home" timeout "${T:-60}" ip netns exec "$ns" stdbuf -oL "$BIN" "$@"; }
echo "Xq7-pLm2-Vt9z-Kr4w-Bn8c-Hj3f" > "$W/psk"
head -c $((20 * 1048576)) /dev/urandom > "$W/big.bin"
head -c 1000000 /dev/urandom > "$W/small.bin"

echo "1) one-time PSK transfer over IPv6, 20 MB"
run b B recv --out "$W/B/in" --psk-file "$W/psk" > "$W/r1.log" 2>&1 & P=$!; sleep 0.5
run a A send "$W/big.bin" --to '[2001:db8:1::2]' --psk-file "$W/psk" > "$W/s1.log" 2>&1; se=$?; wait $P; re=$?
cmp -s "$W/big.bin" "$W/B/in/big.bin" && [ $se = 0 ] && [ $re = 0 ] && grep -q '\[2001:db8:1::1\]' "$W/r1.log" \
    && ok "IPv6 transfer, receiver saw [2001:db8:1::1]" || bad "IPv6 transfer (send $se recv $re)"

echo "2) IPv4 peer on the same dual-stack socket"
rm -f "$W/B/in/small.bin"
run b B recv --out "$W/B/in" --psk-file "$W/psk" > "$W/r2.log" 2>&1 & P=$!; sleep 0.5
run a A send "$W/small.bin" --to 10.9.0.2 --psk-file "$W/psk" > "$W/s2.log" 2>&1; se=$?; wait $P; re=$?
cmp -s "$W/small.bin" "$W/B/in/small.bin" && grep -q '(10.9.0.1:' "$W/r2.log" && ok "IPv4 peer accepted" || bad "IPv4 peer (send $se recv $re)"

echo "3) name with a dead IPv6 and a live IPv4 address: both tried, IPv4 wins"
mkdir -p /etc/netns/a; printf '2001:db8:1::77 peer.test\n10.9.0.2 peer.test\n' > /etc/netns/a/hosts
rm -f "$W/B/in/small.bin"
run b B recv --out "$W/B/in" --psk-file "$W/psk" > "$W/r3.log" 2>&1 & P=$!; sleep 0.5
run a A send "$W/small.bin" --to peer.test --psk-file "$W/psk" > "$W/s3.log" 2>&1; se=$?; wait $P; re=$?
cmp -s "$W/small.bin" "$W/B/in/small.bin" && grep -q '(10.9.0.2:' "$W/s3.log" && ok "fell back to IPv4" || bad "dual-stack name (send $se recv $re)"
rm -rf /etc/netns/a

echo "4) pairing over IPv6"
mkfifo "$W/inv"
run b B pair --invite < "$W/inv" > "$W/p_inv.log" 2>&1 & IP=$!
exec 7> "$W/inv"; printf '\n' >&7
CODE=""; for i in $(seq 100); do CODE=$(sed -n 's/.*Pairing code: \([a-z-]*\).*/\1/p' "$W/p_inv.log"); [ -n "$CODE" ] && break; sleep 0.1; done
printf '%s\ny\nbob\n\n' "$CODE" | run a A pair --join '[2001:db8:1::2]' > "$W/p_join.log" 2>&1 & JP=$!
for i in $(seq 200); do grep -q "Safety code" "$W/p_inv.log" && break; sleep 0.1; done
printf 'y\nalice\n\n' >&7; exec 7>&-
wait $IP; ie=$?; wait $JP; je=$?
C1=$(sed -n 's/.*Safety code *: //p' "$W/p_inv.log"); C2=$(sed -n 's/.*Safety code *: //p' "$W/p_join.log")
[ $ie = 0 ] && [ $je = 0 ] && [ -n "$C1" ] && [ "$C1" = "$C2" ] && ok "paired ($C1)" || bad "pairing (inviter $ie joiner $je)"
grep -q '^alice 2001:db8:1::1 10000 ' "$W/B/.config/mpcp/contacts" && grep -q '^bob 2001:db8:1::2 10000 ' "$W/A/.config/mpcp/contacts" \
    && ok "contacts store the IPv6 addresses" || bad "contacts: $(cut -c1-40 "$W/B/.config/mpcp/contacts" | tail -1)"

echo "5) server mode over IPv6"
T=120 run b B serve > "$W/srv.log" 2>&1 & SP=$!; sleep 0.5
run a A send "$W/small.bin" --to bob > "$W/s5.log" 2>&1
Q="$W/B/Delta-T/inbox/alice/small.bin.quarantine"
[ -f "$Q" ] && [ "$(stat -c %a "$Q")" = 0 ] && ok "push quarantined (mode 000)" || bad "push"
cp "$W/small.bin" "$W/B/Delta-T/outbox/alice/offer.bin"
run a A recv --from bob --out "$W/A/in" > "$W/r5.log" 2>&1
cmp -s "$W/small.bin" "$W/A/in/offer.bin" && ok "fetch from outbox" || bad "fetch"
# another address in the contact's /64 (privacy addresses rotate): accepted
ip -n a -6 addr add 2001:db8:1::99/64 dev va nodad
ip -n a -6 route replace 2001:db8:1::2/128 dev va src 2001:db8:1::99
run a A send "$W/small.bin" --to bob > "$W/s5b.log" 2>&1 && [ "$(ls "$W/B/Delta-T/inbox/alice" | grep -c small)" = 2 ] \
    && ok "same /64, different address: accepted" || bad "same /64"
# a different /64: refused before any key is tried
ip -n a -6 addr add 2001:db8:2::5/64 dev va nodad
ip -n b -6 route add 2001:db8:2::/64 dev vb
ip -n a -6 route replace 2001:db8:1::2/128 dev va src 2001:db8:2::5
T=15 run a A send "$W/small.bin" --to bob --timeout 6 > "$W/s5c.log" 2>&1; se=$?
ip -n a -6 route del 2001:db8:1::2/128
[ $se != 0 ] && [ "$(ls "$W/B/Delta-T/inbox/alice" | grep -c small)" = 2 ] && ok "other /64: nothing accepted" || bad "other /64 ($se)"
sleep 0.5
pkill -INT -f "$BIN serve"; wait $SP
grep -q "non-contact address (last 2001:db8:2::5)" "$W/srv.log" && ok "refusal shown with the IPv6 source" || bad "refusal message"
run b B log --verify > /dev/null && grep -q 'REJECT peer=- addr=\[2001:db8:2::5\]:' "$W/B/.config/mpcp/transfers.log" \
    && ok "refusal logged, log intact" || bad "log"

echo "6) IPv6 across two stateful firewalls (no NAT, no port forward)"
T=20 run h2 H2 recv --out "$W/H2/in" --psk-file "$W/psk" --timeout 8 > "$W/r6a.log" 2>&1 & P=$!; sleep 0.5
T=20 run h1 H1 send "$W/small.bin" --to '[2001:db8:b::20]' --psk-file "$W/psk" --timeout 6 > "$W/s6a.log" 2>&1; se=$?
wait $P
[ $se != 0 ] && ok "control: one-sided attempt blocked by the firewall" || bad "control: firewall did not block"
run h2 H2 recv --from '[2001:db8:a::10]' --out "$W/H2/in" --psk-file "$W/psk" > "$W/r6.log" 2>&1 & P=$!; sleep 0.5
run h1 H1 send "$W/big.bin" --to '[2001:db8:b::20]' --psk-file "$W/psk" > "$W/s6.log" 2>&1; se=$?; wait $P; re=$?
cmp -s "$W/big.bin" "$W/H2/in/big.bin" && ok "both sides punch: 20 MB through" || bad "punch (send $se recv $re)"

echo
if [ $FAILS = 0 ]; then echo "ALL OK"; else
    echo "$FAILS FAILURE(S)"
    for f in "$W"/*.log; do echo "==== $f"; tail -15 "$f"; done
    exit 1
fi
