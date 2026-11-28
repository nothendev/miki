#!/usr/bin/env bash
# A real two-host TUN test, isolated from host networking by user/network namespaces.
set -euo pipefail

repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
binary=${MIKI_BIN:-"$repo/target/debug/miki"}
dynamic_mtu=${MIKI_DYNAMIC_MTU:-true}
case "$dynamic_mtu" in true|false) ;; *) echo 'MIKI_DYNAMIC_MTU must be true or false' >&2; exit 1 ;; esac
if [[ ${1:-} != --inside ]]; then
    for tool in unshare nsenter ip ping; do
        command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }
    done
    if [[ ! -x "$binary" ]]; then
        cargo build --manifest-path "$repo/Cargo.toml"
    fi
    exec unshare --user --map-root-user --net bash "$0" --inside
fi

test_dir=$(mktemp -d -t miki-netns.XXXXXXXX)
alice_pid=
bob_pid=
netns_pid=
cleanup() {
    result=$?
    trap - EXIT
    if (( result != 0 )); then
        for log in "$test_dir"/*.log; do
            [[ ! -f "$log" ]] || { echo "$log:" >&2; cat "$log" >&2; }
        done
    fi
    for pid in "$alice_pid" "$bob_pid" "$netns_pid"; do
        [[ -z "$pid" ]] || kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    rm -r -- "$test_dir"
    exit "$result"
}
trap cleanup EXIT

# The second network namespace belongs to the same user namespace, so nsenter
# and moving a veth into it do not require any privilege in the host namespace.
unshare --net sleep 120 &
netns_pid=$!
for _ in {1..50}; do
    if [[ $(readlink "/proc/$netns_pid/ns/net") != $(readlink /proc/self/ns/net) ]]; then break; fi
    sleep 0.05
done
ip link set lo up
nsenter -t "$netns_pid" -n ip link set lo up
ip link add underlay-a type veth peer name underlay-b
ip link set underlay-b netns "$netns_pid"
ip address add 192.0.2.1/30 dev underlay-a
ip link set underlay-a up
nsenter -t "$netns_pid" -n ip address add 192.0.2.2/30 dev underlay-b
nsenter -t "$netns_pid" -n ip link set underlay-b up

alice_id=$("$binary" keygen --out "$test_dir/alice.key")
bob_id=$("$binary" keygen --out "$test_dir/bob.key")
cat >"$test_dir/alice.toml" <<EOF
secret_key_file = "alice.key"
[interface]
name = "miki0"
addresses = ["10.42.0.1/32", "fd42::1/128"]
mtu = 9000
dynamic_mtu = $dynamic_mtu
[transport]
bind = "192.0.2.1:4433"
relay = "disabled"
[[peers]]
name = "bob"
endpoint_id = "$bob_id"
allowed_ips = ["10.42.0.2/32", "fd42::2/128"]
direct_addresses = ["192.0.2.2:4433"]
EOF
cat >"$test_dir/bob.toml" <<EOF
secret_key_file = "bob.key"
[interface]
name = "miki0"
addresses = ["10.42.0.2/32", "fd42::2/128"]
mtu = 9000
dynamic_mtu = $dynamic_mtu
[transport]
bind = "192.0.2.2:4433"
relay = "disabled"
[[peers]]
name = "alice"
endpoint_id = "$alice_id"
allowed_ips = ["10.42.0.1/32", "fd42::1/128"]
direct_addresses = ["192.0.2.1:4433"]
EOF

"$binary" check --config "$test_dir/alice.toml"
"$binary" check --config "$test_dir/bob.toml"
"$binary" run --config "$test_dir/alice.toml" >"$test_dir/alice.log" 2>&1 &
alice_pid=$!
nsenter -t "$netns_pid" -n "$binary" run --config "$test_dir/bob.toml" >"$test_dir/bob.log" 2>&1 &
bob_pid=$!

connected() {
    for _ in {1..25}; do
        kill -0 "$alice_pid"
        kill -0 "$bob_pid"
        if ping -n -I 10.42.0.1 -c 1 -W 1 10.42.0.2 >/dev/null 2>&1; then return; fi
        sleep 0.2
    done
    echo "Tunnel did not become reachable" >&2
    return 1
}
connected
link_mtu() {
    local line
    line=$(ip -o link show dev miki0)
    [[ $line =~ mtu\ ([0-9]+) ]]
    echo "${BASH_REMATCH[1]}"
}
if [[ $dynamic_mtu == true ]]; then
    for _ in {1..50}; do
        effective_mtu=$(link_mtu)
        if (( effective_mtu > 1280 && effective_mtu < 9000 )); then break; fi
        sleep 0.1
    done
    if (( effective_mtu <= 1280 || effective_mtu >= 9000 )); then
        echo "TUN MTU did not adapt to the Iroh path: $effective_mtu" >&2
        exit 1
    fi
    echo "Dynamic TUN MTU: $effective_mtu (ceiling: 9000)"
    # Small DF packets exercise the adaptive path, and large packets exercise IP
    # fragmentation by the kernel at the MTU actually set on the TUN interface.
    ping -n -I 10.42.0.1 -c 1 -W 2 -M do -s 1200 10.42.0.2
    ping -n -6 -I fd42::1 -c 1 -W 2 -M do -s 1200 fd42::2
    fragment_mode=dont
else
    [[ $(link_mtu) == 9000 ]]
    fragment_mode=do
fi
ping -n -I 10.42.0.1 -c 3 -W 2 -M "$fragment_mode" -s 8000 10.42.0.2
ping -n -6 -I fd42::1 -c 3 -W 2 -M "$fragment_mode" -s 8000 fd42::2
nsenter -t "$netns_pid" -n ping -n -I 10.42.0.2 -c 1 -W 2 10.42.0.1

kill -TERM "$bob_pid"
wait "$bob_pid"
bob_pid=
if nsenter -t "$netns_pid" -n ip link show dev miki0 >/dev/null 2>&1; then
    echo "Bob's TUN survived shutdown" >&2
    exit 1
fi
nsenter -t "$netns_pid" -n "$binary" run --config "$test_dir/bob.toml" >>"$test_dir/bob.log" 2>&1 &
bob_pid=$!
connected
if [[ $dynamic_mtu == true ]]; then
    for _ in {1..50}; do
        if (( $(link_mtu) > 1280 )); then break; fi
        sleep 0.1
    done
    (( $(link_mtu) > 1280 )) || { echo "MTU did not recover after restart" >&2; exit 1; }
fi

# Restart the other side too, exercising both the dialer and acceptor roles
# regardless of the randomly generated public-key ordering.
kill -TERM "$alice_pid"
wait "$alice_pid"
alice_pid=
if ip link show dev miki0 >/dev/null 2>&1; then
    echo "Alice's TUN survived shutdown" >&2
    exit 1
fi
"$binary" run --config "$test_dir/alice.toml" >>"$test_dir/alice.log" 2>&1 &
alice_pid=$!
connected

kill -TERM "$alice_pid" "$bob_pid"
wait "$alice_pid"
wait "$bob_pid"
alice_pid=
bob_pid=
if ip link show dev miki0 >/dev/null 2>&1; then
    echo "Alice's TUN survived shutdown" >&2
    exit 1
fi

# A failure late in the setup batch must remove earlier addresses/routes and
# preserve the conflicting route owned by somebody else.
ip -6 route add fd42::2/128 dev lo
"$binary" run --config "$test_dir/alice.toml" >>"$test_dir/alice.log" 2>&1 &
alice_pid=$!
for _ in {1..50}; do
    if ! kill -0 "$alice_pid" 2>/dev/null; then break; fi
    sleep 0.1
done
if kill -0 "$alice_pid" 2>/dev/null; then
    echo "Setup did not reject a conflicting route" >&2
    exit 1
fi
if wait "$alice_pid"; then
    echo "Conflicting route unexpectedly succeeded" >&2
    exit 1
fi
alice_pid=
if ip link show dev miki0 >/dev/null 2>&1; then
    echo "TUN survived a partial setup failure" >&2
    exit 1
fi
[[ -z $(ip -4 route show exact 10.42.0.2/32) ]]
conflicting_route=$(ip -6 route show exact fd42::2/128)
[[ $conflicting_route == *"dev lo"* ]]
ip -6 route del fd42::2/128 dev lo
echo "PASS: real TUN IPv4/IPv6, 8 KB packets, peer restart, shutdown and setup failure cleanup (dynamic_mtu=$dynamic_mtu)"
