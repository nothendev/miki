# miki

A peer-to-peer layer-3 VPN: **raw IPv4 and IPv6 packets over Iroh**.

`miki` creates a TUN interface, routes packets to peers by `allowed_ips`, and sends
them over encrypted, authenticated Iroh QUIC connections. Iroh provides NAT hole
punching and relay fallback. The network interface, peer configuration, and source
address checks follow a WireGuard-like model. Encryption and peer identity come
from Iroh; there is no WireGuard protocol or WireGuard dependency.

Supported platforms: Linux (`/dev/net/tun` and `iproute2`), Windows x86-64
(Wintun), and Android 8.0+ (arm64 and x86-64, using Android's VPN permission).
Running the tunnel requires root or `CAP_NET_ADMIN` on Linux, or an
elevated Administrator terminal on Windows. Configuration and identity commands
run without privileges. Requires Rust 1.91 or later.

```sh
cargo build --release
```

## Android app

The native Android app in [`android/`](android/) reuses the Rust/Iroh engine via
JNI. It includes a form editor and raw TOML editor, document import, configuration validation,
a device identity with a copyable public endpoint ID, and connect/disconnect
controls with an ongoing notification. No root access is needed.

Build prerequisites: Rust 1.91+, Python 3, JDK 17+ (JDK 21 recommended), Android
SDK platform 36, Build Tools 36.0.0, and NDK r28 or later. Install the Rust targets
and point the build at your SDK:

```sh
rustup target add aarch64-linux-android x86_64-linux-android
export ANDROID_HOME="$HOME/Android/Sdk"
# Optional: select an installed NDK instead of the highest installed version.
# export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/29.0.14206865"
python3 scripts/build-android.py
adb install -r target/miki-android-debug.apk
```

The script builds both native ABIs, assembles a debug-signed APK, and runs Android
lint. The APK is `target/miki-android-debug.apk`. You can also open `android/` in
Android Studio or run `cd android && ./gradlew :app:assembleDebug :app:lintDebug`;
Gradle builds and packages the native libraries automatically. The checked-in
wrapper uses Gradle 9.6.0 and Android Gradle Plugin 9.5.2. Native libraries and APK
packaging support 16 KiB memory pages. A release build needs your own signing
configuration before distribution.

1. Open miki and copy this phone's public endpoint ID. A fresh private identity
   is generated in app-private storage; it is excluded from backups.
2. Tap **Edit configuration**. The **Form** tab edits device addresses, MTU,
   transport binding, peers, connection modes, and custom relay servers/tokens.
   You can add or remove peers and relays. The **Raw TOML** tab keeps the full
   configuration accessible, with independent vertical/horizontal scrolling and
   a viewport that resizes for the keyboard. Switching modes carries your edits
   across; unedited TOML settings and comments are preserved. Unsaved drafts and
   cursor/scroll positions survive rotation in memory, outside Android backups
   and saved-state bundles. Closing or replacing an unsaved draft asks before
   discarding it. Set unique interface addresses, for example `10.42.0.3/32` and
   `fd42::3/128`. Add your desktop's public ID and its allowed IP prefixes as a
   `[[peers]]` section, or import a desktop TOML file and edit it. For a mobile
   node, `connect = "active"` is useful so the phone initiates the connection.
3. On the desktop, add the phone's public ID as a peer with
   `allowed_ips = ["10.42.0.3/32", "fd42::3/128"]`. Start the desktop tunnel.
4. Tap **Save & validate** to return to the connection screen, then **Connect**,
   and accept Android's VPN prompt.
   **Tunnel running** means the local interface and Iroh endpoint are ready;
   remote peers still need matching configuration and reachability. Disconnect
   from the app, notification, or Android's VPN settings.

Android always uses its own device identity, ignoring imported `secret_key_file`
paths. Exchange the phone's public ID even when importing an existing profile.
Clearing app data or uninstalling deletes the identity and configuration.

The Android app currently supports split tunnels: `manage_routes = true` is
required, and default routes (`0.0.0.0/0`, `::/0`) are rejected. Android installs
the peers' `allowed_ips` routes and uses a fixed `interface.mtu`; `dynamic_mtu`
is ignored because changing it requires replacing the VPN interface. Miki's
existing packet fragmentation still handles smaller transport datagrams.
The miki app is excluded from its own VPN so Iroh's UDP, relay, DNS, and future
sockets continue to use the underlying network, as described by
[`VpnService.Builder.addDisallowedApplication`](https://developer.android.com/reference/android/net/VpnService.Builder#addDisallowedApplication(java.lang.String)).
Only one VPN can run at a time. Always-on/lockdown mode, automatic boot startup,
DNS configuration, multiple profiles, and private key import/export are not
implemented.

Device verification: install the APK on an arm64 phone or x86-64 emulator,
configure it and a desktop as above, and ping the desktop's IPv4/IPv6 tunnel
addresses from another Android app (miki itself bypasses the VPN). Verify that
disconnect, permission revocation, repeated reconnects, and switching Wi-Fi to
mobile data stop/recover as expected. Host Rust tests and Android lint do not
replace this device test.

## SOCKS5 proxy

On Android, open **Edit configuration → Form → SOCKS5 proxy URL**, or set the same
option in TOML on any supported platform:

```toml
[transport]
socks_proxy = "socks5h://127.0.0.1:1080"
# With username/password authentication (URL-encode reserved characters):
# socks_proxy = "socks5h://user:p%40ss@proxy.example:1080"
```

Both `socks5://` and `socks5h://` use SOCKS5 CONNECT with proxy-side destination
DNS resolution; the default proxy port is 1080. IPv4/IPv6 proxy addresses and
destinations are supported. Anonymous and username/password authentication follow
[RFC 1928](https://www.rfc-editor.org/rfc/rfc1928) and
[RFC 1929](https://www.rfc-editor.org/rfc/rfc1929). Credentials must each be
1–255 bytes after URL decoding. Proxy credentials are excluded from Rust Debug
output and configuration error messages.

Proxy mode carries encrypted Iroh connections through relays. It disables direct
UDP connections, NAT traversal/port mapping, and DNS-based peer lookup; HTTP(S)
peer discovery and relay traffic go through the SOCKS server. `relay.mode` must
be `default` or `custom`, and `transport.bind` must be unset. It does not use
SOCKS UDP ASSOCIATE or fall back to direct connections if the proxy fails. Clear
the proxy field/remove `socks_proxy` to restore normal direct/relay operation.

Only the SOCKS server's own hostname, if configured as a hostname rather than an
IP address, is resolved locally. On Android, `127.0.0.1` refers to the phone; use
an accessible network address for a proxy running on another device. On desktop,
the SOCKS server must remain reachable outside the tunnel. A complete template
is in [examples/socks-proxy.toml](examples/socks-proxy.toml).

## Desktop installation

To cross-compile a Windows x86-64 executable on Linux, install a MinGW-w64 C
compiler (`x86_64-w64-mingw32-gcc`) and the Rust Windows GNU target, then build:

```sh
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
# Build and package miki.exe, the official AMD64 Wintun DLL and both licenses:
python3 scripts/build-windows.py
```

The executable is `target/x86_64-pc-windows-gnu/release/miki.exe`; the packaging
script produces `target/miki-windows-x86_64.zip`. It verifies the downloaded
Wintun 0.14.1 archive against its pinned official SHA-256 before extracting it.

On Windows, place the official architecture-matching [`wintun.dll`](https://www.wintun.net/)
next to `miki.exe`, or set an explicit path in TOML. The Windows bundle includes
the verified official AMD64 DLL and its license. In an Administrator terminal:

```powershell
.\miki.exe init --address 10.42.0.1/32
# Add the remote peer to miki.toml, then:
.\miki.exe run --auto-wintun --config miki.toml
```

The CLI flag is equivalent to:

```toml
[windows]
auto_setup = true
# wintun_dll = 'drivers\wintun.dll' # optional; relative to this TOML file
# ring_capacity = 4194304 # bytes; default 4 MiB
```

`init` enables this option when run on Windows; older/handwritten configurations
default to `false`. The option is ignored on Linux. Wintun setup creates a fresh
adapter using `interface.name`, assigns configured IPv4/IPv6 addresses, applies
`allowed_ips` routes when `manage_routes` is enabled, and supports dynamic MTU.
Existing interfaces are refused. Addresses/routes created by miki are removed on
normal shutdown and partial setup failures, then the adapter is closed. Windows
also creates connected routes for interface address prefixes; use `/32` and
`/128` addresses if only explicit `allowed_ips` routes should select the tunnel.
Wintun requires native Windows; Wine can smoke-test CLI/configuration commands
but cannot validate the kernel driver or tunnel traffic.

`windows.ring_capacity` must be a power of two from 131072 (128 KiB) to
67108864 (64 MiB) bytes. The default is 4 MiB, replacing the previous implicit
64 MiB capacity. Larger rings can absorb longer bursts at the cost of memory
and more queued traffic. Set `ring_capacity = 67108864` to retain the previous
capacity when comparing performance. The Windows reader uses one dedicated
thread, copies accepted packets directly into frame storage, and joins on
shutdown. Full application queues and full Wintun send rings drop packets;
shutdown logs report queue, invalid-packet, and ring drop counts.

### Quick tunnel

For a single peer, run `miki quick` with your tunnel IP, the peer's public
endpoint ID, and the peer's tunnel IP. If both machines are new, run
`miki keygen` in the working directory on each machine and exchange the printed
IDs before starting the tunnel.

```sh
# On Alice
sudo miki quick 10.42.0.1 "$BOB_ID" 10.42.0.2
# On Bob
sudo miki quick 10.42.0.2 "$ALICE_ID" 10.42.0.1
```

On Windows, run `miki.exe quick` from an Administrator terminal. The command
creates `miki0`, installs a host route to the peer's tunnel IP, and uses Iroh's
default discovery and relays. Quick mode prints your public endpoint ID and
creates `./miki.key` if needed. Later runs from the same directory reuse that
identity. Quick mode requires no TOML file.

### Tunnel with a configuration file

On Alice's machine:

```sh
./target/release/miki init --address 10.42.0.1/32
```

On Bob's machine:

```sh
./target/release/miki init --address 10.42.0.2/32
```

Each command writes `miki.toml` and a private `miki.key` with mode `0600`, and prints
a public endpoint ID. Exchange these **public IDs** and add the other machine to
each configuration. On Alice:

```toml
secret_key_file = "miki.key"
relay.mode = "default"

[interface]
name = "miki0"
addresses = ["10.42.0.1/32", "fd42::1/128"]
mtu = 1500 # upper limit
dynamic_mtu = true
manage_routes = true

[transport]
# bind = "0.0.0.0:4433" # optional fixed Iroh UDP port

[[peers]]
name = "bob"
endpoint_id = "REPLACE_WITH_BOBS_PUBLIC_ENDPOINT_ID"
allowed_ips = ["10.42.0.2/32", "fd42::2/128"]
# connect = "auto" # default; "active" initiates, "passive" only accepts
# direct_addresses = ["192.0.2.2:4433"] # optional address hints
# relay_url = "https://your-relay.example" # optional peer home-relay hint
```

On Bob, use `.2` / `::2` for the interface addresses, Alice's endpoint ID, and
`.1/32` / `::1/128` for `allowed_ips`. Complete templates are in
[examples/alice.toml](examples/alice.toml) and [examples/bob.toml](examples/bob.toml).
Replace their placeholder IDs before use. Secret key paths resolve relative to the
TOML file, regardless of the working directory. Files generated by `init` and
`keygen` are never overwritten.

Validate and start on both machines:

```sh
./target/release/miki check --config miki.toml
sudo ./target/release/miki run --config miki.toml
```

From Alice, `ping 10.42.0.2` and `ping -6 fd42::2` now traverse the tunnel.
Use `RUST_LOG=miki=debug` for packet-drop and connection diagnostics. SIGINT and
SIGTERM close the endpoint and remove the temporary TUN device and its routes.

## Linux permissions and launch examples

Automatic tunnel setup needs a usable `/dev/net/tun`, `ip` from `iproute2` on
`PATH`, and `CAP_NET_ADMIN` in the network namespace where the tunnel will run.
This capability covers creating the TUN device, assigning addresses, bringing
the link up, installing routes, and changing the MTU while running. Keep it for
the lifetime of the process when using dynamic MTU. The process also needs normal
file permissions to open `/dev/net/tun` and read its configuration and key.
`init`, `keygen`, `id`, and `check` need no capabilities.

`CAP_NET_ADMIN` is sufficient for the default transport ports. If you explicitly
bind Iroh to a privileged UDP port, also grant `CAP_NET_BIND_SERVICE` when the
host's `net.ipv4.ip_unprivileged_port_start` requires it (normally ports below
1024). Miki uses TUN and UDP sockets, so it does not need `CAP_NET_RAW` or
`CAP_SYS_ADMIN`. See [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html).

Miki runs `ip` subprocesses for address and route setup. They need network
administration permission too: setting only `cap_net_admin=ep` on the miki
executable with `setcap` does not pass that permission to `ip`. Use ambient
capabilities as shown below. These are inherited when executing ordinary helper
programs. The examples assume miki and `ip` have no file capabilities or set-ID
bits; privileged executables can clear ambient capabilities.

### Standalone CLI

The basic foreground command runs as root and configures the tunnel automatically:

```sh
sudo ./target/release/miki run --config "$PWD/miki.toml"
```

To run the tunnel as your current user with just the required capability, use
`setpriv` from `util-linux`. Run this from your normal user shell, in the project
directory with your existing `miki.toml` and key:

```sh
sudo setpriv \
  --reuid="$(id -u)" --regid="$(id -g)" --init-groups \
  --inh-caps=-all,+net_admin \
  --ambient-caps=-all,+net_admin \
  --bounding-set=-all,+net_admin \
  --no-new-privs \
  ./target/release/miki run --config "$PWD/miki.toml"
```

The shell expands your user/group IDs before `sudo`; `setpriv` then switches back
to that user and launches miki with `CAP_NET_ADMIN` in its effective, permitted,
inheritable, ambient, and bounding sets. Miki and its `ip` children can configure
the tunnel while using your normal file permissions. Press Ctrl-C to stop.
For a privileged transport port, append `,+net_bind_service` to all three
capability lists above. See [`setpriv(1)`](https://man7.org/linux/man-pages/man1/setpriv.1.html).

This standalone launch still requires administrator authorization through `sudo`.
An ordinary unprivileged `miki run` cannot grant itself host networking
permissions. To avoid invoking `sudo` each time you log in, install and enable
the following system service once.

### Systemd service running as your user

Build and install the binary, then initialize a configuration as your normal user:

```sh
cargo build --release
sudo install -o root -g root -m 0755 target/release/miki /usr/local/bin/miki
mkdir -p "$HOME/.config/miki"
/usr/local/bin/miki init --config "$HOME/.config/miki/miki.toml" --address 10.42.0.1/32
```

Skip `init` if you already have a configuration and key there, or copy your existing
files into that directory. Add your peers, then validate before starting the service:

```sh
/usr/local/bin/miki check --config "$HOME/.config/miki/miki.toml"
```

Keep the key private and readable by the service user; files generated by `init`
already use mode `0600`.

Create `/etc/systemd/system/miki.service` with `sudoedit`. In this complete
example, replace `alice` and `/home/alice` with your account and home directory:

```ini
[Unit]
Description=miki IP tunnel over Iroh
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=alice
ExecStart=/usr/local/bin/miki run --config /home/alice/.config/miki/miki.toml
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=true
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

`User=` keeps miki under your account. `AmbientCapabilities=` gives miki and its
`ip` subprocesses the required permission; `CapabilityBoundingSet=` limits the
available capabilities. For a privileged transport port, add
`CAP_NET_BIND_SERVICE` to both settings. This is a system service managed by PID 1;
an ordinary `systemctl --user` service cannot grant permission to administer the
host network. See [systemd execution permissions](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#Capabilities).

Load the unit and enable automatic startup:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now miki.service
sudo systemctl status miki.service
sudo journalctl -u miki.service -f
```

After this setup the service starts at boot without an interactive `sudo` command.
Manual service control normally still needs administrator authorization:

```sh
sudo systemctl restart miki.service # after editing miki.toml
sudo systemctl stop miki.service
sudo systemctl disable --now miki.service # also disable startup at boot
```

Stopping the service removes its temporary interface and routes. Stop any
foreground miki process using the same interface name before starting the service.

## Relay configuration

For a LAN or a private setup without public infrastructure, set
`relay.mode = "disabled"`, configure a fixed `transport.bind` port and set
each peer's `direct_addresses`. This disables public address lookup as well as
relays. The default mode uses Iroh's public n0 address lookup and relay services;
these services observe connectivity metadata, while IP packet contents remain
end-to-end encrypted. A peer's `relay_url` is an address hint, not a configuration
for hosting a relay.

To select your own relays and access tokens, put the root relay keys before any
named tables such as `[interface]`:

```toml
relay.mode = "custom"
relay.default_token = "tokenforallbydefault" # optional

[[relays]]
url = "relay1.lol"
# Uses relay.default_token when token is omitted.

[[relays]]
url = "relay2.lol"
token = "tokenforrelay2" # overrides the global default for this relay
```

Bare hostnames use HTTPS. Full URLs support explicit ports and path prefixes;
use `http://` explicitly for a local plaintext relay. Each relay's `token` takes
precedence over `relay.default_token`; with neither present, miki sends no
authorization header. Native clients send the effective token as
`Authorization: Bearer ...` on that relay's WebSocket connection. Tokens are not
put in relay URLs or peer address announcements, and miki redacts them in debug
configuration output. Empty tokens, whitespace/control characters in tokens,
duplicate relay URLs, and custom mode without relays are rejected. Credentials,
query strings and fragments in relay URLs are rejected; use the token field.

`custom` uses the specified relay list while keeping Iroh's public address lookup
for finding peers. `default` uses Iroh's public relays, and `disabled` disables
relays and public address lookup. The relay list and default token require
`custom` mode. Existing `[transport] relay = "default"` / `"disabled"` settings
remain supported; root `relay` settings take precedence when both are present.
A complete template is in [examples/custom-relays.toml](examples/custom-relays.toml).

## Peer connections and access control

Add more `[[peers]]` tables for more nodes. Prefixes select the most specific
matching peer for outgoing destinations **and incoming sources**, preventing a
peer with a broad prefix from impersonating a more specific peer. Duplicate
prefixes and peer IDs, unknown configuration fields, malformed packets, and
unconfigured identities are rejected. Both ends must configure each other. The
lower endpoint ID initiates connections by default; failed connections retry with
backoff up to 30 seconds. Packets are dropped while disconnected or under congestion.

Each peer's `connect` setting controls whether this node initiates connections:

- `"auto"` (the default): initiate only when this node has the lower endpoint ID.
- `"active"`: initiate and reconnect regardless of endpoint ID order.
- `"passive"`: accept connections from this peer, without dialing or retrying it.

For an optional device such as a phone, set `connect = "passive"` on the PC's peer
entry for the phone, and `connect = "active"` on the phone's entry for the PC.
The PC can stay running while the phone is offline; the phone connects when its
tunnel starts. Both ends still configure each other's identity and `allowed_ips`,
and traffic flows in both directions once connected. Use an active/passive pair
to choose the initiator explicitly, or leave both ends on auto. Two passive ends
will never initiate a connection; mixing auto with passive can also leave both
ends waiting, depending on endpoint ID order. This setting does not change routes
or destination access permissions.

For example, the PC can authorize an optional remote device without dialing it.
These are peer entries to add to each device's existing configuration, with
interface addresses `10.42.0.1/32` on the PC and `10.42.0.2/32` on the remote:

```toml
# On the PC:
[[peers]]
name = "optional-device"
endpoint_id = "REPLACE_WITH_DEVICES_PUBLIC_ENDPOINT_ID"
allowed_ips = ["10.42.0.2/32"]
connect = "passive"
```

```toml
# On the remote device:
[[peers]]
name = "pc"
endpoint_id = "REPLACE_WITH_PCS_PUBLIC_ENDPOINT_ID"
allowed_ips = ["10.42.0.1/32"]
connect = "active"
```

`allowed_ips` selects **outgoing destinations** and authorizes **incoming source
addresses**. It does not restrict incoming destination addresses. With the PC
entry above, miki accepts packets from that identity with source `10.42.0.2` and
passes them to the OS regardless of destination. The remote device's own routing
configuration does not enforce access restrictions on the PC.

Use the PC's host firewall to enforce destinations, ports, and protocols. On
Linux, packets addressed to any of the PC's local IP addresses pass through
`INPUT`; packets routed onward require IP forwarding and pass through `FORWARD`.
For example, a policy that permits this device to reach only the PC's tunnel IP
would be:

```text
INPUT:   allow packets arriving on miki0 from 10.42.0.2 to 10.42.0.1
INPUT:   drop other packets arriving on miki0 from 10.42.0.2
FORWARD: drop packets arriving on miki0 from 10.42.0.2
```

This is a policy sketch to integrate into your firewall, not executable rules.
Apply equivalent rules for configured IPv6 source addresses too. Miki does not
provide a destination ACL setting or configure your firewall.

`manage_routes = true` installs only explicit `allowed_ips` routes and refuses to
overwrite existing routes. Interface addresses do not create additional subnet
routes. For routed LAN access, configure the appropriate peer prefixes, forwarding
and return routes on the hosts. Default prefixes (`0.0.0.0/0`, `::/0`) require
`manage_routes = false` and manually configured policy routing that keeps Iroh's
UDP, relay and discovery traffic outside the tunnel. Automatic full-tunnel route
management, DNS configuration, NAT and forwarding setup are not implemented.

## Packet transport and MTU

Packets use unreliable QUIC datagrams, preserving IP loss semantics. A versioned
12-byte framing header supports fragmentation when the current QUIC datagram
limit is smaller than the configured TUN MTU (1280–9000). Reassembly is per
authenticated connection, capped at 64 incomplete packets, with a five-second
expiry; incomplete packets are never delivered. This avoids putting IP traffic
on a reliable QUIC byte stream.

`dynamic_mtu = true` (the default) starts the TUN at 1280 and adjusts its MTU as
Iroh's path estimates change. `mtu` is the ceiling (1500 by default; 1280–9000 is
supported). The effective MTU is the minimum across connected peers of the current
QUIC datagram limit minus the 12-byte miki header, the peer's advertised receive
limit, and the local ceiling. With dynamic MTU enabled, path limits are sampled
every second and peer limits are updated on receipt; disconnected peers do not
constrain connected ones. With
no live peers or before a peer announces its limit, miki uses 1280. Peer receive
limits are announced at connection time, retried after 1, 3, and 7 seconds, then
refreshed every 60 seconds to tolerate lost control datagrams without continuous
one-second idle traffic. These announcements stay on authenticated connections and
are ignored by older versions. When a peer does not announce a limit, the new
node's dynamic MTU stays at the conservative 1280.

The MTU never goes below 1280, preserving IPv6 support. If the outer path cannot
fit that size, or queued packets exceed a newly reduced path limit, miki's existing
fragmentation handles them. Incoming packet/reassembly limits remain at the
configured ceiling so an MTU change does not truncate packets in flight. Changes
are logged as `TUN MTU updated`. Set `dynamic_mtu = false` to use exactly `mtu`
throughout the connection. Existing explicit `mtu = 1280` configurations retain
that ceiling; increase it to let dynamic MTU grow.

On Android, outgoing packets retain their TUN read allocation through framing;
fragmentation inserts additional headers in that allocation, growing it only when
necessary. Reassembly reuses coverage metadata, and incoming TUN writes drain at
most 32 queued packets per turn. Dialing pauses while no underlying network is
available, resumes on network changes, and uses jittered exponential retries up
to five minutes for unreachable peers. Established connections remain available
for Iroh to migrate across networks.

At disconnect, Android writes a `miki` debug log entry with session queue counters:
accepted packets, queue-full drops, observed queue high-water marks, fragmented
outbound packets, submitted data frames, and failed send calls. These contain
no packet payloads or configuration credentials. The existing application queue
and QUIC buffer limits are unchanged pending device measurements. Desktop builds
emit the same summary through debug tracing (outbound queue counters currently
cover the Linux/Android TUN pump).

```sh
miki id --config miki.toml          # print this node's public identity
miki keygen --out another.key      # generate a separate identity
cargo test --all-targets           # unit tests and real local Iroh packet tests
cargo clippy --all-targets -- -D warnings
bash tests/linux-netns.sh          # TUN/ping/reconnect test in isolated namespaces
MIKI_DYNAMIC_MTU=false bash tests/linux-netns.sh # fixed jumbo MTU / fragmentation
```

The namespace test needs `unshare`, `nsenter`, `ip`, `ping`, and enabled unprivileged
user/network namespaces (or run it as root). It creates no host interfaces or
routes. This is an initial implementation, not an audited VPN.
