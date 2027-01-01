# kea-adguard-hook

[![CI](https://github.com/allangood/kea-adguard-hook/actions/workflows/ci.yml/badge.svg)](https://github.com/allangood/kea-adguard-hook/actions/workflows/ci.yml)

Shows your DHCP devices by name in AdGuard Home, and makes those names resolve.

When [ISC Kea](https://www.isc.org/kea/) gives a device an IPv4 address, this program creates two things in [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome):

- a **persistent client**, so the query log and statistics show `phone` instead of `192.168.1.100`;
- a **DNS rewrite**, so `phone.lan` resolves to that address.

Both are updated when the address changes and deleted when the lease ends. You don't need a separate DNS server or dynamic DNS.

It is a single static Go binary with no dependencies.

## How it works

```
 device ── DHCP ──> Kea ── run_script hook ──> kea-adguard ── HTTP API ──> AdGuard Home
                     ^                             |
                     └──── lease4-get-all ─────────┘  (sync only)
```

| Command | Run by | What it does |
|---|---|---|
| `kea-adguard <hook-name>` | Kea, on each lease event | Applies that one change |
| `kea-adguard sync` | cron or a systemd timer | Makes AdGuard match Kea's current leases |

Kea doesn't retry a failed script, so `sync` repairs whatever was missed, for example while AdGuard was down.

| Kea event | Action in AdGuard |
|---|---|
| `leases4_committed` | Create or update the client and the rewrite |
| `lease4_release`, `lease4_expire`, `lease4_decline` | Delete both |

DHCP has no "device went offline" event. A device that disappears without releasing its address is removed when its lease expires.

## Requirements

- Kea DHCPv4 with the `run_script` hook library, and `lease_cmds` for `sync`. Tested with Kea 3.2.1.
- AdGuard Home, with its admin login. Tested with v1.0.3.
- Linux on amd64, arm64 or armv7.

## Setup

Run these steps as root on the machine where Kea runs. Paths and the group name vary between distributions.

### 1. Install the binary

Pick `amd64`, `arm64` or `armv7`:

```sh
ARCH=amd64
curl -fLO https://github.com/allangood/kea-adguard-hook/releases/latest/download/kea-adguard_linux_$ARCH.tar.gz
tar -xzf kea-adguard_linux_$ARCH.tar.gz
cd kea-adguard_linux_$ARCH
install -D -m 755 kea-adguard /usr/share/kea/scripts/kea-adguard
```

Kea only runs scripts from its own scripts directory, `<kea-install-dir>/share/kea/scripts/`.

### 2. Create the config file

The path is fixed: `/etc/kea/adguard-hook.conf`. The file holds passwords, so only root and Kea's group should be able to read it. Replace `_kea` with the group Kea runs as:

```sh
install -m 640 -g _kea adguard-hook.conf.example /etc/kea/adguard-hook.conf
```

Then edit it. The format is JSON:

```json
{
  "adguard_url": "http://192.168.1.2:3000",
  "adguard_username": "admin",
  "adguard_password": "change-me",
  "domain": "lan",
  "kea_url": "http://127.0.0.1:8000/",
  "kea_username": "kea-api",
  "kea_password": "change-me"
}
```

| Setting | Required | Meaning |
|---|---|---|
| `adguard_url` | yes | AdGuard Home's web address |
| `adguard_username`, `adguard_password` | if AdGuard has a login | AdGuard Home's admin login |
| `domain` | yes | Added to hostnames: `lan` gives `phone.lan` |
| `kea_url` | for `sync` | Kea's control socket: `http://host:port/` or `unix:///path/to/socket` |
| `kea_username`, `kea_password` | if Kea's HTTP socket has a login | Basic Auth for `kea_url` |

Devices choose their own hostnames, and a specific rewrite wins over a wildcard. If you have a wildcard such as `*.home.example`, use a different `domain` here.

### 3. Configure Kea

Add the two libraries to `hooks-libraries` in `kea-dhcp4.conf`, next to any you already have:

```json
"Dhcp4": {
  "hooks-libraries": [
    { "library": "libdhcp_lease_cmds.so" },
    {
      "library": "libdhcp_run_script.so",
      "parameters": {
        "name": "/usr/share/kea/scripts/kea-adguard",
        "sync": false
      }
    }
  ]
}
```

`"sync": false` is Kea's own setting (don't wait for the script) and has nothing to do with `kea-adguard sync`.

`kea-adguard sync` also needs a control socket. If you don't have one, add a local one inside `Dhcp4` and set `kea_url` to `unix:///var/run/kea/kea4-ctrl-socket`:

```json
"control-socket": {
  "socket-type": "unix",
  "socket-name": "/var/run/kea/kea4-ctrl-socket"
}
```

Check the file with `kea-dhcp4 -t /etc/kea/kea-dhcp4.conf`, then restart Kea.

### 4. Run the first sync

```sh
/usr/share/kea/scripts/kea-adguard sync
```

It prints each change it makes, and nothing if AdGuard is already up to date. Your devices should now be in AdGuard under **Settings → Client settings** and **Filters → DNS rewrites**.

### 5. Schedule it

For example, in `/etc/cron.d/kea-adguard`:

```
*/10 * * * * root /usr/share/kea/scripts/kea-adguard sync
```

## Good to know

- **Your own entries are safe.** Clients it manages are named like `phone [02:00:00:00:00:aa]`. It never changes other clients, or rewrites it didn't create. If one of your own clients already has an address, that device is skipped.
- **Settings are deleted with the lease.** They survive an address change, but not the end of the lease. To keep a device for good, remove the `[mac]` part from its name in AdGuard: from then on it is yours, and so is its rewrite.
- **Duplicate or missing hostnames.** If a name is taken, the device gets `phone-0000aa`, with the end of its MAC address. Without a hostname it gets `device-0000aa`.
- **Random MAC addresses.** A phone that changes its MAC address shows up as a new device.
- **Changing `domain`.** Rewrites under the old domain have to be deleted by hand.
- **AdGuard replicas.** With a tool such as adguardhome-sync, point `adguard_url` at the origin, not at a replica.
- **IPv4 only.** DNS queries that a device sends over IPv6 don't match its client.

## Troubleshooting

Messages start with `kea-adguard:` and go to the standard error of the process that started it, so look in Kea's service log (`journalctl -u <kea-service>`) or in cron's.

| Problem | Likely cause |
|---|---|
| Kea doesn't start: `Invalid 'name' parameter` | The binary isn't in Kea's scripts directory, or the path is wrong |
| Nothing happens on a new lease | Kea's user can't read the config or run the binary. AppArmor or systemd sandboxing can also block it |
| `HTTP 401` or `HTTP 403` from `adguard` | Wrong AdGuard username or password |
| `sync` fails with an error from `kea` | `kea_url` or its login is wrong, or `lease_cmds` isn't loaded. Nothing is changed in AdGuard |
| `skip ...: was not created by this program` | The address or name is already used by an entry of your own |

To test without a DHCP client, fake an event. This creates a real entry, and the second command removes it:

```sh
LEASES4_SIZE=1 LEASES4_AT0_ADDRESS=192.168.1.250 LEASES4_AT0_HWADDR=02:00:00:00:00:01 \
  LEASES4_AT0_HOSTNAME=test /usr/share/kea/scripts/kea-adguard leases4_committed

LEASE4_ADDRESS=192.168.1.250 LEASE4_HWADDR=02:00:00:00:00:01 \
  /usr/share/kea/scripts/kea-adguard lease4_release
```

## Development

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o kea-adguard .
go test ./...
```

Most tests need a **disposable** AdGuard Home, because they delete every client and rewrite in it. Without these variables they are skipped:

```sh
KA_TEST_ADGUARD=http://127.0.0.1:3000 KA_TEST_USER=admin KA_TEST_PASS=... go test -v ./...
```

CI runs them on every pull request. To publish a release, push a version tag:

```sh
git tag v1.2.3 && git push origin v1.2.3
```

## License

[Apache License 2.0](LICENSE)
