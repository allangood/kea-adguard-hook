# kea-adguard-hook

Mirrors Kea DHCPv4 leases into AdGuard Home: each lease gets a persistent client and a `hostname.domain` DNS rewrite. Go standard library only.

- `kea-adguard <hook-name>`: called by Kea's `run_script` hook.
- `kea-adguard sync`: run from a timer. Repairs anything missed, for example while AdGuard was down.

## Install

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o kea-adguard .
install -m 755 kea-adguard /usr/share/kea/scripts/
install -m 640 -g <kea-group> adguard-hook.conf.example /etc/kea/adguard-hook.conf   # then edit it
```

The config is JSON and its path is fixed: `/etc/kea/adguard-hook.conf`. The user Kea runs as must be able to read it.
`kea_*` is only used by `sync`; `kea_url` can also be `unix:///run/kea/<socket-name>`.

In `kea-dhcp4.conf`, under `Dhcp4` (`lease_cmds` is needed by `sync`):

```json
"hooks-libraries": [
  { "library": "libdhcp_lease_cmds.so" },
  { "library": "libdhcp_run_script.so",
    "parameters": { "name": "/usr/share/kea/scripts/kea-adguard", "sync": false } }
]
```

Example cron entry: `*/10 * * * * root /usr/share/kea/scripts/kea-adguard sync`

## Rules

- Managed clients are named `label [mac]`. That name is the only state, so renaming one in AdGuard hands it over to you.
- Clients without that name, and rewrites it didn't create, are never changed. An address that belongs to such a client is skipped.
- If a name is taken, the device gets `name-aabbcc` (end of its MAC). Without a hostname it gets `device-aabbcc`.
- A device that changes address keeps its AdGuard settings. When its lease ends, the client is deleted with its settings.
- After changing `domain`, rewrites under the old domain have to be deleted by hand.
- IPv4 only.

## Test

`go test ./...`; see `live_test.go` for running against a disposable AdGuard Home.
