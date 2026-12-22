# The VPN server on the server VM (T21)

The server runs as a systemd service under its own account, listens on the host-only address `192.168.56.10` only (the last rule of the input chain in `server-net.sh` drops its port on every other interface, so the home LAN on `enp0s3` does not reach it, F30), sits behind the firewall table of `server-net.sh`, and has a small private LAN behind it: `10.10.20.0/24` with a web page on `10.10.20.2`. One script puts it all in place, one script takes it all away, and nothing starts by itself at boot.

```
client VM 192.168.56.20 --- host-only 192.168.56.0/24 --- 192.168.56.10 server VM (busvpn-server.service, port 8443)
                                                           tun0 10.10.10.1 | lan0 10.10.20.1
                                                                           |
                                                           namespace busvpn-lan: eth0 10.10.20.2, web page on port 80
```

`enp0s3` (bridged, DHCP, carries SSH), the default route, `sshd` and NetworkManager's profiles are never touched. `enp0s8` is only used as the address the server listens on. The client VM is installed with [klient.md](klient.md) (in Polish).

## What is installed

| Where | What | Owner, mode |
| :- | :- | :- |
| account `busvpn` | system account, no login shell, no home directory | |
| `/opt/busvpn/` | `venv/` (the project, not editable, and `python-pytun` in the version of the repository's `.venv`), `server-net.sh`, `busvpn-lan.sh`, `www/index.html` | root:root, 0755 |
| `/etc/busvpn/` | `server.toml`, `ca.crt` (root CA), `crls.pem`, `server.chain.crt` | root:root, 0644 |
| `/etc/busvpn/server.key` | the server's private key | busvpn:busvpn, 0600 |
| `/etc/systemd/system/` | `busvpn-lan.service`, `busvpn-server.service` | root:root, 0644 |

Only these four files of the PKI are copied: `root/ca.crt`, `crls.pem`, `server/server.chain.crt`, `server/server.key`. No CA key, no `root-ca.pass`, nothing from `bad/` (D13). Everything the server trusts belongs to root, so a compromised server process cannot change whom it trusts (F13); the only file it owns is its own key. The server also cannot write anywhere (`ProtectSystem=strict`).

While the units run, and only then:

| What | By | Undone by |
| :- | :- | :- |
| namespace `busvpn-lan`, veth pair `lan0` (host, 10.10.20.1/24) and `eth0` (namespace, 10.10.20.2/24), web server as `nobody` on port 80 | `busvpn-lan.service` | stopping it |
| nftables table `ip busvpn`, `net.ipv4.ip_forward = 1`, kernel modules `nf_conntrack`, `nft_ct`, `nft_fib` and `nft_fib_ipv4` loaded if they were not | `server-net.sh up`, from `busvpn-server.service` | stopping it (`down` restores the old `ip_forward` and deletes the table; the modules stay loaded) |
| `tun0` with 10.10.10.1/24, with IPv6 switched off on it | the server | stopping it |

## Deploy

On the server VM, in the repository, with the PKI made by `scripts/pki/create.sh` in `pki/`:

```
sudo -n deploy/deploy-server.sh            # or: sudo -n deploy/deploy-server.sh /path/to/pki
```

It first checks, and changes nothing if any check fails: the four PKI files exist, `server.key` belongs to `server.chain.crt` and is not encrypted, the chain verifies for the name `vpn.bus.lab` under strict X.509 with the CRLs, `python-pytun` is in `.venv`, Python is 3.13 with `venv`, `VPN_PORT` in `server-net.sh` equals `port` in `server.toml` (the firewall rule of F30 protects that port). Then it stops both units if they run, creates the account, copies the files (each one by writing a temporary file next to it and renaming it), builds the venv with `pip` (needs access to PyPI; pip's cache is set to the script's temporary directory with `PIP_CACHE_DIR`, because `--no-cache-dir` does not reach the nested pip that builds the project, so nothing is left in `/root/.cache`), installs the unit files and runs `systemctl daemon-reload`. It prints one line for every file: `new`, `updated` or `unchanged`. It does not start anything.

Run it again after every change of the code, the configuration template (`deploy/server.toml`), the units or the PKI: it ends in the same state a first run would. A run that failed or was killed is repaired by running it again.

## Start, look, stop

```
sudo systemctl start busvpn-server.service          # starts busvpn-lan.service first
sudo systemctl status busvpn-server.service busvpn-lan.service
sudo journalctl -u busvpn-server.service -f
sudo ss -tlnp | grep 8443                            # only 192.168.56.10:8443
curl -s http://10.10.20.2/                           # the page, from the server itself
sudo deploy/server-net.sh status                     # firewall table, ip_forward, counters
sudo systemctl stop busvpn-server.service busvpn-lan.service
```

`busvpn-server.service` will not start if `server-net.sh up` fails, whatever the reason: exit 69 means there is no `lan0` (the LAN unit is not running), 78 means another firewall table on this machine uses connection tracking or NAT (the notrack chains of `busvpn` would cut its traffic; see the header of `server-net.sh`). Never enable `ufw`, `firewalld` or Docker while the server runs, and do not start `nftables.service`: `/etc/nftables.conf` begins with `flush ruleset`, which would delete table `busvpn` while `ip_forward` stays 1 (F34). `busvpn-server.service` has `Conflicts=nftables.service`, so systemd stops the server (`server-net.sh down` runs before the file is loaded) when `nftables.service` is started, and stops `nftables.service` if it is active (its `ExecStop` is `nft flush ruleset`) when the server is started. `man systemd.unit`, `Conflicts=`: "starting the former will stop the latter and vice versa". Not covered: `systemctl reload nftables.service` and a hand-typed `nft flush ruleset` flush the table without starting anything; `sudo deploy/server-net.sh status` then says `off` and notes that `ip_forward` is 1 with none of our rules filtering it. When the server stops, also after a crash, `server-net.sh down` runs and forwarding goes back to what it was.

Neither unit has an `[Install]` section, so `systemctl enable` is refused. Start at boot is a decision for the authors; it needs `WantedBy=` and `network-online.target` in the server unit.

## Revoke a client

```
deploy/publish-crl.sh client2                        # as yourself, not with sudo
```

It runs `scripts/pki/revoke.sh` (as the owner of the PKI, so no file of the PKI becomes root's), writes the new `crls.pem` to `/etc/busvpn` by a temporary file and a rename (never `rm` and `cp`: the server reads that file for every connection, F12), and restarts `busvpn-server.service` if it runs. The restart is what ends the open session of the revoked client (D14, F3); other clients connect again by themselves. `--pki DIR` takes another PKI directory, for a trial run on a copy. Run it twice and it does the same twice.

Pitfall when checking a refusal by hand: `openssl s_client ... </dev/null` prints `CONNECTION ESTABLISHED` and exits 0 for a revoked client, because in TLS 1.3 the client finishes its side of the handshake before the server checks the client's certificate, and `s_client` exits before the alert arrives. The reason is in the server log (`it has been revoked`). To see it on the client too, keep the connection open for a moment: `(sleep 1.5) | openssl s_client -tls1_3 -connect 192.168.56.10:8443 ... -brief` ends with `alert certificate revoked`. A client with no certificate at all does show `certificate required` even with `</dev/null`.

The CRLs expire: the intermediate CRL after 30 days, and an expired CRL locks every client out. `scripts/pki/refresh-crl.sh` renews them (needs the root passphrase) and writes `pki/crls.pem`; to get that file into `/etc/busvpn` run `sudo -n deploy/deploy-server.sh` again (it stops the units; start them afterwards).

## Undo

```
sudo -n deploy/undeploy-server.sh
```

It stops the units, removes the firewall table and `lan0` directly (also when a unit was killed), removes the unit files, `/opt/busvpn`, `/etc/busvpn` and the account, and runs `systemctl daemon-reload`. Safe to run twice and after a deployment that stopped half way. Left behind: the repository, `pki/`, journal entries, the kernel modules, and the backup copies `/etc/passwd-`, `/etc/group-`, `/etc/shadow-` and `/etc/gshadow-` that `useradd` and `userdel` always make.

## How the units are limited

`busvpn-server.service` runs as `busvpn` with `CAP_NET_ADMIN` as its only capability (needed to create `tun0` and to give it an address), `NoNewPrivileges=yes`, access to `/dev/net/tun` and the standard devices only, a read-only file system, no `/home`, its own `/tmp`, TCP sockets only, and a few further limits (no namespaces, no writable-and-executable memory, F40: no writes to the clock, no kernel log, no host name change, no real-time scheduling, no SUID/SGID bits, `/proc/PID` of other users hidden by `ProtectProc=invisible`, `UMask=0077`; `ProtectClock=yes` also lets `/dev/rtc*` be read). None of these takes anything from what the server does, and `ProtectProc` hides only `/proc/PID`, so the write of `disable_ipv6` under `/proc/sys` still works. `ProtectKernelTunables` is not set on purpose: it would make `/proc/sys` read-only and the server could no longer switch IPv6 off on `tun0` (D34); it then logs a warning and `disable_ipv6` stays 0. `systemd-analyze security --offline=true deploy/systemd/busvpn-server.service` rates it 3.5 (OK), 4.3 before the F40 directives. The loaded, running unit rated 4.3 before them as well; measure it again after the next deployment.

`busvpn-lan.service` has to be root to build the network; its web server drops to `nobody` with one capability, `CAP_NET_BIND_SERVICE`, to bind port 80. It has no file system sandbox (see the comment in the unit) and rates 7.5 offline and 7.7 on the loaded unit (EXPOSED), which is what a root service gets.

## NetworkManager

NetworkManager keeps running and is not configured by any of this. While the server runs, `nmcli -t device` shows `tun0:tun:connected (externally)`: NetworkManager notices the new device and keeps an in-memory profile `tun0` (a new UUID at every start; log reason `connection-assumed`, `managed-type: 'external'`). It adds no address, route or DNS to `tun0` or `lan0` and writes nothing under `/etc/NetworkManager/system-connections/`. `lan0` is `unmanaged` (the udev rule `85-nm-unmanaged.rules` covers veth devices). When `tun0` is deleted, at every stop or restart of the server, NetworkManager logs `managed-type: 'removed'`; that is its log for a device that has gone away. `enp0s3` and `enp0s8` kept their state, addresses and routes in every run.

## What was tested, and what was not

In the namespace lab (`lab/netns-lab.sh`), with a transient systemd unit that carries the `[Service]` lines of the real unit, running as an unprivileged account in `vl-server`: the server starts, `tun0` is up with `disable_ipv6 = 1`, a lab client connects and pings `10.10.10.1`, fetches the page through the tunnel, a stop restores forwarding and removes the table, and the unit refuses to start with exit 78 (another table with `ct`) and 69 (no `lan0`). Taking away `CAP_NET_ADMIN`, `DeviceAllow` or `AF_INET` stops the server, and `ProtectKernelTunables` keeps `disable_ipv6` at 0.

F30 (`lab/f30-vpn-port-test.sh`, output in `lab/f30-vpn-port-test.out`): in a throwaway user and network namespace (`unshare -Urnm`, no root) with a home-LAN peer that has a route to `192.168.56.10` through the server's `enp0s3` and a host-only peer, the real `server-net.sh up` makes the home peer time out while the host-only peer and the server's own connections get through; without the rule both peers connect, and a connection to another port (a stand-in for SSH) is not affected. The rule as first proposed, without the `lo` exemption, also dropped the server's own connections to its address.

The deploy and undeploy scripts and `publish-crl.sh` were run in a throwaway mount and network namespace (the real `/etc` and `/opt` under an overlay, a stand-in for `systemctl`), including runs killed half way and a second run of each.

On the server VM itself, with the real systemd, the real PKI and these scripts (T21, stage 2):

- `deploy-server.sh` ends with exit 0 in about 6 s; `systemd-analyze verify` of the installed units is clean; both units are `static` and not enabled.
- `systemctl start busvpn-server.service` alone starts `busvpn-lan.service` first (journal order, through `Requires=` and `After=`).
- The server process runs as `busvpn` with `cap_net_admin` as the only capability (`CapInh`, `CapPrm`, `CapEff`, `CapBnd` and `CapAmb` all `0x1000`), `NoNewPrivs: 1`; `ss -tlnp` shows one listener, `192.168.56.10:8443`; the page on `10.10.20.2` is fetched; `busvpn` cannot read `pki/root/ca.key`.
- `openssl s_client` with the client1 certificate starts a session (`session started: 'client1'`); without a certificate it ends with `certificate required`.
- `publish-crl.sh --pki <copy> client2`: `/etc/busvpn/crls.pem` stays `644 root:root` with no temporary file left, the server restarts, client2 is refused (`certificate revoked`), client1 still works; deploying again with the real `pki/` gives a `crls.pem` identical to `pki/crls.pem`.
- `undeploy-server.sh` twice (exit 0 both) leaves only the four backup files of the account databases (they are copies from just before `userdel`, so they still name `busvpn`; the live files do not).
- Over all runs: the SSH banner and the three SSH sessions, the default route and the addresses of `enp0s3` did not change; the namespace lab (`up`, `check`, `down`) works with the deployment installed.

Not tested on the running VM: the unit with `Conflicts=nftables.service` and the F40 directives, and the new rule of `server-net.sh` (both are in the repository; they take effect with the next `deploy-server.sh` and start).

Not tested: a client VM that connects (T23), traffic through the tunnel on the real VM (only in the namespace lab), a reboot, and a start at boot (no `[Install]` section on purpose).
