# Running a node at home

A Finalis node runs fine on a home computer behind a normal router. This page covers what is
different at home: the router, a changing IP address, and keeping the machine up. Ports below are
testnet (P2P 19540, lightserver 19544). On mainnet they are 19440 and 19444.

## 1. Do I need to do anything?

No, for the node to work. It connects **out** to other nodes, syncs, and as a validator it votes
and proposes over those outgoing connections.

Opening the P2P port so other nodes can connect **in** is optional, but it helps the network. Each
node keeps 8 outgoing connections and accepts up to 64 incoming ones. If only data-center nodes
accept connections, the network depends on a few machines. Every home node that accepts
connections makes it harder to cut off.

## 2. Is my node reachable?

The node tells you. About 30 minutes after it starts, it knows whether any node on the internet
has connected in to it. From v2.3.5 one command gives the answer, the reason and the next step
(what the router said to UPnP, PCP and NAT-PMP, double NAT, carrier-grade NAT, IPv6), and whether
the node serves wallets:

```bash
finalis-cli reachability --testnet          # exit 0 reachable, 2 waiting, 3 not reachable
finalis-cli reachability --testnet --json   # the same, plus every field it used
```

Example, on a router that has UPnP switched off:

```
Announced 203.0.113.7:19540 (seen from outside by STUN, not opened by the router); waiting for a first node to connect in (usually minutes, at most 30).

What to do:
  1. The router did not open the port (UPnP: upnp_add_port_mapping_failed, PCP/NAT-PMP: nat_pmp_external_addr_timeout). Turn on UPnP (on some routers "UPnP/PCP") in its settings, or forward TCP 19540 to this computer by hand (HOME_NODE.md section 3).
  2. Allow the port in this computer's firewall: sudo ufw allow 19540/tcp (Windows: see testnet/README.md, Open ports).
```

Older versions, or without the CLI, ask the node's status directly:

```bash
curl -s http://127.0.0.1:19544/rpc -d '{"jsonrpc":"2.0","id":1,"method":"get_status","params":{}}' \
  | grep -oE '"(inbound_reachability|advertised_endpoint)":"[^"]*"'
```

| `inbound_reachability` | meaning | what to do |
|---|---|---|
| `reachable` | another node connected in from the internet | nothing |
| `waiting` | the node announced its address less than 30 minutes ago | wait |
| `not_seen` | 30 minutes, and nobody has connected in | go to step 3 |
| `none` | the node announces no address: normal for the first minute after a start, then `PUBLIC_NODE=0` or no address found | if it stays: step 3, if you want to accept connections |

The log says the same when it changes:

```
inbound-reachability state=reachable endpoint=203.0.113.7:19540 public_inbound=2
inbound-reachability state=not_seen endpoint=203.0.113.7:19540 minutes=30 hint=...
```

Validators also see it in `finalis-cli validator_doctor`: `inbound_reachability=` and, when nobody
connected in, the warning code `inbound_not_seen`.

Other v2.3.2 nodes check an announced address by dialing it once when your node connects to them
(at most once every 6 hours per address), so a reachable node turns `reachable` within minutes. Before v2.3.2, `not_seen`
could also mean that no other node happened to try your address yet.

## 3. Let other nodes connect in

Go through these in order. Stop when the status says `reachable`.

**a. Let the node ask the router.** The node asks your router to forward the port by itself, using
UPnP, PCP and NAT-PMP (v2.3.5 and later: PCP first, NAT-PMP when the router only knows that).
Most home routers support one of them. Look in the log:

```
upnp-igd-refresh status=ok endpoint=203.0.113.7:19540                 # worked
pcp-refresh family=ipv4 status=ok gateway=192.168.1.1 endpoint=...    # worked
nat-pmp-refresh status=ok gateway=192.168.1.1 endpoint=...            # worked
upnp-igd-refresh status=failed reason=...                             # router said no, or has UPnP off
... announced=no reason=router-address-not-public                     # see c and section 7
```

If all fail, check the router's admin page for a "UPnP" setting (on some routers "UPnP/PCP" or
"allow changes to security settings") and turn it on, or forward the port by hand (b).
`--no-pcp` keeps UPnP and NAT-PMP only; `--no-nat-pmp` turns off PCP too.

**b. Forward the port by hand.** Give the computer a fixed LAN address, then forward TCP 19540 to it.
Step by step: [testnet/README.md → Open ports, "Your home router"](../../testnet/README.md#open-ports).
Also open the port in the computer's own firewall (`sudo ufw allow 19540/tcp`, or the Windows
command on the same page).

**c. Two routers (double NAT).** Many homes have an ISP modem-router *and* their own Wi-Fi router.
Then the forward must exist on both: on the ISP box to your router, and on your router to the
computer. Signs: your router's WAN address is a private one (`192.168.x.x`, `10.x.x.x`,
`172.16.x.x`–`172.31.x.x`). Easier: put the ISP box in "bridge" or "modem only" mode, or put your
router in its DMZ, so only one router does NAT.

**d. Carrier-grade NAT (CGNAT).** Some ISPs, many mobile and fiber ones, share one public address
between many customers. Then no forward on your side can work. Signs: the router's WAN address is in
`100.64.0.0`–`100.127.255.255`, or differs from what `curl -4 https://ifconfig.me` prints. Options:
- ask the ISP for a public IPv4 address (often free or a small fee, sometimes called "static IP" or
  "disable CGNAT");
- keep running outbound-only: the node and your validator work fully, you just don't accept peers;
- run the node on a small VPS instead.

**e. Check from another machine.** A computer usually cannot test its own public address. Test from
a phone on mobile data (an online port checker for your IP and port 19540), or from another network:
`nc -vz <your public IP> 19540`.

## 4. A changing IP address

Most home connections get a new public IP from time to time. You don't need to do anything:

- the node rechecks its public address every 2 minutes (STUN) and through UPnP/NAT-PMP;
- after the address has changed in 3 checks in a row, the node announces the new one. Expect
  about 5 minutes;
- your validator keeps signing during the change, because it uses outgoing connections. Its
  identity is its key, not its IP.

While a change is being confirmed, `validator_doctor` shows the warning code
`stun_endpoint_change_pending`.

## 5. Special cases

**The router forwards a different outside port.** If, say, outside port 20540 goes to this
computer's 19540, tell the node which address to announce:

```bash
EXTERNAL_ENDPOINT=203.0.113.7:20540 FINALIS_NETWORK=testnet bash scripts/start.sh
```

This fixes the address: if your IP changes, you must update it. Use it only when the automatic
address is wrong. Other nodes store an address on a non-default port only after they have dialed it
and found your node there (v2.3.2 and later). From v2.3.10 they also pass such an address on to
their peers, which each dial it once before storing it, so it spreads beyond the nodes you connect to.

**Two nodes behind one router.** Each needs its own port. Run the second one with its own settings,
for example `P2P_PORT=19550 LIGHTSERVER_PORT=19554 DB_DIR=~/.finalis/testnet-2 SERVICE_NAME=finalis-2
WITH_EXPLORER=0 bash scripts/start.sh`, and forward 19550 to it. Two validators at the same home
share one internet line and one power supply: an outage takes both down. Other nodes see both
behind the same IP: from v2.3.10 they penalise a misbehaving connection on its own, so one node that
misbehaves no longer cuts off the other (only a node that keeps misbehaving, 3 times within an hour,
gets the whole IP banned for new connections).

## 6. Keep it running

A validator that is offline misses its votes. The rules, per window of 10,000 blocks (about 3
weeks):
- miss 30% of your committee votes: suspended for 1,000 blocks (about 2 days);
- miss 60%: forced to exit.

So for a home validator:
- **turn off sleep and hibernation**, and on a laptop, "sleep when the lid closes";
- prefer a cable to Wi-Fi;
- restarts and short outages are fine: the node syncs back by itself. A day offline is well within
  the limits; a week is not;
- after a power cut, the node starts again with the computer (`systemctl` service, enabled by the
  installer).

## 7. IPv6, and carrier-grade NAT

From v2.3.2 nodes dial and accept IPv6 peers (earlier versions accepted IPv6 connections but
never dialed an IPv6 address). Write IPv6 endpoints with brackets: `--peers [2001:db8::1]:19540`,
`EXTERNAL_ENDPOINT=[2001:db8::1]:19540`.

This is the way out of carrier-grade NAT for many homes: the ISP shares the IPv4 address, but
gives every customer a public IPv6 address. Check: `curl -6 https://ifconfig.co` prints an
address starting with `2` or `3`. Then:

1. Allow TCP 19540 for IPv6 in the computer's firewall (`ufw allow 19540/tcp` covers both with ufw's default settings).
2. The router's IPv6 firewall must let TCP 19540 in to this computer. There is no port forwarding for
   IPv6: the computer's address is public, the router only filters.
   - **Automatic (v2.3.5 and later, Linux):** the node asks the router with PCP to open that "pinhole"
     for its stable IPv6 address (not a temporary privacy address). Log:
     `pcp-refresh family=ipv6 status=ok gateway=fe80::1 endpoint=[2001:db8::5]:19540`. The node keeps
     announcing its IPv4 address while it can, and switches to the pinhole once no peer reached the
     IPv4 address for 30 minutes (`advertise-ipv6-pinhole reason=ipv4-not-reached`), which is what
     happens behind carrier-grade NAT. A router that maps only its own 100.64.x.x address is not
     announced at all.
   - **By hand:** in the router's IPv6 firewall ("IPv6 firewall", "allow incoming", or "pinhole" for
     this computer), then start the node with that address:
     `EXTERNAL_ENDPOINT=[<your IPv6 address>]:19540 FINALIS_NETWORK=testnet bash scripts/start.sh`.

Other nodes then check the address before they use it: they dial it once and look for your node
there (log line `dialback-verified` on their side). Your node keeps connecting out over IPv4 as
before. Only nodes that have IPv6 themselves can dial you; the rest still reach you through the
connections you open.

## 8. Serving wallets

Once other nodes connect in (step 2 says `reachable`), your node also serves wallets and apps on the
same port: they send it HTTP requests, which it passes to its lightserver, and it announces
`http://<your address>:<P2P port>/rpc` to the network so they can find it. No other port has to be
forwarded. Wallets do not need to trust your node: they check its answers against validator
signatures. Only public read requests and transaction broadcasts are served, rate-limited per client.
The app encrypts its requests to your node's announced key (Noise, no certificate needed), so
nobody between the phone and your node can read them or answer in your node's place.

A validator does not announce this (it would link its address to a public service) unless
`ANNOUNCE_AS_VALIDATOR=1`. To turn it off: `PUBLIC_LIGHTSERVER=0` (node flag `--no-lightserver-on-p2p`).

## Log lines

| log line | meaning |
|---|---|
| `inbound-reachability state=reachable` | other nodes connect in: done |
| `inbound-reachability state=not_seen ... hint=...` | nobody connected in for 30 minutes: step 3 |
| `upnp-igd-refresh status=ok` / `nat-pmp-refresh status=ok` | the router forwarded the port for you |
| `upnp-igd-refresh status=failed` / `nat-pmp-refresh status=failed` | the router did not: turn UPnP on, or forward by hand (3b) |
| `peer-connect-failed ... reason=tcp-connect-failed` | an outgoing connection failed; normal for some peers, a problem only if all fail |
| `dialback-verified endpoint=...` | this node dialed a peer's announced address and found that peer there |
| `dialback-unreachable endpoint=...` | a peer announced an address nobody answers on (closed port or wrong address) |
| `dialback-mismatch endpoint=...` | a different node answers at an announced address; the address is not used |
| `lightserver-on-p2p enabled port=... noise=on` | wallets can reach the lightserver through the P2P port, plain or encrypted (section 8) |
| `endpoint-announced url=http://...` | the node told the network where wallets can reach it |
