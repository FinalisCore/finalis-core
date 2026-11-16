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
has connected in to it:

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

`not_seen` can also mean that no other node happened to try your address yet. If you know the port is
open (step 3, "Check from another machine"), you can ignore it.

## 3. Let other nodes connect in

Go through these in order. Stop when the status says `reachable`.

**a. Let the node ask the router.** The node asks your router to forward the port by itself, using
UPnP and NAT-PMP. Most home routers support one of them. Look in the log:

```
upnp-igd-refresh status=ok endpoint=203.0.113.7:19540        # worked
nat-pmp-refresh status=ok gateway=192.168.1.1 endpoint=...    # worked
upnp-igd-refresh status=failed reason=...                     # router said no, or has UPnP off
```

If both fail, check the router's admin page for a "UPnP" setting and turn it on, or forward the
port by hand (b).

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
address is wrong.

**Two nodes behind one router.** Each needs its own port. Run the second one with its own settings,
for example `P2P_PORT=19550 LIGHTSERVER_PORT=19554 DB_DIR=~/.finalis/testnet-2 SERVICE_NAME=finalis-2
WITH_EXPLORER=0 bash scripts/start.sh`, and forward 19550 to it. Two validators at the same home
share one internet line and one power supply: an outage takes both down.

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

## 7. IPv6

Whether home nodes can be reached over IPv6 is not checked yet. For now, set up IPv4 as above. This
page will say more once IPv6 is tested.

## Log lines

| log line | meaning |
|---|---|
| `inbound-reachability state=reachable` | other nodes connect in: done |
| `inbound-reachability state=not_seen ... hint=...` | nobody connected in for 30 minutes: step 3 |
| `upnp-igd-refresh status=ok` / `nat-pmp-refresh status=ok` | the router forwarded the port for you |
| `upnp-igd-refresh status=failed` / `nat-pmp-refresh status=failed` | the router did not: turn UPnP on, or forward by hand (3b) |
| `peer-connect-failed ... reason=tcp-connect-failed` | an outgoing connection failed; normal for some peers, a problem only if all fail |
