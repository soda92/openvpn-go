# Local OpenVPN server demo fixture

A self-contained local OpenVPN server for protocol and dual-session experiments.
It starts:

- an OpenVPN C server in a private network namespace (UDP `127.0.0.1:11942` by default)
- a raw HTTP target on the server TUN (`10.8.0.1:8080`) that logs every HTTP request byte-for-byte
- two OpenVPN C clients in separate network namespaces (`10.8.0.2`, `10.8.0.3`)
- a tiny UDP/filesystem-Unix-datagram relay so the setup does not need `veth`

No real gateway or account is involved. Generated certificates and credentials are
local throwaway values under `/tmp/openvpn-local-env`.

## Requirements

`openvpn`, `openssl`, `python3`, `ip` (iproute2), `curl`, and passwordless `sudo`
(for network namespaces).

## Run

```bash
./run.sh demo
```

Sample output:

```text
=== [local-openvpn-server] srv=ovsr... cli1=ovc1... cli2=ovc2... port=11941 base=... ===
connected: both clients up
  t=1s client1: 302 0.0... | client2: 302 0.0...
...
requests: total=6 peers={'10.8.0.2': 3, '10.8.0.3': 3} conns=6 rejected=0
```

Useful environment variables:

- `KEEP_LOGS=1` keep generated client/server configs, logs, and target request log
- `TARGET_FORBID="Connection: close,Accept-Encoding: gzip"` make the target return
  `400` if a request contains those lowercase substrings (simulates a strict server
  restriction used in the blog post's `vpnc` regression test)
- `PROBE_COUNT`, `PROBE_INTERVAL`, `PROBE_TIMEOUT` adjust probe behavior
- `LOCAL_BASE` change the state directory (default `/tmp/openvpn-local-env`)

## Packet reading helper

`inspect-pcap.py` summarizes client-side OpenVPN pcaps (control opcodes, `P_DATA_V2` peer-id / packet-id, 37-byte server keepalive, data packet lengths):

```bash
./inspect-pcap.py /tmp/openvpn-local-env/outer.pcap
./inspect-pcap.py --full /tmp/openvpn-local-env/outer.pcap
```

For tcpdump/tshark one-liners used in the blog post, see the article link below.

## Relation to the blog post

The blog post [OpenVPN 双会话数据面间歇停摆](https://soda-python.web.app/post/openvpn-dual-session-data-plane-stall/)
uses this kind of local fixture to compare client forwarding behavior without waiting
for a real gateway's 120s session expiry. The proxy-specific reproducer lives in
[openvpn-forward-proxy-demo](https://github.com/soda92/openvpn-forward-proxy-demo).
