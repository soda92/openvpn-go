#!/usr/bin/env python3
"""Inspect an OpenVPN UDP pcap quickly.

The script summarizes per-client-port flows captured on the client side:
- control packet opcodes/lengths
- P_DATA_V2 peer-id and packet-id progression
- P_DATA_V1 inbound lengths including 37-byte keepalive/ping frames
- missing-response clues for a stuck session

Usage:
  inspect-pcap.py FILE.pcap [FILE.pcap ...]
  inspect-pcap.py --full /tmp/openvpn-trials/T13-tlsgo-215.pcap
  inspect-pcap.py --flow 49979 FILE.pcap
"""
import argparse
import collections
import struct
import sys

OPCODES = {
    1: "P_CONTROL_HARD_RESET_CLIENT_V1",
    2: "P_CONTROL_HARD_RESET_SERVER_V1",
    3: "P_CONTROL_SOFT_RESET_V1",
    4: "P_CONTROL_V1",
    5: "P_ACK_V1",
    6: "P_DATA_V1",
    7: "P_CONTROL_HARD_RESET_CLIENT_V2",
    8: "P_CONTROL_HARD_RESET_SERVER_V2",
    9: "P_DATA_V2",
}


def load_packets(path):
    data = open(path, "rb").read()
    if len(data) < 24:
        raise SystemExit(f"{path}: file too small for pcap")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
        nano = magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
        nano = magic == b"\xa1\xb2\x3c\x4d"
    else:
        raise SystemExit(f"{path}: unsupported pcap magic {magic!r}")
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    if linktype != 1:
        raise SystemExit(f"{path}: unsupported linktype {linktype} (expected Ethernet=1)")
    off = 24
    packets = []
    while off + 16 <= len(data):
        ts, tu, incl, orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        pkt = data[off:off + incl]
        off += incl
        if len(pkt) < 14 + 20 + 8:
            continue
        eth_type = struct.unpack_from("!H", pkt, 12)[0]
        if eth_type != 0x0800:
            continue
        ip = pkt[14:]
        ihl = (ip[0] & 0x0F) * 4
        if len(ip) < ihl + 8 or ip[9] != 17:
            continue
        sp, dp = struct.unpack("!HH", ip[ihl:ihl + 4])
        ulen = struct.unpack("!H", ip[ihl + 4:ihl + 6])[0]
        payload = ip[ihl + 8:ihl + ulen]
        t = ts + (tu / 1e9 if nano else tu / 1e6)
        packets.append((t, sp, dp, payload))
    return packets


def parse_ovpn(payload):
    if not payload:
        return None
    op = payload[0] >> 3
    info = {"op": op, "name": OPCODES.get(op, f"op{op}"), "len": len(payload)}
    if op == 9 and len(payload) >= 8:
        info["peer_id"] = int.from_bytes(payload[1:4], "big")
        info["packet_id"] = int.from_bytes(payload[4:8], "big")
    elif op == 6 and len(payload) >= 5:
        info["packet_id"] = int.from_bytes(payload[1:5], "big")
    elif op in (4, 5, 7, 8) and len(payload) >= 9:
        # Control packets carry a 8-byte session id after the opcode.
        info["session_tail"] = payload[1:9].hex()
    return info


def summarize(path, full=False, flow_filter=None, port=1194):
    packets = load_packets(path)
    if not packets:
        print(f"== {path}: no IPv4/UDP packets ==")
        return
    t0 = packets[0][0]
    # Group by client UDP source port. Only packets whose src or dst port is
    # the configured OpenVPN port are treated as VPN flows.
    flows = collections.defaultdict(list)
    for t, sp, dp, payload in packets:
        if sp == port:
            client_port = dp
            direction = "in"
        elif dp == port:
            client_port = sp
            direction = "out"
        else:
            continue
        info = parse_ovpn(payload)
        if info is None:
            continue
        info["t"] = t - t0
        info["dir"] = direction
        flows[client_port].append(info)

    print(f"\n== {path} (duration {packets[-1][0] - t0:.3f}s, flows={len(flows)}) ==")
    for cp in sorted(flows):
        if flow_filter is not None and cp != flow_filter:
            continue
        items = flows[cp]
        out = [x for x in items if x["dir"] == "out"]
        inn = [x for x in items if x["dir"] == "in"]
        print(f"\n-- client_port={cp} out={len(out)} in={len(inn)} --")

        if full:
            for x in items:
                extra = ""
                if "peer_id" in x:
                    extra += f" peer_id={x['peer_id']}"
                if "packet_id" in x:
                    extra += f" packet_id={x['packet_id']}"
                print(f"t={x['t']:8.3f} {x['dir']:>3} {x['name']:<30} len={x['len']:<5}{extra}")
            continue

        out_ctrl = [x for x in out if x["op"] in (3, 4, 5, 7)]
        in_ctrl = [x for x in inn if x["op"] in (3, 4, 5, 8)]
        print("  out_control:", [(round(x["t"], 3), x["name"], x["len"]) for x in out_ctrl[:12]])
        print("  in_control :", [(round(x["t"], 3), x["name"], x["len"]) for x in in_ctrl[:12]])

        out_data = [x for x in out if x["op"] == 9]
        in_data_v1 = [x for x in inn if x["op"] == 6]
        in_data_v2 = [x for x in inn if x["op"] == 9]

        if out_data:
            lens = collections.Counter(x["len"] for x in out_data)
            peers = collections.Counter(x.get("peer_id") for x in out_data)
            pids = [x.get("packet_id") for x in out_data if x.get("packet_id") is not None]
            print(f"  out_data_v2: n={len(out_data)} lens={dict(sorted(lens.items()))}")
            print(f"               peer_ids={dict(sorted(peers.items()))} packet_id_range={pids[0]}..{pids[-1] if pids else 0}")
            print("               first:", [(round(x["t"], 3), x["len"], x.get("packet_id")) for x in out_data[:8]])
            print("               last :", [(round(x["t"], 3), x["len"], x.get("packet_id")) for x in out_data[-4:]])
        if in_data_v1:
            lens = collections.Counter(x["len"] for x in in_data_v1)
            pids = [x.get("packet_id") for x in in_data_v1 if x.get("packet_id") is not None]
            print(f"  in_data_v1: n={len(in_data_v1)} lens={dict(sorted(lens.items()))}")
            print(f"              packet_id_range={pids[0] if pids else 0}..{pids[-1] if pids else 0} (37B={lens.get(37, 0)} keepalive-like)")
            print("              first:", [(round(x["t"], 3), x["len"], x.get("packet_id")) for x in in_data_v1[:8]])
            print("              last :", [(round(x["t"], 3), x["len"], x.get("packet_id")) for x in in_data_v1[-4:]])
        if in_data_v2:
            print(f"  in_data_v2: n={len(in_data_v2)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcaps", nargs="+")
    ap.add_argument("--full", action="store_true", help="print full packet timeline")
    ap.add_argument("--flow", type=int, default=None, help="only show this client UDP source port")
    ap.add_argument("--port", type=int, default=1194, help="OpenVPN UDP port (default 1194)")
    args = ap.parse_args()
    for path in args.pcaps:
        try:
            summarize(path, full=args.full, flow_filter=args.flow, port=args.port)
        except (OSError, SystemExit) as exc:
            print(f"error: {exc}", file=sys.stderr)


if __name__ == "__main__":
    main()
