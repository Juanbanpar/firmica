#!/usr/bin/env python3
"""Minimal zero-dependency Python 3 client for `dnie-sim nfc-bridge` (JSON-lines).

Usage:
    # Terminal 1:
    cargo run --manifest-path tools/dnie-sim/Cargo.toml -p dnie-sim -- \\
        nfc-bridge --listen 127.0.0.1:35965 --framing json --profile dnie40-pace-nfc --trace

    # Terminal 2:
    python3 tools/dnie-sim/examples/nfc_client.py 127.0.0.1 35965
"""

import json
import socket
import sys


def transceive(sock: socket.socket, reader, apdu_hex: str) -> dict:
    sock.sendall((json.dumps({"apdu": apdu_hex}) + "\n").encode("ascii"))
    line = reader.readline()
    if not line:
        raise RuntimeError("nfc-bridge closed connection")
    return json.loads(line)


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 35965

    with socket.create_connection((host, port), timeout=5) as sock:
        reader = sock.makefile("r", encoding="utf-8")

        # 1. Select EF.CardAccess (01 1C) — permitted pre-PACE
        r1 = transceive(sock, reader, "00A4020C02011C")
        print("SELECT EF.CardAccess:", r1)

        # 2. Read EF.CardAccess SecurityInfos (advertises PACE-ECDH-GM-AES-CBC-CMAC-128 + brainpoolP256r1)
        r2 = transceive(sock, reader, "00B0000000")
        print("READ EF.CardAccess:", r2)

        # 3. Attempt reading EF.DG1 pre-PACE -> must fail closed with SW=6982
        r3 = transceive(sock, reader, "00A4020C020101")
        print("Pre-PACE SELECT EF.DG1 (expected 6982):", r3)


if __name__ == "__main__":
    main()
