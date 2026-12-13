"""Minimal, bounded read-only TLS handshake with localhost:8006.

Never return the certificate, issuer, SAN, or arbitrary socket exceptions.
A loopback observation is not a CA-trust or WAN reachability test.
"""
from __future__ import annotations

import hashlib
import socket
import ssl


def local_tls_fingerprint() -> dict[str, str]:
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", 8006), timeout=3) as plain:
            with context.wrap_socket(plain, server_hostname="localhost") as tls:
                tls.settimeout(3)
                peer = tls.getpeercert(binary_form=True)
                if not isinstance(peer, bytes) or not peer:
                    return {"state": "missing-certificate"}
                return {"state": "observed", "sha256": hashlib.sha256(peer).hexdigest(),
                        "tls_version": str(tls.version() or "unknown")[:30]}
    except (OSError, ssl.SSLError, ValueError):
        return {"state": "handshake-unavailable"}
