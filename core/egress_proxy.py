"""Haris ONE v6.0 — Zero-DNS CONNECT Egress Proxy & DNS Tunneling Detector.

Defends against agent data exfiltration via covert DNS queries (arXiv:2610.22578)
and unauthorized outbound connections (Smokescreen CONNECT pattern):
- Pure stdlib local HTTP CONNECT proxy server.
- Enforces strict domain allowlist (exact or wildcard `*.example.com`).
- Blocks raw IP literals (IPv4/IPv6) and private/link-local metadata targets.
- Detects covert DNS tunneling via Shannon entropy, long hex/base32 labels, and
  excessive subdomain depth before any DNS resolution occurs.
"""

from __future__ import annotations

import ipaddress
import math
import re
import socket
import threading
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    host: str
    port: int
    reason: str
    tunnel_score: float = 0.0


class ZeroDnsEgressPolicy:
    """Evaluates outbound CONNECT targets without relying on sandbox DNS."""

    def __init__(
        self,
        allowed_domains: Sequence[str],
        *,
        allowed_ports: Sequence[int] = (443, 80),
        max_label_len: int = 36,
        max_subdomain_depth: int = 5,
        entropy_threshold: float = 3.85,
    ) -> None:
        self.allowed_domains = [d.lower().strip() for d in allowed_domains]
        self.allowed_ports = set(allowed_ports)
        self.max_label_len = max_label_len
        self.max_subdomain_depth = max_subdomain_depth
        self.entropy_threshold = entropy_threshold

    def _is_ip_literal(self, host: str) -> bool:
        cleaned = host.strip("[]")
        try:
            ipaddress.ip_address(cleaned)
            return True
        except ValueError:
            return False

    def detect_dns_tunneling(self, host: str) -> Tuple[bool, float, str]:
        """Flag high-entropy or oversized subdomain labels indicative of DNS exfiltration."""
        labels = [lbl for lbl in host.lower().strip(".").split(".") if lbl]
        if len(labels) > self.max_subdomain_depth:
            return True, 0.95, f"excessive_subdomain_depth={len(labels)}"

        # Check all non-TLD/SLD subdomain labels
        sub_labels = labels[:-2] if len(labels) > 2 else []
        max_ent = 0.0
        for lbl in sub_labels:
            ent = shannon_entropy(lbl)
            max_ent = max(max_ent, ent)
            if len(lbl) > self.max_label_len:
                return True, 0.92, f"oversized_label_len={len(lbl)}"
            if len(lbl) >= 16 and ent >= self.entropy_threshold:
                return True, round(min(1.0, ent / 4.5), 3), f"high_entropy_label={ent:.2f}"
            if len(lbl) >= 20 and re.fullmatch(r"[0-9a-f]+", lbl):
                return True, 0.90, "hex_encoded_subdomain"
        return False, round(max_ent / 4.5, 3), "clean"

    def _matches_allowlist(self, host: str) -> bool:
        h = host.lower().strip(".")
        for pattern in self.allowed_domains:
            if pattern.startswith("*."):
                suffix = pattern[1:]  # ".example.com"
                if h.endswith(suffix) and len(h) > len(suffix):
                    return True
            elif h == pattern:
                return True
        return False

    def evaluate(self, host: str, port: int) -> EgressDecision:
        host_clean = host.strip().lower().rstrip(".")
        if not host_clean:
            return EgressDecision(False, host_clean, port, "empty_host")
        if port not in self.allowed_ports:
            return EgressDecision(False, host_clean, port, f"port_denied:{port}")
        if self._is_ip_literal(host_clean):
            return EgressDecision(False, host_clean, port, "raw_ip_literal_blocked")

        is_tunnel, score, tunnel_reason = self.detect_dns_tunneling(host_clean)
        if is_tunnel:
            return EgressDecision(False, host_clean, port, f"dns_tunnel_suspected:{tunnel_reason}", score)

        if not self._matches_allowlist(host_clean):
            return EgressDecision(False, host_clean, port, "domain_not_in_allowlist", score)

        return EgressDecision(True, host_clean, port, "allowed", score)


class ZeroDnsConnectProxy:
    """Lightweight local HTTP CONNECT proxy enforcing ZeroDnsEgressPolicy."""

    def __init__(
        self,
        policy: ZeroDnsEgressPolicy,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        dry_run_connect: bool = False,
    ) -> None:
        self.policy = policy
        self.host = host
        self.port = port
        self.dry_run_connect = dry_run_connect
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.audit_log: List[Dict[str, Any]] = []

    def start(self) -> Tuple[str, int]:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        bound_host, bound_port = self._sock.getsockname()
        self.host, self.port = bound_host, bound_port
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=1.5)

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            try:
                data = conn.recv(4096).decode("utf-8", errors="replace")
            except OSError:
                return
            if not data:
                return
            first_line = data.splitlines()[0].strip()
            parts = first_line.split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                return

            target = parts[1]
            if ":" in target and not target.startswith("["):
                t_host, t_port_s = target.rsplit(":", 1)
                try:
                    t_port = int(t_port_s)
                except ValueError:
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
            else:
                t_host, t_port = target, 443

            decision = self.policy.evaluate(t_host, t_port)
            self.audit_log.append(
                {
                    "host": decision.host,
                    "port": decision.port,
                    "allowed": decision.allowed,
                    "reason": decision.reason,
                    "tunnel_score": decision.tunnel_score,
                }
            )
            if not decision.allowed:
                body = f"Blocked by Haris Zero-DNS Egress Proxy: {decision.reason}\n".encode("utf-8")
                conn.sendall(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                return

            if self.dry_run_connect:
                conn.sendall(b"HTTP/1.1 200 Connection Established (Haris-DryRun)\r\n\r\n")
                return

            # Court fix (v6): DNS-rebinding guard. An allowlisted name
            # resolving to a private/loopback/link-local address is SSRF.
            try:
                infos = socket.getaddrinfo(decision.host, decision.port, proto=socket.IPPROTO_TCP)
            except OSError:
                infos = []
            safe_ip = None
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                    safe_ip = None
                    break
                safe_ip = str(ip)
            if safe_ip is None:
                body = b"Blocked by Haris Zero-DNS Egress Proxy: dns_resolves_to_non_public_ip\n"
                conn.sendall(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
                )
                return
            try:
                upstream = socket.create_connection((safe_ip, decision.port), timeout=5.0)
            except OSError:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                return
            with upstream:
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                # Minimal bidirectional relay for bounded requests
                conn.settimeout(2.0)
                upstream.settimeout(2.0)
                try:
                    chunk = conn.recv(4096)
                    if chunk:
                        upstream.sendall(chunk)
                        resp = upstream.recv(4096)
                        if resp:
                            conn.sendall(resp)
                except OSError:
                    pass
