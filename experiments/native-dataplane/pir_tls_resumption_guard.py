"""Opt-in no-resumption guard for PIR replica TLS contexts (experiment).

Gap this addresses
------------------
``pir_rpc`` validates PIR TLS contexts for certificate/hostname checks and a
TLS 1.2 floor, and distinct replica identities are enforced before any query
mask is sent. Nothing addresses TLS *session resumption*:

* A default Python/OpenSSL server context issues TLS 1.3 session tickets
  (``num_tickets == 2``) and accepts PSK resumption. A client that caches and
  re-presents a ticket sends a stable PSK identity in the ClientHello
  ``pre_shared_key`` extension, in cleartext. A passive observer -- and the
  replica itself -- can therefore link that client's PIR queries over time
  at that replica, even though each query mask is private. If two replicas
  ever shared a ticket key / context, the same identity would also link the
  two shares of one retrieval across replicas.
* Ticket issuance is also the prerequisite for 0-RTT early data in stacks
  that enable it; Python's server does not accept early data, but issuing
  tickets to arbitrary clients hands that decision to the client stack.

The current asyncio PIR client never passes ``session=``, so it does not
present a PSK today. The exposure is server-side: tickets are issued to any
connecting client and resumption is accepted, so any present/future client
that caches sessions (browsers and most TLS stacks do by default) becomes
linkable. This module is the opt-in, fail-closed guard plus the paired
evidence; it does not change any default and is not wired into ``pir_rpc``.

Measured behaviour (loopback, Python 3.12 / OpenSSL 3.0, see probe below):

* TLS 1.3 default: ticket issued (lifetime hint 7200 s), second connection
  with the cached session resumes (``session_reused is True``).
* TLS 1.3 + ``num_tickets = 0`` + ``OP_NO_TICKET``: no ticket, no resumption.
* TLS 1.3 + ``OP_NO_TICKET`` alone: ticket is *still issued*, resumption is
  rejected -- partial and confusing, not sufficient alone.
* TLS 1.2 + ``OP_NO_TICKET``: no ticket, but the server-side session-ID
  cache still resumes. Python's ``ssl`` exposes no public API to disable
  that cache, so a no-resumption policy must also floor at TLS 1.3.

Non-claims: this removes one linkable identifier only. It does not hide IP
addresses, timing, sizes, or connection patterns; it is not an anonymity,
WAN, 95%, or ZK claim. Disabling resumption costs a full handshake per
query (TLS 1.3 full and resumed handshakes are both 1-RTT; the delta is
certificate bytes and asymmetric crypto) -- that cost must be measured on
the target path before any default change, which is an operator decision.
"""

from __future__ import annotations

import json
import socket
import ssl
import threading
import time
from dataclasses import dataclass


class ResumptionPolicyError(ValueError):
    """Raised when a TLS context does not satisfy the no-resumption policy."""


@dataclass(frozen=True)
class ContextReport:
    minimum_version: str
    num_tickets: int | None
    no_ticket_option: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "minimum_version": self.minimum_version,
            "num_tickets": self.num_tickets,
            "no_ticket_option": self.no_ticket_option,
        }


def describe_server_context(context: ssl.SSLContext) -> ContextReport:
    if not isinstance(context, ssl.SSLContext):
        raise ResumptionPolicyError("context must be an ssl.SSLContext")
    return ContextReport(
        minimum_version=context.minimum_version.name,
        num_tickets=getattr(context, "num_tickets", None),
        no_ticket_option=bool(context.options & ssl.OP_NO_TICKET),
    )


def harden_server_context(context: ssl.SSLContext) -> ContextReport:
    """Apply the opt-in no-resumption policy to a server context, in place.

    Floors the context at TLS 1.3 (below that, Python/OpenSSL session-ID
    cache resumption cannot be disabled through the public ``ssl`` API),
    stops TLS 1.3 ticket issuance, and sets ``OP_NO_TICKET``. Callers opt in
    explicitly; nothing here runs by default.
    """
    if not isinstance(context, ssl.SSLContext):
        raise ResumptionPolicyError("context must be an ssl.SSLContext")
    if context.protocol == ssl.PROTOCOL_TLS_CLIENT:
        raise ResumptionPolicyError("server context required")
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if hasattr(context, "num_tickets"):
        context.num_tickets = 0
    context.options |= ssl.OP_NO_TICKET
    report = describe_server_context(context)
    validate_no_resumption_server_context(context)
    return report


def validate_no_resumption_server_context(context: ssl.SSLContext) -> ContextReport:
    """Fail closed unless ``context`` cannot issue or accept resumption."""
    report = describe_server_context(context)
    if context.protocol == ssl.PROTOCOL_TLS_CLIENT:
        raise ResumptionPolicyError("server context required")
    if context.minimum_version < ssl.TLSVersion.TLSv1_3:
        raise ResumptionPolicyError(
            "no-resumption policy requires TLS 1.3 minimum: below TLS 1.3 "
            "the server session-ID cache still resumes and Python ssl "
            "exposes no API to disable it"
        )
    if report.num_tickets is None:
        raise ResumptionPolicyError(
            "ssl.SSLContext.num_tickets unavailable; cannot prove ticket "
            "issuance is disabled"
        )
    if report.num_tickets != 0:
        raise ResumptionPolicyError(
            f"server issues {report.num_tickets} TLS 1.3 session ticket(s); "
            "no-resumption policy requires num_tickets == 0"
        )
    if not report.no_ticket_option:
        raise ResumptionPolicyError(
            "OP_NO_TICKET not set; no-resumption policy requires it"
        )
    return report


def require_distinct_client_contexts(contexts: list[ssl.SSLContext]) -> None:
    """Fail closed if one client context object is shared across replicas.

    A shared client context is how a cached session/ticket for one replica
    could be offered to another in stacks with context-level session caches,
    and it couples per-replica client state. Distinct objects are necessary,
    not sufficient: the client must also never pass a cached ``session=``
    (the current asyncio PIR client does not).
    """
    seen: set[int] = set()
    for context in contexts:
        if not isinstance(context, ssl.SSLContext):
            raise ResumptionPolicyError("context must be an ssl.SSLContext")
        if id(context) in seen:
            raise ResumptionPolicyError(
                "client TLS contexts must be distinct objects per replica"
            )
        seen.add(id(context))


def linkability_model(
    queries_per_client: list[int], *, replicas: int = 2
) -> dict[str, object]:
    """Exact linked-pair counts for the resumption identifier, paired.

    Model (labelled, deterministic): each client makes ``q`` PIR retrievals;
    each retrieval contacts every replica once. Under ticket reuse the client
    presents one stable PSK identity per replica, so an observer at a
    replica links all ``C(q, 2)`` query pairs of that client there. Under
    the no-resumption policy no such identifier exists, so pairs linked *by
    this identifier* are 0 -- IP/timing/size correlation is out of model and
    explicitly not claimed away. ``shared_ticket_key`` is the misconfiguration
    where replicas accept one identity, additionally linking the ``replicas``
    shares of each single retrieval to each other.
    """
    if replicas < 1:
        raise ValueError("replicas must be >= 1")
    if any(q < 0 for q in queries_per_client):
        raise ValueError("query counts must be >= 0")
    total_pairs = 0
    linked_reuse = 0
    for q in queries_per_client:
        pairs = q * (q - 1) // 2
        total_pairs += pairs
        linked_reuse += pairs
    retrievals = sum(queries_per_client)
    share_pairs_per_retrieval = replicas * (replicas - 1) // 2
    return {
        "clients": len(queries_per_client),
        "retrievals": retrievals,
        "replicas": replicas,
        "same_client_query_pairs_per_replica": total_pairs,
        "linked_pairs_ticket_reuse_per_replica": linked_reuse,
        "linked_pairs_no_resumption_per_replica": 0,
        "cross_replica_share_pairs_if_ticket_key_shared": (
            retrievals * share_pairs_per_retrieval
        ),
        "cross_replica_share_pairs_no_resumption": 0,
        "scope": (
            "pairs linked by the TLS resumption identifier only; "
            "IP/timing/size correlation not modelled, not claimed away"
        ),
    }


def probe_resumption(
    cert_path: str,
    key_path: str,
    *,
    harden: bool,
    tls12_only: bool = False,
    drain_seconds: float = 0.4,
) -> dict[str, object]:
    """Live loopback probe: two connections, second offers cached session.

    Returns per-connection version / session_reused / has_ticket. Loopback
    only; this proves local stack behaviour, nothing about a WAN path.
    """
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert_path, key_path)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_2
    if tls12_only:
        server_context.maximum_version = ssl.TLSVersion.TLSv1_2
    if harden:
        if tls12_only:
            # The residual case: OP_NO_TICKET without the TLS 1.3 floor.
            server_context.options |= ssl.OP_NO_TICKET
        else:
            harden_server_context(server_context)

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]

    def serve() -> None:
        # One request/response per connection -- the PIR RPC shape.
        # Close order matters for resumption (measured): TLS 1.2
        # session-ID resumption survives when the server closes after
        # the response and the client offers its cached session without
        # first processing close_notify; if the client closes first and
        # the server reads it, OpenSSL drops the cached session. A guard
        # must hold for the resumable order, not the lucky one, so the
        # probe uses the resumable order. For TLS 1.3 the server holds
        # the connection briefly so post-handshake tickets can arrive.
        for _ in range(2):
            conn, _ = listener.accept()
            try:
                with server_context.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(3)
                    try:
                        if tls.recv(64):
                            tls.sendall(b"ok")
                        if not tls12_only:
                            time.sleep(drain_seconds + 0.3)
                    except (ssl.SSLError, OSError):
                        pass
            except (ssl.SSLError, OSError):
                pass
        listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    client_context = ssl.create_default_context(cafile=cert_path)
    if tls12_only:
        client_context.maximum_version = ssl.TLSVersion.TLSv1_2
    session = None
    connections: list[dict[str, object]] = []
    for _ in range(2):
        raw = socket.create_connection(("127.0.0.1", port))
        with client_context.wrap_socket(
            raw, server_hostname="localhost", session=session
        ) as tls:
            reused = tls.session_reused
            version = tls.version()  # None once the socket is closed
            tls.sendall(b"ping")
            tls.recv(64)
            # TLS 1.3: drain briefly to process post-handshake tickets.
            # TLS 1.2: do not drain -- processing the server's
            # close_notify is what drops the cached session (see
            # serve()); a caching client stack may offer it regardless.
            if not tls12_only:
                tls.settimeout(drain_seconds)
                try:
                    while tls.recv(64):
                        pass
                except (ssl.SSLError, OSError):
                    pass
            session = tls.session
            connections.append(
                {
                    "version": version,
                    "session_reused": reused,
                    "has_ticket": bool(session and session.has_ticket),
                    "ticket_lifetime_hint": (
                        session.ticket_lifetime_hint if session else None
                    ),
                }
            )
    thread.join(timeout=5)
    return {
        "harden": harden,
        "tls12_only": tls12_only,
        "connections": connections,
        "scope": "loopback stack behaviour only; not a WAN measurement",
    }


if __name__ == "__main__":  # pragma: no cover - manual evidence run
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    print(
        json.dumps(
            {
                "model": linkability_model([20] * 50),
                "tls13_default": probe_resumption(args.cert, args.key, harden=False),
                "tls13_hardened": probe_resumption(args.cert, args.key, harden=True),
                "tls12_no_ticket_only": probe_resumption(
                    args.cert, args.key, harden=True, tls12_only=True
                ),
            },
            indent=2,
        )
    )
