"""AEGIS experimental binary onion envelopes for the loopback lab only.

Protocol v2 adds per-circuit identifiers, monotonically increasing sequence
numbers, and response-side sequence validation. Keys are still pre-shared, so
this remains a lab harness rather than a secure public-network protocol.
"""
from __future__ import annotations

import fcntl
import hashlib
import os
import stat
import struct
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
except ImportError as exc:  # pragma: no cover - exercised without optional extra
    raise RuntimeError(
        "The encrypted onion prototype requires the optional dependency: "
        "python -m pip install 'rea-anon-lab[onion-lab]'"
    ) from exc

VERSION = 2
NONCE_BYTES = 12
TAG_BYTES = 16
CIRCUIT_ID_BYTES = 16
MAX_SEQUENCE = (1 << 64) - 1
MAX_FRAME_BYTES = 16 * 1024 * 1024
# Same circuit-length bound as telescoping.MAX_HOPS: an unbounded hop list
# lets a caller force unbounded nested-AEAD work/memory from a tiny payload.
MAX_HOPS = 5
# Encrypted request header: version(1), flags(1), next_port(2), payload_len(4),
# circuit_id(16), sequence(8). Sequence and identifier remain hidden by AEAD.
_REQUEST_HEADER = struct.Struct("!BBHI16sQ")
# Encrypted response header: version(1), circuit_id(16), sequence(8), payload_len(4).
_RESPONSE_HEADER = struct.Struct("!B16sQI")
REQUEST_PREFIX = b"MALEBOLGE/2/request/"
RESPONSE_PREFIX = b"MALEBOLGE/2/response/"


class _DurableReplayLog:
    """Append-only durable replay log (issue #30 / NC-4), opt-in.

    Mirrors pir_rpc._DurableReplayState: one ``<domain> <sha256-hex>``
    line per claim, admission serialized across processes with an
    exclusive flock held across reload-check-append-fsync, file opened
    O_NOFOLLOW mode 0600, corrupt/symlinked/oversized state fails
    closed. No expiry and no eviction: entries live until capacity,
    then claims fail closed -- same contract as the in-memory guards.
    Only domain-separated hashes are stored, never raw ids/keys.
    Host/backup rollback of the file can resurrect a replay window;
    durable state survives process restarts, it does not fix an
    untrusted host. A file written for another domain is corrupt here,
    so onion/ntor guards cannot silently share one log.
    """

    _LINE_BYTES = 80  # domain(<=8) + space + 64 hex + newline, bounded

    def __init__(self, path: str | Path, domain: bytes, capacity: int) -> None:
        if not isinstance(path, (str, Path)) or not str(path) or "\x00" in str(path):
            raise ValueError("replay state_path must be a non-empty path")
        candidate = Path(path)
        # Fail closed on traversal/symlink redirection: a state file
        # silently redirected elsewhere (or shared via a hard link)
        # would split or merge replay history across relays.
        if ".." in candidate.parts:
            raise ValueError("replay state_path must not contain '..' components")
        parent = candidate.absolute().parent
        if not parent.is_dir() or parent.resolve() != parent:
            raise ValueError(
                "replay state_path parent must be an existing non-symlink directory")
        if stat.S_IMODE(parent.stat().st_mode) & 0o002:
            raise ValueError("replay state_path parent must not be world-writable")
        self._domain = domain
        self._capacity = capacity
        try:
            fd = os.open(candidate, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
                         | getattr(os, "O_CLOEXEC", 0), 0o600)
        except OSError as exc:
            raise ValueError(f"replay state_path is not usable: {exc}") from exc
        self._fd = fd
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("replay state_path must be a regular file")
            if info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise ValueError("replay state_path must be owned by this user, unlinked elsewhere")
            if stat.S_IMODE(info.st_mode) & 0o077:
                # Never silently fchmod+trust a pre-existing permissive
                # file: its contents may have been planted/rolled back.
                raise ValueError("replay state_path permissions must be 0600 or stricter")
            self._count = len(self.load())
        except BaseException:
            os.close(fd)
            raise

    def _digest(self, token: bytes) -> bytes:
        return hashlib.sha256(self._domain + b"\x00" + token).digest()

    def load(self) -> set[bytes]:
        fcntl.flock(self._fd, fcntl.LOCK_EX)
        try:
            return self._load_locked()
        finally:
            fcntl.flock(self._fd, fcntl.LOCK_UN)

    def _load_locked(self) -> set[bytes]:
        size = os.fstat(self._fd).st_size
        if size > self._capacity * self._LINE_BYTES:
            raise ValueError("replay state file exceeds bounded size")
        os.lseek(self._fd, 0, os.SEEK_SET)
        raw = b""
        while len(raw) < size:
            chunk = os.read(self._fd, size - len(raw))
            if not chunk:
                break
            raw += chunk
        if raw and not raw.endswith(b"\n"):
            raise ValueError("replay state file is corrupt")  # torn append
        entries: set[bytes] = set()
        for line in raw.splitlines():
            parts = line.split(b" ")
            if len(parts) != 2 or parts[0] != self._domain:
                raise ValueError("replay state file is corrupt")
            try:
                digest = bytes.fromhex(parts[1].decode("ascii"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError("replay state file is corrupt") from exc
            if len(digest) != 32 or digest in entries:
                raise ValueError("replay state file is corrupt")
            entries.add(digest)
        if len(entries) > self._capacity:
            raise ValueError("replay state exceeds configured capacity")
        return entries

    def claim(self, token: bytes, *, replay_error: str, full_error: str) -> None:
        digest = self._digest(token)
        fcntl.flock(self._fd, fcntl.LOCK_EX)
        try:
            entries = self._load_locked()
            if digest in entries:
                raise ValueError(replay_error)
            if len(entries) >= self._capacity:
                raise ValueError(full_error)
            os.lseek(self._fd, 0, os.SEEK_END)
            line = self._domain + b" " + digest.hex().encode("ascii") + b"\n"
            off = 0
            while off < len(line):
                n = os.write(self._fd, line[off:])
                if not isinstance(n, int) or n <= 0 or n > len(line) - off:
                    raise OSError("replay state write made no progress")
                off += n
            os.fsync(self._fd)
            self._count = len(entries) + 1
        finally:
            fcntl.flock(self._fd, fcntl.LOCK_UN)

    @property
    def count(self) -> int:
        # Reload under flock: an overlapping process may have claimed
        # since our last claim; a stale count would under-report use.
        self._count = len(self.load())
        return self._count

    def close(self) -> None:
        os.close(self._fd)


class CircuitReplayGuard:
    """Fail-closed circuit-id registry for the lab harness.

    Default is process-local and resets on restart (NC-4): IDs are
    never evicted while the relay process is alive. With the opt-in
    ``state_path`` claims are persisted (hashes only) and survive
    restart/crash and overlapping processes; capacity still fails
    closed with no eviction, so durable mode bounds process lifetime
    by capacity, not by time. Neither mode is a distributed solution.
    """

    def __init__(self, max_circuits: int = 100_000, *, state_path: str | Path | None = None) -> None:
        if not isinstance(max_circuits, int) or isinstance(max_circuits, bool) or max_circuits < 1:
            raise ValueError("max_circuits must be a positive integer")
        self._max_circuits = max_circuits
        self._seen: set[bytes] = set()
        self._closed = False
        self._durable = (
            _DurableReplayLog(state_path, b"onion", max_circuits)
            if state_path is not None else None
        )

    def claim(self, circuit_id: bytes) -> None:
        if self._closed:
            raise ValueError("circuit replay guard is closed; fail closed")
        if not isinstance(circuit_id, bytes) or len(circuit_id) != CIRCUIT_ID_BYTES:
            raise ValueError("circuit_id must contain exactly 16 bytes")
        if self._durable is not None:
            self._durable.claim(
                circuit_id,
                replay_error="replayed circuit identifier",
                full_error="circuit replay registry is full; relay must fail closed",
            )
            return
        if circuit_id in self._seen:
            raise ValueError("replayed circuit identifier")
        if len(self._seen) >= self._max_circuits:
            raise ValueError("circuit replay registry is full; relay must fail closed")
        self._seen.add(circuit_id)

    @property
    def count(self) -> int:
        return self._durable.count if self._durable is not None else len(self._seen)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            if self._durable is not None:
                self._durable.close()


def _require_bytes(name: str, value: object) -> bytes:
    if not isinstance(value, bytes):
        raise ValueError(f"{name} must be bytes")
    return value


def _require_key(key: object) -> bytes:
    key = _require_bytes("key", key)
    if len(key) != 32:
        raise ValueError("ChaCha20-Poly1305 keys must contain exactly 32 bytes")
    return key


def _require_port(name: str, port: object) -> int:
    # bool/float must not silently truncate into a different relay port.
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError(f"{name} must be an integer TCP port in 1..65535")
    return port


def _aad(direction: bytes, relay_id: str) -> bytes:
    if not isinstance(relay_id, str) or not relay_id or len(relay_id) > 80 or not relay_id.isascii():
        raise ValueError("relay_id must be 1..80 ASCII characters")
    return direction + relay_id.encode("ascii")


def _validate_circuit_fields(circuit_id: bytes, sequence: int) -> None:
    if not isinstance(circuit_id, bytes) or len(circuit_id) != CIRCUIT_ID_BYTES:
        raise ValueError("circuit_id must contain exactly 16 bytes")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or not 0 <= sequence <= MAX_SEQUENCE:
        raise ValueError("sequence must be an unsigned 64-bit integer")


def seal(key: bytes, plaintext: bytes, associated_data: bytes) -> bytes:
    key = _require_key(key)
    _require_bytes("plaintext", plaintext)
    _require_bytes("associated_data", associated_data)
    nonce = os.urandom(NONCE_BYTES)
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, associated_data)


def open_sealed(key: bytes, envelope: bytes, associated_data: bytes) -> bytes:
    key = _require_key(key)
    _require_bytes("envelope", envelope)
    _require_bytes("associated_data", associated_data)
    if len(envelope) < NONCE_BYTES + TAG_BYTES:
        raise ValueError("encrypted envelope is too short")
    return ChaCha20Poly1305(key).decrypt(envelope[:NONCE_BYTES], envelope[NONCE_BYTES:], associated_data)


def frame(payload: bytes) -> bytes:
    _require_bytes("payload", payload)
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError(f"frame exceeds maximum of {MAX_FRAME_BYTES} bytes")
    return struct.pack("!I", len(payload)) + payload


def parse_request_layer(key: bytes, relay_id: str, packet: bytes) -> dict[str, object]:
    plaintext = open_sealed(key, packet, _aad(REQUEST_PREFIX, relay_id))
    if len(plaintext) < _REQUEST_HEADER.size:
        raise ValueError("request layer is shorter than its binary header")
    version, flags, next_port, payload_length, circuit_id, sequence = _REQUEST_HEADER.unpack_from(plaintext)
    if version != VERSION:
        raise ValueError("unsupported onion envelope version")
    if flags not in (0, 1):
        raise ValueError("unsupported request-layer flags")
    if not 1 <= next_port <= 65535:
        raise ValueError("next_port is invalid")
    _validate_circuit_fields(circuit_id, sequence)
    payload = plaintext[_REQUEST_HEADER.size :]
    if payload_length != len(payload) or payload_length > MAX_FRAME_BYTES:
        raise ValueError("request payload length is invalid")
    return {
        "terminal": bool(flags),
        "next_host": "127.0.0.1",
        "next_port": next_port,
        "payload": payload,
        "circuit_id": circuit_id,
        "sequence": sequence,
    }


def build_request(
    payload: bytes,
    relay_ports: list[int],
    keys: list[bytes],
    destination_port: int,
    *,
    circuit_id: bytes,
    sequence: int = 0,
) -> bytes:
    """Create nested binary layers; relays authenticate/decrypt only their own layer."""
    _require_bytes("payload", payload)
    if not isinstance(relay_ports, (list, tuple)) or not isinstance(keys, (list, tuple)):
        raise ValueError("relay_ports and keys must be lists or tuples")
    if not relay_ports or len(relay_ports) != len(keys):
        raise ValueError("relay_ports and keys must have the same non-zero length")
    if len(relay_ports) > MAX_HOPS:
        raise ValueError(f"circuit exceeds maximum of {MAX_HOPS} hops")
    ports = [_require_port("relay port", port) for port in relay_ports]
    if len(set(ports)) != len(ports):
        raise ValueError("circuit must not repeat a relay endpoint across hops")
    destination_port = _require_port("destination_port", destination_port)
    checked_keys = [_require_key(key) for key in keys]
    if len(set(checked_keys)) != len(checked_keys):
        raise ValueError("circuit must not share an onion key across hops")
    relay_ports, keys = ports, checked_keys
    _validate_circuit_fields(circuit_id, sequence)
    # The nested envelope must fit the frame bound relays enforce on read;
    # each hop adds header + nonce + tag overhead.
    overhead = len(relay_ports) * (_REQUEST_HEADER.size + NONCE_BYTES + TAG_BYTES)
    if len(payload) + overhead > MAX_FRAME_BYTES:
        raise ValueError(f"payload exceeds maximum of {MAX_FRAME_BYTES} bytes once wrapped")

    inner = payload
    for index in range(len(relay_ports) - 1, -1, -1):
        terminal = index == len(relay_ports) - 1
        next_port = destination_port if terminal else relay_ports[index + 1]
        header = _REQUEST_HEADER.pack(VERSION, int(terminal), next_port, len(inner), circuit_id, sequence)
        inner = seal(keys[index], header + inner, _aad(REQUEST_PREFIX, f"relay-{index + 1}"))
    return inner


def wrap_response(
    key: bytes,
    relay_id: str,
    payload: bytes,
    *,
    circuit_id: bytes,
    sequence: int,
) -> bytes:
    _validate_circuit_fields(circuit_id, sequence)
    _require_bytes("payload", payload)
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError(f"response exceeds maximum of {MAX_FRAME_BYTES} bytes")
    header = _RESPONSE_HEADER.pack(VERSION, circuit_id, sequence, len(payload))
    return seal(key, header + payload, _aad(RESPONSE_PREFIX, relay_id))


def unwrap_response(
    key: bytes,
    relay_id: str,
    envelope: bytes,
    *,
    circuit_id: bytes,
    expected_sequence: int,
) -> bytes:
    _validate_circuit_fields(circuit_id, expected_sequence)
    plaintext = open_sealed(key, envelope, _aad(RESPONSE_PREFIX, relay_id))
    if len(plaintext) < _RESPONSE_HEADER.size:
        raise ValueError("response layer is shorter than its binary header")
    version, actual_circuit_id, sequence, payload_length = _RESPONSE_HEADER.unpack_from(plaintext)
    if version != VERSION:
        raise ValueError("unsupported response envelope version")
    if actual_circuit_id != circuit_id:
        raise ValueError("response circuit identifier mismatch")
    if sequence != expected_sequence:
        raise ValueError("response sequence mismatch (replay, reordering, or circuit desynchronization)")
    payload = plaintext[_RESPONSE_HEADER.size :]
    if payload_length != len(payload) or payload_length > MAX_FRAME_BYTES:
        raise ValueError("response payload length is invalid")
    return payload
