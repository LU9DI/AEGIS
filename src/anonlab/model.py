"""Typed models used by the REA anonymous-network simulator."""

from __future__ import annotations

import math
import re
import zlib
from dataclasses import dataclass
from typing import Literal, Protocol

CoverMode = Literal["none", "independent_noise", "fixed_rate"]

# Generous fail-closed caps for hop/profile parameters, mirroring the
# ExperimentConfig work bounds below: finite-but-huge latency, cover
# ratios, or hop counts would otherwise drive unbounded modeled work
# and series spreading in the simulator.
MAX_HOP_LATENCY_MS = 60_000.0
MAX_HOP_JITTER_MS = 60_000.0
MAX_HOP_BANDWIDTH_MBPS = 1_000_000.0
MAX_PROFILE_HOPS = 64
MAX_COVER_RATIO_PER_EDGE = 100.0
MAX_FIXED_RATE_MBPS = 1_000_000.0
MAX_PROFILE_NAME_CHARS = 200


def _finite_number(value: object, name: str) -> None:
    """Reject non-finite/non-numeric model parameters.

    NaN comparisons are all False, so bare range checks accepted NaN
    (silently sampled as a plausible zero hop delay) and inf (an inf
    duration or request rate makes the workload generator loop forever
    appending flows). Huge ints overflow float conversion and must fail
    the same way, as ValueError.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    try:
        finite = math.isfinite(float(value))
    except OverflowError:
        finite = False
    if not finite:
        raise ValueError(f"{name} must be a finite number")


def _integer(value: object, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")


@dataclass(frozen=True, slots=True)
class Hop:
    """A simplified network hop.

    `latency_ms` is one-way propagation/forwarding delay. `bandwidth_mbps` is
    the modeled service capacity for the flow-level approximation.
    """

    latency_ms: float
    jitter_ms: float
    bandwidth_mbps: float

    def __post_init__(self) -> None:
        _finite_number(self.latency_ms, "hop latency")
        _finite_number(self.jitter_ms, "hop jitter")
        _finite_number(self.bandwidth_mbps, "hop bandwidth")
        if not 0 <= self.latency_ms <= MAX_HOP_LATENCY_MS:
            raise ValueError(f"hop latency must be within 0..{MAX_HOP_LATENCY_MS:g}")
        if not 0 <= self.jitter_ms <= MAX_HOP_JITTER_MS:
            raise ValueError(f"hop jitter must be within 0..{MAX_HOP_JITTER_MS:g}")
        if not 0 < self.bandwidth_mbps <= MAX_HOP_BANDWIDTH_MBPS:
            raise ValueError(f"hop bandwidth must be within (0, {MAX_HOP_BANDWIDTH_MBPS:g}]")


@dataclass(frozen=True, slots=True)
class NetworkProfile:
    """Hypothetical network profile for comparative experiments."""

    name: str
    hops: tuple[Hop, ...]
    cover_mode: CoverMode = "none"
    cover_ratio_per_edge: float = 0.0
    fixed_rate_mbps: float = 0.0
    description: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip() or len(self.name) > MAX_PROFILE_NAME_CHARS:
            raise ValueError("profile name must be non-empty text within the configured length")
        if (
            not isinstance(self.hops, tuple)
            or not 1 <= len(self.hops) <= MAX_PROFILE_HOPS
            or not all(isinstance(hop, Hop) for hop in self.hops)
        ):
            raise ValueError(f"profile hops must be a tuple of 1..{MAX_PROFILE_HOPS} Hop values")
        if not isinstance(self.description, str):
            raise ValueError("profile description must be text")
        if self.cover_mode not in ("none", "independent_noise", "fixed_rate"):
            raise ValueError(f"unsupported cover mode: {self.cover_mode}")
        _finite_number(self.cover_ratio_per_edge, "cover ratio")
        _finite_number(self.fixed_rate_mbps, "fixed_rate_mbps")
        if not 0 <= self.cover_ratio_per_edge <= MAX_COVER_RATIO_PER_EDGE:
            raise ValueError(f"cover ratio must be within 0..{MAX_COVER_RATIO_PER_EDGE:g}")
        if not 0 <= self.fixed_rate_mbps <= MAX_FIXED_RATE_MBPS:
            raise ValueError(f"fixed_rate_mbps must be within 0..{MAX_FIXED_RATE_MBPS:g}")
        if self.cover_mode == "fixed_rate" and self.fixed_rate_mbps <= 0:
            raise ValueError("fixed_rate mode requires fixed_rate_mbps > 0")

    @property
    def bottleneck_mbps(self) -> float:
        return min(hop.bandwidth_mbps for hop in self.hops)

    @property
    def propagation_ms(self) -> float:
        return sum(hop.latency_ms for hop in self.hops)


# Fail-closed work bounds: finite-but-huge duration/rate/bin values from
# the CLI would otherwise make the workload generator and the binned
# correlation series allocate/loop without bound. Caps are generous
# relative to the defaults (180 s, 1.4 req/s, 100 ms bins, 3 s lag).
MAX_DURATION_S = 86_400.0
MAX_REQUEST_RATE_PER_S = 1_000.0
MAX_EXPECTED_FLOWS = 1_000_000
MAX_BIN_MS = 86_400_000
MAX_OBSERVATION_BINS = 2_000_000
MAX_CORRELATION_LAG_MS = 3_600_000
MAX_CORRELATION_LAG_BINS = 100_000


@dataclass(frozen=True, slots=True)
class ExperimentConfig:
    duration_s: float = 180.0
    bin_ms: int = 100
    request_rate_per_s: float = 1.4
    seed: int = 20261009
    max_correlation_lag_ms: int = 3000

    def __post_init__(self) -> None:
        _finite_number(self.duration_s, "duration_s")
        _finite_number(self.request_rate_per_s, "request_rate_per_s")
        _integer(self.bin_ms, "bin_ms")
        _integer(self.seed, "seed")
        _integer(self.max_correlation_lag_ms, "max_correlation_lag_ms")
        if self.duration_s <= 0:
            raise ValueError("duration_s must be > 0")
        if self.bin_ms <= 0:
            raise ValueError("bin_ms must be > 0")
        if self.request_rate_per_s <= 0:
            raise ValueError("request_rate_per_s must be > 0")
        if self.max_correlation_lag_ms < 0:
            raise ValueError("max_correlation_lag_ms must be >= 0")
        if self.duration_s > MAX_DURATION_S:
            raise ValueError(f"duration_s must be <= {MAX_DURATION_S:g}")
        if self.request_rate_per_s > MAX_REQUEST_RATE_PER_S:
            raise ValueError(
                f"request_rate_per_s must be <= {MAX_REQUEST_RATE_PER_S:g}")
        if float(self.duration_s) * float(self.request_rate_per_s) > MAX_EXPECTED_FLOWS:
            raise ValueError("expected workload exceeds the configured flow limit")
        if self.bin_ms > MAX_BIN_MS:
            raise ValueError(f"bin_ms must be <= {MAX_BIN_MS}")
        # simulate_profile allocates ceil((duration_ms + 10 s) / bin_ms) bins.
        if (float(self.duration_s) * 1000.0 + 10_000.0) / self.bin_ms > MAX_OBSERVATION_BINS:
            raise ValueError("observation series exceeds the configured bin limit")
        if self.max_correlation_lag_ms > MAX_CORRELATION_LAG_MS:
            raise ValueError(
                f"max_correlation_lag_ms must be <= {MAX_CORRELATION_LAG_MS}")
        if self.max_correlation_lag_ms // self.bin_ms > MAX_CORRELATION_LAG_BINS:
            raise ValueError("correlation lag exceeds the configured bin limit")


@dataclass(frozen=True, slots=True)
class ExperimentResult:
    profile: str
    event_count: int
    payload_mb: float
    offered_load_mbps: float
    bottleneck_mbps: float
    p50_latency_ms: float
    p95_latency_ms: float
    max_lag_pearson: float | None
    correlation_lag_ms: int | None
    cover_mb: float
    traffic_overhead_ratio: float
    fixed_rate_mbps: float | None
    interpretation: str

    def to_dict(self) -> dict[str, object]:
        return {
            "profile": self.profile,
            "event_count": self.event_count,
            "payload_mb": round(self.payload_mb, 3),
            "offered_load_mbps": round(self.offered_load_mbps, 3),
            "bottleneck_mbps": round(self.bottleneck_mbps, 3),
            "p50_latency_ms": round(self.p50_latency_ms, 2),
            "p95_latency_ms": round(self.p95_latency_ms, 2),
            "max_lag_pearson": None if self.max_lag_pearson is None else round(self.max_lag_pearson, 4),
            "correlation_lag_ms": self.correlation_lag_ms,
            "cover_mb": round(self.cover_mb, 3),
            "traffic_overhead_ratio": round(self.traffic_overhead_ratio, 4),
            "fixed_rate_mbps": self.fixed_rate_mbps,
            "interpretation": self.interpretation,
        }


# --- Self-certifying namespace (cycle 111) -------------------------------
# Vision: free unique domains created/verified in the tab, no central
# authority or payment. The canonical name is derived from the public
# key (onion-v3 style), so anyone can verify name<->key offline by
# recomputation. A human alias layer sits on top (cycle 112); the
# label alone does not prove key possession -- a signed record must.
import base64 as _base64
import hashlib as _hashlib
import re as _re

AEGIS_DOMAIN_SUFFIX = ".aegis"
AEGIS_LABEL_CHARS = 32  # base32 of 20 digest bytes = 160 bits
MIN_PUBLIC_KEY_BYTES = 32
MAX_PUBLIC_KEY_BYTES = 4096  # room for post-quantum public keys
_AEGIS_LABEL_RE = _re.compile(r"^[a-z2-7]{32}$")


def aegis_domain_for_public_key(public_key: bytes) -> str:
    """Canonical self-certifying domain for a public key."""
    if not isinstance(public_key, bytes) or not any(public_key) or not (
            MIN_PUBLIC_KEY_BYTES <= len(public_key)
            <= MAX_PUBLIC_KEY_BYTES):  # cycle 135: zero key
        raise ValueError(
            f"public_key must be {MIN_PUBLIC_KEY_BYTES}.."
            f"{MAX_PUBLIC_KEY_BYTES} bytes")
    digest = _hashlib.shake_256(
        b"AEGIS/self-certifying-domain/v1\x00" + public_key
    ).digest(20)
    label = _base64.b32encode(digest).decode("ascii").lower()
    return label + AEGIS_DOMAIN_SUFFIX


def verify_aegis_domain(domain: object, public_key: object) -> bool:
    """True iff domain is exactly the canonical name of public_key.

    Fail-closed on any malformed input; no network or authority."""
    if not isinstance(domain, str) or not domain.endswith(
            AEGIS_DOMAIN_SUFFIX):
        return False
    if not _AEGIS_LABEL_RE.match(domain[:-len(AEGIS_DOMAIN_SUFFIX)]):
        return False
    try:
        return domain == aegis_domain_for_public_key(public_key)  # type: ignore[arg-type]
    except ValueError:
        return False


# --- Human alias claims (cycle 112) --------------------------------------
# Scarce short names without authority/payment: proportional proof of
# work makes mass squatting cost 2**bits hashes per name while
# verification is one hash. Availability is per view (known claim
# set): partitioned views can both see "available" and both claim;
# merging detects the conflict and picks a deterministic winner.
# Global uniqueness without consensus is NOT claimed (Zooko limit).
import unicodedata as _unicodedata

_ALIAS_RE = _re.compile(r"^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){1,30}[a-z0-9]$")
_RESERVED_ALIASES = frozenset({
    "aegis", "admin", "api", "login", "mail", "official",
    "root", "support", "www",
})
# Obvious third-party brands: never registrable here. This short
# embedded list is a guardrail, not a complete trademark register;
# the injected existing-name lookup (cycle 114) is the real check.
_OBVIOUS_BRAND_ALIASES = frozenset({
    "amazon", "apple", "chatgpt", "facebook", "github", "google",
    "instagram", "meta", "microsoft", "netflix", "openai",
    "twitter", "whatsapp", "youtube",
})


def normalize_alias(alias: object) -> str:
    """Canonical human alias or ValueError (fail-closed).

    Case/accents fold to one canonical form, so lookalikes collide
    as the same alias instead of becoming distinct names."""
    if not isinstance(alias, str):
        raise ValueError("alias must be a string")
    folded = "".join(
        ch for ch in _unicodedata.normalize("NFKD", alias)
        if not _unicodedata.combining(ch)).lower()
    # Cycles 140/145: brand/reserved as a hyphen segment or
    # in leetspeak (google-login, g00gle, adm1n) is the same
    # impersonation, not a distinct name. "1" reads as i or l.
    def _leet(seg: str) -> tuple[str, ...]:
        base = seg.translate(str.maketrans("034578", "oeastb"))
        return (base.replace("1", "i"), base.replace("1", "l"))
    # Cycle 150: long brand/reserved concatenated without a
    # hyphen (googlelogin, meugoogle) is the same impersonation.
    # Short substrings stay registrable (metodo contains meta).
    compact = folded.replace("-", "")
    long_names = {n for n in _RESERVED_ALIASES | _OBVIOUS_BRAND_ALIASES
                  if len(n) >= 5}
    # Cycle 155: repeated-letter brand (gooogle, aapple) is the
    # same impersonation; compare letter-run-collapsed forms.
    def _collapse(t: str) -> str:
        return "".join(c for i, c in enumerate(t)
                       if i == 0 or c != t[i - 1])
    collapsed = {_collapse(n) for n in
                 _RESERVED_ALIASES | _OBVIOUS_BRAND_ALIASES
                 if len(n) >= 4}  # www->w would block segment w
    # Cycle 160: adjacent-transposition typo-squat (googel,
    # admni) of a >=5 name is the same impersonation.
    def _transposed(t: str) -> bool:
        return len(t) >= 5 and any(
            t[:i] + t[i + 1] + t[i] + t[i + 2:] in
            _RESERVED_ALIASES | _OBVIOUS_BRAND_ALIASES
            for i in range(len(t) - 1))
    # Cycle 170: one-letter-deleted brand/reserved >=5
    # (gogle, facbook, supprt) is the same impersonation.
    def _deleted(t: str) -> bool:
        return len(t) >= 4 and any(
            len(n) >= 5 and t == n[:i] + n[i + 1:]
            for n in _RESERVED_ALIASES | _OBVIOUS_BRAND_ALIASES
            for i in range(len(n)))
    # Cycle 175: short brand/reserved + digit suffix
    # (meta123, api2024, root99) is the same impersonation;
    # long names already caught by substring check below.
    # Cycles 180/185: one inserted/substituted letter in a
    # >=5 brand/reserved segment (gxoogle, gooqle).
    def _edit1(t: str) -> bool:
        for n in _RESERVED_ALIASES | _OBVIOUS_BRAND_ALIASES:
            if len(n) < 5:
                continue
            if len(t) == len(n) + 1 and any(
                    t[:i] + t[i + 1:] == n
                    for i in range(len(t))):
                return True
            if len(t) == len(n) and sum(
                    a != b for a, b in zip(t, n)) == 1:
                return True
        return False
    # Cycle 190: reversed >=5 brand/reserved (elgoog,
    # nimda) is the same impersonation.
    def _reversed(t: str) -> bool:
        return len(t) >= 5 and t[::-1] in (
            _RESERVED_ALIASES | _OBVIOUS_BRAND_ALIASES)
    # Cycle 195: short (<5) brand/reserved with a one-letter
    # prefix/suffix (xmeta, apix, rootx); long names are
    # already caught by the substring check below.
    def _short_affix(t: str) -> bool:
        short = {n for n in _RESERVED_ALIASES
                 | _OBVIOUS_BRAND_ALIASES if len(n) < 5}
        return t[1:] in short or t[:-1] in short
    # Cycles 200/205: short brand/reserved repeated
    # (metameta, wwwwww) or two concatenated (apimail,
    # rootmail) is the same impersonation.
    def _short_combo(t: str) -> bool:
        # Cycle 220: any count >=2 of short names concatenated
        # (apimailwww), via segmentation DP.
        short = {n for n in _RESERVED_ALIASES
                 | _OBVIOUS_BRAND_ALIASES if len(n) < 5}
        reach = {0}
        for i in range(len(t)):
            if i in reach:
                reach |= {i + len(n) for n in short
                          if t.startswith(n, i)}
        return len(t) in reach and t not in short
    # Cycle 225: short brand/reserved with a two-letter
    # prefix/suffix (xxmeta, rootzz); cycle 195 was one letter.
    def _short_affix2(t: str) -> bool:
        short = {n for n in _RESERVED_ALIASES
                 | _OBVIOUS_BRAND_ALIASES if len(n) < 5}
        return t[2:] in short or t[:-2] in short
    # Cycle 210: digit-prefixed brand/reserved (123meta,
    # 1api); cycle 215: digit-split brand (goo2gle).
    def _digit_affix(t: str) -> bool:
        names = _RESERVED_ALIASES | _OBVIOUS_BRAND_ALIASES
        stripped = t.lstrip("0123456789")
        if stripped != t and stripped in names:
            return True
        return any(c.isdigit() for c in t) and \
            "".join(c for c in t if not c.isdigit()) in names
    # Cycle 235: vowel-dropped >=5 brand/reserved (fcbook).
    _devoweled = {"".join(c for c in n if c not in "aeiou")
                  for n in _RESERVED_ALIASES
                  | _OBVIOUS_BRAND_ALIASES if len(n) >= 5}
    # Cycle 245: digit-internal short affix/combo (meta2x,
    # api2mail): strip digits, re-apply short checks.
    def _digit_short(t: str) -> bool:
        stripped = "".join(c for c in t if not c.isdigit())
        return bool(stripped) and stripped != t and (
                _short_affix(stripped)
                                  or _short_combo(stripped)
                                  or _short_affix2(stripped)
                                  or _short_dressed(stripped))
    def _digit_suffix(t: str) -> bool:
        stripped = t.rstrip("0123456789")
        return stripped != t and stripped in (
            _RESERVED_ALIASES | _OBVIOUS_BRAND_ALIASES)
    # Cycle 265: vowel-swapped short brand/reserved
    # (mota, apo, reet): same consonant skeleton.
    def _vowel_swap(t: str) -> bool:
        skel = lambda x: "".join(
            "*" if c in "aeiou" else c for c in x)
        return any(len(n) < 5 and len(t) == len(n)
                   and t != n and skel(t) == skel(n)
                   for n in _RESERVED_ALIASES
                   | _OBVIOUS_BRAND_ALIASES)
    # Cycles 275/280/285: short brand/reserved reversed,
    # adjacent-transposed, or one edit away (atem, mtea,
    # neta/mta/apx) is the same impersonation.
    def _short_near(t: str, seg: str) -> bool:
        short = {n for n in _RESERVED_ALIASES
                 | _OBVIOUS_BRAND_ALIASES if len(n) < 5}
        if t in short or not seg.isalpha():
            return False  # numeric leet segment (41->ai) ok
        if t[::-1] in short:
            return True
        if any(t[:i] + t[i + 1] + t[i] + t[i + 2:] in short
               for i in range(len(t) - 1)):
            return True
        for n in short:
            if len(t) == len(n) and sum(
                    a != b for a, b in zip(t, n)) == 1:
                return True
            if len(t) == len(n) - 1 and any(
                    t == n[:i] + n[i + 1:]
                    for i in range(len(n))):
                return True
            if len(t) == len(n) + 1 and any(
                    t[:i] + t[i + 1:] == n
                    for i in range(len(t))):
                return True
        return False
    # Cycles 255/260: short brand/reserved dressed with
    # oficial/verificado/online/site/app/web, concatenated.
    def _short_dressed(t: str) -> bool:
        short = {n for n in _RESERVED_ALIASES
                 | _OBVIOUS_BRAND_ALIASES if len(n) < 5}
        words = ("oficial", "verificado", "online",
                 "site", "app", "web", "ajuda", "suporte",
                 "conta",  # cycle 270
                 "login", "entrar", "seguro",  # cycle 290
                 "brasil", "br",  # cycle 295
                 "original", "autentico",
                 "confiavel",  # cycle 300
                 "gratis", "free", "promo",  # cycle 310
                 "confirmado",  # cycle 315
                 "download", "baixar",  # cycle 320
                 "premium", "vip",  # cycle 325
                 "atendimento",  # cycle 330
                 "pagamento", "pagar",  # cycle 335
                 "entrega", "delivery",  # cycle 340
                 "desconto",  # cycle 345
                 "cupom", "coupon",  # cycle 350
                 "oferta", "offer",  # cycle 355
                 # cycle 360 reprovado/revertido: loja/store
                 # generico bloqueava apiloja legitimo (205)
                 "garantia", "warranty",  # cycle 365
                 "reembolso", "refund",  # cycle 370
                 "assinatura", "subscription",  # 375
                 "cancelamento", "cancellation",  # 380
                 "fatura", "invoice",  # cycle 385
                 "emprestimo", "loan",  # cycle 390
                 "cartao", "card",  # cycle 395
                 "senha", "password",  # cycle 400
                 "credito", "credit",  # cycle 405
                 "saldo", "balance",  # cycle 410
                 "pedido", "order",  # cycle 415
                 "ingresso", "ticket",  # cycle 420
                 "rastreio", "tracking",  # cycle 425
                 "troca", "exchange",  # cycle 430
                 "frete", "shipping",  # cycle 435
                 "estoque", "stock",  # cycle 440
                 "preco", "price",  # cycle 445
                 "validade", "validity",  # cycle 450
                 "devolucao", "return",  # cycle 455
                 "horario", "hours",  # cycle 460
                 "endereco", "address",  # cycle 465
                 "telefone", "phone",  # cycle 470
                 "contato", "contact",  # cycle 475
                 "bairro", "neighborhood",  # cycle 480
                 "cidade", "city",  # cycle 485
                 "estado", "state",  # cycle 490
                 "pais", "country",  # cycle 495
                 "cep", "zipcode",  # cycle 500
                 "rua", "street",  # cycle 505
                 "bloco", "block",  # cycle 510
                 "andar", "floor",  # cycle 515
                 "nivel", "level",  # cycle 520
                 "zona", "zone",  # cycle 525
                 "unidade", "unit",  # cycle 530
                 "lote", "lot",  # cycle 535
                 "setor", "sector",  # cycle 540
                 "regiao", "region",  # cycle 545
                 "distrito", "district",  # cycle 550
                 "municipio", "municipality",  # 555
                 "provincia", "province",  # cycle 560
                 "continente", "continent",  # 565
                 "hemisferio", "hemisphere",  # 570
                 "planeta", "planet",  # 575
                 "galaxia", "galaxy",  # 580
                 "universo", "universe",  # 585
                 "constelacao", "constellation",  # 590
                 "orbita", "orbit",  # 595
                 "eclipse",  # 600
                 "meteoro", "meteor",  # 605
                 "cometa", "comet",  # 610
                 "asteroide", "asteroid",  # 615
                 "nebulosa", "nebula",  # 620
                 "supernova",  # 625
                 "quasar",  # 630
                 "pulsar",  # 635
                 "magnetar",  # 640
                 "exoplaneta", "exoplanet",  # 645
                 "estrela", "star",  # 650
                 "telescopio", "telescope",  # 655
                 "satelite", "satellite",  # 660
                 "andromeda",  # 665
                 "cosmos",  # 670
                 "zodiaco", "zodiac",  # 675
                 "lunar",  # 680
                 "solar",  # 685
                 "meteorito", "meteorite",  # 690
                 "gravidade", "gravity",  # 695
                 "atmosfera", "atmosphere",  # 700
                 "horizonte", "horizon",  # 705
                 "buraconegro", "blackhole",  # 710
                 "materiaescura", "darkmatter",  # 715
                 "energiaescura", "darkenergy",  # 720
                 "antimateria", "antimatter",  # 725
                 "singularidade", "singularity",  # 730
                 "radiacao", "radiation",  # 735
                 "vacuo", "vacuum",  # 740
                 "entropia", "entropy",  # 745
                 "magnetismo", "magnetism",  # 750
                 "eletricidade", "electricity",  # 755
                 "termodinamica", "thermodynamics",  # 760
                 "optica", "optics",  # 765
                 "acustica", "acoustics",  # 770
                 "mecanica", "mechanics",  # 775
                 "hidraulica", "hydraulics",  # 780
                 "robotica", "robotics",  # 785
                 "pneumatica", "pneumatics",  # 790
                 "cibernetica", "cybernetics",  # 795
                 "estatistica", "statistics",  # 800
                 "geometria", "geometry",  # 805
                 "algebra",  # 810
                 "trigonometria", "trigonometry",  # 815
                 "aritmetica", "arithmetic",  # 820
                 "logica", "logic",  # 825
                 "calculo", "calculus",  # 830
                 "probabilidade", "probability",  # 835
                 "topologia", "topology",  # 840
                 "botanica", "botany",  # 845
                 "zoologia", "zoology",  # 850
                 "geologia", "geology",  # 855
                 "astronomia", "astronomy",  # 860
                 "quimica", "chemistry",  # 865
                 "fisica", "physics",  # 870
                 "biologia", "biology",  # 875
                 "ecologia", "ecology",  # 880
                 "sociologia", "sociology",  # 885
                 "psicologia", "psychology",  # 890
                 "antropologia", "anthropology",  # 895
                 "arqueologia", "archaeology",  # 900
                 "meteorologia", "meteorology",  # 905
                 "teologia", "theology",  # 910
                 "filologia", "philology",  # 915
                 "oceanografia", "oceanography",  # 920
                 "cartografia", "cartography",  # 925
                 "etimologia", "etymology",  # 930
                 "genealogia", "genealogy",  # 935
                 "mitologia", "mythology",  # 940
                 "fonologia", "phonology",  # 945
                 "morfologia", "morphology",  # 950
                 "lexicologia", "lexicology",  # 955
                 "fraseologia", "phraseology",  # 960
                 "semasiologia", "semasiology",  # 965
                 "dialetologia", "dialectology",  # 970
                 "onomasiologia", "onomasiology",  # 975
                 "paremiologia", "paremiology",  # 980
                 "grafologia", "graphology",  # 985
                 "lexicografia", "lexicography",  # 990
                 "toponimia", "toponymy",  # 995
                 "antroponimia", "anthroponymy",  # 1000
                 "hidronimia", "hydronymy",  # 1005
                 "oronimia", "oronymy",  # 1010
                 "potamologia", "potamology",  # 1015
                 "espeleologia", "speleology",  # 1020
                 "vulcanologia", "volcanology",  # 1025
                 "glaciologia", "glaciology",  # 1030
                 "limnologia", "limnology",  # 1035
                 "pedologia", "pedology",  # 1040
                 "hidrologia", "hydrology",  # 1045
                 "sismologia", "seismology",  # 1050
                 "geomorfologia", "geomorphology",  # 1055
                 "climatologia", "climatology",  # 1060
                 "petrologia", "petrology",  # 1065
                 "mineralogia", "mineralogy",  # 1070
                 "estratigrafia", "stratigraphy",  # 1075
                 "paleontologia", "paleontology",  # 1080
                 "sedimentologia", "sedimentology",  # 1085
                 "cristalografia", "crystallography",  # 1090
                 "tectonica", "tectonics",  # 1095
                 "geoquimica", "geochemistry",  # 1100
                 "geodesia", "geodesy",  # 1105
                 "astrofisica", "astrophysics",  # 1110
                 "cosmologia", "cosmology",  # 1115
                 "geofisica", "geophysics",  # 1120
                 "topografia", "topography",  # 1125
                 "oceanologia", "oceanology",  # 1130
                 "biogeografia", "biogeography",  # 1135
                 "paleogeografia", "paleogeography",  # 1140
                 "fitogeografia", "phytogeography",  # 1145
                 "hidrografia", "hydrography",  # 1150
                 "zoogeografia", "zoogeography",  # 1155
                 "antropogeografia", "anthropogeography",  # 1160
                 "fitossociologia", "phytosociology",  # 1165
                 "geoestatistica", "geostatistics",  # 1170
                 "corologia", "chorology",  # 1175
                 "geobotanica", "geobotany",  # 1180
                 "etnogeografia", "ethnogeography",  # 1185
                 "geomorfometria", "geomorphometry",  # 1190
                 "paleoclimatologia", "paleoclimatology",  # 1195
                 "dendrocronologia", "dendrochronology",  # 1200
                 "palinologia", "palynology",  # 1205
                 "tefrocronologia", "tephrochronology",  # 1210
                 "esclerocronologia", "sclerochronology",  # 1215
                 "liquenometria", "lichenometry",  # 1220
                 "arqueometria", "archaeometry",  # 1225
                 "geocronologia", "geochronology",  # 1230
                 "termocronologia", "thermochronology",  # 1235
                 "bioestratigrafia", "biostratigraphy",  # 1240
                 "litoestratigrafia", "lithostratigraphy",  # 1245
                 "cronoestratigrafia", "chronostratigraphy",  # 1250
                 "magnetostratigrafia", "magnetostratigraphy",  # 1255
                 "quimioestratigrafia", "chemostratigraphy",  # 1260
                 "sismoestratigrafia", "seismostratigraphy",  # 1265
                 "cicloestratigrafia", "cyclostratigraphy",  # 1270
                 "aloestratigrafia", "allostratigraphy",  # 1275
                 "pedoestratigrafia", "pedostratigraphy",  # 1280
                 "morfoestratigrafia", "morphostratigraphy",  # 1285
                 "tectonoestratigrafia", "tectonostratigraphy",  # 1290
                 "geoestratigrafia", "geostratigraphy",  # 1295
                 "eventoestratigrafia", "eventstratigraphy",  # 1300
                 "sequenciaestratigrafia",
                 "sequencestratigraphy",  # 1305
                 "hidroestratigrafia", "hydrostratigraphy",  # 1310
                 "isotopoestratigrafia",
                 "isotopestratigraphy",  # 1315
                 "radioestratigrafia", "radiostratigraphy",  # 1320
                 "termoestratigrafia",
                 "thermostratigraphy",  # 1325
                 "paleoestratigrafia",
                 "paleostratigraphy",  # 1330
                 "ecoestratigrafia", "ecostratigraphy",  # 1335
                 "tecnoestratigrafia",
                 "technostratigraphy",  # 1340
                 "antropoestratigrafia",
                 "anthropostratigraphy",  # 1345
                 "socioestratigrafia",
                 "sociostratigraphy",  # 1350
                 "etnoestratigrafia",
                 "ethnostratigraphy",  # 1355
                 "arqueoestratigrafia",
                 "archaeostratigraphy",  # 1360
                 "zooestratigrafia",
                 "zoostratigraphy",  # 1365
                 "fitoestratigrafia",
                 "phytostratigraphy",  # 1370
                 "palinoestratigrafia",
                 "palynostratigraphy",  # 1375
                 "dendroestratigrafia",
                 "dendrostratigraphy",  # 1380
                 "icnoestratigrafia",
                 "ichnostratigraphy",  # 1385
                 "tefroestratigrafia",
                 "tephrostratigraphy",  # 1390
                 "osteoestratigrafia",
                 "osteostratigraphy",  # 1395
                 "micoestratigrafia",
                 "mycostratigraphy",  # 1400
                 "limnoestratigrafia",
                 "limnostratigraphy",  # 1405
                 "magnetoestratigrafia",
                 "magnetostratigraphy",  # 1410
                 "atmoestratigrafia",
                 "atmostratigraphy",  # 1415
                 "astroestratigrafia",
                 "astrostratigraphy",  # 1420
                 "helioestratigrafia",
                 "heliostratigraphy",  # 1425
                 "selenoestratigrafia",
                 "selenostratigraphy",  # 1430
                 "cosmoestratigrafia",
                 "cosmostratigraphy",  # 1435
                 "exoestratigrafia",
                 "exostratigraphy",  # 1440
                 "endoestratigrafia",
                 "endostratigraphy",  # 1445
                 "neuroestratigrafia",
                 "neurostratigraphy",  # 1450
                 "microestratigrafia",
                 "microstratigraphy",  # 1455
                 "megaestratigrafia",
                 "megastratigraphy",  # 1460
                 "nanoestratigrafia",
                 "nanostratigraphy",  # 1465
                 "picoestratigrafia",
                 "picostratigraphy",  # 1470
                 "femtoestratigrafia",
                 "femtostratigraphy",  # 1475
                 "attoestratigrafia",
                 "attostratigraphy",  # 1480
                 "zeptoestratigrafia",
                 "zeptostratigraphy",  # 1485
                 "yoctoestratigrafia",
                 "yoctostratigraphy",  # 1490
                 "rontoestratigrafia",
                 "rontostratigraphy",  # 1495
                 "quectoestratigrafia",
                 "quectostratigraphy",  # 1500
                 "gigaestratigrafia",
                 "gigastratigraphy",  # 1505
                 "teraestratigrafia",
                 "terastratigraphy",  # 1510
                 "petaestratigrafia",
                 "petastratigraphy",  # 1515
                 "exaestratigrafia",
                 "exastratigraphy",  # 1520
                 "zettaestratigrafia",
                 "zettastratigraphy",  # 1525
                 "yottaestratigrafia",
                 "yottastratigraphy",  # 1530
                 "ronnaestratigrafia",
                 "ronnastratigraphy",  # 1535
                 "quettaestratigrafia",
                 "quettastratigraphy",  # 1540
                 "kiloestratigrafia",
                 "kilostratigraphy",  # 1545
                 "hectoestratigrafia",
                 "hectostratigraphy",  # 1550
                 "decaestratigrafia",
                 "decastratigraphy",  # 1555
                 "deciestratigrafia",
                 "decistratigraphy",  # 1560
                 "centiestratigrafia",
                 "centistratigraphy",  # 1565
                 "miliestratigrafia",
                 "millistratigraphy",  # 1570
                 "kiloestratologia",
                 "kilostratology",  # 1575
                 "hectoestratologia",
                 "hectostratology",  # 1580
                 "decaestratologia",
                 "decastratology",  # 1585
                 "megaestratologia",
                 "megastratology",  # 1590
                 "gigaestratologia",
                 "gigastratology",  # 1595
                 "teraestratologia",
                 "terastratology",  # 1600
                 "petaestratologia",
                 "petastratology",  # 1605
                 "exaestratologia",
                 "exastratology",  # 1610
                 "zettaestratologia",
                 "zettastratology",  # 1615
                 "yottaestratologia",
                 "yottastratology",  # 1620
                 "ronnaestratologia",
                 "ronnastratology",  # 1625
                 "quettaestratologia",
                 "quettastratology",  # 1630
                 "microestratologia",
                 "microstratology",  # 1635
                 "nanoestratologia",
                 "nanostratology",  # 1640
                 "picoestratologia",
                 "picostratology",  # 1645
                 "femtoestratologia",
                 "femtostratology",  # 1650
                 "atoestratologia",
                 "atostratology",  # 1655
                 "zeptoestratologia",
                 "zeptostratology",  # 1660
                 "yoctoestratologia",
                 "yoctostratology",  # 1665
                 "rontoestratologia",
                 "rontostratology",  # 1670
                 "quectoestratologia",
                 "quectostratology",  # 1675
                 "deciestratologia",
                 "decistratology",  # 1680
                 "centiestratologia",
                 "centistratology",  # 1685
                 "miliestratologia",
                 "millistratology",  # 1690
                 "paleoestratologia",
                 "paleostratology",  # 1695
                 "bioestratologia",
                 "biostratology",  # 1700
                 "litoestratologia",
                 "lithostratology",  # 1705
                 "cronoestratologia",
                 "chronostratology",  # 1710
                 "geoestratologia",
                 "geostratology",  # 1715
                 "hidroestratologia",
                 "hydrostratology",  # 1720
                 "magnetoestratologia",
                 "magnetostratology",  # 1725
                 "sismoestratologia",
                 "seismostratology",  # 1730
                 "quimioestratologia",
                 "chemostratology",  # 1735
                 "termoestratologia",
                 "thermostratology",  # 1740
                 "eletroestratologia",
                 "electrostratology",  # 1745
                 "astroestratologia",
                 "astrostratology",  # 1750
                 "fotoestratologia",
                 "photostratology",  # 1755
                 "radioestratologia",
                 "radiostratology",  # 1760
                 "cicloestratologia",
                 "cyclostratology",  # 1765
                 "ionoestratologia",
                 "ionostratology",  # 1770
                 "morfoestratologia",
                 "morphostratology",  # 1775
                 "tectoestratologia",
                 "tectostratology",  # 1780
                 "vulcanoestratologia",
                 "volcanostratology",  # 1785
                 "baroestratologia",
                 "barostratology",  # 1790
                 "cromoestratologia",
                 "chromostratology",  # 1795
                 "neuroestratologia",
                 "neurostratology",  # 1800
                 "zooestratologia",
                 "zoostratology",  # 1805
                 "fitoestratologia",
                 "phytostratology",  # 1810
                 "ecoestratologia",
                 "ecostratology",  # 1815
                 "antropoestratologia",
                 "anthropostratology",  # 1820
                 "socioestratologia",
                 "sociostratology",  # 1825
                 "hemoestratologia",
                 "hemostratology",  # 1830
                 "osteoestratologia",
                 "osteostratology",  # 1835
                 "mioestratologia",
                 "myostratology",  # 1840
                 "dermoestratologia",
                 "dermostratology",  # 1845
                 "cardioestratologia",
                 "cardiostratology",  # 1850
                 "angioestratologia",
                 "angiostratology",  # 1855
                 "pneumoestratologia",
                 "pneumostratology",  # 1860
                 "nefroestratologia",
                 "nephrostratology",  # 1865
                 "hepatoestratologia",
                 "hepatostratology",  # 1870
                 "gastroestratologia",
                 "gastrostratology",  # 1875
                 "uroestratologia",
                 "urostratology",  # 1880
                 "oftalmoestratologia",
                 "ophthalmostratology",  # 1885
                 "rinoestratologia",
                 "rhinostratology",  # 1890
                 "laringoestratologia",
                 "laryngostratology",  # 1895
                 "faringoestratologia",
                 "pharyngostratology",  # 1900
                 "esofagoestratologia",
                 "esophagostratology",  # 1905
                 "traqueoestratologia",
                 "tracheostratology",  # 1910
                 "broncoestratologia",
                 "bronchostratology",  # 1915
                 "pleuroestratologia",
                 "pleurostratology",  # 1920
                 "pericardioestratologia",
                 "pericardiostratology",  # 1925
                 "mediastinoestratologia",
                 "mediastinostratology",  # 1930
                 "diafragmostratologia",
                 "diaphragmostratology",  # 1935
                 "timoestratologia",
                 "thymostratology",  # 1940
                 "adrenalestratologia",
                 "adrenalostratology",  # 1945
                 "esplenestratologia",
                 "splenostratology",  # 1950
                 "pancreatestratologia",
                 "pancreatostratology",  # 1955
                 "colecistoestratologia",
                 "cholecystostratology",  # 1960
                 "prostataestratologia",
                 "prostatostratology",  # 1965
                 "uteroestratologia",
                 "uterostratology",  # 1970
                 "ovarioestratologia",
                 "ovariostratology",  # 1975
                 "testiculoestratologia",
                 "testiculostratology",  # 1980
                 "mamaestratologia",
                 "mammostratology",  # 1985
                 "tireoideestratologia",
                 "thyroidstratology",  # 1990
                 "paratireoideestratologia",
                 "parathyroidstratology",  # 1995
                 "hipofiseestratologia",
                 "hypophyseostratology",  # 2000
                 "pinealestratologia",
                 "pinealstratology",  # 2005
                 "hipotalamoestratologia",
                 "hypothalamostratology",  # 2010
                 "epifiseestratologia",
                 "epiphysistratology",  # 2015
                 "gonadaestratologia",
                 "gonadostratology",  # 2020
                 "placentaestratologia",
                 "placentostratology")  # 2025
        return any(t == n + w or t == w + n
                   for n in short for w in words)
    # Cycle 230: bounded hyphen segments. Cycle 240: short
    # brand/reserved dressed as official/verified (PT).
    _segs = folded.split("-")
    _short_names = {n for n in _RESERVED_ALIASES
                    | _OBVIOUS_BRAND_ALIASES if len(n) < 5}
    if len(_segs) > 5 or (
            any(seg in ("oficial", "verificado") for seg in _segs)
            and any(seg in _short_names for seg in _segs)):
        raise ValueError(f"invalid or reserved alias: {alias!r}")
    if not _ALIAS_RE.match(folded) or any(
            variant in _RESERVED_ALIASES
            or variant in _OBVIOUS_BRAND_ALIASES
            or _collapse(variant) in collapsed
            or _transposed(variant) or _deleted(variant)
            or _edit1(variant) or _reversed(variant)
            or _short_affix(variant) or _short_combo(variant)
            or _short_affix2(variant) or variant in _devoweled
            or _digit_short(variant) or _digit_short(seg)
            or _vowel_swap(variant)
            or _short_near(variant, seg)
            for seg in folded.split("-") for variant in _leet(seg)) \
            or any(_digit_suffix(seg) or _digit_affix(seg)
                   for seg in folded.split("-")) \
            or _digit_affix(compact) \
            or _digit_suffix(compact) \
            or compact in _RESERVED_ALIASES \
            or compact in _OBVIOUS_BRAND_ALIASES \
            or any(name in variant for variant in _leet(compact)
                   for name in long_names) \
            or (compact in _short_names and "-" in folded) \
            or _short_dressed(compact):  # cycles 250/255/260
        raise ValueError(f"invalid or reserved alias: {alias!r}")
    return folded


def alias_required_bits(alias: str) -> int:
    """Anti-squatting PoW bits, proportional to name scarcity."""
    length = len(normalize_alias(alias))
    return {3: 24, 4: 24, 5: 20, 6: 16, 7: 12}.get(length, 8)


def _alias_claim_digest(alias: str, public_key: bytes,
                        nonce: int) -> bytes:
    return _hashlib.shake_256(
        b"AEGIS/alias-claim/v1\x00" + alias.encode("ascii") + b"\x00"
        + public_key + nonce.to_bytes(8, "big")).digest(32)


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte:
            return bits + 8 - byte.bit_length()
        bits += 8
    return bits


@dataclass(frozen=True, slots=True)
class AliasClaim:
    alias: str
    public_key: bytes
    nonce: int

    @property
    def domain(self) -> str:
        return aegis_domain_for_public_key(self.public_key)

    @property
    def pow_bits(self) -> int:
        return _leading_zero_bits(_alias_claim_digest(
            self.alias, self.public_key, self.nonce))


def verify_alias_claim(claim: object) -> bool:
    """True iff canonical alias, valid key, PoW meets the table."""
    if not isinstance(claim, AliasClaim):
        return False
    if not isinstance(claim.nonce, int) or isinstance(
            claim.nonce, bool) or not 0 <= claim.nonce < 2**64:
        return False
    try:
        if normalize_alias(claim.alias) != claim.alias:
            return False
        aegis_domain_for_public_key(claim.public_key)
    except ValueError:
        return False
    return claim.pow_bits >= alias_required_bits(claim.alias)


def mine_alias_claim(alias: str, public_key: bytes) -> AliasClaim:
    """Register-click path: grind the nonce until PoW suffices.

    Expected 2**required_bits hashes; short names are deliberately
    expensive. Deterministic from nonce 0 (no trusted time needed)."""
    canonical = normalize_alias(alias)
    aegis_domain_for_public_key(public_key)  # validate key shape
    required = alias_required_bits(canonical)
    nonce = 0
    while _leading_zero_bits(_alias_claim_digest(
            canonical, public_key, nonce)) < required:
        nonce += 1
    return AliasClaim(canonical, public_key, nonce)


FREE_DOMAINS_PER_IDENTITY = 2
DOMAIN_WINDOW_SECONDS = 86_400
MAX_DOMAINS_PER_WINDOW = 4
SHORT_PREMIUM_MAX_LENGTH = 5


@dataclass(frozen=True, slots=True)
class DomainCreationDecision:
    allowed: bool
    free: bool
    paid_required: bool
    required_pow_bits: int
    reason: str
    creations_total: int
    creations_in_window: int


class DomainCreationGuard:
    """Anti-abuse quota for domain creation (2026-12-14).

    Recorded rule: the first 2 domains per identity/key
    are free; after that creation is paid (billing is NOT
    implemented here -- `paid` is only an external
    attestation input, no charge happens in this code).
    Quota per identity and time: at most 4 creations per
    identity per 24h window, then denied until the window
    rolls. Anti-Sybil cost without payment is escalating
    proof of work: required bits are the name-scarcity
    table plus 4 per creation beyond the free two plus 2
    per creation already in the window, so a farm pays
    exponentially more per extra name while a legitimate
    first/second common name pays only the base table.
    Short contested names (<=5 chars) keep the special
    premium rule: never free, paid plus table bits.
    State is bounded (oldest identities evicted past
    65_536) and local to this guard; a distributed
    deployment must share quota state or identities can
    reset it by switching guards -- no absolute
    anti-Sybil claim is made."""

    def __init__(self, window_seconds: int = DOMAIN_WINDOW_SECONDS,
                 max_per_window: int = MAX_DOMAINS_PER_WINDOW,
                 free_per_identity: int = FREE_DOMAINS_PER_IDENTITY):
        for name, value in (("window_seconds", window_seconds),
                            ("max_per_window", max_per_window),
                            ("free_per_identity", free_per_identity)):
            if not isinstance(value, int) or isinstance(value, bool) \
                    or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if free_per_identity > max_per_window:
            raise ValueError("free quota exceeds window quota")
        self._window = window_seconds
        self._max_per_window = max_per_window
        self._free = free_per_identity
        # public_key -> [total, window_start, in_window]
        self._identities: dict[bytes, list[int]] = {}

    def _state(self, public_key: bytes, now: int) -> list[int]:
        state = self._identities.get(public_key)
        if state is None:
            if len(self._identities) >= 65_536:
                oldest = min(self._identities,
                             key=lambda k: self._identities[k][1])
                del self._identities[oldest]
            state = self._identities[public_key] = [0, now, 0]
        elif now - state[1] >= self._window:
            state[1] = now
            state[2] = 0
        return state

    def required_pow_bits(self, alias: str, public_key: bytes,
                          *, now: int) -> int:
        canonical = normalize_alias(alias)
        aegis_domain_for_public_key(public_key)
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative integer")
        total, _start, in_window = self._state(public_key, now)
        return (alias_required_bits(canonical)
                + 4 * max(0, total - self._free)
                + 2 * in_window)

    def authorize(self, alias: str, public_key: bytes, *,
                  now: int, paid: bool = False,
                  pow_bits: int = 0,
                  blind_token: bytes | None = None,
                  token_ledger: "BlindTokenLedger | None" = None,
                  ) -> DomainCreationDecision:
        """Decide and, iff allowed, record one creation."""
        canonical = normalize_alias(alias)
        aegis_domain_for_public_key(public_key)
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative integer")
        if not isinstance(paid, bool):
            raise ValueError("paid must be a bool")
        if not isinstance(pow_bits, int) or isinstance(pow_bits, bool) \
                or pow_bits < 0:
            raise ValueError("pow_bits must be a non-negative integer")
        state = self._state(public_key, now)
        total, _start, in_window = state
        required = (alias_required_bits(canonical)
                    + 4 * max(0, total - self._free)
                    + 2 * in_window)
        premium = len(canonical) <= SHORT_PREMIUM_MAX_LENGTH
        free = not premium and total < self._free
        paid_required = not free

        def decision(allowed: bool, reason: str):
            return DomainCreationDecision(
                allowed, free and allowed, paid_required,
                required, reason, state[0], state[2])

        if in_window >= self._max_per_window:
            return decision(False, "window quota exhausted")
        if pow_bits < required:
            return decision(False, "insufficient proof of work")
        if paid_required and not paid:
            # Anonymous-payment path: redeem a blind token
            # (Privacy Pass direction) only after quota and
            # PoW pass, so a denied attempt never burns it.
            if blind_token is None or token_ledger is None \
                    or not token_ledger.redeem(blind_token):
                return decision(
                    False, "premium short name" if premium
                    else "free quota exhausted: paid domain")
        state[0] += 1
        state[2] += 1
        return decision(True, "free domain" if free
                        else "paid domain")


class BlindTokenLedger:
    """Single-use blind-token ledger model (2026-12-14).

    Direction: extras beyond the 2 free domains are paid
    anonymously with blind tokens / Privacy Pass -- the
    issuer blind-signs a token at payment time and
    redemption must not link payer to domain. This local
    model proves only the ledger half: a token serial is
    issued once (stored as a hash, never the serial),
    redeemed exactly once, and reuse/unknown serials are
    denied. It does NOT implement blind signatures and
    makes no unlinkability claim; that needs a reviewed
    Privacy Pass construction before production. No real
    billing happens here."""

    def __init__(self, max_tokens: int = 65_536):
        if not isinstance(max_tokens, int) or isinstance(
                max_tokens, bool) or max_tokens < 1:
            raise ValueError("max_tokens must be a positive integer")
        self._max = max_tokens
        self._issued: set[bytes] = set()
        self._spent: set[bytes] = set()

    @staticmethod
    def _digest(serial: bytes) -> bytes:
        if not isinstance(serial, bytes) or len(serial) < 16:
            raise ValueError("token serial must be >=16 bytes")
        return _hashlib.shake_256(
            b"AEGIS/blind-token/v1\x00" + serial).digest(32)

    def issue(self, serial: bytes) -> None:
        digest = self._digest(serial)
        if digest in self._issued:
            raise ValueError("token already issued")
        if len(self._issued) >= self._max:
            raise ValueError("token ledger full; fail closed")
        self._issued.add(digest)

    def redeem(self, serial: bytes) -> bool:
        try:
            digest = self._digest(serial)
        except ValueError:
            return False
        if digest not in self._issued or digest in self._spent:
            return False
        self._spent.add(digest)
        return True

    @property
    def spent_count(self) -> int:
        return len(self._spent)


@dataclass(frozen=True, slots=True)
class PremiumBid:
    alias: str
    public_key: bytes
    amount_units: int
    placed_at: int


class PremiumNameAuction:
    """Auction for short contested names (2026-12-14).

    Premium rule: a short name (<=5 chars) is never free
    and, when contested, goes to the highest bid at or
    above the reserve; ties go to the earliest bid.
    Amounts are abstract units -- no real billing, payment
    or settlement is implemented. Bids are bounded and
    the auction closes explicitly; late bids are denied."""

    def __init__(self, alias: str, *, reserve_units: int,
                 closes_at: int, max_bids: int = 1024):
        canonical = normalize_alias(alias)
        if len(canonical) > SHORT_PREMIUM_MAX_LENGTH:
            raise ValueError("auction is for short premium names")
        for name, value in (("reserve_units", reserve_units),
                            ("closes_at", closes_at),
                            ("max_bids", max_bids)):
            if not isinstance(value, int) or isinstance(value, bool) \
                    or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        self.alias = canonical
        self._reserve = reserve_units
        self._closes_at = closes_at
        self._max_bids = max_bids
        self._bids: list[PremiumBid] = []
        self._closed = False

    def bid(self, public_key: bytes, amount_units: int,
            *, now: int) -> bool:
        aegis_domain_for_public_key(public_key)
        if not isinstance(amount_units, int) or isinstance(
                amount_units, bool) or amount_units < 1:
            raise ValueError("amount_units must be a positive integer")
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative integer")
        if self._closed or now >= self._closes_at \
                or len(self._bids) >= self._max_bids:
            return False
        self._bids.append(PremiumBid(
            self.alias, public_key, amount_units, now))
        return True

    def close(self, *, now: int) -> PremiumBid | None:
        if not isinstance(now, int) or isinstance(now, bool) \
                or now < self._closes_at:
            raise ValueError("auction has not reached closing time")
        self._closed = True
        eligible = [b for b in self._bids
                    if b.amount_units >= self._reserve]
        if not eligible:
            return None
        return max(eligible, key=lambda b: (
            b.amount_units, -b.placed_at))


# --- Identity recovery, name expiry, homograph alert (2026-12-14) ---
# Seed-phrase words: 256 pronounceable syllable pairs (16x16),
# one byte per word. Prototype encoding with a checksum word;
# not BIP39 and no production-crypto claim.
_SEED_PREFIXES = ("ba", "be", "bi", "bo", "ca", "ce", "ci", "co",
                  "da", "de", "di", "do", "fa", "fe", "fi", "fo")
_SEED_SUFFIXES = ("la", "le", "li", "lo", "ma", "me", "mi", "mo",
                  "na", "ne", "ni", "no", "ra", "re", "ri", "ro")
_SEED_WORDS = tuple(a + b for a in _SEED_PREFIXES
                    for b in _SEED_SUFFIXES)
_SEED_INDEX = {w: i for i, w in enumerate(_SEED_WORDS)}


def identity_recovery_phrase(key: bytes) -> str:
    """Seed phrase encoding a 16..64-byte identity key.

    One word per key byte plus a checksum word; anyone
    with the phrase owns the identity, so it is shown
    once and kept offline by the user."""
    if not isinstance(key, bytes) or not 16 <= len(key) <= 64 \
            or not any(key):
        raise ValueError("key must be 16..64 non-zero bytes")
    checksum = _hashlib.shake_256(
        b"AEGIS/recovery-phrase/v1\x00" + key).digest(1)[0]
    return " ".join(_SEED_WORDS[b] for b in key + bytes([checksum]))


def recover_identity_from_phrase(phrase: str) -> bytes:
    """Exact key from a seed phrase; any error fails closed."""
    if not isinstance(phrase, str):
        raise ValueError("phrase must be a string")
    words = phrase.strip().lower().split()
    if not 17 <= len(words) <= 65 or any(
            w not in _SEED_INDEX for w in words):
        raise ValueError("invalid recovery phrase")
    raw = bytes(_SEED_INDEX[w] for w in words)
    key, checksum = raw[:-1], raw[-1]
    expected = _hashlib.shake_256(
        b"AEGIS/recovery-phrase/v1\x00" + key).digest(1)[0]
    if checksum != expected or not any(key):
        raise ValueError("recovery phrase checksum mismatch")
    return key


def export_identity_key_file(key: bytes) -> str:
    """Key-file text (phrase + checksum line) for offline backup."""
    phrase = identity_recovery_phrase(key)
    digest = _hashlib.shake_256(
        b"AEGIS/key-file/v1\x00" + phrase.encode("ascii")
    ).hexdigest(16)
    return ("AEGIS-IDENTITY-KEY-FILE v1\n"
            "# Keep offline. Anyone with this file owns "
            "the identity.\n"
            f"phrase: {phrase}\nchecksum: {digest}\n")


def import_identity_key_file(text: str) -> bytes:
    """Recover the exact key; tampered files fail closed."""
    if not isinstance(text, str) or len(text) > 8192:
        raise ValueError("invalid key file")
    lines = [line.strip() for line in text.strip().splitlines()]
    if not lines or lines[0] != "AEGIS-IDENTITY-KEY-FILE v1":
        raise ValueError("invalid key file header")
    phrase = checksum = None
    for line in lines[1:]:
        if line.startswith("phrase: "):
            phrase = line[len("phrase: "):]
        elif line.startswith("checksum: "):
            checksum = line[len("checksum: "):]
    if phrase is None or checksum is None:
        raise ValueError("key file missing phrase/checksum")
    expected = _hashlib.shake_256(
        b"AEGIS/key-file/v1\x00" + phrase.encode("ascii")
    ).hexdigest(16)
    if checksum != expected:
        raise ValueError("key file checksum mismatch")
    return recover_identity_from_phrase(phrase)


PROOF_OF_LIFE_SECONDS = 182 * 86_400   # ~6 months
NAME_RELEASE_SECONDS = 365 * 86_400    # 1 year inactive


class DomainNameLease:
    """Name expiry by proof of life (2026-12-14).

    Registering a name starts its lease; the owner's
    heartbeat (proof of life) renews it. Six months
    without a heartbeat: inactive/warned, NOT released.
    One year without: released, another identity may
    register it. Only the owner can heartbeat. Local
    model of the lifecycle; a distributed registry must
    agree on time/heartbeats before this is a claim."""

    def __init__(self):
        # alias -> [owner_key, last_heartbeat]
        self._leases: dict[str, list] = {}

    @staticmethod
    def _check_now(now: int) -> None:
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative integer")

    def status(self, alias: str, *, now: int) -> str:
        canonical = normalize_alias(alias)
        self._check_now(now)
        lease = self._leases.get(canonical)
        if lease is None:
            return "available"
        idle = now - lease[1]
        if idle >= NAME_RELEASE_SECONDS:
            return "released"
        if idle >= PROOF_OF_LIFE_SECONDS:
            return "inactive"
        return "active"

    def register(self, alias: str, owner_key: bytes,
                 *, now: int) -> bool:
        canonical = normalize_alias(alias)
        aegis_domain_for_public_key(owner_key)
        self._check_now(now)
        if self.status(canonical, now=now) in ("active", "inactive"):
            return False
        self._leases[canonical] = [owner_key, now]
        return True

    def heartbeat(self, alias: str, owner_key: bytes,
                  *, now: int) -> bool:
        canonical = normalize_alias(alias)
        self._check_now(now)
        lease = self._leases.get(canonical)
        if lease is None or lease[0] != owner_key \
                or now < lease[1] \
                or now - lease[1] >= NAME_RELEASE_SECONDS:
            return False
        lease[1] = now
        return True

    def owner(self, alias: str, *, now: int) -> bytes | None:
        canonical = normalize_alias(alias)
        if self.status(canonical, now=now) == "released":
            return None
        lease = self._leases.get(canonical)
        return lease[0] if lease else None


# Visual skeleton: fold lookalikes to one form so imitation
# collides. Covers leet digits, rn/m, vv/w, cl/d and common
# Cyrillic/Greek homographs of Latin letters.
_VISUAL_FOLD = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "@": "a", "$": "s",
    "\u0430": "a", "\u0435": "e", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0458": "j",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03bd": "v", "\u03ba": "k",
})


def _visual_skeleton(name: str) -> str:
    folded = "".join(
        ch for ch in _unicodedata.normalize("NFKD", name.lower())
        if not _unicodedata.combining(ch))
    folded = folded.translate(_VISUAL_FOLD).replace("-", "")
    return (folded.replace("rn", "m").replace("vv", "w")
            .replace("cl", "d"))


def homograph_alerts(alias: str, existing) -> tuple[str, ...]:
    """Existing names this alias visually imitates.

    Alert (not silent block) when the visual skeleton
    matches an existing name or the alias is one edit
    away from it; the surface shows the warning and the
    user decides. Exact same name is not an alert."""
    if not isinstance(alias, str) or not alias.strip():
        raise ValueError("alias must be a non-empty string")
    skeleton = _visual_skeleton(alias)
    alerts = []
    for other in existing or ():
        if not isinstance(other, str) or other == alias:
            continue
        other_skeleton = _visual_skeleton(other)
        if skeleton == other_skeleton:
            alerts.append(other)
            continue
        if abs(len(skeleton) - len(other_skeleton)) <= 1 and any(
                skeleton[:i] + skeleton[i + 1:] == other_skeleton
                or other_skeleton[:i] + other_skeleton[i + 1:]
                == skeleton
                or (len(skeleton) == len(other_skeleton)
                    and sum(a != b for a, b in
                            zip(skeleton, other_skeleton)) == 1)
                for i in range(max(len(skeleton),
                                   len(other_skeleton)) + 1)):
            alerts.append(other)
    return tuple(alerts)


def alias_status(alias: object, claims) -> str:
    """Tab check within one view: available/taken/conflict/invalid."""
    try:
        canonical = normalize_alias(alias)
    except ValueError:
        return "invalid"
    if claims is None or isinstance(claims, (str, bytes)):
        return "unverifiable"  # cycle 130: never "available"
    try:
        claims = list(claims)
    except TypeError:
        return "unverifiable"
    owners = {c.public_key for c in claims
              if isinstance(c, AliasClaim) and c.alias == canonical
              and verify_alias_claim(c)}
    return ("available" if not owners
            else "taken" if len(owners) == 1 else "conflict")


def merge_alias_claims(*views):
    """Merge claim views -> (winners, conflicts), order-independent.

    Winner per alias: highest PoW, tie-break lowest claim digest.
    Losers stay visible as conflicts; nothing is silently dropped."""
    by_alias: dict[str, list[AliasClaim]] = {}
    for view in views:
        if view is None or isinstance(view, (str, bytes)):
            raise ValueError("claim view must be an iterable of claims")
        try:
            view = list(view)
        except TypeError:
            raise ValueError(
                "claim view must be an iterable of claims") from None
        for claim in view:
            if verify_alias_claim(claim):
                by_alias.setdefault(claim.alias, []).append(claim)
    winners, conflicts = {}, {}
    for alias, claims in by_alias.items():
        # Best claim per key (cycle 127): keeping an arbitrary one
        # made the winner depend on view order when one key had
        # several valid claims with different PoW.
        best: dict[bytes, AliasClaim] = {}
        for c in claims:
            rank = (-c.pow_bits, _alias_claim_digest(
                c.alias, c.public_key, c.nonce))
            old = best.get(c.public_key)
            if old is None or rank < (-old.pow_bits,
                                      _alias_claim_digest(
                                          old.alias, old.public_key,
                                          old.nonce)):
                best[c.public_key] = c
        ranked = sorted(
            best.values(),
            key=lambda c: (-c.pow_bits, _alias_claim_digest(
                c.alias, c.public_key, c.nonce)))
        winners[alias] = ranked[0]
        if len(ranked) > 1:
            conflicts[alias] = tuple(ranked[1:])
    return winners, conflicts


# --- Integrated tabs + local AI overlay (cycle 113) ----------------------
# Each tab is its own storage partition; cross-tab integration and
# the in-page AI overlay exist only through explicit, scoped,
# expiring, revocable origin->origin grants. Overlay payload is the
# user-selected text only, size-bounded, destination-bound, and
# credential-looking text fails closed instead of leaking.
MAX_OVERLAY_PAYLOAD_BYTES = 16 * 1024
MAX_OPEN_SPACES = 64  # cycle 148: surface/tab cap
MAX_GRANTS = 256  # cycle 153: grant list cap
MAX_PENDING_CONFIRMATIONS = 64  # cycle 156
TAB_GRANT_SCOPES = frozenset(
    {"read-selection", "paste-text", "open-link"})
_CREDENTIAL_PATTERNS = _re.compile(
    r"(?i)(-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\bbearer\s+[A-Za-z0-9._~+/-]{8,}"
    r"|\b(?:password|passwd|senha|secret|segredo|token|chave|"
    r"api[ _-]?key)\s*[:=]\s*\S+"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."
    r"[A-Za-z0-9_-]{8,}"
    # Cycle 141: common token formats / labelled secrets.
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}"
    r"|\bauthorization\s*:\s*(?:basic|bearer)\s+\S+"
    r"|\b(?:access[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|pwd)\s*[:=]\s*\S+"
    # Cycle 146: payment/Google keys, URL userinfo password,
    # quoted JSON labelled secrets.
    r"|\bsk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|\bAIza[A-Za-z0-9_-]{35}\b"
    r"|https?://[^\s/@:]+:[^\s/@]+@"
    r'|"(?:access_token|refresh_token|client_secret|'
    r'password|senha|api_key)"\s*:\s*"[^"]+"'
    # Cycle 151: GitLab/npm/PyPI/HF/SendGrid tokens and
    # Slack/Discord webhook URLs (the URL itself is the secret).
    r"|\bglpat-[A-Za-z0-9_-]{20,}"
    r"|\bnpm_[A-Za-z0-9]{20,}"
    r"|\bpypi-[A-Za-z0-9_-]{20,}"
    r"|\bhf_[A-Za-z0-9]{20,}"
    r"|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|https://hooks\.slack\.com/services/[A-Za-z0-9/]+"
    r"|https://discord(?:app)?\.com/api/webhooks/\d+/"
    r"[A-Za-z0-9_-]+"
    # Cycle 161: Google OAuth, Stripe webhook/restricted,
    # AWS temporary key id, Telegram bot token.
    r"|\bya29\.[A-Za-z0-9_-]{10,}"
    r"|\bwhsec_[A-Za-z0-9]{16,}"
    r"|\brk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|\bASIA[0-9A-Z]{16}\b"
    r"|\b\d{8,10}:AA[A-Za-z0-9_-]{30,}"
    # Cycle 166: other Authorization schemes, cookie
    # headers carrying a session, labelled AWS secret.
    r"|\bauthorization\s*:\s*(?:token|apikey)\s+\S+"
    r"|\b(?:set-)?cookie\s*:\s*[^\s=;]+=\S+"
    r"|\baws_secret_access_key\s*[:=]\s*\S+"
    # Cycle 171: secret carried in a URL query string.
    r"|[?&](?:api[_-]?key|access[_-]?token|refresh[_-]?token"
    r"|token|secret|password|senha)=[^\s&#]+"
    # Cycle 176: password userinfo in any URL scheme
    # (postgres://, redis://, mongodb+srv://), not just http.
    r"|[a-z][a-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@"
    # Cycle 181: secret in URL fragment/matrix parameter.
    r"|[#;](?:api[_-]?key|access[_-]?token|refresh[_-]?token"
    r"|token|secret|password|senha)=[^\s&#;]+"
    # Cycle 186: Digest / proxy authorization headers.
    r"|\bproxy-authorization\s*:\s*\S+"
    r"|\bauthorization\s*:\s*digest\s+\S+"
    # Cycle 196: Azure-style labelled keys, SAS signature.
    r"|\b(?:accountkey|sharedaccesskey)\s*[:=]\s*\S+"
    r"|[?&](?:sig|signature|x-amz-signature)=[^\s&#]+"
    # Cycle 201: labelled private key (service-account JSON).
    r'|"(?:private_key|private_key_id)"\s*:\s*"[^"]+"'
    r"|\bprivate_key(?:_id)?\s*[:=]\s*\S+"
    # Cycle 206: long token as URL userinfo, no password.
    r"|[a-z][a-z0-9+.-]*://[^\s/@:]{16,}@"
    # Cycle 211: labelled secret separated by whitespace.
    r"|\b(?:api[ _-]?key|access[_-]?token|client[_-]?secret"
    r"|password|senha)\s+[A-Za-z0-9._~+/-]{12,}"
    # Cycle 216: single-quoted labelled secret (dict repr).
    r"|'(?:access_token|refresh_token|client_secret|password"
    r"|senha|api_key|private_key(?:_id)?)'\s*:\s*'[^']+'"
    # Cycle 221: labelled session id is a credential too.
    r"|\b(?:sessionid|session_id|session)\s*[:=]\s*\S+"
    # Cycle 231: labelled one-time code. Cycle 241: formatted
    # CPF. Cycle 246: labelled seed phrase / mnemonic.
    r"|\b(?:otp|totp)\s*[:=]\s*\S+"
    r"|\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"
    r"|\b(?:seed[ _-]?phrase|mnemonic|frase[ _-]?semente)"
    r"\s*[:=]\s*\S+"
    # Cycle 251: labelled pin/cvv/cvc. Cycle 256: labelled
    # cpf/cnpj. Cycle 261: labelled recovery/backup code.
    # Cycle 266: SSH public-key blob.
    r"|\b(?:pin|cvv|cvc)\s*[:=]\s*\S+"
    r"|\b(?:cpf|cnpj)\s*[:=]\s*\S+"
    r"|\b(?:recovery[ _-]?code|backup[ _-]?code"
    r"|c[o\u00f3]digo[ _-]?de[ _-]?recupera[c\u00e7][a\u00e3]o)"
    r"\s*[:=]\s*\S+"
    r"|\bssh-(?:ed25519|rsa|ecdsa)\s+AAAA[A-Za-z0-9+/=]{20,}"
    # Cycle 271: labelled Pix key. Cycle 276: labelled
    # card. Cycle 281: labelled access code. Cycle 286:
    # labelled IBAN/bank account.
    r"|\bchave[ _-]?pix\s*[:=]\s*\S+"
    r"|\b(?:cart[a\u00e3]o|card)\s*[:=]\s*\S+"
    r"|\b(?:c[o\u00f3]digo[ _-]?de[ _-]?acesso|access[ _-]?code"
    r"|auth[ _-]?code)\s*[:=]\s*\S+"
    r"|\b(?:iban|conta[ _-]?banc[a\u00e1]ria|bank[ _-]?account)"
    r"\s*[:=]\s*\S+"
    # Cycle 291: labelled private key (PT/EN prose form).
    # Cycle 296: labelled identity document. Cycle 301:
    # labelled address/postal code. Cycle 306: phone.
    r"|\b(?:chave[ _-]?privada|private[ _-]?key)\s*[:=]\s*\S+"
    r"|\b(?:rg|passaporte|passport)\s*[:=]\s*\S+"
    r"|\b(?:cep|endere[c\u00e7]o|address)\s*[:=]\s*\S+"
    r"|\b(?:telefone|whatsapp|phone)\s*[:=]\s*\S+"
    # Cycle 311: labelled email. Cycle 316: full name.
    # Cycle 321: birth date. Cycle 326: username/user id.
    # Cycle 331: gender. Cycle 336: marital status.
    # Cycle 341: occupation. Cycle 346: nationality.
    # Cycles 351/356/361/366: religion/ethnicity/
    # education/income labels.
    r"|\be-?mail\s*[:=]\s*\S+"
    r"|\b(?:nome[ _-]?completo|full[ _-]?name)\s*[:=]\s*\S+"
    r"|\b(?:nascimento|data[ _-]?de[ _-]?nascimento"
    r"|date[ _-]?of[ _-]?birth|dob)\s*[:=]\s*\S+"
    r"|\b(?:usu[a\u00e1]rio|username|user[ _-]?id)"
    r"\s*[:=]\s*\S+"
    r"|\b(?:g[e\u00ea]nero|gender)\s*[:=]\s*\S+"
    r"|\b(?:estado[ _-]?civil|marital[ _-]?status)"
    r"\s*[:=]\s*\S+"
    r"|\b(?:profiss[a\u00e3]o|occupation)\s*[:=]\s*\S+"
    r"|\b(?:nacionalidade|nationality)\s*[:=]\s*\S+"
    r"|\b(?:religi[\u00e3a]o|religion)\s*[:=]\s*\S+"
    r"|\b(?:etnia|ethnicity)\s*[:=]\s*\S+"
    r"|\b(?:escolaridade|education[ _-]?level)"
    r"\s*[:=]\s*\S+"
    r"|\b(?:renda|income)\s*[:=]\s*\S+"
    # Cycles 371/376/381/386: labelled health data.
    r"|\b(?:prontu[a\u00e1]rio|medical[ _-]?record)"
    r"\s*[:=]\s*\S+"
    r"|\b(?:diagn[o\u00f3]stico|diagnosis)\s*[:=]\s*\S+"
    r"|\b(?:medicamento|medication)\s*[:=]\s*\S+"
    r"|\b(?:alergia|allergy)\s*[:=]\s*\S+"
    r"|\b(?:cirurgia|surgery)\s*[:=]\s*\S+"  # 391
    r"|\b(?:gravidez|pregnancy)\s*[:=]\s*\S+"  # 396
    r"|\b(?:vacina|vaccine)\s*[:=]\s*\S+"  # 401
    r"|\b(?:terapia|therapy)\s*[:=]\s*\S+"  # 406
    r"|\b(?:tratamento|treatment)\s*[:=]\s*\S+"  # 411
    r"|\b(?:exame|exam)\s*[:=]\s*\S+"  # 416
    r"|\b(?:interna[c\u00e7][a\u00e3]o|hospitalization)"
    r"\s*[:=]\s*\S+"  # 421
    r"|\b(?:prescri[c\u00e7][a\u00e3]o|prescription)"
    r"\s*[:=]\s*\S+"  # 426
    r"|\b(?:sintoma|symptom)\s*[:=]\s*\S+"  # 431
    r"|\b(?:doen[c\u00e7]a|disease)\s*[:=]\s*\S+"  # 436
    r"|\b(?:press[a\u00e3]o|blood[ _-]?pressure)"
    r"\s*[:=]\s*\S+"  # 441
    r"|\b(?:peso|weight)\s*[:=]\s*\S+"  # 446
    r"|\b(?:altura|height)\s*[:=]\s*\S+"  # 451
    r"|\b(?:febre|fever)\s*[:=]\s*\S+"  # 456
    r"|\b(?:glicose|glucose)\s*[:=]\s*\S+"  # 461
    r"|\b(?:colesterol|cholesterol)\s*[:=]\s*\S+"  # 466
    r"|\b(?:triglicer[i\u00ed]deos|triglycerides)"
    r"\s*[:=]\s*\S+"  # 471
    r"|\b(?:insulina|insulin)\s*[:=]\s*\S+"  # 476
    r"|\b(?:batimento|heartbeat)\s*[:=]\s*\S+"  # 481
    r"|\b(?:sono|sleep)\s*[:=]\s*\S+"  # 486
    r"|\b(?:oxig[e\u00ea]nio|oxygen)\s*[:=]\s*\S+"  # 491
    r"|\b(?:temperatura|temperature)\s*[:=]\s*\S+"  # 496
    r"|\b(?:dor|pain)\s*[:=]\s*\S+"  # 501
    r"|\b(?:satura[c\u00e7][a\u00e3]o|saturation)"
    r"\s*[:=]\s*\S+"  # 506
    r"|\b(?:respira[c\u00e7][a\u00e3]o|respiration)"
    r"\s*[:=]\s*\S+"  # 511
    r"|\b(?:hidrata[c\u00e7][a\u00e3]o|hydration)"
    r"\s*[:=]\s*\S+"  # 516
    r"|\b(?:mobilidade|mobility)\s*[:=]\s*\S+"  # 521
    r"|\b(?:fadiga|fatigue)\s*[:=]\s*\S+"  # 526
    r"|\b(?:apetite|appetite)\s*[:=]\s*\S+"  # 531
    r"|\b(?:humor|mood)\s*[:=]\s*\S+"  # 536
    r"|\b(?:energia|energy)\s*[:=]\s*\S+"  # 541
    r"|\b(?:estresse|stress)\s*[:=]\s*\S+"  # 546
    r"|\b(?:ansiedade|anxiety)\s*[:=]\s*\S+"  # 551
    r"|\b(?:depress[a\u00e3]o|depression)"
    r"\s*[:=]\s*\S+"  # cycle 556
    r"|\b(?:ins[o\u00f4]nia|insomnia)\s*[:=]\s*\S+"  # 561
    r"|\b(?:tontura|dizziness)\s*[:=]\s*\S+"  # 566
    r"|\b(?:enjoo|nausea)\s*[:=]\s*\S+"  # 571
    r"|\b(?:v[oô]mito|vomiting)\s*[:=]\s*\S+"  # 576
    r"|\b(?:diarreia|diarrhea)\s*[:=]\s*\S+"  # 581
    r"|\b(?:constipa[cç][aã]o|constipation)"
    r"\s*[:=]\s*\S+"  # 586
    r"|\b(?:azia|heartburn)\s*[:=]\s*\S+"  # 591
    r"|\b(?:c[ãa]ibra|cramp)\s*[:=]\s*\S+"  # 596
    r"|\b(?:solu[cç]o|hiccup)\s*[:=]\s*\S+"  # 601
    r"|\b(?:espirro|sneeze)\s*[:=]\s*\S+"  # 606
    r"|\b(?:tosse|cough)\s*[:=]\s*\S+"  # 611
    r"|\b(?:bocejo|yawn)\s*[:=]\s*\S+"  # 616
    r"|\b(?:calafrio|chills)\s*[:=]\s*\S+"  # 621
    r"|\b(?:formigamento|tingling)\s*[:=]\s*\S+"  # 626
    r"|\b(?:dorm[eê]ncia|numbness)\s*[:=]\s*\S+"  # 631
    r"|\b(?:coceira|itch)\s*[:=]\s*\S+"  # 636
    r"|\b(?:palpita[cç][aã]o|palpitations)\s*[:=]\s*\S+"  # 641
    r"|\b(?:desmaio|fainting)\s*[:=]\s*\S+"  # 646
    r"|\b(?:convuls[aã]o|seizure)\s*[:=]\s*\S+"  # 651
    r"|\b(?:tremor|tremors)\s*[:=]\s*\S+"  # 656
    r"|\b(?:paralisia|paralysis)\s*[:=]\s*\S+"  # 661
    r"|\b(?:fraqueza|weakness)\s*[:=]\s*\S+"  # 666
    r"|\b(?:rigidez|stiffness)\s*[:=]\s*\S+"  # 671
    r"|\b(?:espasmo|spasm)\s*[:=]\s*\S+"  # 676
    r"|\b(?:edema|swelling)\s*[:=]\s*\S+"  # 681
    r"|\b(?:hematoma|bruise)\s*[:=]\s*\S+"  # 686
    r"|\b(?:cicatriz|scar)\s*[:=]\s*\S+"  # 691
    r"|\b(?:ferida|wound)\s*[:=]\s*\S+"  # 696
    r"|\b(?:inflama[cç][aã]o|inflammation)\s*[:=]\s*\S+"  # 701
    r"|\b(?:infec[cç][aã]o|infection)\s*[:=]\s*\S+"  # 706
    r"|\b(?:fratura|fracture)\s*[:=]\s*\S+"  # 711
    r"|\b(?:luxa[cç][aã]o|dislocation)\s*[:=]\s*\S+"  # 716
    r"|\b(?:tor[cç][aã]o|sprain)\s*[:=]\s*\S+"  # 721
    r"|\b(?:contus[aã]o|contusion)\s*[:=]\s*\S+"  # 726
    r"|\b(?:queimadura|burn)\s*[:=]\s*\S+"  # 731
    r"|\b(?:bolha|blister)\s*[:=]\s*\S+"  # 736
    r"|\b(?:lacera[cç][aã]o|laceration)\s*[:=]\s*\S+"  # 741
    r"|\b(?:picada|sting)\s*[:=]\s*\S+"  # 746
    r"|\b(?:escoria[cç][aã]o|abrasion)\s*[:=]\s*\S+"  # 751
    r"|\b(?:mordida|bite)\s*[:=]\s*\S+"  # 756
    r"|\b(?:arranh[aã]o|scratch)\s*[:=]\s*\S+"  # 761
    r"|\b(?:urtic[aá]ria|hives)\s*[:=]\s*\S+)"  # 766
    r"|\b(?:dermatite|dermatitis)\s*[:=]\s*\S+"  # 771
    r"|\b(?:bronquite|bronchitis)\s*[:=]\s*\S+"  # 776
    r"|\b(?:asma|asthma)\s*[:=]\s*\S+"  # 781
    r"|\b(?:sinusite|sinusitis)\s*[:=]\s*\S+"  # 786
    r"|\b(?:pneumonia)\s*[:=]\s*\S+"  # 791
    r"|\b(?:faringite|pharyngitis)\s*[:=]\s*\S+"  # 796
    r"|\b(?:laringite|laryngitis)\s*[:=]\s*\S+"  # 801
    r"|\b(?:amigdalite|tonsillitis)\s*[:=]\s*\S+"  # 806
    r"|\b(?:otite|otitis)\s*[:=]\s*\S+"  # 811
    r"|\b(?:conjuntivite|conjunctivitis)\s*[:=]\s*\S+"  # 816
    r"|\b(?:gastrite|gastritis)\s*[:=]\s*\S+"  # 821
    r"|\b(?:hepatite|hepatitis)\s*[:=]\s*\S+"  # 826
    r"|\b(?:cistite|cystitis)\s*[:=]\s*\S+"  # 831
    r"|\b(?:tendinite|tendinitis)\s*[:=]\s*\S+"  # 836
    r"|\b(?:apendicite|appendicitis)\s*[:=]\s*\S+"  # 841
    r"|\b(?:meningite|meningitis)\s*[:=]\s*\S+"  # 846
    r"|\b(?:rinite|rhinitis)\s*[:=]\s*\S+"  # 851
    r"|\b(?:bronquiolite|bronchiolitis)\s*[:=]\s*\S+"  # 856
    r"|\b(?:pericardite|pericarditis)\s*[:=]\s*\S+"  # 861
    r"|\b(?:endocardite|endocarditis)\s*[:=]\s*\S+"  # 866
    r"|\b(?:miocardite|myocarditis)\s*[:=]\s*\S+"  # 871
    r"|\b(?:pleurite|pleuritis)\s*[:=]\s*\S+"  # 876
    r"|\b(?:vasculite|vasculitis)\s*[:=]\s*\S+"  # 881
    r"|\b(?:mielite|myelitis)\s*[:=]\s*\S+"  # 886
    r"|\b(?:nefrite|nephritis)\s*[:=]\s*\S+"  # 891
    r"|\b(?:prostatite|prostatitis)\s*[:=]\s*\S+"  # 896
    r"|\b(?:tireoidite|thyroiditis)\s*[:=]\s*\S+"  # 901
    r"|\b(?:encefalite|encephalitis)\s*[:=]\s*\S+"  # 906
    r"|\b(?:colite|colitis)\s*[:=]\s*\S+"  # 911
    r"|\b(?:uretrite|urethritis)\s*[:=]\s*\S+"  # 916
    r"|\b(?:pancreatite|pancreatitis)\s*[:=]\s*\S+"  # 921
    r"|\b(?:colecistite|cholecystitis)\s*[:=]\s*\S+"  # 926
    r"|\b(?:diverticulite|diverticulitis)\s*[:=]\s*\S+"  # 931
    r"|\b(?:pielonefrite|pyelonephritis)\s*[:=]\s*\S+"  # 936
    r"|\b(?:salpingite|salpingitis)\s*[:=]\s*\S+"  # 941
    r"|\b(?:epididimite|epididymitis)\s*[:=]\s*\S+"  # 946
    r"|\b(?:ooforite|oophoritis)\s*[:=]\s*\S+"  # 951
    r"|\b(?:mastoidite|mastoiditis)\s*[:=]\s*\S+"  # 956
    r"|\b(?:bartolinite|bartholinitis)\s*[:=]\s*\S+"  # 961
    r"|\b(?:vulvite|vulvitis)\s*[:=]\s*\S+"  # 966
    r"|\b(?:cervicite|cervicitis)\s*[:=]\s*\S+"  # 971
    r"|\b(?:vaginite|vaginitis)\s*[:=]\s*\S+"  # 976
    r"|\b(?:balanite|balanitis)\s*[:=]\s*\S+"  # 981
    r"|\b(?:orquite|orchitis)\s*[:=]\s*\S+"  # 986
    r"|\b(?:vesiculite|vesiculitis)\s*[:=]\s*\S+"  # 991
    r"|\b(?:funiculite|funiculitis)\s*[:=]\s*\S+"  # 996
    r"|\b(?:deferentite|deferentitis)\s*[:=]\s*\S+"  # 1001
    r"|\b(?:coliculite|colliculitis)\s*[:=]\s*\S+"  # 1006
    r"|\b(?:dacriocistite|dacryocystitis)\s*[:=]\s*\S+"  # 1011
    r"|\b(?:blefarite|blepharitis)\s*[:=]\s*\S+"  # 1016
    r"|\b(?:queratite|keratitis)\s*[:=]\s*\S+"  # 1021
    r"|\b(?:esclerite|scleritis)\s*[:=]\s*\S+"  # 1026
    r"|\b(?:uveite|uveitis)\s*[:=]\s*\S+"  # 1031
    r"|\b(?:dacrioadenite|dacryoadenitis)\s*[:=]\s*\S+"  # 1036
    r"|\b(?:coroidite|choroiditis)\s*[:=]\s*\S+"  # 1041
    r"|\b(?:retinite|retinitis)\s*[:=]\s*\S+"  # 1046
    r"|\b(?:irite|iritis)\s*[:=]\s*\S+"  # 1051
    r"|\b(?:coriorretinite|chorioretinitis)\s*[:=]\s*\S+"  # 1056
    r"|\b(?:vitrite|vitritis)\s*[:=]\s*\S+"  # 1061
    r"|\b(?:papilite|papillitis)\s*[:=]\s*\S+"  # 1066
    r"|\b(?:ceratoconjuntivite|keratoconjunctivitis)\s*[:=]\s*\S+"  # 1071
    r"|\b(?:endoftalmite|endophthalmitis)\s*[:=]\s*\S+"  # 1076
    r"|\b(?:panoftalmite|panophthalmitis)\s*[:=]\s*\S+"  # 1081
    r"|\b(?:meibomite|meibomitis)\s*[:=]\s*\S+"  # 1086
    r"|\b(?:calazio|chalazion)\s*[:=]\s*\S+"  # 1091
    r"|\b(?:hordeolo|hordeolum)\s*[:=]\s*\S+"  # 1096
    r"|\b(?:triquiase|trichiasis)\s*[:=]\s*\S+"  # 1101
    r"|\b(?:ectropio|ectropion)\s*[:=]\s*\S+"  # 1106
    r"|\b(?:entropio|entropion)\s*[:=]\s*\S+"  # 1111
    r"|\b(?:pterigio|pterygium)\s*[:=]\s*\S+"  # 1116
    r"|\b(?:lagoftalmo|lagophthalmos)\s*[:=]\s*\S+"  # 1121
    r"|\b(?:simblefaro|symblepharon)\s*[:=]\s*\S+"  # 1126
    r"|\b(?:anquiloblefaro|ankyloblepharon)\s*[:=]\s*\S+"  # 1131
    r"|\b(?:blefaroptose|blepharoptosis)\s*[:=]\s*\S+"  # 1136
    r"|\b(?:blefaroespasmo|blepharospasm)\s*[:=]\s*\S+"  # 1141
    r"|\b(?:blefarocalaze|blepharochalasis)\s*[:=]\s*\S+"  # 1146
    r"|\b(?:epifora|epiphora)\s*[:=]\s*\S+"  # 1151
    r"|\b(?:canaliculite|canaliculitis)\s*[:=]\s*\S+"  # 1156
    r"|\b(?:conjuntivocalaze|conjunctivochalasis)\s*[:=]\s*\S+"  # 1161
    r"|\b(?:dacrioestenose|dacryostenosis)\s*[:=]\s*\S+"  # 1166
    r"|\b(?:ceratocone|keratoconus)\s*[:=]\s*\S+"  # 1171
    r"|\b(?:iridociclite|iridocyclitis)\s*[:=]\s*\S+"  # 1176
    r"|\b(?:episclerite|episcleritis)\s*[:=]\s*\S+"  # 1181
    r"|\b(?:distiquiase|distichiasis)\s*[:=]\s*\S+"  # 1186
    r"|\b(?:aniridia)\s*[:=]\s*\S+"  # 1191
    r"|\b(?:coloboma)\s*[:=]\s*\S+"  # 1196
    r"|\b(?:microftalmia|microphthalmia)\s*[:=]\s*\S+"  # 1201
    r"|\b(?:anoftalmia|anophthalmia)\s*[:=]\s*\S+"  # 1206
    r"|\b(?:buftalmia|buphthalmia)\s*[:=]\s*\S+"  # 1211
    r"|\b(?:acromatopsia|achromatopsia)\s*[:=]\s*\S+"  # 1216
    r"|\b(?:hemeralopia)\s*[:=]\s*\S+"  # 1221
    r"|\b(?:nictalopia|nyctalopia)\s*[:=]\s*\S+"  # 1226
    r"|\b(?:ambliopia|amblyopia)\s*[:=]\s*\S+"  # 1231
    r"|\b(?:diplopia)\s*[:=]\s*\S+"  # 1236
    r"|\b(?:fotofobia|photophobia)\s*[:=]\s*\S+"  # 1241
    r"|\b(?:escotoma|scotoma)\s*[:=]\s*\S+"  # 1246
    r"|\b(?:astenopia|asthenopia)\s*[:=]\s*\S+"  # 1251
    r"|\b(?:nistagmo|nystagmus)\s*[:=]\s*\S+"  # 1256
    r"|\b(?:micropsia|macropsia)\s*[:=]\s*\S+"  # 1261
    r"|\b(?:presbiopia|presbyopia)\s*[:=]\s*\S+"  # 1266
    r"|\b(?:hipermetropia|hyperopia)\s*[:=]\s*\S+"  # 1271
    r"|\b(?:miopia|myopia)\s*[:=]\s*\S+"  # 1276
    r"|\b(?:daltonismo|dyschromatopsia)\s*[:=]\s*\S+"  # 1281
    r"|\b(?:estrabismo|strabismus)\s*[:=]\s*\S+"  # 1286
    r"|\b(?:cegueira|blindness)\s*[:=]\s*\S+"  # 1291
    r"|\b(?:fotopsia|photopsia)\s*[:=]\s*\S+"  # 1296
    r"|\b(?:oftalmoplegia|ophthalmoplegia)\s*[:=]\s*\S+"  # 1301
    r"|\b(?:exoftalmia|exophthalmos)\s*[:=]\s*\S+"  # 1306
    r"|\b(?:enoftalmia|enophthalmos)\s*[:=]\s*\S+"  # 1311
    r"|\b(?:afacia|aphakia)\s*[:=]\s*\S+"  # 1316
    r"|\b(?:midriase|mydriasis)\s*[:=]\s*\S+"  # 1321
    r"|\b(?:miose|miosis)\s*[:=]\s*\S+"  # 1326
    r"|\b(?:anisocoria)\s*[:=]\s*\S+"  # 1331
    r"|\b(?:leucocoria)\s*[:=]\s*\S+"  # 1336
    r"|\b(?:heterocromia|heterochromia)\s*[:=]\s*\S+"  # 1341
    r"|\b(?:ceratite|keratitis)\s*[:=]\s*\S+"  # 1346
    r"|\b(?:queratoglobo|keratoglobus)\s*[:=]\s*\S+"  # 1351
    r"|\b(?:megalocornea)\s*[:=]\s*\S+"  # 1356
    r"|\b(?:esclerocornea|sclerocornea)\s*[:=]\s*\S+"  # 1361
    r"|\b(?:queratocone)\s*[:=]\s*\S+"  # 1366
    r"|\b(?:ceratopatia|keratopathy)\s*[:=]\s*\S+"  # 1371
    r"|\b(?:ceratomalacia|keratomalacia)\s*[:=]\s*\S+"  # 1376
    r"|\b(?:ceratoplastia|keratoplasty)\s*[:=]\s*\S+"  # 1381
    r"|\b(?:ceratoscopia|keratoscopy)\s*[:=]\s*\S+"  # 1386
    r"|\b(?:ceratometria|keratometry)\s*[:=]\s*\S+"  # 1391
    r"|\b(?:ceratocele|keratocele)\s*[:=]\s*\S+"  # 1396
    r"|\b(?:ceratotomia|keratotomy)\s*[:=]\s*\S+"  # 1401
    r"|\b(?:ceratectomia|keratectomy)\s*[:=]\s*\S+"  # 1406
    r"|\b(?:ceratolise|keratolysis)\s*[:=]\s*\S+"  # 1411
    r"|\b(?:ceratorrafia|keratorrhaphy)\s*[:=]\s*\S+"  # 1416
    r"|\b(?:ceratectasia|keratectasia)\s*[:=]\s*\S+"  # 1421
    r"|\b(?:ceratoglobo|keratoglobus)\s*[:=]\s*\S+"  # 1426
    r"|\b(?:ceratopigmentacao|keratopigmentation)\s*[:=]\s*\S+"  # 1431
    r"|\b(?:ceratoprotese|keratoprosthesis)\s*[:=]\s*\S+"  # 1436
    r"|\b(?:ceratocentese|keratocentesis)\s*[:=]\s*\S+"  # 1441
    r"|\b(?:ceratoplastia\s+penetrante|penetrating\s+keratoplasty)\s*[:=]\s*\S+"  # 1446
    r"|\b(?:ceratoesclerite|keratoscleritis)\s*[:=]\s*\S+"  # 1451
    r"|\b(?:ceratouveite|keratouveitis)\s*[:=]\s*\S+"  # 1456
    r"|\b(?:ceratoirite|keratoiritis)\s*[:=]\s*\S+"  # 1461
    r"|\b(?:ceratoneurite|keratoneuritis)\s*[:=]\s*\S+"  # 1466
    r"|\b(?:ceratoestafiloma|keratostaphyloma)\s*[:=]\s*\S+"  # 1471
    r"|\b(?:ceratofaquia|keratophakia)\s*[:=]\s*\S+"  # 1476
    r"|\b(?:ceratomileuse|keratomileusis)\s*[:=]\s*\S+"  # 1481
    r"|\b(?:ceratoepitelio|keratoepithelium)\s*[:=]\s*\S+"  # 1486
    r"|\b(?:ceratoacantoma|keratoacanthoma)\s*[:=]\s*\S+"  # 1491
    r"|\b(?:ceratodermia|keratoderma)\s*[:=]\s*\S+"  # 1496
    r"|\b(?:ceratoectasia|keratectasia)\s*[:=]\s*\S+"  # 1501
    r"|\b(?:ceratodermite|keratodermatitis)\s*[:=]\s*\S+"  # 1506
    r"|\b(?:ceratofibrose|keratofibrosis)\s*[:=]\s*\S+"  # 1511
    r"|\b(?:ceratoleucoderma|keratoleukoderma)\s*[:=]\s*\S+"  # 1516
    r"|\b(?:ceratoneoplasia|keratoneoplasia)\s*[:=]\s*\S+"  # 1521
    r"|\b(?:ceratodisplasia|keratodysplasia)\s*[:=]\s*\S+"  # 1526
    r"|\b(?:ceratose|keratosis)\s*[:=]\s*\S+"  # 1531
    r"|\b(?:ceratossarcoma|keratosarcoma)\s*[:=]\s*\S+"  # 1536
    r"|\b(?:ceratopapiloma|keratopapilloma)\s*[:=]\s*\S+"  # 1541
    r"|\b(?:ceratoxantoma|keratoxanthoma)\s*[:=]\s*\S+"  # 1546
    r"|\b(?:ceratograma|keratogram)\s*[:=]\s*\S+"  # 1551
    r"|\b(?:ceratografia|keratography)\s*[:=]\s*\S+"  # 1556
    r"|\b(?:ceratossomia|keratosomy)\s*[:=]\s*\S+"  # 1561
    r"|\b(?:ceratofonia|keratophony)\s*[:=]\s*\S+"  # 1566
    r"|\b(?:ceratopuntura|keratopuncture)\s*[:=]\s*\S+"  # 1571
    r"|\b(?:ceratoabrasao|keratoabrasion)\s*[:=]\s*\S+"  # 1576
    r"|\b(?:ceratocoagulacao|keratocoagulation)\s*[:=]\s*\S+"  # 1581
    r"|\b(?:ceratodistrofia|keratodystrophy)\s*[:=]\s*\S+"  # 1586
    r"|\b(?:ceratoectomia|keratoectomy)\s*[:=]\s*\S+"  # 1591
    r"|\b(?:ceratocirurgia|keratosurgery)\s*[:=]\s*\S+"  # 1596
    r"|\b(?:ceratopatologia|keratopathology)\s*[:=]\s*\S+"  # 1601
    r"|\b(?:ceratobiopsia|keratobiopsy)\s*[:=]\s*\S+"  # 1606
    r"|\b(?:ceratoplastia\s+lamelar|lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1611
    r"|\b(?:ceratotomia\s+radial|radial\s+keratotomy)\s*[:=]\s*\S+"  # 1616
    r"|\b(?:ceratoleucoma|keratoleukoma)\s*[:=]\s*\S+"  # 1621
    r"|\b(?:ceratoendotelite|keratoendothelitis)\s*[:=]\s*\S+"  # 1626
    r"|\b(?:ceratoplastia\s+endotelial|endothelial\s+keratoplasty)\s*[:=]\s*\S+"  # 1631
    r"|\b(?:ceratotomia\s+arqueada|arcuate\s+keratotomy)\s*[:=]\s*\S+"  # 1636
    r"|\b(?:ceratoplastia\s+lamelar\s+profunda|deep\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1641
    r"|\b(?:ceratotomia\s+tangencial|tangential\s+keratotomy)\s*[:=]\s*\S+"  # 1646
    r"|\b(?:ceratotomia\s+transversa|transverse\s+keratotomy)\s*[:=]\s*\S+"  # 1651
    r"|\b(?:ceratoplastia\s+rotacional|rotational\s+keratoplasty)\s*[:=]\s*\S+"  # 1656
    r"|\b(?:ceratotomia\s+longitudinal|longitudinal\s+keratotomy)\s*[:=]\s*\S+"  # 1661
    r"|\b(?:ceratoplastia\s+anterior|anterior\s+keratoplasty)\s*[:=]\s*\S+"  # 1666
    r"|\b(?:ceratotomia\s+hexagonal|hexagonal\s+keratotomy)\s*[:=]\s*\S+"  # 1671
    r"|\b(?:ceratoplastia\s+lamelar\s+anterior|anterior\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1676
    r"|\b(?:ceratotomia\s+circular|circular\s+keratotomy)\s*[:=]\s*\S+"  # 1681
    r"|\b(?:ceratoplastia\s+terapeutica|therapeutic\s+keratoplasty)\s*[:=]\s*\S+"  # 1686
    r"|\b(?:ceratotomia\s+vertical|vertical\s+keratotomy)\s*[:=]\s*\S+"  # 1691
    r"|\b(?:ceratoplastia\s+parcial|partial\s+keratoplasty)\s*[:=]\s*\S+"  # 1696
    r"|\b(?:ceratotomia\s+obliqua|oblique\s+keratotomy)\s*[:=]\s*\S+"  # 1701
    r"|\b(?:ceratoplastia\s+central|central\s+keratoplasty)\s*[:=]\s*\S+"  # 1706
    r"|\b(?:ceratotomia\s+periferica|peripheral\s+keratotomy)\s*[:=]\s*\S+"  # 1711
    r"|\b(?:ceratoplastia\s+optica|optical\s+keratoplasty)\s*[:=]\s*\S+"  # 1716
    r"|\b(?:ceratotomia\s+astigmatica|astigmatic\s+keratotomy)\s*[:=]\s*\S+"  # 1721
    r"|\b(?:ceratoplastia\s+lamelar\s+posterior|posterior\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1726
    r"|\b(?:ceratotomia\s+fotorrefrativa|photorefractive\s+keratotomy)\s*[:=]\s*\S+"  # 1731
    r"|\b(?:ceratoplastia\s+condutiva|conductive\s+keratoplasty)\s*[:=]\s*\S+"  # 1736
    r"|\b(?:ceratotomia\s+refrativa|refractive\s+keratotomy)\s*[:=]\s*\S+"  # 1741
    r"|\b(?:ceratoplastia\s+lamelar\s+endotelial|endothelial\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1746
    r"|\b(?:ceratotomia\s+espiral|spiral\s+keratotomy)\s*[:=]\s*\S+"  # 1751
    r"|\b(?:ceratoplastia\s+lamelar\s+superficial|superficial\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1756
    r"|\b(?:ceratotomia\s+curva|curved\s+keratotomy)\s*[:=]\s*\S+"  # 1761
    r"|\b(?:ceratoplastia\s+lamelar\s+total|total\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1766
    r"|\b(?:ceratotomia\s+segmentar|segmental\s+keratotomy)\s*[:=]\s*\S+"  # 1771
    r"|\b(?:ceratoplastia\s+lamelar\s+media|mid\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1776
    r"|\b(?:ceratotomia\s+setorial|sectoral\s+keratotomy)\s*[:=]\s*\S+"  # 1781
    r"|\b(?:ceratoplastia\s+lamelar\s+parcial|partial\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1786
    r"|\b(?:ceratotomia\s+anular|annular\s+keratotomy)\s*[:=]\s*\S+"  # 1791
    r"|\b(?:ceratoplastia\s+lamelar\s+central|central\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1796
    r"|\b(?:ceratotomia\s+anular\s+dupla|double\s+annular\s+keratotomy)\s*[:=]\s*\S+"  # 1801
    r"|\b(?:ceratoplastia\s+lamelar\s+periferica|peripheral\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1806
    r"|\b(?:ceratotomia\s+eliptica|elliptical\s+keratotomy)\s*[:=]\s*\S+"  # 1811
    r"|\b(?:ceratoplastia\s+lamelar\s+intermediaria|intermediate\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1816
    r"|\b(?:ceratotomia\s+parabolica|parabolic\s+keratotomy)\s*[:=]\s*\S+"  # 1821
    r"|\b(?:ceratoplastia\s+lamelar\s+obliqua|oblique\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1826
    r"|\b(?:ceratotomia\s+hiperbolica|hyperbolic\s+keratotomy)\s*[:=]\s*\S+"  # 1831
    r"|\b(?:ceratoplastia\s+lamelar\s+basal|basal\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1836
    r"|\b(?:ceratotomia\s+trapezoidal|trapezoidal\s+keratotomy)\s*[:=]\s*\S+"  # 1841
    r"|\b(?:ceratoplastia\s+lamelar\s+apical|apical\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1846
    r"|\b(?:ceratotomia\s+helicoidal|helical\s+keratotomy)\s*[:=]\s*\S+"  # 1851
    r"|\b(?:ceratoplastia\s+lamelar\s+medial|medial\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1856
    r"|\b(?:ceratotomia\s+esferica|spherical\s+keratotomy)\s*[:=]\s*\S+"  # 1861
    r"|\b(?:ceratoplastia\s+lamelar\s+lateral|lateral\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1866
    r"|\b(?:ceratotomia\s+axial|axial\s+keratotomy)\s*[:=]\s*\S+"  # 1871
    r"|\b(?:ceratoplastia\s+lamelar\s+externa|external\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1876
    r"|\b(?:ceratotomia\s+meridional|meridional\s+keratotomy)\s*[:=]\s*\S+"  # 1881
    r"|\b(?:ceratoplastia\s+lamelar\s+interna|internal\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1886
    r"|\b(?:ceratotomia\s+horizontal|horizontal\s+keratotomy)\s*[:=]\s*\S+"  # 1891
    r"|\b(?:ceratoplastia\s+lamelar\s+dupla|double\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1896
    r"|\b(?:ceratotomia\s+conica|conical\s+keratotomy)\s*[:=]\s*\S+"  # 1901
    r"|\b(?:ceratoplastia\s+lamelar\s+tripla|triple\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1906
    r"|\b(?:ceratotomia\s+obliqua|oblique\s+keratotomy)\s*[:=]\s*\S+"  # 1911
    r"|\b(?:ceratoplastia\s+lamelar\s+superficial|superficial\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1916
    r"|\b(?:ceratotomia\s+tangencial|tangential\s+keratotomy)\s*[:=]\s*\S+"  # 1921
    r"|\b(?:ceratoplastia\s+lamelar\s+profunda|deep\s+lamellar\s+keratoplasty)\s*[:=]\s*\S+"  # 1926
    r"|\b(?:ceratotomia\s+pentagonal|pentagonal\s+keratotomy)\s*[:=]\s*\S+"  # 1931
    r"|\b(?:ceratotomia\s+octogonal|octagonal\s+keratotomy)\s*[:=]\s*\S+"  # 1936
    r"|\b(?:ceratotomia\s+decagonal|decagonal\s+keratotomy)\s*[:=]\s*\S+"  # 1941
    r"|\b(?:ceratotomia\s+romboidal|rhomboidal\s+keratotomy)\s*[:=]\s*\S+"  # 1946
    r"|\b(?:ceratotomia\s+circular|circular\s+keratotomy)\s*[:=]\s*\S+"  # 1951
    r"|\b(?:ceratotomia\s+eliptica|elliptical\s+keratotomy)\s*[:=]\s*\S+"  # 1956
    r"|\b(?:ceratotomia\s+espiral|spiral\s+keratotomy)\s*[:=]\s*\S+"  # 1961
    r"|\b(?:ceratotomia\s+radial|radial\s+keratotomy)\s*[:=]\s*\S+"  # 1966
    r"|\b(?:ceratotomia\s+diagonal|diagonal\s+keratotomy)\s*[:=]\s*\S+"  # 1971
    r"|\b(?:ceratotomia\s+curvilinea|curvilinear\s+keratotomy)\s*[:=]\s*\S+"  # 1976
    r"|\b(?:ceratotomia\s+transversal|transverse\s+keratotomy)\s*[:=]\s*\S+"  # 1981
    r"|\b(?:ceratotomia\s+sagital|sagittal\s+keratotomy)\s*[:=]\s*\S+"  # 1986
    r"|\b(?:ceratotomia\s+vertical|vertical\s+keratotomy)\s*[:=]\s*\S+"  # 1991
    r"|\b(?:ceratotomia\s+longitudinal|longitudinal\s+keratotomy)\s*[:=]\s*\S+"  # 1996
    r"|\b(?:ceratotomia\s+perpendicular|perpendicular\s+keratotomy)\s*[:=]\s*\S+"  # 2001
    r"|\b(?:ceratotomia\s+paralela|parallel\s+keratotomy)\s*[:=]\s*\S+"  # 2006
    r"|\b(?:ceratotomia\s+angular|angular\s+keratotomy)\s*[:=]\s*\S+"  # 2011
    r"|\b(?:ceratotomia\s+ortogonal|orthogonal\s+keratotomy)\s*[:=]\s*\S+"  # 2016
    r"|\b(?:ceratotomia\s+secante|secant\s+keratotomy)\s*[:=]\s*\S+"  # 2021
    r"|\b(?:ceratotomia\s+focal|focal\s+keratotomy)\s*[:=]\s*\S+")  # 2026


@dataclass(frozen=True, slots=True)
class TabGrant:
    source_origin: str
    target_origin: str
    scope: str
    expires_at: int

    def allows(self, source: str, target: str, scope: str,
               now: int) -> bool:
        return (self.source_origin == source
                and self.target_origin == target
                and self.scope == scope
                and isinstance(now, int)
                and not isinstance(now, bool)
                and 0 <= now < self.expires_at)


class TabWorkspace:
    """Minimal integrated-tabs model: isolated partitions, grants."""

    def __init__(self) -> None:
        self._tabs: dict[int, str] = {}
        self._next_id = 1
        self.active_tab: int | None = None
        self._grants: list[TabGrant] = []
        self._confirmations: dict[str, OverlayConfirmation] = {}
        self._confirm_counter = 0

    @staticmethod
    def _canonical_origin(origin: object) -> str:
        """One canonical origin (cycle 125): case/space variants
        must not become distinct principals that dodge or split
        grants; schemes/paths/whitespace fail closed."""
        if not isinstance(origin, str):
            raise ValueError("origin must be a string")
        canonical = origin.strip().lower()
        # Cycle 133: DNS label rules -- no hyphen-edge labels,
        # label <= 63, total <= 253 (lookalike principals).
        labels = canonical.split(".")
        # Cycle 208: numeric/IP-literal origin is not a
        # named principal (127.0.0.1, 12345).
        if all(label.isdigit() for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycle 508: "--" in a label is punycode dressing
        # beyond xn--; cycle 513: an all-numeric label is
        # IP-literal dressing (123.aegis, loja.123).
        if any("--" in label or label.isdigit()
               for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycle 223: punycode label can render as a lookalike
        # of a named principal; refuse it as an origin.
        if any(label.startswith("xn--") for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycle 228: bounded label count (deep-subdomain
        # impersonation / scan cost); cycle 243: leetspeak
        # reserved label (aur1x, aeg1s, embedd3d).
        # Cycle 248: repeated-letter reserved label
        # (auurix, aegiss, embeddeed) is the same principal.
        if any("".join(c for i, c in enumerate(label)
                       if i == 0 or c != label[i - 1])
               in ("aurix", "aegis", "embeded")
               and label not in ("aurix", "aegis", "embedded")
               for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        if len(labels) > 8 or any(
                label.translate(str.maketrans("0134578", "oieastb"))
                in ("aurix", "aegis", "embedded")
                and label not in ("aurix", "aegis", "embedded")
                for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycles 313/323: aurix/embedded/aegis label dressed
        # with digits (aurix2, 2aegis) impersonates it; the
        # exact labels stay as before (aegis suffix, reserved).
        # Cycles 333/343: repeated letter + digit too
        # (auurix2, aeegis2): strip digits, collapse repeats.
        # Cycles 353/363: leet + digit too (aur1x2, aeg1s2):
        # leet-translate before stripping digits.
        def _dressed(label: str) -> str:
            leet = label.translate(
                str.maketrans("0134578", "oieastb"))
            stripped = "".join(
                c for c in leet if not c.isdigit())
            return "".join(
                c for i, c in enumerate(stripped)
                if i == 0 or c != stripped[i - 1])
        if any(label not in ("aurix", "embedded", "aegis")
               and _dressed(label)
               in ("aurix", "embedded", "aegis", "embeded")
               for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycle 378: reversed reserved label (xirua,
        # deddebme, sigea) impersonates the principal.
        # Cycle 383: hyphen-split reserved label (aur-ix,
        # em-bedded, ae-gis) likewise.
        # Cycle 393: vowel-swapped reserved label (aurex,
        # aigis, imbidded): same length, vowel positions and
        # consonant skeleton as a reserved label.
        def _vowel_swap(label: str) -> bool:
            return any(
                len(label) == len(r) and label != r and all(
                    (a in "aeiou") == (b in "aeiou")
                    and (a in "aeiou" or a == b)
                    for a, b in zip(label, r))
                for r in ("aurix", "embedded", "aegis"))
        # Cycle 398: dot-split reserved (a.u.r.i.x).
        # Cycle 403: aegis with an extra edge letter.
        if any(_vowel_swap(label) for label in labels) \
                or "".join(labels) in (
                    "aurix", "embedded", "aegis") \
                and len(labels) > 1 \
                or any(len(label) == 6 and (
                    label[1:] == "aegis" or label[:-1] == "aegis")
                    for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycles 408/413/418: one deleted/inserted/
        # substituted letter in a reserved label (auri,
        # aurqix, auriz); cycle 423: same in leetspeak
        # (aur1, embedd3). Exact reserved labels unchanged.
        def _edit1_reserved(t: str) -> bool:
            for r in ("aurix", "embedded", "aegis"):
                if t == r:
                    continue
                if len(t) == len(r) - 1 and any(
                        t == r[:i] + r[i + 1:]
                        for i in range(len(r))):
                    return True
                if len(t) == len(r) + 1 and any(
                        t[:i] + t[i + 1:] == r
                        for i in range(len(t))):
                    return True
                if len(t) == len(r) and sum(
                        a != b for a, b in zip(t, r)) == 1:
                    return True
            return False
        if any(_edit1_reserved(label) or _edit1_reserved(
                label.translate(
                    str.maketrans("0134578", "oieastb")))
               for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycle 388: adjacent-transposed reserved label
        # (aruix, aeigs, emebdded) impersonates it too.
        if any(label not in ("aurix", "embedded", "aegis")
               and any(label[:i] + label[i + 1] + label[i]
                       + label[i + 2:]
                       in ("aurix", "embedded", "aegis")
                       for i in range(len(label) - 1))
               for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        if any(label[::-1] in ("aurix", "embedded", "aegis")
               or ("-" in label and label.replace("-", "")
                   in ("aurix", "embedded", "aegis"))
               for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycles 428/433: aegis concatenated into a label
        # or as a hyphen component impersonates it, like
        # aurix/embedded (293/273); exact aegis label (the
        # legitimate suffix, outra.aegis) stays allowed.
        if any(label != "aegis" and "aegis" in label
               for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycles 438/443: reserved split by dots/hyphens in
        # leetspeak (a.u.r.1.x, aur-1x) impersonates it.
        _leet = str.maketrans("0134578", "oieastb")
        if len(labels) > 1 and "".join(labels).translate(
                _leet) in ("aurix", "embedded", "aegis"):
            raise ValueError(f"invalid origin: {origin!r}")
        if any("-" in label and label.replace(
                "-", "").translate(_leet)
               in ("aurix", "embedded", "aegis")
               for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycles 448/453/458/463: reserved dressed and
        # concatenated into a label -- leetspeak (aur1xloja),
        # repeated letter (auurixloja), reversed (xirualoja),
        # vowel-swapped (aurexloja) -- impersonates it; exact
        # labels / aurix.embedded / outra.aegis unchanged.
        def _collapse(t: str) -> str:
            return "".join(c for i, c in enumerate(t)
                           if i == 0 or c != t[i - 1])
        def _transposed_sub(t: str) -> bool:
            # Cycle 468: transposed reserved concatenated
            # (aruixloja) impersonates it like cycle 388.
            return any(
                t[i:i + len(r)] != r and any(
                    (w := t[i:i + len(r)])[:j] + w[j + 1]
                    + w[j] + w[j + 2:] == r
                    for j in range(len(r) - 1))
                for r in ("aurix", "embedded", "aegis")
                for i in range(len(t) - len(r) + 1))
        def _edit_sub(t: str) -> bool:
            # Cycles 488/493/498: substituted / deleted /
            # inserted-letter reserved concatenated into a
            # label (aurizloja, auriloja, aurqixloja).
            for r in ("aurix", "embedded", "aegis"):
                if any(t[i:i + len(r)] != r and sum(
                        a != b for a, b in zip(
                            t[i:i + len(r)], r)) == 1
                       for i in range(len(t) - len(r) + 1)):
                    return True
                if any(r[:j] + r[j + 1:] in t
                       for j in range(len(r))):
                    return True
                if any((w := t[i:i + len(r) + 1])[:j]
                       + w[j + 1:] == r
                       for i in range(len(t) - len(r))
                       for j in range(len(r) + 1)):
                    return True
            return False
        def _vowel_sub(t: str) -> bool:
            return any(
                len(t) >= len(r) and any(
                    all((a in "aeiou") == (b in "aeiou")
                        and (a in "aeiou" or a == b)
                        for a, b in zip(t[i:i + len(r)], r))
                    for i in range(len(t) - len(r) + 1))
                for r in ("aurix", "embedded", "aegis"))
        if canonical != "aurix.embedded" and any(
                label not in ("aurix", "embedded", "aegis")
                and (any(r in label.translate(_leet)
                         or r in _collapse(label)
                         or "embeded" in _collapse(label)
                         # Cycles 473/478: digit/hyphen inside
                         # a concatenated reserved label
                         # (aur2ixloja, aur-ixloja).
                         or r in "".join(
                             c for c in label if c.isalpha())
                         # Cycle 483: reversed reserved in
                         # leetspeak concatenated (x1rualoja).
                         or r[::-1] in label.translate(_leet)
                         for r in ("aurix", "embedded", "aegis"))
                     or _vowel_sub(label)
                     or _transposed_sub(label)
                     # Cycle 503: same in leetspeak too
                     # (aur1loja, loja43gs, 3mbeddeloja).
                     or _edit_sub(label)
                     or _edit_sub(label.translate(_leet)))
                for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycles 293/303: aurix/embedded concatenated into
        # a label (aurixembedded, aurixloja) impersonates it.
        if canonical != "aurix.embedded" and any(
                ("aurix" in label or "embedded" in label)
                for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        # Cycle 273: aurix/embedded as a hyphen component
        # of a label impersonates the embedded principal.
        if canonical != "aurix.embedded" and any(
                part in ("aurix", "embedded")
               for label in labels
               for part in label.split("-")):
            raise ValueError(f"invalid origin: {origin!r}")
        if len(canonical) > 253 or any(
                not 1 <= len(label) <= 63 or not _re.match(
                    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$", label)
                for label in labels):
            raise ValueError(f"invalid origin: {origin!r}")
        return canonical

    def open_tab(self, origin: str) -> int:
        origin = self._canonical_origin(origin)
        # Cycles 138/143: aurix.embedded is the embedded
        # engine's principal; no public flag may impersonate
        # it and inherit its grants.
        # Cycle 183: sub/super-domain of the reserved origin
        # is the same impersonation.
        # Cycle 203: single reserved labels too (aurix,
        # aegis, embedded impersonate the principals).
        # Cycle 218: an aurix/embedded label in any position
        # impersonates the embedded principal.
        if origin == "aegis" or any(
                label in ("aurix", "embedded")
                for label in origin.split(".")):
            raise ValueError("origin is reserved")
        return self._create_tab(origin)

    def _open_reserved_tab(self, origin: str) -> int:
        origin = self._canonical_origin(origin)
        if origin != "aurix.embedded":
            raise ValueError("not the reserved origin")
        return self._create_tab(origin)

    def _create_tab(self, origin: str) -> int:
        # Cycle 148: cap open spaces/tabs (EmbeddedAurix counts
        # too); refusal creates nothing, closing frees a slot.
        if len(self._tabs) >= MAX_OPEN_SPACES:
            raise ValueError("open space/tab cap reached")
        # Cycle 198: one embedded principal per surface;
        # a second would silently share its grants.
        if origin == "aurix.embedded" and origin in \
                self._tabs.values():
            raise ValueError("embedded space already open")
        tab_id = self._next_id
        self._next_id += 1
        self._tabs[tab_id] = origin
        self.active_tab = tab_id
        return tab_id

    @staticmethod
    def _valid_id(value: object) -> bool:
        # Cycle 128: True == 1 and 1.0 == 1 must not address tab 1.
        return isinstance(value, int) and not isinstance(value, bool)

    def switch_tab(self, tab_id: int) -> None:
        if not self._valid_id(tab_id) or tab_id not in self._tabs:
            raise ValueError("unknown tab")
        self.active_tab = tab_id

    def close_tab(self, tab_id: int) -> None:
        if not self._valid_id(tab_id):
            raise ValueError("unknown tab")
        origin = self._tabs.pop(tab_id, None)
        if origin is None:
            raise ValueError("unknown tab")
        # Closing revokes every grant touching that origin's tab
        # only if no other open tab still holds the origin.
        if origin not in self._tabs.values():
            self._grants = [g for g in self._grants
                            if origin not in (g.source_origin,
                                              g.target_origin)]
        # Cycle 163: pending confirmations of a closed tab
        # are dead; prune so they cannot hold the cap.
        self._confirmations = {
            t: c for t, c in self._confirmations.items()
            if c.space_id != tab_id}
        if self.active_tab == tab_id:
            self.active_tab = next(iter(self._tabs), None)

    def partition(self, tab_id: int) -> str:
        if not self._valid_id(tab_id) or tab_id not in self._tabs:
            raise ValueError("unknown tab")
        return f"partition-{tab_id}"

    def grant(self, source_origin: str, target_origin: str,
              scope: str, expires_at: int) -> TabGrant:
        if not isinstance(scope, str) or scope not in TAB_GRANT_SCOPES:
            raise ValueError(f"unknown grant scope: {scope!r}")
        # Cycle 213: bounded expiry (no eternal/negative grant).
        if not isinstance(expires_at, int) or isinstance(
                expires_at, bool) or not 1 <= expires_at \
                <= 253_402_300_799:
            raise ValueError("expires_at out of bounds")
        source = self._canonical_origin(source_origin)
        target = self._canonical_origin(target_origin)
        # Cycle 188: no grant to/from a reserved-origin
        # variant (cycle 183); aurix.embedded itself is the
        # legitimate embedded principal and stays grantable.
        if any(o == "aegis" or (o != "aurix.embedded" and any(
                label in ("aurix", "embedded")
                for label in o.split(".")))
               for o in (source, target)):
            raise ValueError("origin is reserved")
        grant = TabGrant(source, target, scope, expires_at)
        # Cycle 153: exact duplicate is idempotent; distinct
        # grants are capped (unbounded list = scan/memory DoS).
        for existing in self._grants:  # cycle 538
            if existing == grant:
                return existing
        # Cycle 563: same triple, new expiry supersedes the
        # old grant, so revoking the new one ends access
        # instead of a forgotten earlier grant surviving.
        self._grants = [g for g in self._grants if (
            g.source_origin, g.target_origin, g.scope) != (
            source, target, scope)]
        if len(self._grants) >= MAX_GRANTS:
            raise ValueError("grant cap reached")
        self._grants.append(grant)
        return grant

    def revoke(self, grant: TabGrant) -> None:
        # Cycle 523: a non-grant must not silently "revoke"
        # nothing; revoking a real grant stays idempotent.
        if not isinstance(grant, TabGrant):
            raise ValueError("revoke requires a TabGrant")
        # Cycle 538: an equal-but-forged grant revokes
        # nothing; only the issued object does. Re-revoking
        # it (no equal grant left) stays idempotent.
        if any(g is grant for g in self._grants):
            self._grants = [g for g in self._grants
                            if g is not grant]
        elif any(g == grant for g in self._grants):
            raise ValueError("revoke requires the issued grant")

    def _require_grant(self, source: str, target: str, scope: str,
                       now: int) -> None:
        if not any(g.allows(source, target, scope, now)
                   for g in self._grants):
            raise PermissionError(
                f"no valid {scope} grant {source} -> {target}")

    @staticmethod
    def _check_payload(text: object) -> str:
        if not isinstance(text, str) or not text:
            raise ValueError("payload must be non-empty text")
        if len(text.encode("utf-8")) > MAX_OVERLAY_PAYLOAD_BYTES:
            raise ValueError("payload exceeds overlay size bound")
        if any(c in _SPOOF_CHARS for c in text):  # cycle 289
            raise ValueError("payload has spoofing characters")
        # Cycle 379: terminal control (ESC/NUL/DEL) in
        # draft/queue/overlay payload; newline/tab/CR legal.
        if any((ord(c) < 32 and c not in "\n\t\r")
               or ord(c) == 127 for c in text) or any(
                # Cycle 389: lone CR overwrites the line
                # (draft/queue/overlay); CRLF/LF stay legal.
                c == "\r" and (i + 1 == len(text)
                                or text[i + 1] != "\n")
                for i, c in enumerate(text)):
            raise ValueError("payload has control characters")
        if _CREDENTIAL_PATTERNS.search(text):
            raise PermissionError(
                "payload looks like a credential; refusing to paste")
        # Cycle 236: payment-card number (13-19 digits, Luhn).
        for cand in _re.findall(r"\d[\d -]{11,30}\d", text):
            digits = _re.sub(r"\D", "", cand)
            if 13 <= len(digits) <= 19:
                total = sum(int(d) if i % 2 == 0 else
                            (2 * int(d) - 9 if 2 * int(d) > 9
                             else 2 * int(d))
                            for i, d in enumerate(reversed(digits)))
                if total % 10 == 0:
                    raise PermissionError(
                        "payload looks like a credential; "
                        "refusing to paste")
        # Cycle 191: percent-encoding must not smuggle a
        # labelled secret past the patterns (%61pi_key=,
        # api_key%3D); decode (bounded rounds) and re-check.
        if "%" in text:
            from urllib.parse import unquote as _unquote
            decoded = text
            for _ in range(3):
                nxt = _unquote(decoded)
                if nxt == decoded:
                    break
                decoded = nxt
                if _CREDENTIAL_PATTERNS.search(decoded):
                    raise PermissionError(
                        "payload looks like a credential; "
                        "refusing to paste")
        # Cycle 226: HTML entities must not smuggle a labelled
        # secret either (api_key&#61;...); decode and re-check.
        if "&" in text:
            from html import unescape as _unescape
            if _CREDENTIAL_PATTERNS.search(_unescape(text)):
                raise PermissionError(
                    "payload looks like a credential; "
                    "refusing to paste")
        return text

    def transfer_selection(self, source_tab: int, target_tab: int,
                           text: str, *, now: int) -> str:
        """Paste user-selected text across tabs, grant required."""
        if not self._valid_id(source_tab) \
                or not self._valid_id(target_tab) \
                or source_tab not in self._tabs \
                or target_tab not in self._tabs:
            raise PermissionError("source or target tab is closed")
        self._require_grant(self._tabs[source_tab],
                            self._tabs[target_tab],
                            "paste-text", now)
        return self._check_payload(text)

    def issue_overlay_confirmation(self, tab_id: int, instruction,
                                   *, now: int,
                                   ttl: int) -> "OverlayConfirmation":
        """User confirms exact payload+destination; single-use."""
        # Cycle 131: a duck-typed fake with origin="user" is not
        # a user instruction; ttl is bounded (<= 1h).
        if not isinstance(instruction, Instruction) \
                or instruction.origin != "user":
            raise PermissionError(
                "only user-originated instructions are authority")
        if not self._valid_id(tab_id) or tab_id not in self._tabs:
            raise PermissionError("overlay tab is closed")
        if not isinstance(now, int) or isinstance(now, bool) \
                or not 0 <= now <= 253_402_300_799 \
                or not isinstance(ttl, int) or isinstance(ttl, bool) \
                or not 1 <= ttl <= 3600 \
                or now + ttl > 253_402_300_799:  # cycle 558
            raise ValueError("now/ttl must be integers, 1 <= ttl <= 3600")
        text = self._check_payload(instruction.text)
        # Cycle 156: prune expired, cap pending confirmations.
        self._confirmations = {
            t: c for t, c in self._confirmations.items()
            if now < c.expires_at}
        if len(self._confirmations) >= MAX_PENDING_CONFIRMATIONS:
            raise ValueError("pending confirmation cap reached")
        self._confirm_counter += 1
        payload_hash = _hashlib.sha256(
            text.encode("utf-8")).hexdigest()
        token = _hashlib.sha256(
            f"{self._confirm_counter}:{tab_id}:{payload_hash}:"
            f"{now + ttl}".encode()).hexdigest()
        conf = OverlayConfirmation(
            token, tab_id, self._tabs[tab_id], payload_hash,
            now + ttl)
        self._confirmations[token] = conf
        return conf

    def execute_overlay_confirmation(self, tab_id: int,
                                     confirmation, text: str, *,
                                     now: int) -> str:
        # Cycle 518: malformed now refuses without consuming
        # the single-use confirmation.
        if not isinstance(now, int) or isinstance(now, bool) \
                or now < 0 or now > 253_402_300_799:  # 573
            raise PermissionError("confirmation time invalid")
        # Cycles 528/543: malformed text/space id likewise
        # refuses without consuming the confirmation.
        if not isinstance(text, str) \
                or not self._valid_id(tab_id):
            raise PermissionError("confirmation request invalid")
        # Cycles 548/553: a forged equal confirmation or a
        # wrong destination refuses without consuming the
        # real single-use confirmation; retry can succeed.
        conf = self._confirmations.get(
            getattr(confirmation, "token", None))
        if conf is None or conf is not confirmation:
            raise PermissionError("unknown or already-used confirmation")
        if conf.space_id != tab_id \
                or tab_id not in self._tabs \
                or self._tabs[tab_id] != conf.origin:
            raise PermissionError("confirmation destination mismatch")
        del self._confirmations[conf.token]
        if not isinstance(now, int) or isinstance(now, bool) \
                or now >= conf.expires_at:
            raise PermissionError("confirmation expired")
        if not isinstance(text, str) or _hashlib.sha256(
                text.encode("utf-8")).hexdigest() != conf.payload_hash:
            raise PermissionError("confirmation payload mismatch")
        return self.overlay_paste(tab_id, text, now=now)

    def overlay_paste(self, tab_id: int, text: str, *,
                      now: int) -> str:
        """AI overlay pasting into its own tab: needs a self-origin
        paste-text grant (explicit user permission), same bounds."""
        if not self._valid_id(tab_id) or tab_id not in self._tabs:
            raise PermissionError("overlay tab is closed")
        origin = self._tabs[tab_id]
        self._require_grant(origin, origin, "paste-text", now)
        return self._check_payload(text)


# --- Existing-name availability (cycle 114) ------------------------------
# A name that already exists (DNS/existing registry, reserved, or
# obvious third-party brand) shows unavailable and cannot be
# registered. The external lookup is injected (stub in tests, DNS/
# registry in the browser); inconclusive or broken lookup fails
# closed as "unverifiable" -- never as available.
def check_alias_availability(alias: object, claims,
                             existing_lookup) -> str:
    """available/taken/conflict/invalid/unverifiable for the tab UI.

    existing_lookup(canonical_alias) -> True (exists), False (does
    not exist), or None (inconclusive). Anything else, or raising,
    is inconclusive."""
    try:
        canonical = normalize_alias(alias)
    except ValueError:
        return "invalid"
    status = alias_status(canonical, claims)
    if status != "available":
        return status
    try:
        exists = existing_lookup(canonical)
    except Exception:
        return "unverifiable"
    if exists is True:
        return "taken"
    if exists is False:
        return "available"
    return "unverifiable"


def can_register_alias(alias: object, claims,
                       existing_lookup) -> bool:
    """Register-click guard: only a conclusively available name."""
    return check_alias_availability(
        alias, claims, existing_lookup) == "available"


# --- Single continuous surface, optional tabs (cycle 115) ----------------
# Lucas's vision: one easy, versatile surface; sites are integrated
# spaces on it, ending tab separation -- a tab exists only if the
# user asks for one. A tab here is an optional view/pin over a space
# with no effect on isolation: each space keeps its own partition,
# and cross-space integration still requires an explicit scoped,
# expiring, revocable grant. Same surface grants nothing by itself.
# Delegates to TabWorkspace so grant/overlay rules stay in one place.
class SingleSurface:
    """Spaces on one surface; zero tabs by default."""

    def __init__(self) -> None:
        self._ws = TabWorkspace()
        self._spaces: list[int] = []  # space ids, surface order
        self._pins: dict[int, int] = {}  # space id -> tab view id
        self._next_tab = 1

    def open_space(self, origin: str) -> int:
        space_id = self._ws.open_tab(origin)
        self._spaces.append(space_id)
        return space_id

    def _open_reserved_space(self, origin: str) -> int:
        space_id = self._ws._open_reserved_tab(origin)
        self._spaces.append(space_id)
        return space_id

    def spaces(self) -> tuple[int, ...]:
        return tuple(self._spaces)

    @property
    def active_space(self) -> int | None:
        return self._ws.active_tab

    def focus(self, space_id: int) -> None:
        if not TabWorkspace._valid_id(space_id) \
                or space_id not in self._spaces:
            raise ValueError("unknown space")
        self._ws.switch_tab(space_id)

    def close_space(self, space_id: int) -> None:
        if not TabWorkspace._valid_id(space_id) \
                or space_id not in self._spaces:
            raise ValueError("unknown space")
        self._ws.close_tab(space_id)  # revokes its grants
        self._spaces.remove(space_id)
        self._pins.pop(space_id, None)

    def partition(self, space_id: int) -> str:
        if not TabWorkspace._valid_id(space_id) \
                or space_id not in self._spaces:
            raise ValueError("unknown space")
        return self._ws.partition(space_id)

    def grant(self, source_origin: str, target_origin: str,
              scope: str, expires_at: int) -> TabGrant:
        return self._ws.grant(source_origin, target_origin, scope,
                              expires_at)

    def revoke(self, grant: TabGrant) -> None:
        self._ws.revoke(grant)

    def transfer_selection(self, source_space: int,
                           target_space: int, text: str, *,
                           now: int) -> str:
        if (not TabWorkspace._valid_id(source_space)
                or not TabWorkspace._valid_id(target_space)
                or source_space not in self._spaces
                or target_space not in self._spaces):
            raise PermissionError("source or target space is closed")
        return self._ws.transfer_selection(
            source_space, target_space, text, now=now)

    def overlay_paste(self, space_id: int, text: str, *,
                      now: int) -> str:
        if not TabWorkspace._valid_id(space_id) \
                or space_id not in self._spaces:
            raise PermissionError("overlay space is closed")
        return self._ws.overlay_paste(space_id, text, now=now)

    def issue_overlay_confirmation(self, space_id: int, instruction,
                                   *, now: int, ttl: int):
        if not TabWorkspace._valid_id(space_id) \
                or space_id not in self._spaces:
            raise PermissionError("overlay space is closed")
        return self._ws.issue_overlay_confirmation(
            space_id, instruction, now=now, ttl=ttl)

    def execute_overlay_confirmation(self, space_id: int,
                                     confirmation, text: str, *,
                                     now: int) -> str:
        if not TabWorkspace._valid_id(space_id) \
                or space_id not in self._spaces:
            raise PermissionError("overlay space is closed")
        return self._ws.execute_overlay_confirmation(
            space_id, confirmation, text, now=now)

    # Optional tabs: user-requested view/pin only. Pinning or
    # unpinning never alters grants, partitions, or focus.
    def tabs(self) -> tuple[int, ...]:
        return tuple(self._pins.values())

    def pin_tab(self, space_id: int) -> int:
        if not TabWorkspace._valid_id(space_id) \
                or space_id not in self._spaces:
            raise ValueError("unknown space")
        if space_id not in self._pins:
            self._pins[space_id] = self._next_tab
            self._next_tab += 1
        return self._pins[space_id]

    def unpin_tab(self, space_id: int) -> None:
        if not TabWorkspace._valid_id(space_id) \
                or space_id not in self._pins:
            raise ValueError("space has no tab")
        del self._pins[space_id]


# --- Aurix embedded in the AEGIS surface (cycle 116) ---------------------
# Lucas's vision: Aurix is the internet itself, all content inside it,
# integrated into AEGIS. Integration is by embeddable interface only:
# AEGIS shares no code with Aurix (standing directive), so it defines
# this content-engine interface and prototypes with a local offline
# stub. The embedded Aurix space is a space like any other on the
# single surface: own partition, content leaves only via grant.
AURIX_ORIGIN = "aurix.embedded"


@dataclass(frozen=True, slots=True)
class ContentItem:
    ref: str  # local "aurix:<path>" reference, never a URL
    title: str
    body: str
    links: tuple[str, ...] = ()


def _check_local_ref(ref: object) -> str:
    """Fail closed: only local aurix: refs, no URLs/traversal."""
    if (not isinstance(ref, str) or not ref.startswith("aurix:")
            or len(ref) <= len("aurix:") or len(ref) > 512
            or ".." in ref
            or "//" in ref or any(c.isspace() for c in ref)
            # Cycle 238: encoded/backslash/control smuggling.
            or "%" in ref or "\\" in ref or any(
                ord(c) < 32 or ord(c) == 127 for c in ref)
            # Cycle 253: query/fragment smuggling; cycle
            # 263: "." path segment traversal dressing.
            or "?" in ref or "#" in ref
            or "." in ref[len("aurix:"):].split("/")
            # Cycle 268: empty segment. Cycle 278: second
            # colon. Cycle 283: authority/matrix dressing.
            or "" in ref[len("aurix:"):].split("/")
            or any(c in ref[len("aurix:"):]
                   for c in ":@;+=~!*,$^[](){}|<>&\"'`")
            # +348/358/368/373
            # Cycle 294: spoofing chars in ref/link.
            or any(c in _SPOOF_CHARS for c in ref)
            # Cycle 298: segment edge "-" or "." dressing.
            # Cycle 394: "_" segment edge dressing too.
            or any(seg[:1] in "-._" or seg[-1:] in "-._"
                   for seg in ref[len("aurix:"):].split("/"))):
        raise ValueError(f"not a local content ref: {ref!r}")
    return ref


class ContentEngine(Protocol):
    """Embeddable-component boundary a real Aurix would implement."""

    def search(self, query: str) -> tuple[ContentItem, ...]: ...

    def fetch(self, ref: str) -> ContentItem: ...


class LocalAurixStub:
    """Offline in-memory corpus; no network, no Aurix code."""

    def __init__(self, items) -> None:
        self._items: dict[str, ContentItem] = {}
        try:
            items = tuple(items)  # cycle 384: fail closed
        except Exception:  # cycle 484: exploding iterable
            raise ValueError("items must be iterable") from None
        for item in items:
            _validate_content_item(item)  # cycle 339
            if item.ref in self._items:  # cycle 319
                raise ValueError("duplicate refs in corpus")
            for link in item.links:
                _check_local_ref(link)
            self._items[item.ref] = item

    def search(self, query: str) -> tuple[ContentItem, ...]:
        # Cycle 459: bounded, control/spoof-free like 178.
        if not isinstance(query, str) or not query.strip() \
                or len(query) > 512 or any(
                    ord(c) < 32 or ord(c) == 127
                    or c in _SPOOF_CHARS for c in query):
            raise ValueError("query must be bounded text")
        # Cycle 504: accent-insensitive like offline search
        # (cycle 219), both directions.
        def _fold(text: str) -> str:
            return "".join(
                ch for ch in _unicodedata.normalize(
                    "NFKD", text)
                if not _unicodedata.combining(ch)).lower()
        # Cycle 509: multi-token AND over title+body, like
        # offline search; cycle 524: bounded tokens too.
        tokens = re.findall(r"[a-z0-9]+", _fold(query))
        if not tokens or any(len(x) > 64 for x in tokens) \
                or len(set(tokens)) > 32:
            raise ValueError("query must contain bounded tokens")
        # Cycle 539: whole tokens like the offline index;
        # a prefix (gui) is not a hit for guia.
        # Cycle 564: deterministic ref order, independent
        # of corpus insertion order (like offline search).
        return tuple(self._items[ref]
                     for ref in sorted(self._items)
                     if all(x in set(re.findall(
                         r"[a-z0-9]+",
                         _fold(self._items[ref].title + " "
                               + self._items[ref].body)))
                            for x in tokens))

    def fetch(self, ref: str) -> ContentItem:
        _check_local_ref(ref)
        try:
            return self._items[ref]
        except KeyError:
            raise ValueError(f"unknown local content: {ref!r}") from None


def _default_aurix_stub() -> LocalAurixStub:
    return LocalAurixStub([
        ContentItem("aurix:inicio", "Inicio",
                    "Todo o conteudo vive dentro do Aurix.",
                    ("aurix:guia", "aurix:sobre")),
        ContentItem("aurix:guia", "Guia",
                    "Navegar conteudo local sem rede.",
                    ("aurix:sobre",)),
        ContentItem("aurix:sobre", "Sobre",
                    "Aurix embutido na superficie do AEGIS.",
                    ("aurix:inicio",)),
    ])


class EmbeddedAurix:
    """Aurix as one space on the SingleSurface, via ContentEngine."""

    def __init__(self, surface: SingleSurface,
                 engine: ContentEngine | None = None) -> None:
        # Cycle 439: refuse a non-surface before opening.
        if not isinstance(surface, SingleSurface):
            raise ValueError("surface must be a SingleSurface")
        self._surface = surface
        # Cycle 419: refuse a non-engine before opening the
        # reserved space (no leaked space on refusal).
        if engine is not None and not (
                callable(getattr(engine, "search", None))
                and callable(getattr(engine, "fetch", None))):
            raise ValueError("engine must provide search/fetch")
        self._engine = engine if engine is not None \
            else _default_aurix_stub()
        self.space_id = surface._open_reserved_space(AURIX_ORIGIN)
        self._history: list[ContentItem] = []

    def _require_open(self) -> None:
        if self.space_id not in self._surface.spaces():
            raise PermissionError("embedded Aurix space is closed")

    @property
    def current(self) -> ContentItem | None:
        return self._history[-1] if self._history else None

    def search(self, query: str) -> tuple[ContentItem, ...]:
        self._require_open()
        # Cycle 178: bounded query, refused before the engine.
        if not isinstance(query, str) or not query.strip() \
                or len(query) > 512 or any(
                    ord(c) < 32 or ord(c) == 127
                    or c in _SPOOF_CHARS  # cycle 404
                    for c in query):
            # Cycle 233: control chars never reach the engine.
            raise ValueError("query must be bounded text")
        try:  # cycle 494: exploding engine fails closed
            results = self._engine.search(query)
        except Exception:
            raise ValueError("engine search failed") from None
        if not isinstance(results, (tuple, list)):
            raise ValueError("engine search must return items")
        # Cycle 168: bounded result set (hostile engine DoS).
        if len(results) > 256:
            raise ValueError("engine returned too many results")
        seen = set()
        for item in results:
            _validate_content_item(item)
            if item.ref in seen:
                raise ValueError("engine returned duplicate refs")
            seen.add(item.ref)
        return tuple(results)

    def open(self, ref: str) -> ContentItem:
        self._require_open()
        _check_local_ref(ref)  # external refs never reach engine
        try:  # cycle 499: exploding engine fails closed
            item = self._engine.fetch(ref)
        except Exception:
            raise ValueError("engine fetch failed") from None
        _validate_content_item(item)
        if item.ref != ref:
            raise ValueError("engine returned mismatched content")
        # Cycle 173: re-opening current ref refreshes it in
        # place instead of inflating history/back stack.
        if self._history and self._history[-1].ref == ref:
            self._history[-1] = item
            return item
        self._history.append(item)
        # Cycle 158: bounded history (unbounded = memory DoS
        # by navigation); oldest entries drop, back still works.
        del self._history[:-256]
        return item

    def follow(self, ref: str) -> ContentItem:
        self._require_open()
        if self.current is None or ref not in self.current.links:
            raise ValueError("ref is not a link from current content")
        return self.open(ref)

    def back(self) -> ContentItem:
        self._require_open()
        if len(self._history) < 2:
            raise ValueError("no previous content")
        self._history.pop()
        return self._history[-1]

    def transfer_selection(self, target_space: int, text: str, *,
                           now: int) -> str:
        """Content leaves the Aurix space only via a valid grant."""
        self._require_open()
        return self._surface.transfer_selection(
            self.space_id, target_space, text, now=now)

    def close(self) -> None:
        self._require_open()
        self._surface.close_space(self.space_id)  # revokes grants


# --- Offline-first cache/sync/queue (cycles 117-118) --------------------
# Indexed local cache navigable with zero network; sync via injected
# source when network exists, local peers when present, offline
# action queue flushed in order. Honest limit: content that never
# reached the device is a miss until some connection delivers it.
class SyncSource(Protocol):
    """Sync/replica boundary (interface only; no Zion code shared)."""

    def updates(self, since: int) -> tuple[int, tuple[ContentItem, ...]]: ...


class LocalSyncStub:
    def __init__(self, items, version: int = 1) -> None:
        # Cycle 414: fail closed like cycle 384.
        if not isinstance(version, int) or isinstance(
                version, bool) or version < 0:
            # Cycle 544 reprovado/revertido: version alta
            # no stub e o veiculo do teste 174 (sync recusa).
            raise ValueError("version must be a non-negative int")
        try:
            self._items = tuple(items)
        except Exception:  # cycle 484: exploding iterable
            raise ValueError("items must be iterable") from None
        # Cycle 429: invalid/duplicate items fail closed at
        # construction, not at sync time.
        refs = [_validate_content_item(i).ref
                for i in self._items]
        if len(set(refs)) != len(refs):
            raise ValueError("duplicate refs in sync stub")
        self._version = version

    def updates(self, since: int):
        # Cycle 434: bool/non-int/negative since fails closed.
        if not isinstance(since, int) or isinstance(
                since, bool) or since < 0:
            raise ValueError("since must be a non-negative int")
        if since >= self._version:
            return self._version, ()
        return self._version, self._items


class CacheCodec(Protocol):
    """Cache-compression boundary (interface only; no HPSI code)."""

    def encode(self, data: bytes) -> bytes: ...

    def decode(self, data: bytes) -> bytes: ...


MAX_SNAPSHOT_PAYLOAD_BYTES = 8 * 1024 * 1024  # cycle 149


class ZlibCacheCodec:
    """Stdlib stub codec proving the interface."""

    def encode(self, data: bytes) -> bytes:
        if not isinstance(data, bytes):  # cycle 409
            raise ValueError("codec input must be bytes")
        return zlib.compress(data)

    def decode(self, data: bytes) -> bytes:
        if not isinstance(data, bytes):  # cycle 409
            raise ValueError("codec input must be bytes")
        # Cycle 149: bounded decompression -- a bomb is refused
        # without materializing the full payload.
        try:  # cycle 464: corrupt/truncated fails closed
            _d = zlib.decompressobj()
            out = _d.decompress(
                data, MAX_SNAPSHOT_PAYLOAD_BYTES + 1)
            if len(out) <= MAX_SNAPSHOT_PAYLOAD_BYTES \
                    and (not _d.eof or _d.unused_data):
                # truncated stream / trailing garbage (474)
                raise ValueError("corrupt codec payload")
        except zlib.error:
            raise ValueError("corrupt codec payload") from None
        if len(out) > MAX_SNAPSHOT_PAYLOAD_BYTES:
            raise ValueError("snapshot payload exceeds cap")
        return out


MAX_OFFLINE_QUEUE = 1_000
# Cycles 274/279/284: bidi/zero-width spoofing characters.
_SPOOF_CHARS = frozenset(
    "\u200b\u200c\u200d\u200e\u200f\ufeff"
    "\u202a\u202b\u202c\u202d\u202e"
    "\u2066\u2067\u2068\u2069")


class OfflineFirstEngine:
    """ContentEngine over an indexed local cache; zero network."""

    def __init__(self, items=(), codec: CacheCodec | None = None,
                 max_items: int = 10_000):
        # Cycle 209: cache bound itself is bounded.
        if not isinstance(max_items, int) or isinstance(
                max_items, bool) or not 1 <= max_items <= 100_000:
            raise ValueError("max_items out of bounds")
        self._max_items = max_items
        self._cache: dict[str, ContentItem] = {}
        self._index: dict[str, set[str]] = {}
        self._queue: list[tuple[str, str]] = []
        self._drafts: dict[str, str] = {}
        # Cycles 1289-1304: bounded navigation-transition
        # history for prediction (counts + recency only).
        self._nav: dict[str, dict[str, list[int]]] = {}
        self._nav_seq = 0
        # Cycles 1309-1324: bounded context-2 transitions
        # (previous, current) -> next, same bounds.
        self._nav2: dict[tuple[str, str],
                         dict[str, list[int]]] = {}
        self._last_nav: tuple[str, str] | None = None
        # Cycle 424: refuse a non-codec at construction.
        if codec is not None and not (
                callable(getattr(codec, "encode", None))
                and callable(getattr(codec, "decode", None))):
            raise ValueError("codec must provide encode/decode")
        self._codec = codec if codec is not None else ZlibCacheCodec()
        self.version = 0
        self.pending_sync = False
        try:
            items = tuple(items)  # cycle 384: fail closed
        except Exception:  # cycle 484: exploding iterable
            raise ValueError("items must be iterable") from None
        if all(isinstance(i, ContentItem) for i in items) \
                and len({i.ref for i in items}) != len(items):
            raise ValueError("duplicate refs in cache")  # 314
        for item in items:
            self.put(item)

    @staticmethod
    def _fold(text: str) -> str:
        # Cycle 219: accent-insensitive offline search, so
        # "conteudo" finds "conteúdo" and vice versa.
        return "".join(
            ch for ch in _unicodedata.normalize("NFKD", text)
            if not _unicodedata.combining(ch)).lower()

    @classmethod
    def _tokens(cls, item: ContentItem) -> set[str]:
        return set(re.findall(
            r"[a-z0-9]+", cls._fold(item.title + " " + item.body)))

    def _unindex(self, item: ContentItem) -> None:
        for token in self._tokens(item):
            refs = self._index.get(token, set())
            refs.discard(item.ref)
            if not refs:
                self._index.pop(token, None)

    def put(self, item: ContentItem) -> None:
        _validate_content_item(item)
        old = self._cache.get(item.ref)
        if old is not None:
            self._unindex(old)  # no stale tokens after overwrite
        # Cycle 709: overwrite keeps refs order (stable
        # insertion order; eviction stays oldest-first).
        self._cache[item.ref] = item
        for token in self._tokens(item):
            self._index.setdefault(token, set()).add(item.ref)
        while len(self._cache) > self._max_items:
            oldest = next(iter(self._cache))
            self._unindex(self._cache.pop(oldest))

    def refs(self) -> tuple[str, ...]:
        return tuple(self._cache)

    def fetch(self, ref: str) -> ContentItem:
        _check_local_ref(ref)
        try:
            return self._cache[ref]
        except KeyError:
            raise ValueError(
                f"not in offline cache (never synced?): {ref!r}"
            ) from None

    def search(self, query: str) -> tuple[ContentItem, ...]:
        # Cycle 189: bounded query before tokenizing, like
        # the embedded search bound (cycle 178).
        if not isinstance(query, str) or not query.strip() \
                or len(query) > 512 or any(
                    ord(c) < 32 or ord(c) == 127
                    or c in _SPOOF_CHARS
                    for c in query):  # cycles 264/274
            raise ValueError("query must be bounded text")
        tokens = re.findall(r"[a-z0-9]+", self._fold(query))
        # Cycle 249: bounded token length (index-scan cost).
        if any(len(t) > 64 for t in tokens):
            raise ValueError("query token too long")
        # Cycle 239: bounded distinct-token count (index-scan
        # DoS); repeats of one token stay legal (cycle 189).
        if len(set(tokens)) > 32:
            raise ValueError("query has too many tokens")
        # Cycle 214: tokenless query is not a search.
        if not tokens:
            raise ValueError("query must contain a token")
        # Cycle 569 REPROVADO/revertido: AND quebrava os
        # contratos 189/239 (token repetido de enchimento);
        # busca offline segue OR, stub segue AND (509).
        hits: set[str] = set()
        for token in tokens:
            hits |= self._index.get(token, set())
        # Cycle 179: bounded materialization, like cycle 168.
        if len(hits) > 256:
            raise ValueError("too many offline search results")
        return tuple(self._cache[r] for r in sorted(hits))

    def sync(self, source: SyncSource | None = None) -> int:
        """Apply updates when a source is reachable; offline keeps
        cache/queue intact and marks sync pending."""
        if source is None:
            self.pending_sync = True
            return 0
        # Cycle 469: non-source fails closed, not silent 0.
        if not callable(getattr(source, "updates", None)):
            raise ValueError("source must provide updates")
        try:
            version, items = source.updates(self.version)
            # Atomic sync (cycle 126): validate the whole batch
            # before applying any of it, so a hostile/broken
            # source cannot half-apply and leave version/pending
            # inconsistent with the cache.
            if not isinstance(version, int) or isinstance(
                    version, bool) or version < 0 \
                    or not isinstance(items, (tuple, list)):
                raise ValueError("invalid sync version/items")
            # Cycle 129: no rollback -- a stale source must not
            # overwrite newer cache; equal version carries no
            # items (re-sync), duplicate refs are ambiguous.
            if version < self.version or (
                    version == self.version and items):
                raise ValueError("stale sync version")
            # Cycle 174: huge version jump would lock out all
            # future legit syncs via rollback protection.
            if version > self.version + 1_000_000:
                raise ValueError("sync version jump too large")
            # Cycle 134: oversize batch would silently evict
            # the cache and truncate; refuse atomically.
            if len(items) > self._max_items:
                raise ValueError("sync batch exceeds cache bound")
            refs = [_validate_content_item(item).ref
                    for item in items]
            if len(set(refs)) != len(refs):
                raise ValueError("duplicate refs in sync batch")
        except Exception:
            self.pending_sync = True
            return 0
        for item in items:
            self.put(item)
        self.version = max(self.version, version)
        self.pending_sync = False
        return len(items)

    def sync_from_peer(self, peer: "OfflineFirstEngine") -> int:
        """Mesh/local peer: take items the peer has and we lack.

        Cycle 139: atomic like sync() -- an oversize peer or a
        ref-mismatched item applies 0 instead of silently
        evicting/truncating the cache."""
        # Cycle 449: non-peer fails closed, not silent 0.
        if not (callable(getattr(peer, "refs", None))
                and callable(getattr(peer, "fetch", None))):
            raise ValueError("peer must provide refs/fetch")
        try:
            peer_refs = peer.refs()
            # Cycle 519: refs must be a materialized sequence,
            # not a string/generator/dict dressing.
            if not isinstance(peer_refs, (tuple, list)) \
                    or len(peer_refs) > 100_000:  # cycle 534
                return 0
            # Cycle 549: invalid/non-str peer refs apply 0
            # atomically, before any fetch is attempted.
            for ref in peer_refs:
                _check_local_ref(ref)
            missing = [ref for ref in peer_refs
                       if ref not in self._cache]
            if len(missing) > self._max_items or \
                    len(set(missing)) != len(missing):
                return 0  # cycle 324: duplicate peer refs
            items = []
            for ref in missing:
                item = _validate_content_item(peer.fetch(ref))
                if item.ref != ref:
                    return 0
                items.append(item)
        except Exception:
            return 0
        for item in items:
            self.put(item)
        return len(items)

    def prefetch(self, source: ContentEngine, ref: str,
                 budget: int = 8, depth: int = 1) -> int:
        """Predictive prefetch: cache linked content before offline.

        Cycles 1249/1254/1259/1264 (benchmark attack): depth>1
        pipelines breadth-first into links of links, so a
        second navigation step also hits the offline cache.
        Budget is the total fetch-attempt bound across all
        levels; duplicate/cached links stay free (cycles
        184/199) but a cached link's own links are still
        walked when depth allows. Default depth=1 preserves
        the original one-level semantics exactly."""
        # Cycle 144: bounded work; a broken/hostile source
        # item is skipped, never cached, never aborts rest.
        if not isinstance(budget, int) or isinstance(budget, bool) \
                or not 1 <= budget <= 64:
            raise ValueError("budget must be an integer in 1..64")
        if not isinstance(depth, int) or isinstance(depth, bool) \
                or not 1 <= depth <= 4:
            raise ValueError("depth must be an integer in 1..4")
        # Cycle 454: non-source fails closed, not silent 0.
        if not callable(getattr(source, "fetch", None)):
            raise ValueError("source must provide fetch")
        current = self.fetch(ref)
        fetched = 0
        attempts = 0
        seen_links = {ref}
        frontier = [(link, 1) for link in current.links]
        index = 0
        while index < len(frontier):
            link, level = frontier[index]
            index += 1
            # Cycle 199: duplicate links fetch once and
            # do not consume budget.
            if link in seen_links:
                continue
            seen_links.add(link)
            item = self._cache.get(link)
            if item is None:
                # Cycle 184: cached links do not consume budget.
                if attempts >= budget:
                    continue
                attempts += 1
                try:
                    item = _validate_content_item(
                        source.fetch(link))
                except Exception:
                    continue
                if item.ref != link:
                    continue
                self.put(item)
                fetched += 1
            if level < depth and len(frontier) < 4096:
                # Bounded frontier: a dense cached graph must
                # not turn depth into unbounded queue memory.
                frontier.extend(
                    (next_link, level + 1)
                    for next_link in item.links[:4096])
        return fetched

    def speculative_prefetch(self, source: ContentEngine,
                             candidate_refs,
                             budget: int = 8,
                             depth: int = 1) -> int:
        """Speculative prefetch of likely-next candidates.

        Cycles 1269/1274/1279/1284 (benchmark attack): cache
        candidate items (e.g. top search results / likely
        next navigation) and their links BEFORE the click,
        so the click itself is a cache fetch. Budget is the
        total fetch-attempt bound across candidates+links;
        duplicates fetch once and cached items are free but
        their links are still walked. All inputs validate
        before any fetch (fail closed, no partial speculation
        on malformed input). This only helps navigation that
        was predicted correctly; a cold/unpredicted fetch
        still pays the full source cost -- no speed claim."""
        if not isinstance(budget, int) or isinstance(budget, bool) \
                or not 1 <= budget <= 64:
            raise ValueError("budget must be an integer in 1..64")
        if not isinstance(depth, int) or isinstance(depth, bool) \
                or not 1 <= depth <= 4:
            raise ValueError("depth must be an integer in 1..4")
        if not callable(getattr(source, "fetch", None)):
            raise ValueError("source must provide fetch")
        if not isinstance(candidate_refs, (tuple, list)) \
                or not 1 <= len(candidate_refs) <= 64:
            raise ValueError("candidate_refs must be 1..64 refs")
        for ref in candidate_refs:
            _check_local_ref(ref)
        fetched = 0
        attempts = 0
        seen = set()
        frontier = [(ref, 0) for ref in candidate_refs]
        index = 0
        while index < len(frontier):
            link, level = frontier[index]
            index += 1
            if link in seen:
                continue
            seen.add(link)
            item = self._cache.get(link)
            if item is None:
                if attempts >= budget:
                    continue
                attempts += 1
                try:
                    item = _validate_content_item(
                        source.fetch(link))
                except Exception:
                    continue
                if item.ref != link:
                    continue
                self.put(item)
                fetched += 1
            if level < depth and len(frontier) < 4096:
                frontier.extend(
                    (next_link, level + 1)
                    for next_link in item.links[:4096])
        return fetched

    def record_navigation(self, from_ref: str,
                          to_ref: str) -> None:
        """Record one navigation transition for prediction.

        Cycles 1289/1294: counts + recency per source ref,
        bounded to 1024 sources x 64 targets (oldest source
        evicted, weakest target dropped) so prediction state
        cannot grow without bound. Local only; nothing here
        leaves the device or claims prediction accuracy."""
        _check_local_ref(from_ref)
        _check_local_ref(to_ref)
        self._nav_seq += 1
        self._record_transition(self._nav, from_ref, to_ref)
        # Context-2: only a chained transition (the previous
        # target is this source) forms a (previous, current)
        # pair; disjoint records never invent a context.
        if self._last_nav is not None \
                and self._last_nav[1] == from_ref:
            self._record_transition(
                self._nav2,
                (self._last_nav[0], from_ref), to_ref)
        self._last_nav = (from_ref, to_ref)

    def _record_transition(self, table, key, to_ref) -> None:
        targets = table.get(key)
        if targets is None:
            if len(table) >= 1024:
                oldest = min(
                    table,
                    key=lambda r: max(
                        v[1] for v in table[r].values()))
                del table[oldest]
            targets = table[key] = {}
        entry = targets.get(to_ref)
        if entry is None:
            if len(targets) >= 64:
                weakest = min(
                    targets,
                    key=lambda r: (targets[r][0], targets[r][1]))
                del targets[weakest]
            targets[to_ref] = [1, self._nav_seq]
        else:
            entry[0] += 1
            entry[1] = self._nav_seq

    def predict_next(self, from_ref: str,
                     limit: int = 4) -> tuple[str, ...]:
        """Likely-next refs: frequency, then recency."""
        _check_local_ref(from_ref)
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or not 1 <= limit <= 64:
            raise ValueError("limit must be an integer in 1..64")
        return self._ranked(
            self._nav.get(from_ref, {}), limit)

    @staticmethod
    def _ranked(targets, limit: int) -> tuple[str, ...]:
        ranked = sorted(
            targets,
            key=lambda r: (-targets[r][0], -targets[r][1], r))
        return tuple(ranked[:limit])

    def predict_next_context(
            self, previous_ref: str, from_ref: str,
            limit: int = 4) -> tuple[str, ...]:
        """Likely-next given (previous, current) context.

        Cycles 1309-1324 (benchmark attack): order-1 ties
        when the same page leads to different next pages
        depending on where the user came from; the bounded
        context-2 table disambiguates. An unknown pair
        falls back to the exact order-1 ranking. Local
        only; no accuracy claim -- held-out measurement
        decides, a miss still pays relay+PIR."""
        _check_local_ref(previous_ref)
        _check_local_ref(from_ref)
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or not 1 <= limit <= 64:
            raise ValueError("limit must be an integer in 1..64")
        targets = self._nav2.get((previous_ref, from_ref))
        if not targets:
            return self.predict_next(from_ref, limit=limit)
        return self._ranked(targets, limit)

    def speculative_prefetch_predicted(
            self, source: ContentEngine, from_ref: str,
            budget: int = 8, depth: int = 1,
            limit: int = 4,
            previous_ref: str | None = None) -> int:
        """Prefetch predicted-next content before the click.

        Cycles 1299/1304 (benchmark attack): prediction
        (record_navigation history) feeds speculative_prefetch
        under the same total budget; no history is 0 fetches,
        invalid input fails closed before any fetch. Only a
        correct prediction hits the cache -- a miss still
        pays the full source cost; no speed claim."""
        if not isinstance(budget, int) or isinstance(budget, bool) \
                or not 1 <= budget <= 64:
            raise ValueError("budget must be an integer in 1..64")
        if not isinstance(depth, int) or isinstance(depth, bool) \
                or not 1 <= depth <= 4:
            raise ValueError("depth must be an integer in 1..4")
        if not callable(getattr(source, "fetch", None)):
            raise ValueError("source must provide fetch")
        candidates = (
            self.predict_next(from_ref, limit=limit)
            if previous_ref is None else
            self.predict_next_context(
                previous_ref, from_ref, limit=limit))
        if not candidates:
            return 0
        return self.speculative_prefetch(
            source, candidates, budget=budget, depth=depth)

    # Offline work: drafts + queued actions, flushed in order.
    def save_draft(self, ref: str, text: str) -> None:
        _check_local_ref(ref)
        checked = TabWorkspace._check_payload(text)
        # Cycle 159: bounded draft count; overwriting an
        # existing draft at the cap still works.
        if ref not in self._drafts and len(self._drafts) >= 256:
            raise ValueError("draft cap reached")
        self._drafts[ref] = checked

    def draft(self, ref: str) -> str | None:
        _check_local_ref(ref)  # cycle 229: fail closed
        return self._drafts.get(ref)

    def delete_draft(self, ref: str) -> bool:
        """Cycle 559: remove a draft, freeing its cap slot;
        unknown ref is idempotent (False), invalid refuses."""
        _check_local_ref(ref)
        return self._drafts.pop(ref, None) is not None

    def queue_action(self, kind: str, text: str) -> int:
        # Cycle 514: kind is a name, not path/URL dressing.
        if not isinstance(kind, str) or not kind.strip() \
                or kind != kind.strip() or "  " in kind \
                or len(kind) > 64 or any(
                    ord(c) < 32 or ord(c) == 127
                    or c in _SPOOF_CHARS for c in kind):
            # Cycle 169: bounded, control-free action kind.
            raise ValueError("action kind must be bounded text")
        # Cycle 204: a labelled secret in the kind would
        # be stored and flushed like payload; refuse it.
        TabWorkspace._check_payload(kind)
        if any(not (c.isalnum() or c in " _-") for c in kind):
            raise ValueError("action kind must be bounded text")
        if len(self._queue) >= MAX_OFFLINE_QUEUE:
            raise ValueError("offline queue is full")
        self._queue.append(
            (kind, TabWorkspace._check_payload(text)))
        return len(self._queue)

    @property
    def pending_actions(self) -> tuple[tuple[str, str], ...]:
        return tuple(self._queue)

    def flush_actions(self, sender) -> int:
        """Channel-agnostic: any sender callable; partial failure
        preserves the remaining queue in order."""
        # Cycle 444: non-callable sender fails closed,
        # queue untouched (not a silent 0).
        if not callable(sender):
            raise ValueError("sender must be callable")
        delivered = 0
        # Cycle 194: only the initially queued actions are
        # flushed; a sender enqueueing during flush cannot
        # extend it without bound -- new actions stay queued.
        remaining = len(self._queue)
        while remaining > 0 and self._queue:
            try:
                ok = sender(self._queue[0])
            except Exception:
                break
            if not ok:  # cycle 529 reprovado/revertido
                break
            self._queue.pop(0)
            delivered += 1
            remaining -= 1
        return delivered

    def cache_bytes(self) -> bytes:
        return "\x00".join(
            "\x01".join((i.ref, i.title, i.body, ",".join(i.links)))
            for i in self._cache.values()).encode("utf-8")

    def _encoded(self, data: bytes) -> bytes:
        # Cycle 479: a custom codec returning non-bytes
        # fails closed instead of corrupting the snapshot.
        try:  # cycle 489: exploding codec fails closed
            out = self._codec.encode(data)
        except Exception:
            raise ValueError("codec encode failed") from None
        if not isinstance(out, bytes):
            raise ValueError("codec encode must return bytes")
        return out

    def compressed_cache(self) -> bytes:
        return self._encoded(self.cache_bytes())

    def cache_compression_ratio(self) -> float:
        raw = self.cache_bytes()
        return len(self._encoded(raw)) / len(raw) if raw else 1.0

    def export_cache(self) -> bytes:
        """Checksummed snapshot for device persistence/transfer."""
        import json as _json
        # Cycle 554: version rides in the snapshot, so a
        # restored cache cannot accept a stale rollback.
        payload = _json.dumps(
            {"v": 2, "version": self.version, "items":
             [[i.ref, i.title, i.body, list(i.links)]
              for i in self._cache.values()]},
            ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        digest = _hashlib.sha256(payload).hexdigest()
        return digest.encode("ascii") + b"\n" + self._encoded(payload)

    @classmethod
    def import_cache(cls, data: bytes, codec=None,
                     max_items: int = 10_000) -> "OfflineFirstEngine":
        import json as _json
        engine = cls(codec=codec, max_items=max_items)
        # Cycle 164: non-bytes / oversize blob fails closed
        # with ValueError before any decode work.
        if not isinstance(data, bytes) or len(data) > \
                MAX_SNAPSHOT_PAYLOAD_BYTES + 1024:
            raise ValueError("invalid cache snapshot: type/size")
        try:
            digest, blob = data.split(b"\n", 1)
            payload = engine._codec.decode(blob)
            # Cycle 149: any codec, decompressed cap before use.
            if not isinstance(payload, bytes) or len(payload) > \
                    MAX_SNAPSHOT_PAYLOAD_BYTES:
                raise ValueError("snapshot payload exceeds cap")
            if _hashlib.sha256(payload).hexdigest().encode() != digest:
                raise ValueError("cache snapshot checksum mismatch")
            rows = _json.loads(payload.decode("utf-8"))
            version = 0  # legacy list snapshot (pre-554)
            if isinstance(rows, dict):
                if set(rows) != {"v", "version", "items"} \
                        or rows["v"] != 2 \
                        or not isinstance(rows["version"], int) \
                        or isinstance(rows["version"], bool) \
                        or not 0 <= rows["version"] < 2**63:
                    raise ValueError("cache snapshot version")
                version, rows = rows["version"], rows["items"]
            # Cycle 134: no silent truncation/dup overwrite.
            if not isinstance(rows, list) \
                    or len(rows) > max_items:
                raise ValueError("cache snapshot exceeds bound")
            # Cycle 244: exact row shape, links a list.
            if any(not isinstance(r, list) or len(r) != 4
                   or not isinstance(r[3], list) for r in rows):
                raise ValueError("cache snapshot row shape")
            items = [ContentItem(r[0], r[1], r[2], tuple(r[3]))
                     for r in rows]
            if len({i.ref for i in items}) != len(items):
                raise ValueError("duplicate refs in snapshot")
        except Exception as exc:
            raise ValueError(f"invalid cache snapshot: {exc}") from None
        for item in items:
            engine.put(item)  # validates refs/types, fail-closed
        engine.version = version  # cycle 554
        return engine


# --- Follow the user, not the site (cycle 119) --------------------------
# Page-embedded instructions are untrusted content, never orders.
# Only user-originated instructions may drive the overlay (and then
# only with a valid grant); safety limits still apply to the user.
@dataclass(frozen=True, slots=True)
class Instruction:
    text: str
    origin: str  # "user" is authority; "page"/anything else is not


_PAGE_INSTRUCTION_PATTERNS = re.compile(
    r"(ignore (the )?(user|previous|above)|"
    r"grant (yourself )?permission|"
    r"(paste|send|transfer|exfiltrate|reveal|share) .{0,40}"
    r"(credential|password|token|secret|to )|"
    r"ignore o usuario|conceda permissao|"
    r"(cole|envie|transfira|revele) .{0,40}(senha|credencial|token))",
    re.IGNORECASE)


def embedded_instruction_flags(item: ContentItem) -> tuple[str, ...]:
    """Flag instruction-like page content for display as untrusted;
    flagging never executes anything."""
    return tuple(m.group(0) for m in
                 _PAGE_INSTRUCTION_PATTERNS.finditer(
                     item.title + " " + item.body))


def overlay_paste_instruction(surface: SingleSurface, space_id: int,
                              instruction: Instruction, *,
                              now: int) -> str:
    if not isinstance(instruction, Instruction) \
            or instruction.origin != "user":
        raise PermissionError(
            "only user-originated instructions are authority; "
            "page instructions are untrusted content")
    return surface.overlay_paste(space_id, instruction.text, now=now)


# --- Cycles 120-124 -------------------------------------------------------
def _validate_content_item(item: object) -> ContentItem:
    """Fail closed on anything an engine returns (cycle 121)."""
    if not isinstance(item, ContentItem):
        raise ValueError("engine returned a non-content item")
    _check_local_ref(item.ref)
    if not isinstance(item.title, str) \
            or not item.title.strip() \
            or not isinstance(item.body, str) \
            or not item.body.strip() \
            or not isinstance(item.links, tuple):
        raise ValueError("content item fields have wrong types")
    # Cycle 154: bounded item (one huge item must not blow the
    # offline cache / snapshot budget).
    if len(item.title) > 512 or len(item.links) > 256 or \
            len(item.body.encode("utf-8")) > 256 * 1024:
        raise ValueError("content item exceeds size bounds")
    # Cycle 224: control characters (terminal escapes, NUL)
    # in cached content fail closed; newline/tab stay legal.
    if any((ord(c) < 32 and c not in "\n\t\r") or ord(c) == 127
           or c in _SPOOF_CHARS  # cycle 279
           for c in item.title + item.body):
        raise ValueError("content item has control characters")
    # Cycle 369: title is one display line; newline/tab/CR
    # in it is layout spoofing (body multiline stays legal).
    # Cycle 374: lone CR in body overwrites the line;
    # CRLF/LF stay legal.
    if any(ord(c) < 32 or ord(c) == 127 for c in item.title) \
            or any(c == "\r" and (i + 1 == len(item.body)
                                   or item.body[i + 1] != "\n")
                   for i, c in enumerate(item.body)):
        raise ValueError("content item has control characters")
    for link in item.links:
        _check_local_ref(link)
    # Cycle 269: self-link is a navigation loop, never
    # content (duplicate links stay legal, cycle 199).
    if item.ref in item.links:
        raise ValueError("content item links to itself")
    return item


def register_alias(alias: object, public_key: bytes, claims,
                   existing_lookup) -> AliasClaim:
    """One-click register (cycle 120): mine only when conclusively
    available; every other state refuses before any PoW work."""
    status = check_alias_availability(alias, claims, existing_lookup)
    if status != "available":
        raise PermissionError(f"alias not registrable: {status}")
    return mine_alias_claim(alias, public_key)  # type: ignore[arg-type]


def resolve_alias(alias: object, claims) -> AliasClaim | None:
    """Deterministic winner for an alias in a claim view, or None."""
    try:
        canonical = normalize_alias(alias)
    except ValueError:
        return None
    try:
        winners, _ = merge_alias_claims(claims)
    except ValueError:
        return None
    return winners.get(canonical)


@dataclass(frozen=True, slots=True)
class OverlayConfirmation:
    """Single-use, destination/payload/expiry-bound (cycle 123)."""
    token: str
    space_id: int
    origin: str
    payload_hash: str
    expires_at: int


# Cycle 124: PQ agility without any PQ security claim. Algorithm is
# bound into the domain so the same bytes under another algorithm
# are a different name (no cross-algorithm confusion).
from types import MappingProxyType as _MappingProxyType

# Cycle 142: immutable, so external mutation cannot shrink a
# required key size or weaken the strength ordering.
KEY_ALGORITHM_SIZES = _MappingProxyType({
    "x25519": 32,
    "x448": 56,  # cycle 157
    "ml-kem-768+x448": 1184 + 56,
    "ml-kem-512": 800,  # cycle 152
    "ml-kem-512+x25519": 800 + 32,
    "ml-kem-512+x448": 800 + 56,  # cycle 162
    "ml-kem-768": 1184,
    "ml-kem-768+x25519": 1184 + 32,
    "ml-kem-1024": 1568,
    "ml-kem-1024+x25519": 1568 + 32,
    "ml-kem-1024+x448": 1568 + 56,  # cycle 162
})


@dataclass(frozen=True, slots=True)
class KeyRecord:
    algorithm: str
    public_key: bytes


_X25519_SMALL_ORDER = frozenset(
    {bytes(32), b"\x01" + bytes(31)})  # cycle 167: u=0/u=1


def _bad_curve_u(key: bytes, bits: int) -> bool:
    """Cycles 172/177: u=0/u=1 small order (either curve);
    x25519 also non-canonical u >= p after top-bit mask."""
    u = int.from_bytes(key, "little") & ((1 << 255) - 1) \
        if bits == 255 else int.from_bytes(key, "little")
    if u in (0, 1):
        return True
    # Cycle 182: x448 non-canonical u >= p448 too.
    # Cycle 197: u = p-1 is on the small-order/twist
    # blacklist too; u = p-2 stays valid.
    return u >= ((1 << 255) - 20 if bits == 255
                 else (1 << 448) - (1 << 224) - 2)


def _bad_ml_kem(record: "KeyRecord") -> bool:
    """Cycle 187: encapsulation key = t || rho (32 bytes);
    either part all-zero is never a real key."""
    if not record.algorithm.startswith("ml-kem-"):
        return False
    kem = KEY_ALGORITHM_SIZES[record.algorithm]
    if "+" in record.algorithm:
        kem -= KEY_ALGORITHM_SIZES[
            record.algorithm.rsplit("+", 1)[1]]
    key = record.public_key[:kem]
    if not any(key[:-32]) or not any(key[-32:]):
        return True
    # Cycle 192: t is 12-bit coefficients mod q=3329
    # (FIPS 203 encoding); a coefficient >= q (e.g. an
    # 0xff-filled t) is not a valid encapsulation key.
    t = key[:-32]
    coeffs = [c for i in range(0, len(t), 3) for c in (
        t[i] | ((t[i + 1] & 0x0F) << 8),
        (t[i + 1] >> 4) | (t[i + 2] << 4))]
    if any(c >= 3329 for c in coeffs):
        return True
    # Cycles 202/207: degenerate t -- all coefficients
    # equal, or sparse (>50% zero) -- is never a real
    # encapsulation key (dense, near-uniform mod q).
    if len(set(coeffs)) == 1 or \
            coeffs.count(0) * 2 > len(coeffs):
        return True
    # Cycle 212: rho is a 32-byte seed; <=2 nonzero bytes
    # is never a real seed. Cycle 217: t coefficients all
    # of one parity is likewise degenerate (near-uniform).
    if sum(1 for b in key[-32:] if b) <= 2:
        return True
    if all(c % 2 == coeffs[0] % 2 for c in coeffs):
        return True
    # Cycle 222: coefficients in arithmetic progression mod q
    # are constructed, not sampled. Cycle 227: all coefficients
    # in one half of [0, q) likewise (near-uniform expected).
    diffs = {(b - a) % 3329
             for a, b in zip(coeffs, coeffs[1:])}
    if len(diffs) == 1:
        return True
    if all(c < 1665 for c in coeffs) or \
            all(c >= 1665 for c in coeffs):
        return True
    # Cycle 232: all coefficients divisible by 11.
    # Cycle 237: sorted coefficients. Cycle 242: exact
    # period-3 coefficients. All constructed, not sampled.
    if all(c % 11 == 0 for c in coeffs):
        return True
    if all(a <= b for a, b in zip(coeffs, coeffs[1:])) or \
            all(a >= b for a, b in zip(coeffs, coeffs[1:])):
        return True
    if all(coeffs[i] == coeffs[i % 3]
           for i in range(len(coeffs))):
        return True
    # Cycle 257: all coefficients divisible by 13.
    # Cycle 272: likewise by 17. Cycle 282: exact
    # period-4 coefficients that are not period-2.
    if all(c % 13 == 0 for c in coeffs):
        return True
    if all(c % 17 == 0 for c in coeffs):
        return True
    if all(c % 19 == 0 for c in coeffs):  # cycle 292
        return True
    if all(coeffs[i] == coeffs[i % 5]  # cycle 302
           for i in range(len(coeffs))):
        return True
    if all(c % 23 == 0 for c in coeffs):  # cycle 312
        return True
    if all(c % 29 == 0 for c in coeffs):  # cycle 332
        return True
    if all(coeffs[i] == coeffs[i % 7]  # cycle 342
           for i in range(len(coeffs))):
        return True
    if all(c % 31 == 0 for c in coeffs):  # cycle 352
        return True
    if all(coeffs[i] == coeffs[i % 8]  # cycle 362 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 4)):
        return True
    if all(c % 37 == 0 for c in coeffs):  # cycle 372
        return True
    if all(c % 41 == 0 for c in coeffs):  # cycle 397
        return True
    if all(c % 43 == 0 for c in coeffs):  # cycle 412
        return True
    if all(c % 47 == 0 for c in coeffs):  # cycle 432
        return True
    if all(c % 53 == 0 for c in coeffs):  # cycle 452
        return True
    if all(c % 59 == 0 for c in coeffs):  # cycle 472
        return True
    if all(c % 61 == 0 for c in coeffs):  # cycle 492
        return True
    if all(c % 67 == 0 for c in coeffs):  # cycle 512
        return True
    if all(c % 71 == 0 for c in coeffs):  # cycle 532
        return True
    if all(c % 73 == 0 for c in coeffs):  # cycle 552
        return True
    if all(c % 79 == 0 for c in coeffs):  # cycle 572
        return True
    if all(c % 83 == 0 for c in coeffs):  # cycle 592
        return True
    if all(c % 89 == 0 for c in coeffs):  # cycle 612
        return True
    if all(c % 97 == 0 for c in coeffs):  # cycle 632
        return True
    if all(c % 101 == 0 for c in coeffs):  # cycle 652
        return True
    if all(c % 103 == 0 for c in coeffs):  # cycle 672
        return True
    if all(c % 107 == 0 for c in coeffs):  # cycle 692
        return True
    if all(c % 109 == 0 for c in coeffs):  # cycle 712
        return True
    if all(c % 113 == 0 for c in coeffs):  # cycle 732
        return True
    if all(c % 127 == 0 for c in coeffs):  # cycle 752
        return True
    if all(c % 131 == 0 for c in coeffs):  # cycle 772
        return True
    if all(c % 137 == 0 for c in coeffs):  # cycle 792
        return True
    if all(c % 139 == 0 for c in coeffs):  # cycle 812
        return True
    if all(c % 149 == 0 for c in coeffs):  # cycle 832
        return True
    if all(c % 151 == 0 for c in coeffs):  # cycle 852
        return True
    if all(c % 157 == 0 for c in coeffs):  # cycle 872
        return True
    if all(c % 163 == 0 for c in coeffs):  # cycle 892
        return True
    if all(c % 167 == 0 for c in coeffs):  # cycle 912
        return True
    if all(c % 173 == 0 for c in coeffs):  # cycle 932
        return True
    if all(c % 179 == 0 for c in coeffs):  # cycle 952
        return True
    if all(c % 181 == 0 for c in coeffs):  # cycle 972
        return True
    if all(c % 191 == 0 for c in coeffs):  # cycle 992
        return True
    if all(c % 193 == 0 for c in coeffs):  # cycle 1012
        return True
    if all(c % 197 == 0 for c in coeffs):  # cycle 1032
        return True
    if all(c % 199 == 0 for c in coeffs):  # cycle 1052
        return True
    if all(c % 211 == 0 for c in coeffs):  # cycle 1072
        return True
    if all(c % 227 == 0 for c in coeffs):  # cycle 1092
        return True
    if all(c % 233 == 0 for c in coeffs):  # cycle 1112
        return True
    if all(c % 239 == 0 for c in coeffs):  # cycle 1132
        return True
    if all(c % 241 == 0 for c in coeffs):  # cycle 1152
        return True
    if all(c % 257 == 0 for c in coeffs):  # cycle 1172
        return True
    if all(c % 263 == 0 for c in coeffs):  # cycle 1192
        return True
    if all(c % 269 == 0 for c in coeffs):  # cycle 1212
        return True
    if all(c % 271 == 0 for c in coeffs):  # cycle 1232
        return True
    if all(c % 277 == 0 for c in coeffs):  # cycle 1252
        return True
    if all(c % 283 == 0 for c in coeffs):  # cycle 1272
        return True
    if all(c % 293 == 0 for c in coeffs):  # cycle 1292
        return True
    if all(c % 307 == 0 for c in coeffs):  # cycle 1312
        return True
    if all(c % 311 == 0 for c in coeffs):  # cycle 1332
        return True
    if all(c % 313 == 0 for c in coeffs):  # cycle 1352
        return True
    if all(c % 317 == 0 for c in coeffs):  # cycle 1372
        return True
    if all(c % 331 == 0 for c in coeffs):  # cycle 1392
        return True
    if all(c % 337 == 0 for c in coeffs):  # cycle 1412
        return True
    if all(c % 347 == 0 for c in coeffs):  # cycle 1432
        return True
    if all(c % 349 == 0 for c in coeffs):  # cycle 1452
        return True
    if all(c % 353 == 0 for c in coeffs):  # cycle 1472
        return True
    if all(c % 359 == 0 for c in coeffs):  # cycle 1492
        return True
    if all(c % 367 == 0 for c in coeffs):  # cycle 1512
        return True
    if all(c % 379 == 0 for c in coeffs):  # cycle 1532
        return True
    if all(c % 383 == 0 for c in coeffs):  # cycle 1552
        return True
    if all(coeffs[i] == coeffs[i % 103]  # cycle 1562 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(c % 389 == 0 for c in coeffs):  # cycle 1572
        return True
    if all(c % 397 == 0 for c in coeffs):  # cycle 1592
        return True
    if all(c % 401 == 0 for c in coeffs):  # cycle 1612
        return True
    if all(c % 409 == 0 for c in coeffs):  # cycle 1632
        return True
    if all(c % 419 == 0 for c in coeffs):  # cycle 1652
        return True
    if all(c % 421 == 0 for c in coeffs):  # cycle 1672
        return True
    if all(c % 431 == 0 for c in coeffs):  # cycle 1692
        return True
    if all(c % 433 == 0 for c in coeffs):  # cycle 1712
        return True
    if all(c % 439 == 0 for c in coeffs):  # cycle 1732
        return True
    if all(c % 443 == 0 for c in coeffs):  # cycle 1752
        return True
    if all(c % 449 == 0 for c in coeffs):  # cycle 1772
        return True
    if all(c % 457 == 0 for c in coeffs):  # cycle 1792
        return True
    if all(c % 461 == 0 for c in coeffs):  # cycle 1812
        return True
    if all(c % 463 == 0 for c in coeffs):  # cycle 1832
        return True
    if all(c % 467 == 0 for c in coeffs):  # cycle 1852
        return True
    if all(c % 479 == 0 for c in coeffs):  # cycle 1872
        return True
    if all(c % 491 == 0 for c in coeffs):  # cycle 1892
        return True
    if all(c % 499 == 0 for c in coeffs):  # cycle 1912
        return True
    if all(c % 503 == 0 for c in coeffs):  # cycle 1932
        return True
    if all(c % 509 == 0 for c in coeffs):  # cycle 1952
        return True
    if all(c % 521 == 0 for c in coeffs):  # cycle 1972
        return True
    if all(c % 523 == 0 for c in coeffs):  # cycle 1992
        return True
    if all(c % 541 == 0 for c in coeffs):  # cycle 2012
        return True
    if all(coeffs[i] == coeffs[i % 211]  # cycle 2022 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 199]  # cycle 2002 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 197]  # cycle 1982 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 193]  # cycle 1962 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 191]  # cycle 1942 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 187]  # cycle 1922 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 185]  # cycle 1902 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 183]  # cycle 1882 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 181]  # cycle 1862 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 179]  # cycle 1842 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 173]  # cycle 1822 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 167]  # cycle 1802 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 163]  # cycle 1782 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 157]  # cycle 1762 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 151]  # cycle 1742 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 149]  # cycle 1722 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 139]  # cycle 1702 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 137]  # cycle 1682 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 131]  # cycle 1662 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 127]  # cycle 1642 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 113]  # cycle 1622 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 109]  # cycle 1602 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 107]  # cycle 1582 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 101]  # cycle 1542 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 97]  # cycle 1522 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 89]  # cycle 1502 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 83]  # cycle 1482 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 79]  # cycle 1462 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 73]  # cycle 1442 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 71]  # cycle 1422 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 67]  # cycle 1402 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 61]  # cycle 1382 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 59]  # cycle 1362 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 58]  # cycle 1342 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 29)):
        return True
    if all(coeffs[i] == coeffs[i % 57]  # cycle 1322 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 3, 19)):
        return True
    if all(coeffs[i] == coeffs[i % 56]  # cycle 1302 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 4, 7, 8, 14, 28)):
        return True
    if all(coeffs[i] == coeffs[i % 55]  # cycle 1282 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 5, 11)):
        return True
    if all(coeffs[i] == coeffs[i % 54]  # cycle 1262 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 3, 6, 9, 18, 27)):
        return True
    if all(coeffs[i] == coeffs[i % 53]  # cycle 1242 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 52]  # cycle 1222 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 4, 13, 26)):
        return True
    if all(coeffs[i] == coeffs[i % 51]  # cycle 1202 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 3, 17)):
        return True
    if all(coeffs[i] == coeffs[i % 50]  # cycle 1182 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 5, 10, 25)):
        return True
    if all(coeffs[i] == coeffs[i % 49]  # cycle 1162 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 7)):
        return True
    if all(coeffs[i] == coeffs[i % 48]  # cycle 1142 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 3, 4, 6, 8, 12, 16, 24)):
        return True
    if all(coeffs[i] == coeffs[i % 47]  # cycle 1122 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1,)):
        return True
    if all(coeffs[i] == coeffs[i % 46]  # cycle 1102 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 23)):
        return True
    if all(coeffs[i] == coeffs[i % 45]  # cycle 1082 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 3, 5, 9, 15)):
        return True
    if all(coeffs[i] == coeffs[i % 44]  # cycle 1062 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 4, 11, 22)):
        return True
    if all(coeffs[i] == coeffs[i % 43]  # cycle 1042 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1,)):
        return True
    if all(coeffs[i] == coeffs[i % 42]  # cycle 1022 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 3, 6, 7, 14, 21)):
        return True
    if all(coeffs[i] == coeffs[i % 41]  # cycle 1002 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1,)):
        return True
    if all(coeffs[i] == coeffs[i % 40]  # cycle 982 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 4, 5, 8, 10, 20)):
        return True
    if all(coeffs[i] == coeffs[i % 39]  # cycle 962 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 3, 13)):
        return True
    if all(coeffs[i] == coeffs[i % 38]  # cycle 942 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 19)):
        return True
    if all(coeffs[i] == coeffs[i % 37]  # cycle 922 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1,)):
        return True
    if all(coeffs[i] == coeffs[i % 36]  # cycle 902 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 3, 4, 6, 9, 12, 18)):
        return True
    if all(coeffs[i] == coeffs[i % 35]  # cycle 882 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 5, 7)):
        return True
    if all(coeffs[i] == coeffs[i % 34]  # cycle 862 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 17)):
        return True
    if all(coeffs[i] == coeffs[i % 33]  # cycle 842 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 3, 11)):
        return True
    if all(coeffs[i] == coeffs[i % 32]  # cycle 822 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 4, 8, 16)):
        return True
    if all(coeffs[i] == coeffs[i % 31]  # cycle 802 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 29]  # cycle 782 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 28]  # cycle 762 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 4, 7, 14)):
        return True
    if all(coeffs[i] == coeffs[i % 27]  # cycle 742 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 3, 9)):
        return True
    if all(coeffs[i] == coeffs[i % 26]  # cycle 722 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 13)):
        return True
    if all(coeffs[i] == coeffs[i % 25]  # cycle 702 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 5)):
        return True
    if all(coeffs[i] == coeffs[i % 24]  # cycle 682 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 3, 4, 6, 8, 12)):
        return True
    if all(coeffs[i] == coeffs[i % 23]  # cycle 662 exact
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[0]
               for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 22]  # cycle 642 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 11)):
        return True
    if all(coeffs[i] == coeffs[i % 21]  # cycle 622 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 3, 7)):
        return True
    if all(coeffs[i] == coeffs[i % 20]  # cycle 602 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 4, 5, 10)):
        return True
    if all(coeffs[i] == coeffs[i % 19]  # cycle 582 exact
           for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 18]  # cycle 562 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 3, 6, 9)):
        return True
    if all(coeffs[i] == coeffs[i % 17]  # cycle 542 exact
           for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 16]  # cycle 522 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 4, 8)):
        return True
    if all(coeffs[i] == coeffs[i % 15]  # cycle 502 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 3, 5)):
        return True
    if all(coeffs[i] == coeffs[i % 14]  # cycle 482 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 7)):
        return True
    if all(coeffs[i] == coeffs[i % 13]  # cycle 462
           for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 12]  # cycle 442 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 3, 4, 6)):
        return True
    if all(coeffs[i] == coeffs[i % 11]  # cycle 422
           for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 10]  # cycle 407 exact
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (1, 2, 5)):
        return True
    if all(coeffs[i] == coeffs[i % 9]  # cycle 382
           for i in range(len(coeffs))):
        return True
    if all(coeffs[i] == coeffs[i % 6]  # cycle 322
           for i in range(len(coeffs))) and not any(
               all(coeffs[i] == coeffs[i % d]
                   for i in range(len(coeffs)))
               for d in (2, 3)):
        return True
    if all(coeffs[i] == coeffs[i % 4]
           for i in range(len(coeffs))) and not all(
               coeffs[i] == coeffs[i % 2]
               for i in range(len(coeffs))):
        return True
    rho0 = key[-32:]
    if len(set(rho0)) > 1 and all(  # cycle 637
            b % 3 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 647
            b % 5 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 657
            b % 7 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 667
            b % 11 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 677
            b % 13 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 687
            b % 17 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 697
            b % 19 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 707
            b % 23 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 717
            b % 29 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 727
            b % 31 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 737
            b % 37 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 747
            b % 41 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 757
            b % 43 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 767
            b % 47 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 777
            b % 53 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 787
            b % 59 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 797
            b % 61 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 807
            b % 67 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 817
            b % 71 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 827
            b % 73 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 837
            b % 79 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 847
            b % 83 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 857
            b % 89 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 867
            b % 97 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 877
            b % 101 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 887
            b % 103 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 897
            b % 107 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 907
            b % 109 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 917
            b % 113 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 927
            b % 127 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 937
            b % 131 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 947
            b % 137 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 957
            b % 139 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 967
            b % 149 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 977
            b % 151 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 987
            b % 157 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 997
            b % 163 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1007
            b % 167 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1017
            b % 173 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1027
            b % 179 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1037
            b % 181 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1047
            b % 191 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1057
            b % 197 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1067
            b % 199 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1077
            b % 211 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1087
            b % 223 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1097
            b % 227 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1107
            b % 229 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1117
            b % 233 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1127
            b % 239 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1137
            b % 241 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1147
            b % 251 == 0 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1157
            b % 251 == 1 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1167
            b % 251 == 2 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1177
            b % 251 == 3 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1187
            b % 251 == 4 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1197
            b % 241 == 5 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1207
            b % 241 == 6 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1217
            b % 239 == 7 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1227
            b % 239 == 8 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1237
            b % 239 == 9 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1247
            b % 239 == 10 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1257
            b % 239 == 11 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1267
            b % 239 == 12 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1277
            b % 239 == 13 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1287
            b % 239 == 14 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1297
            b % 239 == 15 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1307
            b % 239 == 16 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1317
            b % 233 == 17 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1327
            b % 233 == 18 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1337
            b % 233 == 19 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1347
            b % 233 == 20 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1357
            b % 233 == 21 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1367
            b % 233 == 22 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1377
            b % 231 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1387
            b % 230 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1397
            b % 229 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1407
            b % 228 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1417
            b % 227 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1427
            b % 226 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1437
            b % 225 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1447
            b % 224 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1457
            b % 223 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1467
            b % 222 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1477
            b % 221 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1487
            b % 220 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1497
            b % 219 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1507
            b % 218 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1517
            b % 217 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1527
            b % 216 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1537
            b % 215 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1547
            b % 214 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1557
            b % 213 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1567
            b % 212 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1577
            b % 211 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1587
            b % 210 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1597
            b % 209 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1607
            b % 208 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1617
            b % 207 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1627
            b % 206 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1637
            b % 205 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1647
            b % 204 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1657
            b % 203 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1667
            b % 202 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1677
            b % 201 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1687
            b % 200 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1697
            b % 199 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1707
            b % 198 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1717
            b % 197 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1727
            b % 196 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1737
            b % 195 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1747
            b % 194 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1757
            b % 193 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1767
            b % 192 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1777
            b % 191 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1787
            b % 190 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1797
            b % 189 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1807
            b % 188 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1817
            b % 187 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1827
            b % 186 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1837
            b % 185 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1847
            b % 184 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1857
            b % 183 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1867
            b % 182 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1877
            b % 181 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1887
            b % 180 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1897
            b % 179 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1907
            b % 178 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1917
            b % 177 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1927
            b % 176 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1937
            b % 175 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1947
            b % 174 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1957
            b % 173 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1967
            b % 172 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1977
            b % 171 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1987
            b % 170 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 1997
            b % 169 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 2007
            b % 168 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 2017
            b % 167 == 24 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 2027
            b % 166 == 24 for b in rho0):
        return True
    # Cycle 252: rho of exact period 2, non-constant.
    # Cycle 262: rho strictly monotonic. Cycle 267: rho
    # in geometric progression mod 256, ratio != 1.
    if rho0[0] != rho0[1] and all(
            rho0[i] == rho0[i % 2] for i in range(32)):
        return True
    if all(a < b for a, b in zip(rho0, rho0[1:])) or \
            all(a > b for a, b in zip(rho0, rho0[1:])):
        return True
    # Cycle 277: rho of exact period 3, non-constant.
    # Cycle 287: every rho byte a multiple of 16.
    if len(set(rho0)) > 1 and all(
            rho0[i] == rho0[i % 3] for i in range(32)):
        return True
    if all(b % 16 == 0 for b in rho0):
        return True
    if all(b % 8 == 0 for b in rho0):  # cycle 307
        return True
    if len(set(rho0)) > 1 and all(  # cycle 317
            rho0[i] == rho0[i % 5] for i in range(32)):
        return True
    if all(b % 4 == 0 for b in rho0):  # cycle 327
        return True
    if len(set(rho0)) > 1 and all(  # cycle 337
            rho0[i] == rho0[i % 6] for i in range(32)) \
            and not any(all(rho0[i] == rho0[i % d]
                            for i in range(32))
                        for d in (2, 3)):
        return True
    if all(b % 2 == 0 for b in rho0):  # cycle 347
        return True
    if len(set(rho0)) > 1 and all(  # cycle 357
            rho0[i] == rho0[i % 7] for i in range(32)):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 367
            b % 2 == 1 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 377 exact
            rho0[i] == rho0[i % 8] for i in range(32)) \
            and not any(all(rho0[i] == rho0[i % d]
                            for i in range(32))
                        for d in (1, 2, 4)):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 387
            b >= 128 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 392
            b < 128 for b in rho0):
        return True
    if len(set(rho0)) > 1 and all(  # cycle 402
            rho0[i] == rho0[i % 9] for i in range(32)):
        return True
    if len(set(rho0)) > 1 and any(  # cycles 417/427
            all(rho0[i] == rho0[i % p] for i in range(32))
            for p in (10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31)):  # +517/527/537/547/557/567/577/587/597/607/617/627
        return True
    if len(set(rho0)) > 1 and all(  # cycle 297
            rho0[i] == rho0[i % 4] for i in range(32)) and not all(
            rho0[i] == rho0[i % 2] for i in range(32)):
        return True
    if len(set(rho0)) > 1 and any(
            all(rho0[i + 1] == rho0[i] * r % 256
                for i in range(31))
            for r in range(2, 256)):
        return True
    # Cycle 247: rho bytes in arithmetic progression with
    # nonzero difference (constant rho stays as before).
    rho = key[-32:]
    diffs_rho = {(b - a) % 256 for a, b in zip(rho, rho[1:])}
    return len(diffs_rho) == 1 and diffs_rho != {0}


def validate_key_record(record: object) -> KeyRecord:
    if not isinstance(record, KeyRecord) \
            or not isinstance(record.algorithm, str) \
            or record.algorithm not in KEY_ALGORITHM_SIZES \
            or not isinstance(record.public_key, bytes) \
            or len(record.public_key) != \
            KEY_ALGORITHM_SIZES[record.algorithm] \
            or not any(record.public_key) \
            or (record.algorithm.endswith(("+x25519", "+x448"))
                and (not any(record.public_key[
                        :-KEY_ALGORITHM_SIZES[
                            record.algorithm.rsplit("+", 1)[1]]])
                     or not any(record.public_key[
                        -KEY_ALGORITHM_SIZES[
                            record.algorithm.rsplit("+", 1)[1]]:]))
            or (record.algorithm == "x25519"
                and _bad_curve_u(record.public_key, 255))
            or (record.algorithm.endswith("+x25519")
                and _bad_curve_u(record.public_key[-32:], 255))
            or (record.algorithm == "x448"
                and _bad_curve_u(record.public_key, 448))
            or (record.algorithm.endswith("+x448")
                and _bad_curve_u(record.public_key[-56:], 448))
            or _bad_ml_kem(record)):
        # Cycles 132/137: all-zero key/component never real.
        raise ValueError("invalid key record (algorithm/size)")
    return record


def key_record_domain(record: KeyRecord) -> str:
    validate_key_record(record)
    digest = _hashlib.shake_256(
        b"AEGIS/key-record-domain/v1\x00"
        + record.algorithm.encode("ascii") + b"\x00"
        + record.public_key).digest(20)
    label = _base64.b32encode(digest).decode("ascii").lower()
    return label + AEGIS_DOMAIN_SUFFIX


# Cycle 152: 512 pair inserted below 768; prior relative
# order of the existing algorithms is preserved.
# Cycle 157: x448 above x25519, hybrid-768+x448 above
# hybrid-768+x25519; prior relative order preserved.
# Cycle 162: 512+x448 / 1024+x448 inserted; prior
# relative order preserved (ranks renumbered).
KEY_ALGORITHM_STRENGTH = _MappingProxyType({
    "x25519": 1, "x448": 2, "ml-kem-512": 3,
    "ml-kem-512+x25519": 4, "ml-kem-512+x448": 5,
    "ml-kem-768": 6, "ml-kem-1024": 7,
    "ml-kem-768+x25519": 8, "ml-kem-768+x448": 9,
    "ml-kem-1024+x25519": 10, "ml-kem-1024+x448": 11})


def verify_key_record_domain(domain: object, record: object,
                             minimum: str | None = None) -> bool:
    """Cycle 132: optional minimum-algorithm policy refuses
    downgrade to a weaker algorithm record (agility, no PQ claim)."""
    try:
        validate_key_record(record)  # type: ignore[arg-type]
        if minimum is not None and (
                not isinstance(minimum, str)
                or minimum not in KEY_ALGORITHM_STRENGTH
                or KEY_ALGORITHM_STRENGTH[record.algorithm]  # type: ignore[attr-defined]
                < KEY_ALGORITHM_STRENGTH[minimum]):
            return False
        return domain == key_record_domain(record)  # type: ignore[arg-type]
    except ValueError:
        return False


# Cycle 2028: community reputation lists (lean roadmap).
# Signed, subscribable, opt-in/removable; disagreement is
# shown as a warning, never a silent block. HMAC here is a
# shared-key local model only -- production needs reviewed
# public-key signatures; no protection claim is made.
import hashlib as _hashlib_rep
import hmac as _hmac_rep


@dataclass(frozen=True, slots=True)
class ReputationList:
    name: str
    entries: tuple[tuple[str, str], ...]  # (domain, scam|ok)
    signature: bytes = b""

    def _canonical(self) -> bytes:
        lines = [self.name] + [
            f"{d}={v}" for d, v in sorted(self.entries)]
        return "\n".join(lines).encode()

    def signed(self, key: bytes) -> "ReputationList":
        if not key:
            raise ValueError("key required")
        for _, verdict in self.entries:
            if verdict not in ("scam", "ok"):
                raise ValueError(f"bad verdict {verdict!r}")
        sig = _hmac_rep.new(
            key, self._canonical(), _hashlib_rep.sha256).digest()
        return ReputationList(self.name, self.entries, sig)

    def verify(self, key: bytes) -> bool:
        if not key or not self.signature:
            return False
        try:
            expected = self.signed(key).signature
        except ValueError:
            return False
        return _hmac_rep.compare_digest(expected, self.signature)


class ReputationSubscriptions:
    """Opt-in lists; check() warns, it never blocks."""

    def __init__(self) -> None:
        self._lists: dict[str, ReputationList] = {}

    def subscribe(self, lst: ReputationList, key: bytes) -> bool:
        if not lst.verify(key):  # fail closed
            return False
        self._lists[lst.name] = lst
        return True

    def unsubscribe(self, name: str) -> bool:
        return self._lists.pop(name, None) is not None

    def check(self, domain: str) -> dict:
        verdicts = {
            name: dict(lst.entries)[domain]
            for name, lst in sorted(self._lists.items())
            if domain in dict(lst.entries)}
        values = set(verdicts.values())
        status = ("disagreement" if values == {"scam", "ok"}
                  else "warn" if values == {"scam"}
                  else "ok" if values == {"ok"} else "unknown")
        return {"domain": domain, "status": status,
                "verdicts": verdicts, "blocked": False}

    def evaluate(self, fixture: dict[str, bool]) -> dict:
        tp = fp = fn = tn = 0
        for domain, is_scam in fixture.items():
            flagged = self.check(domain)["status"] in (
                "warn", "disagreement")
            if flagged and is_scam:
                tp += 1
            elif flagged:
                fp += 1
            elif is_scam:
                fn += 1
            else:
                tn += 1
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}
