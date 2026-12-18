"""Three explicit AEGIS architecture profiles; no impossible single mode.

Das et al. trilemma: strong anonymity + low latency + low bandwidth
overhead cannot be promised together. Each profile declares its sacrifice.
Targets are goals to measure, not claims.
"""
from dataclasses import dataclass

@dataclass(frozen=True)
class ArchitectureProfile:
    name: str
    use_case: str
    hops: int
    routing: str
    dataplane: str
    recovery: str
    anti_wf: str
    cover_bandwidth_ratio: tuple[float, float]  # B range target
    added_latency_s: tuple[float, float]        # L range target
    goal: str
    sacrifices: tuple[str, ...]
    directory: str

RAPIDO = ArchitectureProfile(
    name="rapido", use_case="navegacao interativa", hops=3,
    routing="corredor geografico aleatorizado, sorteio amplo sob teto de latencia",
    dataplane="nativo Rust/C zero-copy", recovery="RACK-TLP",
    anti_wf="leve, moldagem adaptativa na borda",
    cover_bandwidth_ratio=(1.0, 1.5), added_latency_s=(0.0, 0.2),
    goal="bater Tor em velocidade e estabilidade (medir, nao alegar)",
    sacrifices=("anonimato forte contra observador global",
                "resistencia forte a correlacao temporal"),
    directory="snapshot assinado local",
)
BLINDADO = ArchitectureProfile(
    name="blindado", use_case="mensagens assincronas", hops=3,
    routing="estilo Loopix, atraso Poisson por hop",
    dataplane="nativo Rust/C", recovery="RACK-TLP",
    anti_wf="cover continuo + moldagem constant-rate",
    cover_bandwidth_ratio=(2.0, 2.5), added_latency_s=(1.0, 5.0),
    goal="resistencia forte a correlacao temporal",
    sacrifices=("baixa latencia", "baixo overhead de banda"),
    directory="snapshot assinado local ou PIR leitura estatica",
)
STREAMING = ArchitectureProfile(
    name="streaming", use_case="downloads/bulk", hops=3,
    routing="corredor aleatorizado, blocos fixos",
    dataplane="nativo Rust/C zero-copy", recovery="RACK-TLP + BDP",
    anti_wf="blocos fixos regularizam rajadas",
    cover_bandwidth_ratio=(1.10, 1.20), added_latency_s=(2.0, 3.0),
    goal="perto da velocidade de banda da surface",
    sacrifices=("latencia inicial", "anonimato forte contra observador global"),
    directory="snapshot assinado local ou PIR leitura estatica",
)
PROFILES = {p.name: p for p in (RAPIDO, BLINDADO, STREAMING)}

def get_profile(name: str) -> ArchitectureProfile:
    try:
        return PROFILES[name]
    except KeyError:
        raise ValueError(f"perfil desconhecido: {name}") from None

def validate_profile(p: ArchitectureProfile) -> None:
    """Fail closed on trilemma-violating declarations."""
    if not p.sacrifices:
        raise ValueError("perfil sem sacrificio declarado viola o trilema")
    if p.hops < 3:
        raise ValueError("minimo 3 hops")
    lo_b, hi_b = p.cover_bandwidth_ratio
    lo_l, hi_l = p.added_latency_s
    if lo_b < 1.0 or hi_b < lo_b or lo_l < 0 or hi_l < lo_l:
        raise ValueError("faixas B/L invalidas")
    # Strong anonymity claim requires cover + delay; reject impossible combo.
    if "anonimato forte contra observador global" not in p.sacrifices:
        if hi_b < 2.0 or hi_l < 1.0:
            raise ValueError("anonimato forte exige B>=2 e atraso em segundos")
    if "PIR" in p.directory and "estatica" not in p.directory:
        raise ValueError("PIR so para leitura estatica do diretorio")

for _p in PROFILES.values():
    validate_profile(_p)
