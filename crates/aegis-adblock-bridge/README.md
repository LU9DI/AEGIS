# aegis-adblock-bridge

PyO3 binding of Brave `adblock-rust` (crate `adblock =0.13.7`, MPL-2.0)
per ADR-0001. Build (needs Rust toolchain + maturin or equivalent):

    cargo test            # engine contract tests
    maturin develop       # installs `aegis_adblock_rust` for Python

Not compiled in the authoring VM (no cargo/rustc there); the Python
bridge fails closed without it and only uses the legacy smoke parser
when explicitly requested. No workflow change in this PR (workflow
push permission pending); add a Rust CI job once permitted.
