# aegis-adblock-bridge

PyO3 binding of Brave `adblock-rust` (crate `adblock =0.13.7`, MPL-2.0)
per ADR-0001. Build (needs Rust toolchain + maturin or equivalent):

    cargo test            # engine contract tests (3, passing 2026-12-15)
    cargo build --features extension-module  # cdylib; rename to
                          # aegis_adblock_rust.so on PYTHONPATH, or:
    maturin develop --features extension-module

Compiled/tested 2026-12-15 against adblock 0.13.7 (cargo 1.100.1):
real API is Engine::new_with_filter_set + check_network_request;
`single-thread` default feature dropped (Engine must be Send for
PyO3); extension-module is opt-in so `cargo test` links libpython.
Python bridge fails closed without the binding and only uses the
legacy smoke parser when explicitly requested. No workflow change
(workflow push permission pending); add a Rust CI job once permitted,
so CI does not yet compile this crate.
