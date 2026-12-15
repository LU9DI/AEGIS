//! Thin in-process host adapter to Brave adblock-rust (ADR-0001).
//! v0.1 = network blocking only. No subprocess per request, no custom
//! rule language, no PIR list delivery. Exposes Python module
//! `aegis_adblock_rust` consumed by `anonlab.adblock_bridge`.
//! STATUS: written against the adblock 0.13.7 API
//! (FilterSet/Engine::from_filter_set/check_network_urls) but NOT yet
//! compiled -- no Rust toolchain in the authoring VM. Do not claim
//! integration until `cargo test` passes in CI/a dev machine.
use adblock::engine::Engine as AdblockEngine;
use adblock::lists::{FilterSet, ParseOptions};
use pyo3::prelude::*;

#[pyclass]
struct Engine {
    inner: AdblockEngine,
}

#[pymethods]
impl Engine {
    #[new]
    fn new(rules: Vec<String>) -> Self {
        let mut filter_set = FilterSet::new(true);
        filter_set.add_filters(&rules, ParseOptions::default());
        Self { inner: AdblockEngine::from_filter_set(filter_set, true) }
    }

    /// Returns (matched, important, redirect, exception).
    fn check_network_urls(
        &self,
        url: &str,
        source_url: &str,
        resource_type: &str,
    ) -> (bool, bool, Option<String>, Option<String>) {
        let r = self.inner.check_network_urls(url, source_url, resource_type);
        (r.matched, r.important, r.redirect, r.exception)
    }
}

#[pymodule]
fn aegis_adblock_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Engine>()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_fixture_rule_and_honours_exception() {
        let e = Engine::new(vec![
            "||ads.example.net^".to_string(),
            "@@||ads.example.net/house".to_string(),
        ]);
        assert!(e.check_network_urls(
            "https://ads.example.net/b.js", "https://news.example/", "script").0);
        assert!(!e.check_network_urls(
            "https://ads.example.net/house", "https://news.example/", "script").0);
    }
}
