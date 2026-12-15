//! Thin in-process host adapter to Brave adblock-rust (ADR-0001).
//! v0.1 = network blocking; v0.2 = cosmetic selectors (hide rules
//! only -- injected scriptlets/procedural actions are NOT exposed,
//! per ADR-0001 v0.2 exclusion of arbitrary list-supplied JS).
//! No subprocess per request, no custom
//! rule language, no PIR list delivery. Exposes Python module
//! `aegis_adblock_rust` consumed by `anonlab.adblock_bridge`.
//! STATUS: compiled and tested against adblock 0.13.7 (cargo test,
//! 2026-12-15). Real 0.13.7 API: Engine::new_with_filter_set +
//! check_network_request(&Request); there is no check_network_urls.
use adblock::engine::Engine as AdblockEngine;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

#[pyclass]
struct Engine {
    inner: AdblockEngine,
}

#[pymethods]
impl Engine {
    #[new]
    fn new(rules: Vec<String>) -> Self {
        // debug=true so matched/exception raw lines are available.
        let mut filter_set = FilterSet::new(true);
        filter_set.add_filter_list(rules.join("\n"), ParseOptions::default());
        Self { inner: AdblockEngine::new_with_filter_set(filter_set) }
    }

    /// Returns (matched, important, redirect, exception) where matched
    /// is BlockerResult::should_block() (important, or filter matched
    /// with no exception) and exception is the exception rule text.
    fn check_network_urls(
        &self,
        url: &str,
        source_url: &str,
        resource_type: &str,
    ) -> PyResult<(bool, bool, Option<String>, Option<String>)> {
        let request = Request::new(url, source_url, resource_type, "GET")
            .map_err(|e| PyValueError::new_err(format!("bad request url: {e:?}")))?;
        let r = self.inner.check_network_request(&request);
        Ok((
            r.should_block(),
            r.important,
            r.redirect,
            r.exception.and_then(|e| e.raw_line),
        ))
    }

    /// v0.2 cosmetics for one page URL. Returns (hide_selectors,
    /// exceptions, generichide, procedural_count), selectors sorted
    /// for determinism. `exceptions` must be passed back to
    /// `hidden_class_id_selectors`. Procedural actions and injected
    /// scriptlets are counted, never returned for execution.
    fn cosmetic_resources(
        &self,
        url: &str,
    ) -> (Vec<String>, Vec<String>, bool, usize) {
        let r = self.inner.url_cosmetic_resources(url);
        let mut hide: Vec<String> = r.hide_selectors.into_iter().collect();
        let mut exc: Vec<String> = r.exceptions.into_iter().collect();
        hide.sort();
        exc.sort();
        (hide, exc, r.generichide, r.procedural_actions.len())
    }

    /// Generic hide selectors triggered by classes/ids observed in
    /// the DOM (initial scan + MutationObserver batches). Caller
    /// must skip this when generichide is true.
    fn hidden_class_id_selectors(
        &self,
        classes: Vec<String>,
        ids: Vec<String>,
        exceptions: Vec<String>,
    ) -> Vec<String> {
        let exc: std::collections::HashSet<String> =
            exceptions.into_iter().collect();
        let mut out =
            self.inner.hidden_class_id_selectors(classes, ids, &exc);
        out.sort();
        out.dedup();
        out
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
            "https://ads.example.net/b.js", "https://news.example/", "script")
            .unwrap().0);
        let house = e.check_network_urls(
            "https://ads.example.net/house", "https://news.example/", "script")
            .unwrap();
        assert!(!house.0);
        assert!(house.3.is_some(), "exception rule text reported");
        assert!(!e.check_network_urls(
            "https://news.example/a.js", "https://news.example/", "script")
            .unwrap().0);
    }

    #[test]
    fn important_rule_overrides_exception() {
        let e = Engine::new(vec![
            "||ads.example.net^$important".to_string(),
            "@@||ads.example.net/house".to_string(),
        ]);
        let r = e.check_network_urls(
            "https://ads.example.net/house", "https://news.example/", "script")
            .unwrap();
        assert!(r.0 && r.1);
    }

    fn cosmetic_engine() -> Engine {
        Engine::new(vec![
            "social.example.com##div.sponsored-post".to_string(),
            "social.example.com#@#div.sponsored-post.house".to_string(),
            "##.generic-banner-ad".to_string(),
            "##.generic-banner-ad.house".to_string(),
            "video.example.com##.player-ad-module".to_string(),
            "@@||quiet.example.com^$generichide".to_string(),
        ])
    }

    #[test]
    fn cosmetic_specific_generic_and_exception() {
        let e = cosmetic_engine();
        let (hide, exc, generichide, _proc) =
            e.cosmetic_resources("https://social.example.com/feed");
        assert!(hide.contains(&"div.sponsored-post".to_string()), "{hide:?}");
        assert!(!generichide);
        // Generic rule fires only for observed classes, and the
        // #@# exception suppresses the excepted compound selector.
        let generic = e.hidden_class_id_selectors(
            vec!["generic-banner-ad".to_string()],
            vec![],
            exc.clone(),
        );
        assert!(generic.contains(&".generic-banner-ad".to_string()),
            "{generic:?}");
        assert!(e.hidden_class_id_selectors(
            vec!["organic-post".to_string()], vec![], exc).is_empty());
        // Other host: no social-specific selector.
        let (hide2, _, _, _) =
            e.cosmetic_resources("https://blog.example/post");
        assert!(!hide2.contains(&"div.sponsored-post".to_string()));
    }

    #[test]
    fn cosmetic_generichide_flagged() {
        let e = cosmetic_engine();
        let (_hide, _exc, generichide, _proc) =
            e.cosmetic_resources("https://quiet.example.com/");
        assert!(generichide);
    }

    #[test]
    fn invalid_url_is_error_not_silent_allow() {
        let e = Engine::new(vec!["||ads.example.net^".to_string()]);
        assert!(e.check_network_urls("not a url", "", "script").is_err());
    }
}
