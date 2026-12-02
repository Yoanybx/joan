//! Batería de paridad TS↔Rust (BATERIA-PARIDAD.md §1): cada vector del
//! corpus se juzga con el juez Rust y se compara contra el veredicto TS
//! grabado — veredicto, componentes (nombre y estado, en orden),
//! predicados (estado y «`proves_only`») y atribución. Cero divergencias.

// Arnés de vectores de paridad: el fallo de un vector se señala con
// panic (con el id del vector y la divergencia) y el ejecutor es una
// sola función que recorre la tabla; ambos son decisiones del arnés.
#![allow(clippy::panic, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use joan_mt_verify::{
    AttributionStatus, ComponentStatus, PredicateStatus, StandardPrimitives, TrustAnchors, Verdict,
    verify_package, verify_webhook_delivery,
};

fn verdict_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Valid => "VALID",
        Verdict::Invalid => "INVALID",
        Verdict::Incomplete => "INCOMPLETE",
        Verdict::NotVerifiable => "NOT_VERIFIABLE",
    }
}

fn status_str(s: ComponentStatus) -> &'static str {
    match s {
        ComponentStatus::Ok => "OK",
        ComponentStatus::Fail => "FAIL",
        ComponentStatus::Missing => "MISSING",
        ComponentStatus::Skipped => "SKIPPED",
    }
}

fn predicate_str(s: PredicateStatus) -> &'static str {
    match s {
        PredicateStatus::Pass => "PASS",
        PredicateStatus::Fail => "FAIL",
        PredicateStatus::NotChecked => "NOT_CHECKED",
    }
}

fn attribution_str(s: AttributionStatus) -> &'static str {
    match s {
        AttributionStatus::Anchored => "ANCHORED",
        AttributionStatus::Unanchored => "UNANCHORED",
        AttributionStatus::Partial => "PARTIAL",
        AttributionStatus::Invalid => "INVALID",
    }
}

fn anchors_of(fixture: &serde_json::Value) -> TrustAnchors {
    let a = &fixture["anchors"];
    if a.is_null() {
        return TrustAnchors::default();
    }
    let get = |k: &str| a[k].as_str().map(str::to_string);
    TrustAnchors {
        constitution_fingerprint: get("constitution_fingerprint"),
        genesis_hash: get("genesis_hash"),
        initial_manifest_hash: get("initial_manifest_hash"),
        current_manifest_hash: get("current_manifest_hash"),
    }
}

fn check_fixture(fixture: &serde_json::Value) -> Result<(), String> {
    let id = fixture["id"].as_str().unwrap_or("?");
    let kind = fixture["kind"].as_str().unwrap_or("");
    if kind == "webhook" {
        let ok = verify_webhook_delivery(
            fixture["body_text"].as_str().unwrap_or("").as_bytes(),
            fixture["signature_b64"].as_str().unwrap_or(""),
            fixture["public_key_b64"].as_str().unwrap_or(""),
            &StandardPrimitives,
        );
        let expected = fixture["expected"].as_bool().unwrap_or(false);
        if ok != expected {
            return Err(format!(
                "{id}: verify_webhook_delivery = {ok}, esperado {expected}"
            ));
        }
        return Ok(());
    }
    let bytes = serde_json::to_vec(&fixture["package"]).map_err(|e| e.to_string())?;
    let judgment = verify_package(&bytes, &StandardPrimitives, &anchors_of(fixture));
    let expected = &fixture["expected"];
    let mut diffs: Vec<String> = Vec::new();
    if verdict_str(judgment.verdict) != expected["verdict"].as_str().unwrap_or("") {
        diffs.push(format!(
            "veredicto: Rust {} ≠ TS {}",
            verdict_str(judgment.verdict),
            expected["verdict"].as_str().unwrap_or("?")
        ));
    }
    let expected_components: Vec<(String, String)> = expected["components"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|c| {
                    (
                        c["name"].as_str().unwrap_or("").to_string(),
                        c["status"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if !expected_components.is_empty() {
        let got: Vec<(String, String)> = judgment
            .components
            .iter()
            .map(|c| (c.name.to_string(), status_str(c.status).to_string()))
            .collect();
        if got != expected_components {
            diffs.push(format!(
                "componentes:\n  Rust: {got:?}\n  TS:   {expected_components:?}"
            ));
        }
    }
    if kind == "attestation" {
        let expected_predicates = &expected["predicates"];
        if expected_predicates.is_object() {
            let got: BTreeMap<String, (String, String)> = judgment
                .predicates
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        (
                            predicate_str(v.status).to_string(),
                            v.proves_only.to_string(),
                        ),
                    )
                })
                .collect();
            let want: BTreeMap<String, (String, String)> = expected_predicates
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| {
                            (
                                k.clone(),
                                (
                                    v["status"].as_str().unwrap_or("").to_string(),
                                    v["proves_only"].as_str().unwrap_or("").to_string(),
                                ),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            if got != want {
                diffs.push(format!("predicados:\n  Rust: {got:?}\n  TS:   {want:?}"));
            }
        }
        match (&judgment.attribution, &expected["attribution"]) {
            (Some(got), want) if !want.is_null() => {
                if attribution_str(got.status) != want["status"].as_str().unwrap_or("")
                    || got.from_height != want["from_height"].as_u64().unwrap_or(u64::MAX)
                {
                    diffs.push(format!(
                        "atribución: Rust {}@{} ≠ TS {}@{}",
                        attribution_str(got.status),
                        got.from_height,
                        want["status"].as_str().unwrap_or("?"),
                        want["from_height"]
                    ));
                }
            }
            (None, want) if !want.is_null() => {
                diffs.push("atribución: Rust no devuelve, TS sí".to_string());
            }
            _ => {}
        }
    }
    if kind == "bridge" {
        let want = &expected["attribution"];
        if !want.is_null() {
            match &judgment.attribution {
                Some(got)
                    if attribution_str(got.status) == want["status"].as_str().unwrap_or("")
                        && got.from_height == want["from_height"].as_u64().unwrap_or(u64::MAX) => {}
                other => {
                    diffs.push(format!(
                        "atribución de puente: Rust {other:?} ≠ esperado {want}"
                    ));
                }
            }
        }
    }
    if diffs.is_empty() {
        Ok(())
    } else {
        Err(format!("{id}:\n{}", diffs.join("\n")))
    }
}

#[test]
fn parity_corpus_zero_divergences() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("no se puede leer {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 25, "el corpus debe tener 25 vectores");
    let mut failures: Vec<String> = Vec::new();
    for path in &files {
        let text =
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let fixture: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if let Err(msg) = check_fixture(&fixture) {
            failures.push(msg);
        }
    }
    assert!(
        failures.is_empty(),
        "divergencias TS↔Rust ({}):\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}
