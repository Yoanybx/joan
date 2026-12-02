//! Juez `MT-ATTESTATION-PROOF-1` — puerto de `verifyAttestationProof` de
//! `mt-verify.ts` (D04). 28 componentes en el orden del esqueleto y
//! predicados del catálogo cerrado corto de `mt-verify.ts` (no el largo
//! de `enterprise.ts`). Donde el TS lanzaría una excepción sin veredicto
//! (formas malformadas en rutas no protegidas), este puerto registra FAIL:
//! la divergencia solo existe donde el TS no tiene veredicto.

use std::collections::BTreeMap;

use crate::json::{
    JsString, JsonValue, canonical_bytes, canonicalize, first_unknown_field,
    schema_field_not_allowed_message,
};
use crate::manifest_chain::{
    ManifestChainJudgment, VALIDATOR_MANIFEST_HASH_MISMATCH, flat_matches_chained,
    is_v2_certificate_shape, judge_manifest_chain, judge_v1_certificate, judge_v2_certificate,
    operational_manifest,
};
use crate::prims::{
    b64_decode_lenient, b64_decode_strict_url, h_mt, hex_decode_strict, is_hex_256,
    is_ml_dsa_87_public_key, is_slh_dsa_shake_256s_public_key, mt_dual_1024, verify_ml_dsa_87_raw,
    verify_slh_dsa_shake_256s_raw,
};
use crate::{
    AUDIT_EVENT_FIELDS, Attribution, AttributionStatus, CHECKPOINT_FIELDS, ComponentStatus,
    Components, Judgment, KEY_REGISTRY_FIELDS, MANIFEST_FIELDS, MtPrimitives, PredicateResult,
    PredicateStatus, SIGNATURE_FIELDS, TrustAnchors, Verdict,
};

const CHAIN_ID: &str = "million-tower-testnet-1";
const BLOCK_HASH_DOMAIN: &str = "MT-BLOCK-1";
const ZERO_HASH_1024: &str = concat!(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000"
);

const VALIDATOR_MANIFEST_FIELDS: &[&str] = &["format", "chain_id", "quorum", "validators"];

/* ------------------------------------------------------------------ */
/* Ayudantes de forma (espejo de los `att*` de mt-verify.ts)           */
/* ------------------------------------------------------------------ */

fn is_digest(v: Option<&JsonValue>) -> bool {
    v.and_then(JsonValue::as_str)
        .is_some_and(|s| is_hex_256(&s))
}

fn digest_of(v: Option<&JsonValue>) -> Option<String> {
    let s = v?.as_str()?;
    if is_hex_256(&s) { Some(s) } else { None }
}

fn att_b64url(v: Option<&JsonValue>) -> Option<Vec<u8>> {
    let s = v?.as_str()?;
    b64_decode_strict_url(&s)
}

/// Validez de calendario de una fecha civil (para `attIsIso`).
fn civil_date_valid(year: i64, month: i64, day: i64) -> bool {
    if !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    day <= days[(month - 1) as usize]
}

/// `attIsIso`: `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$` y fecha
/// parseable por `Date.parse` (fecha civil y hora reales).
fn is_iso(v: Option<&JsonValue>) -> bool {
    let Some(s) = v.and_then(JsonValue::as_str) else {
        return false;
    };
    let b = s.as_bytes();
    if b.len() != 20 && b.len() != 24 {
        return false;
    }
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let shape = digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && b.get(4) == Some(&b'-')
        && digit(5)
        && digit(6)
        && b.get(7) == Some(&b'-')
        && digit(8)
        && digit(9)
        && b.get(10) == Some(&b'T')
        && digit(11)
        && digit(12)
        && b.get(13) == Some(&b':')
        && digit(14)
        && digit(15)
        && b.get(16) == Some(&b':')
        && digit(17)
        && digit(18);
    if !shape {
        return false;
    }
    let frac_ok = if b.len() == 24 {
        b.get(19) == Some(&b'.') && digit(20) && digit(21) && digit(22) && b.get(23) == Some(&b'Z')
    } else {
        b.get(19) == Some(&b'Z')
    };
    if !frac_ok {
        return false;
    }
    let num = |from: usize, len: usize| -> i64 { s[from..from + len].parse().unwrap_or(-1) };
    civil_date_valid(num(0, 4), num(5, 2), num(8, 2))
        && num(11, 2) < 24
        && num(14, 2) < 60
        && num(17, 2) < 60
}

fn is_uuid(v: Option<&JsonValue>) -> bool {
    let Some(s) = v.and_then(JsonValue::as_str) else {
        return false;
    };
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(i, c)| match i {
        8 | 13 | 18 | 23 => *c == b'-',
        _ => c.is_ascii_digit() || (0x61..=0x66).contains(c),
    })
}

fn is_hex64(v: Option<&JsonValue>) -> bool {
    v.and_then(JsonValue::as_str).is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (0x61..=0x66).contains(&b))
    })
}

/// Patrón `^[A-Za-z0-9._-]{min,max}$` sobre unidades UTF-16 (longitud JS).
fn matches_id_pattern(v: Option<&JsonValue>, max: usize) -> bool {
    let Some(j) = v.and_then(JsonValue::as_js_string) else {
        return false;
    };
    if j.is_empty() || j.len_units() > max {
        return false;
    }
    j.0.iter()
        .all(|u| matches!(u, 0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a | 0x2e | 0x5f | 0x2d))
}

fn is_media_type(v: Option<&JsonValue>) -> bool {
    let Some(j) = v.and_then(JsonValue::as_js_string) else {
        return false;
    };
    if j.len_units() > 128 {
        return false;
    }
    let Some(s) = j.as_utf8() else {
        return false;
    };
    let mut parts = s.split('/');
    let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let ok = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    };
    ok(a) && ok(b)
}

/// Comparación de cadenas por unidades UTF-16 (el `<` de JS).
fn js_str_lt(a: Option<&JsonValue>, b: Option<&JsonValue>) -> bool {
    match (
        a.and_then(JsonValue::as_js_string),
        b.and_then(JsonValue::as_js_string),
    ) {
        (Some(x), Some(y)) => x.0 < y.0,
        _ => false,
    }
}

fn js_str_le(a: Option<&JsonValue>, b: Option<&JsonValue>) -> bool {
    match (
        a.and_then(JsonValue::as_js_string),
        b.and_then(JsonValue::as_js_string),
    ) {
        (Some(x), Some(y)) => x.0 <= y.0,
        _ => false,
    }
}

/* ------------------------------------------------------------------ */
/* Esquemas cerrados del manifiesto y de las claims                    */
/* ------------------------------------------------------------------ */

fn judge_manifest(m: &JsonValue) -> Vec<String> {
    let mut errs: Vec<String> = Vec::new();
    if !m.is_object() {
        return vec!["El manifiesto no es un objeto".to_string()];
    }
    if let Some(unknown) = first_unknown_field(m, MANIFEST_FIELDS) {
        errs.push(format!(
            "MT-EVIDENCE-MANIFEST-1: campo no permitido «{unknown}» (esquema cerrado)"
        ));
    }
    for f in MANIFEST_FIELDS {
        if m.get(f).is_none() {
            errs.push(format!("MT-EVIDENCE-MANIFEST-1: falta el campo «{f}»"));
        }
    }
    if !errs.is_empty() {
        return errs;
    }
    if !matches!(m.get("manifest_version"), Some(v) if v.str_eq("MT-EVIDENCE-MANIFEST-1")) {
        errs.push("manifest_version debe ser MT-EVIDENCE-MANIFEST-1".to_string());
    }
    if !matches!(m.get("chain_id"), Some(v) if v.str_eq(CHAIN_ID)) {
        errs.push(format!("chain_id debe ser {CHAIN_ID}"));
    }
    if !is_hex64(m.get("tenant_ref")) {
        errs.push("tenant_ref debe ser un seudónimo de 64 hex".to_string());
    }
    if !is_uuid(m.get("record_id")) {
        errs.push("record_id debe ser un UUID".to_string());
    }
    if !matches!(m.get("record_type"), Some(v) if v.str_eq("ATTESTATION")) {
        errs.push(
            "record_type debe ser ATTESTATION en un paquete MT-ATTESTATION-PROOF-1".to_string(),
        );
    }
    if !matches_id_pattern(m.get("artifact_id"), 128) {
        errs.push("artifact_id inválido".to_string());
    }
    if !is_digest(m.get("artifact_digest")) {
        errs.push("artifact_digest debe ser una huella de 256 hex".to_string());
    }
    if !is_media_type(m.get("artifact_media_type")) {
        errs.push("artifact_media_type inválido".to_string());
    }
    let byte_length_ok = m
        .get("byte_length")
        .and_then(JsonValue::as_f64)
        .is_some_and(|n| crate::json::is_safe_integer(n) && (0.0..=104_857_600.0).contains(&n));
    if !byte_length_ok {
        errs.push("byte_length fuera de rango (0..100 MiB)".to_string());
    }
    if !matches!(m.get("confidentiality"), Some(v) if v.str_eq("PUBLIC") || v.str_eq("PRIVATE")) {
        errs.push("confidentiality debe ser PUBLIC o PRIVATE".to_string());
    }
    if !is_digest(m.get("claims_digest")) {
        errs.push("claims_digest debe ser una huella de 256 hex".to_string());
    }
    if !is_iso(m.get("created_at")) {
        errs.push("created_at debe ser ISO-8601 UTC".to_string());
    }
    let expires = m.get("expires_at");
    let expires_bad = match expires {
        Some(JsonValue::Null) => false,
        Some(_) => !is_iso(expires) || js_str_le(expires, m.get("created_at")),
        None => false,
    };
    if expires_bad {
        errs.push("expires_at debe ser null o posterior a created_at".to_string());
    }
    let prev = m.get("previous_record_id");
    let prev_bad = match prev {
        Some(JsonValue::Null) => false,
        Some(_) => !is_uuid(prev),
        None => false,
    };
    if prev_bad {
        errs.push("previous_record_id debe ser null o UUID".to_string());
    }
    if !matches_id_pattern(m.get("policy_id"), 64) {
        errs.push("policy_id inválido".to_string());
    }
    if !matches!(m.get("anchor_profile"), Some(v) if v.str_eq("ALTIVO_TESTNET")) {
        errs.push("anchor_profile debe ser ALTIVO_TESTNET".to_string());
    }
    errs
}

const PREDICATE_PROVES_ONLY: [(&str, &str); 6] = [
    (
        "HASH_MATCH",
        "Que los bytes del artefacto producen exactamente la huella comprometida en el manifiesto.",
    ),
    (
        "FILE_SIZE",
        "Que la longitud en bytes del artefacto coincide con la declarada en el manifiesto.",
    ),
    (
        "SCHEMA_VALID",
        "Que el manifiesto cumple el esquema cerrado MT-EVIDENCE-MANIFEST-1 y su forma canónica JCS se reproduce byte a byte.",
    ),
    (
        "TIME_BOUND",
        "Que la atestación existía ya en el momento del checkpoint certificado que la incluye y que su instante declarado cae dentro de las cotas reclamadas.",
    ),
    (
        "MULTI_SIG",
        "Que al menos N claves distintas registradas del tenant firmaron el manifiesto en los roles exigidos.",
    ),
    (
        "TEST_SUITE_PASS",
        "Que existe un informe de pruebas comprometido por huella asociado a la evidencia de entrega.",
    ),
];

fn proves_only(id: &str) -> &'static str {
    if id == "CURRENT_STATE_UNKNOWN" {
        return "Nada: el estado actual (revocaciones de claves, checkpoints posteriores, estado vivo del registro) no es conocible offline.";
    }
    PREDICATE_PROVES_ONLY
        .iter()
        .find(|(k, _)| *k == id)
        .map_or("", |(_, v)| *v)
}

struct ClaimsJudgment {
    errors: Vec<String>,
    claimed: Vec<(String, JsonValue)>,
}

impl ClaimsJudgment {
    fn get(&self, id: &str) -> Option<&JsonValue> {
        self.claimed.iter().find(|(k, _)| k == id).map(|(_, v)| v)
    }
    fn has(&self, id: &str) -> bool {
        self.claimed.iter().any(|(k, _)| k == id)
    }
}

fn judge_claims(claims_raw: Option<&JsonValue>) -> ClaimsJudgment {
    let mut errors: Vec<String> = Vec::new();
    let mut claimed: Vec<(String, JsonValue)> = Vec::new();
    let list = claims_raw.and_then(JsonValue::as_array);
    let Some(list) = list.filter(|l| !l.is_empty() && l.len() <= 16) else {
        return ClaimsJudgment {
            errors: vec!["claims debe ser un array de 1..16 afirmaciones".to_string()],
            claimed,
        };
    };
    for raw in list {
        if !raw.is_object() {
            errors.push("Cada claim debe ser un objeto".to_string());
            continue;
        }
        if let Some(u) = first_unknown_field(raw, &["predicate_id", "parameters"]) {
            errors.push(format!("claim: campo no permitido «{u}»"));
            continue;
        }
        let pid = raw.get("predicate_id").and_then(JsonValue::as_str);
        let Some(pid) = pid.filter(|p| PREDICATE_PROVES_ONLY.iter().any(|(k, _)| k == p)) else {
            errors.push(format!(
                "predicate_id fuera del catálogo cerrado: {}",
                raw.get("predicate_id")
                    .map_or("undefined".to_string(), |v| format!("{v:?}"))
            ));
            continue;
        };
        if claimed.iter().any(|(k, _)| *k == pid) {
            errors.push(format!("predicate_id duplicado: {pid}"));
            continue;
        }
        let p = raw.get("parameters");
        let Some(p) = p.filter(|v| v.is_object()) else {
            errors.push(format!("claim {pid}: parameters debe ser un objeto"));
            continue;
        };
        match pid.as_str() {
            "HASH_MATCH" | "FILE_SIZE" | "SCHEMA_VALID" => {
                if let Some(u) = first_unknown_field(p, &[]) {
                    errors.push(format!("claim {pid}: parámetro no permitido «{u}»"));
                }
            }
            "TIME_BOUND" => {
                if let Some(u) = first_unknown_field(p, &["not_before", "not_after"]) {
                    errors.push(format!("claim TIME_BOUND: parámetro no permitido «{u}»"));
                } else if !is_iso(p.get("not_before"))
                    || !is_iso(p.get("not_after"))
                    || !js_str_lt(p.get("not_before"), p.get("not_after"))
                {
                    errors.push(
                        "claim TIME_BOUND: se exige not_before < not_after en ISO-8601 UTC"
                            .to_string(),
                    );
                }
            }
            "MULTI_SIG" => {
                if let Some(u) = first_unknown_field(p, &["min_signatures", "required_roles"]) {
                    errors.push(format!("claim MULTI_SIG: parámetro no permitido «{u}»"));
                } else {
                    let min_ok = p
                        .get("min_signatures")
                        .and_then(JsonValue::as_f64)
                        .is_some_and(|n| {
                            crate::json::is_safe_integer(n) && (2.0..=8.0).contains(&n)
                        });
                    if !min_ok {
                        errors.push(
                            "claim MULTI_SIG: min_signatures debe ser un entero 2..8".to_string(),
                        );
                    }
                    match p.get("required_roles").and_then(JsonValue::as_array) {
                        None => errors.push(
                            "claim MULTI_SIG: required_roles no puede estar vacío".to_string(),
                        ),
                        Some(roles) if roles.is_empty() => errors.push(
                            "claim MULTI_SIG: required_roles no puede estar vacío".to_string(),
                        ),
                        Some(roles) => {
                            let mut seen: Vec<String> = Vec::new();
                            for r in roles {
                                if !matches!(r, v if v.str_eq("TENANT_OWNER") || v.str_eq("TENANT_ATTESTER"))
                                {
                                    errors.push(format!("claim MULTI_SIG: rol no admitido {r:?}"));
                                }
                                let rs = r.as_str().unwrap_or_default();
                                if seen.contains(&rs) {
                                    errors.push(
                                        "claim MULTI_SIG: required_roles duplicado".to_string(),
                                    );
                                }
                                seen.push(rs);
                            }
                            if let Some(min) = p.get("min_signatures").and_then(JsonValue::as_f64)
                                && crate::json::is_safe_integer(min)
                                && (min as usize) < roles.len()
                            {
                                errors.push(
                                    "claim MULTI_SIG: min_signatures menor que los roles exigidos"
                                        .to_string(),
                                );
                            }
                        }
                    }
                }
            }
            "TEST_SUITE_PASS" => {
                if let Some(u) = first_unknown_field(p, &["report_digest"]) {
                    errors.push(format!(
                        "claim TEST_SUITE_PASS: parámetro no permitido «{u}»"
                    ));
                } else if !is_digest(p.get("report_digest")) {
                    errors.push(
                        "claim TEST_SUITE_PASS: report_digest debe ser una huella de 256 hex"
                            .to_string(),
                    );
                }
            }
            _ => {}
        }
        claimed.push((pid, p.clone()));
    }
    ClaimsJudgment { errors, claimed }
}

/* ------------------------------------------------------------------ */
/* Árbol de evidencias §8                                              */
/* ------------------------------------------------------------------ */

fn att_leaf_hash(commitment_hex: &str) -> Option<String> {
    let bytes = hex_decode_strict(commitment_hex)?;
    if bytes.len() != 128 {
        return None;
    }
    let mut data = vec![0u8];
    data.extend_from_slice(&bytes);
    Some(mt_dual_1024(&data, None))
}

fn att_node_hash(left_hex: &str, right_hex: &str) -> Option<String> {
    let l = hex_decode_strict(left_hex)?;
    let r = hex_decode_strict(right_hex)?;
    if l.len() != 128 || r.len() != 128 {
        return None;
    }
    let mut data = vec![1u8];
    data.extend_from_slice(&l);
    data.extend_from_slice(&r);
    Some(mt_dual_1024(&data, None))
}

fn att_verify_inclusion(
    commitment_hex: &str,
    proof_raw: Option<&JsonValue>,
    expected_root: Option<&str>,
) -> Option<String> {
    let Some(proof) = proof_raw.filter(|p| p.is_object()) else {
        return Some("La prueba de inclusión no es un objeto".to_string());
    };
    let leaf_index = proof.get("leaf_index").and_then(JsonValue::as_safe_int);
    let tree_size = proof.get("tree_size").and_then(JsonValue::as_safe_int);
    let audit_path = proof.get("audit_path").and_then(JsonValue::as_array);
    let (Some(li), Some(mut size), Some(path)) = (leaf_index, tree_size, audit_path) else {
        return Some(
            "La prueba de inclusión no declara leaf_index/tree_size/audit_path válidos".to_string(),
        );
    };
    if li < 0 || li >= size {
        return Some("leaf_index fuera del tamaño del árbol declarado".to_string());
    }
    let Some(leaf0) = att_leaf_hash(commitment_hex) else {
        return Some("El compromiso del registro no es una huella de 128 bytes".to_string());
    };
    let mut acc = leaf0;
    let mut idx = li;
    let mut p = 0usize;
    while size > 1 {
        let sibling_exists = if idx % 2 == 0 { idx + 1 < size } else { true };
        if sibling_exists {
            let sib = path.get(p).and_then(JsonValue::as_str);
            p += 1;
            let Some(sib) = sib else {
                return Some(
                    "El camino de auditoría se agota antes de llegar a la raíz".to_string(),
                );
            };
            let next = if idx % 2 == 0 {
                att_node_hash(&acc, &sib)
            } else {
                att_node_hash(&sib, &acc)
            };
            let Some(next) = next else {
                return Some(
                    "Un hash del camino de auditoría no es una huella de 128 bytes".to_string(),
                );
            };
            acc = next;
        }
        idx /= 2;
        size = (size + 1) / 2;
    }
    if p != path.len() {
        return Some("El camino de auditoría trae hashes sobrantes".to_string());
    }
    if Some(acc.as_str()) != expected_root {
        return Some(
            "La raíz recalculada desde la hoja y el camino NO coincide con la raíz del checkpoint"
                .to_string(),
        );
    }
    None
}

/// Mensaje firmado §6.2.
fn att_signing_message(chain_id: &str, context: &str, manifest_digest_hex: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"MT-SIGNED-STATEMENT-V1");
    out.push(0);
    out.extend_from_slice(chain_id.as_bytes());
    out.push(0);
    out.extend_from_slice(context.as_bytes());
    out.push(0);
    out.extend_from_slice(manifest_digest_hex.as_bytes());
    out
}

fn role_context(role: &str) -> Option<&'static str> {
    match role {
        "TENANT_OWNER" => Some("MT-EVIDENCE-OWNER-V1"),
        "TENANT_ATTESTER" => Some("MT-EVIDENCE-ATTESTER-V1"),
        _ => None,
    }
}

fn role_purpose(role: &str) -> Option<&'static str> {
    match role {
        "TENANT_OWNER" => Some("TENANT_OWNER_SIGNING"),
        "TENANT_ATTESTER" => Some("TENANT_ATTESTER_SIGNING"),
        _ => None,
    }
}

/* ------------------------------------------------------------------ */
/* Bloques                                                             */
/* ------------------------------------------------------------------ */

fn block_core_bytes(block: &JsonValue) -> Result<Vec<u8>, crate::json::JsonError> {
    let mut pairs: Vec<(String, JsonValue)> = vec![
        (
            "block_number".to_string(),
            block
                .get("block_number")
                .cloned()
                .unwrap_or(JsonValue::Null),
        ),
        (
            "brick_number".to_string(),
            block
                .get("brick_number")
                .cloned()
                .unwrap_or(JsonValue::Null),
        ),
        (
            "payload".to_string(),
            block.get("payload").cloned().unwrap_or(JsonValue::Null),
        ),
        (
            "prev_hash".to_string(),
            block.get("prev_hash").cloned().unwrap_or(JsonValue::Null),
        ),
    ];
    if let Some(anchor) = block.get("oplog_anchor") {
        pairs.push(("oplog_anchor".to_string(), anchor.clone()));
    }
    canonical_bytes(&JsonValue::object(pairs))
}

fn block_transition(block: &JsonValue) -> JsonValue {
    let number = block
        .get("block_number")
        .cloned()
        .unwrap_or(JsonValue::Null);
    JsonValue::object(vec![
        ("chain_id".to_string(), JsonValue::string(CHAIN_ID)),
        (
            "kind".to_string(),
            JsonValue::string(if crate::json::num_eq(Some(&number), 0) {
                "GENESIS"
            } else {
                "MINT_BRICK"
            }),
        ),
        ("sequence".to_string(), number),
        (
            "prev_state".to_string(),
            block.get("prev_hash").cloned().unwrap_or(JsonValue::Null),
        ),
        (
            "transition_hash".to_string(),
            block.get("block_hash").cloned().unwrap_or(JsonValue::Null),
        ),
    ])
}

fn canonical_eq(a: &JsonValue, b: &JsonValue) -> bool {
    matches!(
        (canonicalize(a), canonicalize(b)),
        (Ok(x), Ok(y)) if x == y
    )
}

/* ------------------------------------------------------------------ */
/* El juicio                                                           */
/* ------------------------------------------------------------------ */

/// Juicio completo de un paquete `MT-ATTESTATION-PROOF-1`.
#[must_use]
pub fn verify_attestation_proof(
    pkg: &JsonValue,
    _prims: &dyn MtPrimitives,
    anchors: &TrustAnchors,
) -> Judgment {
    let mut components = Components::default();
    let mut errors: Vec<String> = Vec::new();
    macro_rules! fail {
        ($name:expr, $msg:expr) => {{
            let m: String = $msg;
            components.set($name, ComponentStatus::Fail, Some(m.clone()));
            errors.push(format!("{}: {}", $name, m));
        }};
    }
    macro_rules! missing {
        ($name:expr, $msg:expr) => {{
            let m: String = $msg;
            components.set($name, ComponentStatus::Missing, Some(m.clone()));
            errors.push(format!("{}: {}", $name, m));
        }};
    }

    let mut predicates: BTreeMap<String, PredicateResult> = BTreeMap::new();
    for (id, _) in PREDICATE_PROVES_ONLY {
        predicates.insert(
            id.to_string(),
            PredicateResult {
                status: PredicateStatus::NotChecked,
                proves_only: proves_only(id),
                detail: "No evaluado".to_string(),
            },
        );
    }
    predicates.insert(
        "CURRENT_STATE_UNKNOWN".to_string(),
        PredicateResult {
            status: PredicateStatus::NotChecked,
            proves_only: proves_only("CURRENT_STATE_UNKNOWN"),
            detail: "Declaración obligatoria (§10.1): este juicio es sobre el paquete y su ancla, no sobre el estado actual del registro".to_string(),
        },
    );
    macro_rules! set_predicate {
        ($id:expr, $status:expr, $detail:expr) => {{
            predicates.insert(
                $id.to_string(),
                PredicateResult {
                    status: $status,
                    proves_only: proves_only($id),
                    detail: $detail,
                },
            );
        }};
    }

    if !pkg.is_object() {
        components.set(
            "format",
            ComponentStatus::Fail,
            Some("El paquete no es un objeto JSON".to_string()),
        );
        return Judgment {
            verdict: Verdict::NotVerifiable,
            components: components.all,
            errors: vec!["El paquete no es un objeto JSON".to_string()],
            predicates,
            attribution: None,
        };
    }
    // verify_package ya despachó por format; aquí se refleja el orden TS.
    components.set("format", ComponentStatus::Ok, None);

    match pkg.get("chain_id") {
        None => missing!("chain_id", "El paquete no declara chain_id".to_string()),
        Some(v) if !v.str_eq(CHAIN_ID) => {
            fail!("chain_id", format!("Cadena inesperada: {v:?}"));
        }
        Some(_) => components.set("chain_id", ComponentStatus::Ok, None),
    }

    // --- Presencia de piezas ---
    let manifest_raw = pkg.get("manifest");
    let claims_raw = pkg.get("claims");
    let sig_set_raw = pkg.get("signature_set");
    let registry_raw = pkg.get("key_registry");
    let artifact_raw = pkg.get("artifact");
    let evidence_raw = pkg.get("evidence");
    let audit_raw = pkg.get("audit_trail");
    let chain_ev_raw = pkg.get("chain_evidence");
    if !manifest_raw.is_some_and(JsonValue::is_object) {
        missing!(
            "manifest_schema",
            "El paquete no trae el manifiesto".to_string()
        );
    }
    if !claims_raw.is_some_and(JsonValue::is_array) {
        missing!("claims", "El paquete no trae las claims".to_string());
    }
    if !sig_set_raw.is_some_and(JsonValue::is_object) {
        missing!(
            "signature_set",
            "El paquete no trae el conjunto de firmas".to_string()
        );
    }
    if !registry_raw.is_some_and(JsonValue::is_array) {
        missing!(
            "key_registry",
            "El paquete no trae la instantánea del registro de claves".to_string()
        );
    }
    if !artifact_raw.is_some_and(JsonValue::is_object) {
        missing!(
            "artifact_digest",
            "El paquete no trae la sección del artefacto".to_string()
        );
    }
    if !evidence_raw.is_some_and(JsonValue::is_object) {
        missing!(
            "record_commitment",
            "El paquete no trae la sección de evidencia".to_string()
        );
    }
    if !audit_raw.is_some_and(JsonValue::is_array) {
        missing!(
            "audit_trail",
            "El paquete no trae el rastro de auditoría del registro".to_string()
        );
    }
    let chain_ev_complete = chain_ev_raw.is_some_and(|ce| {
        ce.is_object()
            && ce.get("genesis").is_some_and(JsonValue::is_object)
            && ce.get("blocks").is_some_and(JsonValue::is_array)
            && ce
                .get("validator_manifest")
                .is_some_and(JsonValue::is_object)
            && ce.get("manifest_chain").is_some_and(JsonValue::is_object)
    });
    if !chain_ev_complete {
        missing!(
            "validator_manifest_chain",
            "El paquete no trae la evidencia de cadena completa (génesis, bloques, manifiesto y cadena de manifiestos): MT-ATTESTATION-PROOF-1 la exige incrustada".to_string()
        );
    }
    if components.has_missing() {
        return Judgment {
            verdict: if components.has_fail() {
                Verdict::Invalid
            } else {
                Verdict::Incomplete
            },
            components: components.all,
            errors,
            predicates,
            attribution: None,
        };
    }
    // La puerta de presencia (has_missing) ya garantizó que todas las
    // secciones existen con su forma; el `unwrap_or(Null)` es la guarda
    // defensiva sin unwrap para el camino inalcanzable.
    let manifest = manifest_raw.cloned().unwrap_or(JsonValue::Null);
    let evidence = evidence_raw.cloned().unwrap_or(JsonValue::Null);
    let artifact = artifact_raw.cloned().unwrap_or(JsonValue::Null);
    let chain_ev = chain_ev_raw.cloned().unwrap_or(JsonValue::Null);
    let claims_list = claims_raw.cloned().unwrap_or(JsonValue::Null);
    let registry_list = registry_raw.cloned().unwrap_or(JsonValue::Null);
    let sig_set = sig_set_raw.cloned().unwrap_or(JsonValue::Null);
    let audit_list = audit_raw.cloned().unwrap_or(JsonValue::Null);

    // --- Manifiesto ---
    let manifest_errors = judge_manifest(&manifest);
    if manifest_errors.is_empty() {
        components.set("manifest_schema", ComponentStatus::Ok, None);
    } else {
        fail!("manifest_schema", manifest_errors.join("; "));
    }
    let manifest_canonical_recomputed = canonicalize(&manifest).ok();
    match (
        pkg.get("manifest_canonical").and_then(JsonValue::as_str),
        &manifest_canonical_recomputed,
    ) {
        (Some(declared), Some(recomputed)) if declared == *recomputed => {
            components.set("manifest_canonical", ComponentStatus::Ok, None);
        }
        (Some(_), Some(_)) => {
            fail!(
                "manifest_canonical",
                "La forma canónica JCS recalculada NO coincide byte a byte con la declarada en el paquete".to_string()
            );
        }
        _ => {
            fail!(
                "manifest_canonical",
                "El paquete no trae la forma canónica declarada o el manifiesto no se puede canonicalizar".to_string()
            );
        }
    }
    let manifest_digest: Option<String> = manifest_canonical_recomputed
        .as_ref()
        .map(|s| h_mt("MT:MANIFEST:V1", s.as_bytes()));

    // --- Claims ---
    let claims_judgment = judge_claims(Some(&claims_list));
    if claims_judgment.errors.is_empty() {
        components.set("claims", ComponentStatus::Ok, None);
    } else {
        fail!("claims", claims_judgment.errors.join("; "));
    }
    let claims_commitment: Option<String> = canonical_bytes(&claims_list)
        .ok()
        .map(|b| h_mt("MT:CLAIMS:V1", &b));
    if claims_commitment.is_none()
        || manifest.get("claims_digest").and_then(JsonValue::as_str) != claims_commitment
    {
        fail!(
            "claims",
            "El compromiso de claims recalculado NO coincide con claims_digest del manifiesto"
                .to_string()
        );
    }

    // --- Registro de claves ---
    let mut registry: Vec<(String, JsonValue)> = Vec::new();
    let mut registry_ok = true;
    if let Some(entries) = registry_list.as_array() {
        for (i, entry) in entries.iter().enumerate() {
            if !entry.is_object() {
                fail!(
                    "key_registry",
                    format!("La entrada {i} del registro no es un objeto")
                );
                registry_ok = false;
                continue;
            }
            if let Some(u) = first_unknown_field(entry, KEY_REGISTRY_FIELDS) {
                fail!(
                    "key_registry",
                    format!("La entrada {i} del registro trae el campo no permitido «{u}»")
                );
                registry_ok = false;
                continue;
            }
            let key_id = entry.get("key_id").and_then(JsonValue::as_str);
            if key_id.is_none() || registry.iter().any(|(k, _)| Some(k) == key_id.as_ref()) {
                fail!(
                    "key_registry",
                    format!("key_id duplicado o inválido en la entrada {i}")
                );
                registry_ok = false;
                continue;
            }
            let key_id = key_id.unwrap_or_default();
            if entry.get("tenant_ref") != manifest.get("tenant_ref") {
                fail!(
                    "key_registry",
                    format!("La clave {key_id} no declara el tenant_ref del manifiesto")
                );
                registry_ok = false;
            }
            if !matches!(entry.get("algorithm"), Some(v) if v.str_eq("ML-DSA-87")) {
                fail!("key_registry", format!("La clave {key_id} no es ML-DSA-87"));
                registry_ok = false;
            }
            if !matches!(entry.get("purpose"), Some(v) if v.str_eq("TENANT_OWNER_SIGNING") || v.str_eq("TENANT_ATTESTER_SIGNING"))
            {
                fail!(
                    "key_registry",
                    format!("La clave {key_id} declara un propósito fuera de la capa de tenants")
                );
                registry_ok = false;
            }
            let public_key = entry.get("public_key").and_then(JsonValue::as_str);
            if public_key
                .as_ref()
                .is_none_or(|pk| !is_ml_dsa_87_public_key(pk))
            {
                fail!(
                    "key_registry",
                    format!("La clave pública de {key_id} no tiene la forma ML-DSA-87")
                );
                registry_ok = false;
            }
            let pub_bytes = public_key
                .as_ref()
                .map(|pk| b64_decode_lenient(pk))
                .unwrap_or_default();
            let fingerprint = h_mt("MT:KEY:V1", &pub_bytes);
            if entry
                .get("key_fingerprint")
                .and_then(JsonValue::as_str)
                .as_deref()
                != Some(fingerprint.as_str())
            {
                fail!(
                    "key_registry",
                    format!("La huella de la clave {key_id} no reproduce desde su clave pública")
                );
                registry_ok = false;
            }
            if key_id != format!("key_{}", &fingerprint[..24]) {
                fail!(
                    "key_registry",
                    format!("El key_id de {key_id} no deriva de su huella")
                );
                registry_ok = false;
            }
            let core = JsonValue::object(vec![
                (
                    "format".to_string(),
                    JsonValue::string("MT-KEY-REGISTRATION-1"),
                ),
                (
                    "tenant_ref".to_string(),
                    entry.get("tenant_ref").cloned().unwrap_or(JsonValue::Null),
                ),
                (
                    "public_key".to_string(),
                    entry.get("public_key").cloned().unwrap_or(JsonValue::Null),
                ),
                (
                    "purpose".to_string(),
                    entry.get("purpose").cloned().unwrap_or(JsonValue::Null),
                ),
                (
                    "key_fingerprint".to_string(),
                    JsonValue::string(&fingerprint),
                ),
            ]);
            let core_bytes = canonical_bytes(&core).ok();
            let statement_digest: Option<String> = core_bytes
                .as_ref()
                .map(|b| h_mt("MT:KEY-REGISTRATION:V1", b));
            if statement_digest.is_none()
                || entry
                    .get("registration_statement_digest")
                    .and_then(JsonValue::as_str)
                    != statement_digest
            {
                fail!(
                    "key_registry",
                    format!("La huella de la declaración de registro de {key_id} no reproduce")
                );
                registry_ok = false;
            }
            let pop = att_b64url(entry.get("pop_signature_b64u"));
            let pop_ok = match (&pop, &core_bytes, &public_key) {
                (Some(p), Some(bytes), Some(pk)) if p.len() == 4627 => {
                    verify_ml_dsa_87_raw(pk, bytes, p)
                }
                _ => false,
            };
            if !pop_ok {
                fail!(
                    "key_registry",
                    format!("La prueba de posesión de la clave {key_id} no verifica (§13.3)")
                );
                registry_ok = false;
            }
            registry.push((key_id, entry.clone()));
        }
    }
    if registry_ok && !components.has_fail_named("key_registry") {
        components.set("key_registry", ComponentStatus::Ok, None);
    }
    let registry_get =
        |id: &str| -> Option<&JsonValue> { registry.iter().find(|(k, _)| k == id).map(|(_, v)| v) };

    // --- Conjunto de firmas ---
    let signer_set_digest: Option<String>;
    let mut distinct_pubs: Vec<String> = Vec::new();
    let mut roles_present: Vec<String> = Vec::new();
    let mut signatures_all_valid = false;
    {
        let mut errs: Vec<String> = Vec::new();
        if let Some(u) = first_unknown_field(
            &sig_set,
            &["format", "record_id", "manifest_digest", "signatures"],
        ) {
            errs.push(format!("MT-SIGNATURE-SET-1: campo no permitido «{u}»"));
        }
        if !matches!(sig_set.get("format"), Some(v) if v.str_eq("MT-SIGNATURE-SET-1")) {
            errs.push("format debe ser MT-SIGNATURE-SET-1".to_string());
        }
        if sig_set.get("record_id") != manifest.get("record_id")
            || sig_set.get("record_id") != pkg.get("record_id")
        {
            errs.push(
                "signature_set.record_id no coincide con el manifiesto ni con el paquete"
                    .to_string(),
            );
        }
        if manifest_digest.is_none()
            || sig_set.get("manifest_digest").and_then(JsonValue::as_str) != manifest_digest
        {
            errs.push(
                "signature_set.manifest_digest no coincide con la huella recalculada del manifiesto"
                    .to_string(),
            );
        }
        match sig_set.get("signatures").and_then(JsonValue::as_array) {
            Some(sigs) if !sigs.is_empty() && sigs.len() <= 8 => {
                let mut seen_keys: Vec<String> = Vec::new();
                for sig in sigs {
                    if !sig.is_object() {
                        errs.push("Cada firma debe ser un objeto".to_string());
                        continue;
                    }
                    if let Some(u) = first_unknown_field(sig, SIGNATURE_FIELDS) {
                        errs.push(format!("firma: campo no permitido «{u}»"));
                        continue;
                    }
                    let signer = sig.get("signer_key_id").and_then(JsonValue::as_str);
                    if signer.is_none() || seen_keys.iter().any(|k| Some(k) == signer.as_ref()) {
                        errs.push(format!(
                            "Clave firmante duplicada o inválida: {:?}",
                            sig.get("signer_key_id")
                        ));
                        continue;
                    }
                    let signer = signer.unwrap_or_default();
                    seen_keys.push(signer.clone());
                    let role = sig.get("role").and_then(JsonValue::as_str);
                    if role.as_deref() != Some("TENANT_OWNER")
                        && role.as_deref() != Some("TENANT_ATTESTER")
                    {
                        errs.push(format!("Rol no admitido: {:?}", sig.get("role")));
                        continue;
                    }
                    let role = role.unwrap_or_default();
                    if sig.get("context").and_then(JsonValue::as_str).as_deref()
                        != role_context(&role)
                    {
                        errs.push(format!(
                            "El contexto de {role} debe ser {}",
                            role_context(&role).unwrap_or("")
                        ));
                        continue;
                    }
                    if !is_iso(sig.get("signed_at")) {
                        errs.push("signed_at debe ser ISO-8601 UTC".to_string());
                        continue;
                    }
                    let Some(key) = registry_get(&signer) else {
                        errs.push(format!(
                            "Clave firmante ausente de la instantánea del registro: {signer}"
                        ));
                        continue;
                    };
                    let key = key.clone();
                    if !matches!(key.get("status"), Some(v) if v.str_eq("ACTIVE")) {
                        errs.push(format!(
                            "La clave {signer} no figura ACTIVE en la instantánea ({:?})",
                            key.get("status")
                        ));
                        continue;
                    }
                    if key.get("purpose").and_then(JsonValue::as_str).as_deref()
                        != role_purpose(&role)
                    {
                        errs.push(format!(
                            "La clave {signer} tiene propósito {:?} y no puede firmar con rol {role}",
                            key.get("purpose")
                        ));
                        continue;
                    }
                    let key_pub = key.get("public_key").and_then(JsonValue::as_str);
                    if key_pub
                        .as_ref()
                        .is_some_and(|pk| distinct_pubs.contains(pk))
                    {
                        errs.push("Dos entradas firman con la misma clave pública".to_string());
                        continue;
                    }
                    let sig_bytes = att_b64url(sig.get("signature_b64u"));
                    let Some(sig_bytes) = sig_bytes.filter(|b| b.len() == 4627) else {
                        errs.push(format!(
                            "La firma de {signer} no es base64url estricto de 4627 bytes"
                        ));
                        continue;
                    };
                    let ok = match (&manifest_digest, &key_pub) {
                        (Some(md), Some(pk)) => verify_ml_dsa_87_raw(
                            pk,
                            &att_signing_message(
                                CHAIN_ID,
                                sig.get("context")
                                    .and_then(JsonValue::as_str)
                                    .as_deref()
                                    .unwrap_or(""),
                                md,
                            ),
                            &sig_bytes,
                        ),
                        _ => false,
                    };
                    if !ok {
                        errs.push(format!(
                            "La firma de {signer} NO verifica sobre el manifiesto"
                        ));
                        continue;
                    }
                    if let Some(pk) = &key_pub {
                        distinct_pubs.push(pk.clone());
                    }
                    roles_present.push(role);
                }
                signatures_all_valid = errs.is_empty();
            }
            _ => {
                errs.push("signatures debe ser un array de 1..8 firmas".to_string());
            }
        }
        signer_set_digest = canonical_bytes(&sig_set)
            .ok()
            .map(|b| h_mt("MT:SIGNER-SET:V1", &b));
        if errs.is_empty() {
            components.set("signature_set", ComponentStatus::Ok, None);
        } else {
            fail!("signature_set", errs.join("; "));
        }
    }

    // --- Artefacto ---
    let mut artifact_bytes: Option<Vec<u8>> = None;
    {
        let mut errs: Vec<String> = Vec::new();
        if artifact.get("artifact_id") != manifest.get("artifact_id") {
            errs.push("artifact.artifact_id no coincide con el manifiesto".to_string());
        }
        if artifact.get("confidentiality") != manifest.get("confidentiality") {
            errs.push("artifact.confidentiality no coincide con el manifiesto".to_string());
        }
        if artifact.get("media_type") != manifest.get("artifact_media_type") {
            errs.push("artifact.media_type no coincide con el manifiesto".to_string());
        }
        if artifact.get("byte_length") != manifest.get("byte_length") {
            errs.push("artifact.byte_length no coincide con el manifiesto".to_string());
        }
        if artifact.get("content_b64u").is_some() {
            match att_b64url(artifact.get("content_b64u")) {
                None => errs.push("artifact.content_b64u no es base64url estricto".to_string()),
                Some(bytes) => artifact_bytes = Some(bytes),
            }
        }
        if !errs.is_empty() {
            fail!("artifact_digest", errs.join("; "));
        } else if let Some(bytes) = &artifact_bytes {
            if h_mt("MT:ARTIFACT:V1", bytes)
                != manifest
                    .get("artifact_digest")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
            {
                fail!(
                    "artifact_digest",
                    "La huella H_MT(MT:ARTIFACT:V1) de los bytes del paquete NO coincide con artifact_digest del manifiesto".to_string()
                );
            } else if bytes.len() as i64
                != manifest
                    .get("byte_length")
                    .and_then(JsonValue::as_safe_int)
                    .unwrap_or(-1)
            {
                fail!(
                    "artifact_digest",
                    "La longitud de los bytes no coincide con byte_length del manifiesto"
                        .to_string()
                );
            } else {
                components.set("artifact_digest", ComponentStatus::Ok, None);
            }
        } else if matches!(manifest.get("confidentiality"), Some(v) if v.str_eq("PUBLIC")) {
            missing!(
                "artifact_digest",
                "El manifiesto declara un artefacto PUBLIC pero el paquete no incluye sus bytes: HASH_MATCH no es acreditable".to_string()
            );
        } else {
            components.set(
                "artifact_digest",
                ComponentStatus::Skipped,
                Some(
                    "Artefacto PRIVATE: el paquete no incluye bytes (nunca salen del cliente); solo viaja la huella comprometida, cuya coherencia juzgan package_integrity y record_commitment"
                        .to_string(),
                ),
            );
        }
    }

    // --- Huella del paquete y compromiso del registro ---
    let package_digest: Option<String> =
        match (&manifest_digest, &claims_commitment, &signer_set_digest) {
            (Some(md), Some(cc), Some(ssd)) if is_digest(manifest.get("artifact_digest")) => {
                let obj = JsonValue::object(vec![
                    ("manifest_digest".to_string(), JsonValue::string(md)),
                    ("claims_commitment".to_string(), JsonValue::string(cc)),
                    (
                        "artifact_digest".to_string(),
                        manifest
                            .get("artifact_digest")
                            .cloned()
                            .unwrap_or(JsonValue::Null),
                    ),
                    ("signer_set_digest".to_string(), JsonValue::string(ssd)),
                ]);
                canonical_bytes(&obj)
                    .ok()
                    .map(|b| h_mt("MT:PACKAGE:V1", &b))
            }
            _ => None,
        };
    if package_digest.is_none()
        || pkg.get("package_digest").and_then(JsonValue::as_str) != package_digest
    {
        fail!(
            "package_integrity",
            "La huella del paquete recalculada (MT:PACKAGE:V1) NO coincide con la declarada"
                .to_string()
        );
    } else {
        components.set("package_integrity", ComponentStatus::Ok, None);
    }
    let record_commitment: Option<String> = match (&package_digest, &manifest_digest) {
        (Some(pd), Some(md))
            if evidence
                .get("client_sequence")
                .and_then(JsonValue::as_f64)
                .is_some_and(crate::json::is_safe_integer) =>
        {
            let obj = JsonValue::object(vec![
                (
                    "tenant_ref".to_string(),
                    manifest
                        .get("tenant_ref")
                        .cloned()
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "record_id".to_string(),
                    manifest
                        .get("record_id")
                        .cloned()
                        .unwrap_or(JsonValue::Null),
                ),
                ("manifest_digest".to_string(), JsonValue::string(md)),
                ("package_digest".to_string(), JsonValue::string(pd)),
                (
                    "client_sequence".to_string(),
                    evidence
                        .get("client_sequence")
                        .cloned()
                        .unwrap_or(JsonValue::Null),
                ),
            ]);
            canonical_bytes(&obj).ok().map(|b| h_mt("MT:RECORD:V1", &b))
        }
        _ => None,
    };
    if record_commitment.is_none()
        || evidence
            .get("record_commitment")
            .and_then(JsonValue::as_str)
            != record_commitment
    {
        fail!(
            "record_commitment",
            "El compromiso del registro recalculado (MT:RECORD:V1) NO coincide con el declarado en la sección de evidencia".to_string()
        );
    } else {
        components.set("record_commitment", ComponentStatus::Ok, None);
    }

    // --- Checkpoint e inclusión ---
    let checkpoint_raw = evidence.get("checkpoint");
    let qc_raw = evidence.get("checkpoint_qc");
    let mut checkpoint: Option<JsonValue> = None;
    let mut checkpoint_digest: Option<String> = None;
    match checkpoint_raw {
        None | Some(JsonValue::Null) => {
            missing!(
                "checkpoint",
                "El paquete no trae checkpoint: el registro está aceptado en el registro de evidencias pero aún no certificado (la historia D04 exige el checkpoint para el veredicto completo)".to_string()
            );
            components.set(
                "checkpoint_finality",
                ComponentStatus::Skipped,
                Some("Sin checkpoint no hay QC que juzgar".to_string()),
            );
            components.set(
                "checkpoint_archive",
                ComponentStatus::Skipped,
                Some("Sin checkpoint no hay firma de archivo que juzgar".to_string()),
            );
            missing!(
                "evidence_inclusion",
                "Sin checkpoint no hay raíz contra la que juzgar la inclusión".to_string()
            );
        }
        Some(c) if !c.is_object() => {
            fail!(
                "checkpoint",
                "La sección checkpoint no es un objeto".to_string()
            );
        }
        Some(c) => {
            let c = c.clone();
            checkpoint = Some(c.clone());
            if let Some(u) = first_unknown_field(&c, CHECKPOINT_FIELDS) {
                fail!(
                    "checkpoint",
                    format!("MT-CHECKPOINT-1: campo no permitido «{u}» (esquema cerrado)")
                );
            }
            if !matches!(c.get("checkpoint_version"), Some(v) if v.str_eq("MT-CHECKPOINT-1")) {
                fail!(
                    "checkpoint",
                    "checkpoint_version debe ser MT-CHECKPOINT-1".to_string()
                );
            }
            if !matches!(c.get("network_id"), Some(v) if v.str_eq("testnet"))
                || !matches!(c.get("chain_id"), Some(v) if v.str_eq(CHAIN_ID))
            {
                fail!(
                    "checkpoint",
                    "El checkpoint no es de la testnet de este paquete".to_string()
                );
            }
            if !c
                .get("checkpoint_seq")
                .and_then(JsonValue::as_f64)
                .is_some_and(|n| crate::json::is_safe_integer(n) && n >= 1.0)
            {
                fail!(
                    "checkpoint",
                    "checkpoint_seq debe ser un entero ≥ 1".to_string()
                );
            }
            if !c
                .get("evidence_tree_size")
                .and_then(JsonValue::as_f64)
                .is_some_and(|n| crate::json::is_safe_integer(n) && n >= 1.0)
            {
                fail!(
                    "checkpoint",
                    "evidence_tree_size debe ser un entero ≥ 1".to_string()
                );
            }
            if !is_digest(c.get("evidence_tree_root")) {
                fail!(
                    "checkpoint",
                    "evidence_tree_root debe ser una huella de 256 hex".to_string()
                );
            }
            if !is_digest(c.get("previous_checkpoint_digest")) {
                fail!(
                    "checkpoint",
                    "previous_checkpoint_digest debe ser una huella de 256 hex".to_string()
                );
            }
            if !c
                .get("tip_block_height")
                .and_then(JsonValue::as_f64)
                .is_some_and(|n| crate::json::is_safe_integer(n) && n >= 0.0)
            {
                fail!("checkpoint", "tip_block_height inválido".to_string());
            }
            if !is_digest(c.get("tip_block_hash")) {
                fail!(
                    "checkpoint",
                    "tip_block_hash debe ser una huella de 256 hex".to_string()
                );
            }
            if !is_digest(c.get("validator_set_id")) {
                fail!(
                    "checkpoint",
                    "validator_set_id debe ser H del manifiesto canónico vigente (256 hex)"
                        .to_string()
                );
            }
            if !is_iso(c.get("created_at")) {
                fail!(
                    "checkpoint",
                    "created_at del checkpoint debe ser ISO-8601 UTC".to_string()
                );
            }
            checkpoint_digest = canonical_bytes(&c)
                .ok()
                .map(|b| h_mt("MT:CHECKPOINT-EVIDENCE:V1", &b));
            if checkpoint_digest.is_none() {
                fail!(
                    "checkpoint",
                    "El checkpoint no se puede canonicalizar para recomputar su huella".to_string()
                );
            } else if !components.has_fail_named("checkpoint") {
                components.set("checkpoint", ComponentStatus::Ok, None);
            }
            let inclusion_err = match &record_commitment {
                None => {
                    Some("Sin compromiso recalculado no se puede juzgar la inclusión".to_string())
                }
                Some(rc) => att_verify_inclusion(
                    rc,
                    evidence.get("inclusion_proof"),
                    digest_of(c.get("evidence_tree_root")).as_deref(),
                ),
            };
            if let Some(e) = inclusion_err {
                fail!("evidence_inclusion", e);
            } else {
                let proof = evidence.get("inclusion_proof");
                if proof.and_then(|p| p.get("tree_size")) != c.get("evidence_tree_size")
                    || proof.and_then(|p| p.get("leaf_index")) != evidence.get("leaf_index")
                {
                    fail!(
                        "evidence_inclusion",
                        "La prueba de inclusión no declara el tamaño del checkpoint ni el leaf_index de la sección de evidencia".to_string()
                    );
                } else {
                    components.set("evidence_inclusion", ComponentStatus::Ok, None);
                }
            }
        }
    }

    // --- Evidencia de cadena ---
    let genesis = chain_ev.get("genesis").cloned().unwrap_or(JsonValue::Null);
    let blocks: Vec<JsonValue> = chain_ev
        .get("blocks")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let flat_manifest = chain_ev
        .get("validator_manifest")
        .cloned()
        .unwrap_or(JsonValue::Null);
    let section_raw = chain_ev
        .get("manifest_chain")
        .cloned()
        .unwrap_or(JsonValue::Null);
    let gp = genesis.get("payload").cloned().unwrap_or(JsonValue::Null);
    let genesis_ok = crate::json::num_eq(genesis.get("block_number"), 0)
        && matches!(genesis.get("brick_number"), Some(JsonValue::Null))
        && genesis
            .get("prev_hash")
            .and_then(JsonValue::as_str)
            .as_deref()
            == Some(ZERO_HASH_1024)
        && matches!(gp.get("schema"), Some(v) if v.str_eq("MT-GENESIS-1"))
        && matches!(gp.get("chain_id"), Some(v) if v.str_eq(CHAIN_ID))
        && matches!(gp.get("network"), Some(v) if v.str_eq("testnet"))
        && crate::json::num_eq(gp.get("supply"), 0);
    if genesis_ok {
        components.set("genesis", ComponentStatus::Ok, None);
    } else {
        fail!(
            "genesis",
            "El bloque génesis de la evidencia no tiene la forma esperada (bloque 0, testnet, suministro 0)".to_string()
        );
    }
    let fingerprint = pkg.get("constitution_fingerprint");
    if !is_digest(fingerprint) {
        missing!(
            "constitution_anchor",
            "El paquete no trae una huella constitucional MT-DUAL-1024".to_string()
        );
    } else if gp.get("constitution_fingerprint") != fingerprint {
        fail!(
            "constitution_anchor",
            "La huella constitucional del paquete no coincide con la anclada en el génesis"
                .to_string()
        );
    } else {
        components.set("constitution_anchor", ComponentStatus::Ok, None);
    }
    if !flat_manifest.is_object()
        || flat_manifest
            .get("validators")
            .is_none_or(|v| !v.is_array())
    {
        fail!(
            "validator_manifest",
            "La evidencia no trae un manifiesto plano de validadores utilizable".to_string()
        );
    } else {
        if !matches!(flat_manifest.get("format"), Some(v) if v.str_eq("MT-VALIDATOR-MANIFEST-1")) {
            fail!(
                "validator_manifest",
                "El manifiesto plano no es un MT-VALIDATOR-MANIFEST-1".to_string()
            );
        }
        if let Some(f) = first_unknown_field(&flat_manifest, VALIDATOR_MANIFEST_FIELDS) {
            fail!(
                "validator_manifest",
                schema_field_not_allowed_message("el manifiesto de validadores del paquete", &f)
            );
        }
        let mut seen_ids: Vec<String> = Vec::new();
        if let Some(validators) = flat_manifest
            .get("validators")
            .and_then(JsonValue::as_array)
        {
            for ve in validators {
                if let Some(id) = ve.get("validator_id").and_then(JsonValue::as_str) {
                    if seen_ids.contains(&id) {
                        fail!(
                            "validator_manifest",
                            format!("validator_id duplicado en el manifiesto: {id}")
                        );
                    }
                    seen_ids.push(id);
                }
            }
        }
        if !matches!(flat_manifest.get("chain_id"), Some(v) if v.str_eq(CHAIN_ID)) {
            fail!(
                "validator_manifest",
                "El manifiesto plano es de otra cadena".to_string()
            );
        } else if !crate::json::num_eq(flat_manifest.get("quorum"), 3)
            || flat_manifest
                .get("validators")
                .and_then(JsonValue::as_array)
                .is_none_or(|v| v.len() != 4)
        {
            fail!(
                "validator_manifest",
                format!(
                    "El manifiesto no declara 4 validadores con quórum 3 (quórum={:?}, n={})",
                    flat_manifest.get("quorum"),
                    flat_manifest
                        .get("validators")
                        .and_then(JsonValue::as_array)
                        .map_or(0, std::vec::Vec::len)
                )
            );
        }
        if !components.has_fail_named("validator_manifest") {
            components.set("validator_manifest", ComponentStatus::Ok, None);
        }
    }
    let chain_judgment: ManifestChainJudgment = judge_manifest_chain(
        &section_raw,
        CHAIN_ID,
        genesis
            .get("block_hash")
            .and_then(JsonValue::as_str)
            .as_deref(),
    );
    let mut flat_cross_failed = false;
    if chain_judgment.errors.is_empty() {
        components.set(
            "validator_manifest_chain",
            ComponentStatus::Ok,
            Some(
                "Cadena de manifiestos íntegra: bootstrap coherente, encadenamiento sin huecos, posesión y autorización de cada transición verificadas"
                    .to_string(),
            ),
        );
        if flat_manifest.is_object()
            && let Some(current) = &chain_judgment.current
            && !flat_matches_chained(&flat_manifest, current)
        {
            flat_cross_failed = true;
            fail!(
                "validator_manifest",
                format!(
                    "{VALIDATOR_MANIFEST_HASH_MISMATCH}: el manifiesto presentado no coincide con el manifiesto vigente de la cadena de manifiestos del paquete (H del vigente: {})",
                    chain_judgment.current_hash.as_deref().unwrap_or("")
                )
            );
        }
    } else {
        fail!("validator_manifest_chain", chain_judgment.errors.join("; "));
    }
    let validator_public_key = gp.get("validator_public_key").and_then(JsonValue::as_str);
    if validator_public_key.is_none() {
        missing!(
            "validator_signatures",
            "El génesis no declara la clave del validador firmante".to_string()
        );
    }
    let mut all_blocks: Vec<JsonValue> = vec![genesis.clone()];
    all_blocks.extend(blocks.iter().cloned());
    {
        let mut expected_brick: i64 = 1;
        for (i, block) in all_blocks.iter().enumerate() {
            if !crate::json::num_eq(block.get("block_number"), i as i64) {
                fail!(
                    "block_linkage",
                    format!(
                        "El bloque en posición {i} declara block_number={:?}",
                        block.get("block_number")
                    )
                );
            }
            if i > 0 && block.get("prev_hash") != all_blocks[i - 1].get("block_hash") {
                fail!(
                    "block_linkage",
                    format!("El bloque {i} no encadena con el anterior (prev_hash distinto)")
                );
            }
            let core_bytes = block_core_bytes(block).ok();
            match &core_bytes {
                None => {
                    fail!(
                        "block_fingerprints",
                        format!("El bloque {i} no se puede canonicalizar")
                    );
                }
                Some(bytes) => {
                    let recomputed = mt_dual_1024(bytes, Some(BLOCK_HASH_DOMAIN));
                    if block
                        .get("block_hash")
                        .and_then(JsonValue::as_str)
                        .as_deref()
                        != Some(recomputed.as_str())
                    {
                        fail!(
                            "block_fingerprints",
                            format!(
                                "La huella MT-DUAL-1024 del bloque {i} no coincide (contenido alterado)"
                            )
                        );
                    }
                }
            }
            if let Some(vpk) = &validator_public_key {
                let sig_ok = match &core_bytes {
                    Some(bytes) => verify_ml_dsa_87_raw(
                        vpk,
                        bytes,
                        &b64_decode_lenient(
                            block
                                .get("validator_signature")
                                .and_then(JsonValue::as_str)
                                .as_deref()
                                .unwrap_or(""),
                        ),
                    ),
                    None => false,
                };
                if !sig_ok {
                    fail!(
                        "validator_signatures",
                        format!("La firma ML-DSA-87 del bloque {i} no verifica")
                    );
                }
            }
            match block.get("finality") {
                None => {
                    fail!(
                        "finality_certificates",
                        format!("El bloque {i} no trae certificado de finalidad")
                    );
                }
                Some(fin) => {
                    let expected = block_transition(block);
                    if is_v2_certificate_shape(fin) {
                        if chain_judgment.errors.is_empty() {
                            let height = block
                                .get("block_number")
                                .and_then(JsonValue::as_safe_int)
                                .unwrap_or(0);
                            match chain_judgment.manifest_at_height(height) {
                                None => {
                                    fail!(
                                        "finality_certificates",
                                        format!(
                                            "El bloque {i} no tiene manifiesto en vigor en la cadena presentada"
                                        )
                                    );
                                }
                                Some(in_force) => {
                                    let v_errs = judge_v2_certificate(in_force, fin, &expected);
                                    if !v_errs.is_empty() {
                                        fail!(
                                            "finality_certificates",
                                            format!(
                                                "El certificado v2 del bloque {i} no verifica: {}",
                                                v_errs.join("; ")
                                            )
                                        );
                                    }
                                }
                            }
                        } else {
                            fail!(
                                "finality_certificates",
                                format!(
                                    "El bloque {i} trae un certificado MT-FINALITY-CERTIFICATE-2 pero la cadena de manifiestos del paquete no verifica"
                                )
                            );
                        }
                    } else {
                        if !canonical_eq(
                            &fin.get("transition").cloned().unwrap_or(JsonValue::Null),
                            &expected,
                        ) {
                            fail!(
                                "finality_certificates",
                                format!(
                                    "El certificado del bloque {i} no corresponde a su transición"
                                )
                            );
                        }
                        if chain_judgment.errors.is_empty()
                            && let Some(activation) = chain_judgment
                                .bootstrap
                                .as_ref()
                                .and_then(|b| b.get("finality_activation_height"))
                                .and_then(JsonValue::as_safe_int)
                        {
                            let height = block
                                .get("block_number")
                                .and_then(JsonValue::as_safe_int)
                                .unwrap_or(0);
                            if height >= activation {
                                fail!(
                                    "finality_certificates",
                                    format!(
                                        "El bloque {i} trae un certificado v1 en la altura {height}, tras la activación v2 ({activation}): se exige MT-FINALITY-CERTIFICATE-2"
                                    )
                                );
                            }
                        }
                        let height = block
                            .get("block_number")
                            .and_then(JsonValue::as_safe_int)
                            .unwrap_or(0);
                        let in_force = if chain_judgment.errors.is_empty() {
                            chain_judgment.manifest_at_height(height)
                        } else {
                            None
                        };
                        let effective =
                            in_force.map_or_else(|| flat_manifest.clone(), operational_manifest);
                        let vc = judge_v1_certificate(&effective, fin);
                        if !vc.valid {
                            fail!(
                                "finality_certificates",
                                format!(
                                    "El certificado del bloque {i} no alcanza o no verifica: {}",
                                    vc.errors.join("; ")
                                )
                            );
                        }
                    }
                }
            }
            if i > 0 {
                if !crate::json::num_eq(block.get("brick_number"), expected_brick) {
                    fail!(
                        "block_linkage",
                        format!(
                            "Ladrillo {:?} fuera de secuencia (se esperaba {expected_brick})",
                            block.get("brick_number")
                        )
                    );
                }
                expected_brick += 1;
            }
        }
        if !components.has_fail_named("block_linkage") {
            components.set("block_linkage", ComponentStatus::Ok, None);
        }
        if !components.has_fail_named("block_fingerprints") {
            components.set("block_fingerprints", ComponentStatus::Ok, None);
        }
        if validator_public_key.is_some() && !components.has_fail_named("validator_signatures") {
            components.set("validator_signatures", ComponentStatus::Ok, None);
        }
        if !components.has_fail_named("finality_certificates") {
            components.set("finality_certificates", ComponentStatus::Ok, None);
        }
    }
    let tip = all_blocks.last().cloned().unwrap_or(JsonValue::Null);
    if let Some(ck) = &checkpoint {
        if tip.get("block_number") != ck.get("tip_block_height")
            || tip.get("block_hash") != ck.get("tip_block_hash")
        {
            fail!(
                "chain_tip_binding",
                "La punta de la evidencia de cadena NO es el bloque ligado por el checkpoint (altura/hash distintos): el checkpoint no ancla esta cadena".to_string()
            );
        } else {
            components.set("chain_tip_binding", ComponentStatus::Ok, None);
        }
    } else {
        components.set(
            "chain_tip_binding",
            ComponentStatus::Skipped,
            Some("Sin checkpoint no hay punta ligada que contrastar".to_string()),
        );
    }

    // --- QC del checkpoint ---
    if let (Some(ck), Some(ck_digest)) = (&checkpoint, &checkpoint_digest) {
        if !qc_raw.is_some_and(JsonValue::is_object) {
            fail!(
                "checkpoint_finality",
                "El paquete trae checkpoint pero no su QC (MT-CHECKPOINT-QC-1)".to_string()
            );
            components.set(
                "checkpoint_archive",
                ComponentStatus::Skipped,
                Some("Sin QC no hay firma de archivo que juzgar".to_string()),
            );
        } else if let Some(qc) = qc_raw {
            if !matches!(qc.get("format"), Some(v) if v.str_eq("MT-CHECKPOINT-QC-1")) {
                fail!(
                    "checkpoint_finality",
                    "El QC no es un MT-CHECKPOINT-QC-1".to_string()
                );
            }
            if qc
                .get("checkpoint_digest")
                .and_then(JsonValue::as_str)
                .as_deref()
                != Some(ck_digest.as_str())
            {
                fail!(
                    "checkpoint_finality",
                    "El QC no declara la huella recalculada del checkpoint".to_string()
                );
            }
            if qc.get("validator_set_id") != ck.get("validator_set_id") {
                fail!(
                    "checkpoint_finality",
                    "El QC no declara el mismo conjunto de validadores que el checkpoint"
                        .to_string()
                );
            }
            let qc_digest: Option<String> = qc
                .get("finality_certificate")
                .and_then(|fc| canonical_bytes(fc).ok())
                .map(|b| h_mt("MT:CHECKPOINT-QC:V1", &b));
            if qc_digest.is_none()
                || qc
                    .get("finality_certificate_digest")
                    .and_then(JsonValue::as_str)
                    != qc_digest
            {
                fail!(
                    "checkpoint_finality",
                    "La huella del certificado de finalidad del QC no reproduce".to_string()
                );
            }
            let cert_raw = qc.get("finality_certificate");
            if !cert_raw.is_some_and(JsonValue::is_object)
                || !cert_raw
                    .and_then(|c| c.get("transition"))
                    .is_some_and(JsonValue::is_object)
            {
                fail!(
                    "checkpoint_finality",
                    "El QC no trae un certificado de finalidad con transición".to_string()
                );
            } else if let Some(cert) = cert_raw {
                let expected_descriptor = JsonValue::object(vec![
                    ("chain_id".to_string(), JsonValue::string(CHAIN_ID)),
                    (
                        "kind".to_string(),
                        JsonValue::string("MT-EVIDENCE-CHECKPOINT-1"),
                    ),
                    (
                        "sequence".to_string(),
                        ck.get("checkpoint_seq").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "prev_state".to_string(),
                        ck.get("previous_checkpoint_digest")
                            .cloned()
                            .unwrap_or(JsonValue::Null),
                    ),
                    ("transition_hash".to_string(), JsonValue::string(ck_digest)),
                ]);
                if !canonical_eq(
                    &cert.get("transition").cloned().unwrap_or(JsonValue::Null),
                    &expected_descriptor,
                ) {
                    fail!(
                        "checkpoint_finality",
                        "La transición del certificado del QC no es la transición del checkpoint (cadena, tipo MT-EVIDENCE-CHECKPOINT-1, secuencia, estado previo y huella deben coincidir)".to_string()
                    );
                }
                let idx = ck
                    .get("validator_set_id")
                    .and_then(JsonValue::as_str)
                    .and_then(|id| chain_judgment.hashes.iter().position(|h| *h == id));
                if !chain_judgment.errors.is_empty() {
                    fail!(
                        "checkpoint_finality",
                        "La cadena de manifiestos no verifica: no hay conjunto contra el que juzgar el QC".to_string()
                    );
                } else if idx.is_none() {
                    fail!(
                        "checkpoint_finality",
                        "El validator_set_id del checkpoint no es ningún manifiesto de la cadena presentada: el QC no procede del conjunto anclado".to_string()
                    );
                } else if let Some(idx) = idx {
                    let in_force = &chain_judgment.manifests[idx];
                    let vc = judge_v1_certificate(&operational_manifest(in_force), cert);
                    if !vc.valid {
                        fail!(
                            "checkpoint_finality",
                            format!(
                                "El certificado del QC no alcanza el quórum o no verifica: {}",
                                vc.errors.join("; ")
                            )
                        );
                    } else if !components.has_fail_named("checkpoint_finality") {
                        components.set(
                            "checkpoint_finality",
                            ComponentStatus::Ok,
                            Some(format!(
                                "Certificado de finalidad del checkpoint verificado contra el manifiesto anclado ({} firmantes distintos)",
                                vc.distinct_signers
                            )),
                        );
                    }
                }
            }
            match qc.get("archive_signature") {
                None => {
                    fail!(
                        "checkpoint_archive",
                        "El QC no trae la firma de archivo SLH-DSA".to_string()
                    );
                }
                Some(arch) if !arch.is_object() => {
                    fail!(
                        "checkpoint_archive",
                        "El QC no trae la firma de archivo SLH-DSA".to_string()
                    );
                }
                Some(arch) => {
                    if !matches!(arch.get("algorithm"), Some(v) if v.str_eq("SLH-DSA-SHAKE-256s"))
                        || !matches!(arch.get("context"), Some(v) if v.str_eq("MT-CHECKPOINT-ARCHIVE-V1"))
                    {
                        fail!(
                            "checkpoint_archive",
                            "La firma de archivo no declara SLH-DSA-SHAKE-256s / MT-CHECKPOINT-ARCHIVE-V1".to_string()
                        );
                    }
                    if !arch
                        .get("public_key")
                        .and_then(JsonValue::as_str)
                        .is_some_and(|pk| is_slh_dsa_shake_256s_public_key(&pk))
                    {
                        fail!(
                            "checkpoint_archive",
                            "La clave pública de archivo no tiene la forma SLH-DSA-SHAKE-256s"
                                .to_string()
                        );
                    }
                    let sig_bytes = att_b64url(arch.get("signature_b64u"));
                    match sig_bytes.filter(|b| b.len() == 29792) {
                        None => {
                            fail!(
                                "checkpoint_archive",
                                "La firma de archivo no es base64url estricto de 29792 bytes"
                                    .to_string()
                            );
                        }
                        Some(bytes) => {
                            let mut msg: Vec<u8> = Vec::new();
                            msg.extend_from_slice(b"MT-CHECKPOINT-ARCHIVE-V1");
                            msg.push(0);
                            msg.extend_from_slice(CHAIN_ID.as_bytes());
                            msg.push(0);
                            msg.extend_from_slice(ck_digest.as_bytes());
                            let pk = arch
                                .get("public_key")
                                .and_then(JsonValue::as_str)
                                .unwrap_or_default();
                            if !verify_slh_dsa_shake_256s_raw(&pk, &msg, &bytes) {
                                fail!(
                                    "checkpoint_archive",
                                    "La firma de archivo SLH-DSA NO verifica sobre la huella del checkpoint".to_string()
                                );
                            } else if !components.has_fail_named("checkpoint_archive") {
                                components.set("checkpoint_archive", ComponentStatus::Ok, None);
                            }
                        }
                    }
                }
            }
        }
    }

    // --- Anclas externas ---
    let mut initial_anchor_matched = false;
    let mut manifest_anchor_failed = false;
    let any_anchor = anchors.constitution_fingerprint.is_some()
        || anchors.genesis_hash.is_some()
        || anchors.initial_manifest_hash.is_some()
        || anchors.current_manifest_hash.is_some();
    if any_anchor {
        let mut anchor_failed = false;
        if let Some(expected) = &anchors.constitution_fingerprint
            && fingerprint.and_then(JsonValue::as_str).as_deref() != Some(expected.as_str())
        {
            fail!(
                "external_anchor",
                "La huella constitucional del paquete NO coincide con el ancla externa esperada"
                    .to_string()
            );
            anchor_failed = true;
        }
        if let Some(expected) = &anchors.genesis_hash
            && genesis
                .get("block_hash")
                .and_then(JsonValue::as_str)
                .as_deref()
                != Some(expected.as_str())
        {
            fail!(
                "external_anchor",
                "El hash del bloque génesis del paquete NO coincide con el ancla externa esperada"
                    .to_string()
            );
            anchor_failed = true;
        }
        if let Some(expected) = &anchors.initial_manifest_hash {
            if !chain_judgment.errors.is_empty() || chain_judgment.bootstrap.is_none() {
                fail!(
                    "validator_manifest_anchor",
                    format!(
                        "{VALIDATOR_MANIFEST_HASH_MISMATCH}: se aportó el ancla externa del manifiesto inicial pero la cadena de manifiestos del paquete no verifica"
                    )
                );
                anchor_failed = true;
                manifest_anchor_failed = true;
            } else if chain_judgment
                .bootstrap
                .as_ref()
                .and_then(|b| b.get("initial_manifest_hash"))
                .and_then(JsonValue::as_str)
                .as_deref()
                != Some(expected.as_str())
            {
                fail!(
                    "validator_manifest_anchor",
                    format!(
                        "{VALIDATOR_MANIFEST_HASH_MISMATCH}: el bootstrap de la cadena presentada no es el bootstrap publicado (su initial_manifest_hash no coincide con el ancla externa)"
                    )
                );
                anchor_failed = true;
                manifest_anchor_failed = true;
            } else if chain_judgment.hashes.first().map(String::as_str) != Some(expected.as_str()) {
                fail!(
                    "validator_manifest_anchor",
                    format!(
                        "{VALIDATOR_MANIFEST_HASH_MISMATCH}: H(M0) calculado desde el manifiesto inicial del paquete no coincide con el ancla externa publicada"
                    )
                );
                anchor_failed = true;
                manifest_anchor_failed = true;
            } else {
                components.set(
                    "validator_manifest_anchor",
                    ComponentStatus::Ok,
                    Some(
                        "Contraste exacto de este componente: el initial_manifest_hash declarado en el bootstrap presentado coincide con el ancla externa aportada, y H(M0), calculado desde el manifiesto inicial del paquete, coincide con ambos"
                            .to_string(),
                    ),
                );
                initial_anchor_matched = true;
            }
        }
        if let Some(expected) = &anchors.current_manifest_hash {
            if !chain_judgment.errors.is_empty() || chain_judgment.current_hash.is_none() {
                fail!(
                    "current_manifest_anchor",
                    format!(
                        "{VALIDATOR_MANIFEST_HASH_MISMATCH}: se aportó el ancla del manifiesto actual pero el paquete no trae una cadena de manifiestos válida"
                    )
                );
                anchor_failed = true;
                manifest_anchor_failed = true;
            } else if chain_judgment.current_hash.as_deref() != Some(expected.as_str()) {
                fail!(
                    "current_manifest_anchor",
                    format!(
                        "{VALIDATOR_MANIFEST_HASH_MISMATCH}: H del manifiesto vigente no coincide con el ancla actual aportada"
                    )
                );
                anchor_failed = true;
                manifest_anchor_failed = true;
            } else {
                components.set(
                    "current_manifest_anchor",
                    ComponentStatus::Ok,
                    Some("El manifiesto vigente coincide con el ancla actual aportada".to_string()),
                );
            }
        }
        if anchor_failed {
            fail!(
                "external_anchor",
                "Al menos una de las anclas externas aportadas NO coincide con el paquete (ver el componente específico)".to_string()
            );
        } else {
            components.set(
                "external_anchor",
                ComponentStatus::Ok,
                Some(
                    "El paquete coincide con todas las anclas externas aportadas (huella constitucional, hash del génesis y/o anclas de manifiesto)"
                        .to_string(),
                ),
            );
        }
    } else {
        components.set(
            "external_anchor",
            ComponentStatus::Skipped,
            Some(
                "SIN ANCLA EXTERNA: este veredicto prueba la consistencia INTERNA del paquete, no su autenticidad contra la cadena real (AUD-01). Aportar constitution_fingerprint, genesis_block_hash e initial_validator_manifest_hash publicados fuera del paquete permite contrastar la constitución, el génesis y la raíz de la cadena de manifiestos contra lo publicado."
                    .to_string(),
            ),
        );
    }
    if chain_judgment.errors.is_empty() && anchors.initial_manifest_hash.is_none() {
        components.set(
            "validator_manifest_anchor",
            ComponentStatus::Skipped,
            Some(
                "La cadena de manifiestos es íntegra por dentro, pero su raíz H(M0) no se contrastó contra ningún valor externo: aporta initial_validator_manifest_hash del bootstrap publicado para anclar la atribución"
                    .to_string(),
            ),
        );
    }

    // --- Atribución ---
    let bootstrap_height: u64 = chain_judgment
        .bootstrap
        .as_ref()
        .and_then(|b| b.get("bootstrap_height"))
        .and_then(JsonValue::as_safe_int)
        .map_or(0, |h| h as u64);
    let attribution: Attribution = if manifest_anchor_failed {
        components.set(
            "validator_attribution",
            ComponentStatus::Fail,
            Some(
                "Se aportó un ancla de manifiesto y el juicio la contradice: la atribución de finalidad queda rechazada"
                    .to_string(),
            ),
        );
        Attribution {
            status: AttributionStatus::Invalid,
            from_height: bootstrap_height,
            detail: "El ancla de manifiesto aportada contradice la cadena presentada: atribución rechazada".to_string(),
        }
    } else if !chain_judgment.errors.is_empty() {
        components.set(
            "validator_attribution",
            ComponentStatus::Fail,
            Some(
                "La cadena de manifiestos no verifica: la atribución de finalidad queda rechazada"
                    .to_string(),
            ),
        );
        Attribution {
            status: AttributionStatus::Invalid,
            from_height: bootstrap_height,
            detail: "La cadena de manifiestos presentada no verifica".to_string(),
        }
    } else if flat_cross_failed {
        components.set(
            "validator_attribution",
            ComponentStatus::Fail,
            Some(
                "El manifiesto presentado contradice el manifiesto vigente de su propia cadena anclada: la atribución queda rechazada"
                    .to_string(),
            ),
        );
        Attribution {
            status: AttributionStatus::Invalid,
            from_height: bootstrap_height,
            detail: "El manifiesto del paquete no es el manifiesto vigente de la cadena anclada que el propio paquete presenta".to_string(),
        }
    } else if bootstrap_height > 0 {
        components.set(
            "validator_attribution",
            if initial_anchor_matched {
                ComponentStatus::Ok
            } else {
                ComponentStatus::Skipped
            },
            Some(format!(
                "PARTIAL FROM_HEIGHT {bootstrap_height}: el bootstrap acredita la cadena solo desde la altura {bootstrap_height}; la integridad anterior se verifica, la atribución no"
            )),
        );
        Attribution {
            status: AttributionStatus::Partial,
            from_height: bootstrap_height,
            detail: format!(
                "La cadena acredita la atribución solo desde la altura {bootstrap_height} (bootstrap de corte)"
            ),
        }
    } else if initial_anchor_matched {
        components.set(
            "validator_attribution",
            ComponentStatus::Ok,
            Some(
                "Atribución anclada: H(M0) contrastada contra el ancla externa y cadena íntegra hasta el manifiesto vigente"
                    .to_string(),
            ),
        );
        Attribution {
            status: AttributionStatus::Anchored,
            from_height: 0,
            detail: "Atribución anclada contra el ancla externa del manifiesto inicial".to_string(),
        }
    } else {
        components.set(
            "validator_attribution",
            ComponentStatus::Skipped,
            Some(
                "Cadena de manifiestos íntegra y encadenada, pero su raíz no se contrastó contra un valor externo: la integridad está probada, la atribución no"
                    .to_string(),
            ),
        );
        Attribution {
            status: AttributionStatus::Unanchored,
            from_height: 0,
            detail: "Cadena íntegra por dentro, raíz no contrastada contra un valor externo"
                .to_string(),
        }
    };

    // --- Rastro de auditoría ---
    {
        let trail = audit_list.as_array().cloned().unwrap_or_default();
        let mut errs: Vec<String> = Vec::new();
        let mut prev = ZERO_HASH_1024.to_string();
        let mut prev_time: Option<JsString> = None;
        let mut types: Vec<String> = Vec::new();
        let knowable: [(&str, &Option<String>); 7] = [
            ("RECORD_SCHEMA_VALIDATED", &manifest_digest),
            ("RECORD_COMMITMENT_VERIFIED", &package_digest),
            ("RECORD_ANCHOR_ACCEPTED", &record_commitment),
            ("RECORD_INCLUSION_PROOF_AVAILABLE", &record_commitment),
            ("RECORD_BLOCK_FINALIZED", &checkpoint_digest),
            ("RECORD_CHECKPOINT_CERTIFIED", &checkpoint_digest),
            ("RECORD_EXPORTED", &package_digest),
        ];
        for (i, ev) in trail.iter().enumerate() {
            if !ev.is_object() {
                errs.push(format!("El evento {i} del rastro no es un objeto"));
                continue;
            }
            if let Some(u) = first_unknown_field(ev, AUDIT_EVENT_FIELDS) {
                errs.push(format!("El evento {i} trae el campo no permitido «{u}»"));
                continue;
            }
            if !crate::json::num_eq(ev.get("record_event_index"), i as i64) {
                errs.push(format!(
                    "El evento {i} declara record_event_index={:?}",
                    ev.get("record_event_index")
                ));
            }
            if ev
                .get("previous_record_event_digest")
                .and_then(JsonValue::as_str)
                .as_deref()
                != Some(prev.as_str())
            {
                errs.push(format!(
                    "El evento {i} no encadena con el anterior del registro"
                ));
            }
            if is_iso(ev.get("occurred_at")) {
                let occurred = ev
                    .get("occurred_at")
                    .and_then(JsonValue::as_js_string)
                    .cloned();
                if let (Some(t), Some(p)) = (&occurred, &prev_time)
                    && t.0 < p.0
                {
                    errs.push(format!(
                        "El evento {i} es anterior al evento previo del rastro"
                    ));
                }
                prev_time = occurred;
            } else {
                errs.push(format!("El evento {i} no declara un instante ISO-8601 UTC"));
            }
            let digest_obj = JsonValue::object(vec![
                (
                    "record_id".to_string(),
                    manifest
                        .get("record_id")
                        .cloned()
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "event_type".to_string(),
                    ev.get("event_type").cloned().unwrap_or(JsonValue::Null),
                ),
                (
                    "occurred_at".to_string(),
                    ev.get("occurred_at").cloned().unwrap_or(JsonValue::Null),
                ),
                (
                    "payload_digest".to_string(),
                    ev.get("payload_digest").cloned().unwrap_or(JsonValue::Null),
                ),
                (
                    "previous_record_event_digest".to_string(),
                    JsonValue::string(&prev),
                ),
            ]);
            let digest = canonical_bytes(&digest_obj)
                .ok()
                .map(|b| h_mt("MT:EVIDENCE-RECORD-EVENT:V1", &b));
            if digest.is_none()
                || ev.get("record_event_digest").and_then(JsonValue::as_str) != digest
            {
                errs.push(format!(
                    "La huella del evento {i} ({:?}) no reproduce",
                    ev.get("event_type")
                ));
            } else if let Some(d) = digest {
                prev = d;
            }
            if let Some(t) = ev.get("event_type").and_then(JsonValue::as_str) {
                types.push(t.clone());
                if let Some((_, expected)) = knowable.iter().find(|(k, _)| *k == t)
                    && let Some(expected) = expected
                {
                    let pd = h_mt("MT:EVIDENCE-EVENT-PAYLOAD:V1", expected.as_bytes());
                    if ev
                        .get("payload_digest")
                        .and_then(JsonValue::as_str)
                        .as_deref()
                        != Some(pd.as_str())
                    {
                        errs.push(format!(
                            "El evento {i} ({t}) no compromete la huella esperada de su etapa"
                        ));
                    }
                }
            }
        }
        let mandatory = [
            "RECORD_RECEIVED",
            "RECORD_SCHEMA_VALIDATED",
            "RECORD_COMMITMENT_VERIFIED",
            "RECORD_ANCHOR_ACCEPTED",
        ];
        let mut cursor: i64 = -1;
        for t in mandatory {
            if let Some((at, _)) = types
                .iter()
                .enumerate()
                .skip((cursor + 1) as usize)
                .find(|(_, x)| *x == t)
            {
                cursor = at as i64
            } else {
                errs.push(format!(
                    "Falta el evento obligatorio {t} en el rastro (o está fuera de orden)"
                ));
                break;
            }
        }
        if types.iter().any(|t| t == "RECORD_REJECTED") {
            errs.push(
                "El rastro contiene RECORD_REJECTED: el registro fue rechazado y su paquete no debería existir"
                    .to_string(),
            );
        }
        if checkpoint.is_some() {
            let mut c2 = cursor;
            for t in [
                "RECORD_BLOCK_FINALIZED",
                "RECORD_INCLUSION_PROOF_AVAILABLE",
                "RECORD_CHECKPOINT_CERTIFIED",
            ] {
                if let Some((at, _)) = types
                    .iter()
                    .enumerate()
                    .skip((c2 + 1) as usize)
                    .find(|(_, x)| *x == t)
                {
                    c2 = at as i64
                } else {
                    errs.push(format!(
                        "El paquete trae checkpoint pero falta el evento {t} en el rastro (o está fuera de orden)"
                    ));
                    break;
                }
            }
        }
        if errs.is_empty() {
            components.set(
                "audit_trail",
                ComponentStatus::Ok,
                Some(format!(
                    "Rastro íntegro: {} eventos encadenados por huella, en el orden de la máquina de estados §7.2",
                    trail.len()
                )),
            );
        } else {
            fail!("audit_trail", errs.join("; "));
        }
    }

    // --- Predicados ---
    let claimed = &claims_judgment;
    let comp_status = |name: &str| components.status_of(name);
    if !claimed.has("SCHEMA_VALID") {
        set_predicate!(
            "SCHEMA_VALID",
            PredicateStatus::NotChecked,
            "No reclamado en la atestación".to_string()
        );
    } else if comp_status("manifest_schema") == Some(ComponentStatus::Ok)
        && comp_status("manifest_canonical") == Some(ComponentStatus::Ok)
        && comp_status("claims") == Some(ComponentStatus::Ok)
    {
        set_predicate!(
            "SCHEMA_VALID",
            PredicateStatus::Pass,
            "Esquema cerrado válido, forma canónica JCS reproducida byte a byte y compromiso de claims íntegro".to_string()
        );
    } else {
        set_predicate!(
            "SCHEMA_VALID",
            PredicateStatus::Fail,
            "El manifiesto o las claims no cumplen el esquema cerrado o su forma canónica"
                .to_string()
        );
    }
    for id in ["HASH_MATCH", "FILE_SIZE"] {
        if !claimed.has(id) {
            set_predicate!(
                id,
                PredicateStatus::NotChecked,
                "No reclamado en la atestación".to_string()
            );
            continue;
        }
        let Some(bytes) = &artifact_bytes else {
            set_predicate!(
                id,
                PredicateStatus::NotChecked,
                "El paquete no incluye los bytes del artefacto (confidencialidad PRIVATE): el predicado no es comprobable offline".to_string()
            );
            continue;
        };
        if id == "HASH_MATCH" {
            let ok = Some(h_mt("MT:ARTIFACT:V1", bytes))
                == manifest.get("artifact_digest").and_then(JsonValue::as_str);
            set_predicate!(
                id,
                if ok {
                    PredicateStatus::Pass
                } else {
                    PredicateStatus::Fail
                },
                if ok {
                    "La huella recalculada de los bytes coincide con la comprometida".to_string()
                } else {
                    "La huella recalculada NO coincide con la comprometida".to_string()
                }
            );
        } else {
            let declared = manifest.get("byte_length").and_then(JsonValue::as_f64);
            let ok = declared.is_some_and(|d| d == bytes.len() as f64);
            set_predicate!(
                id,
                if ok {
                    PredicateStatus::Pass
                } else {
                    PredicateStatus::Fail
                },
                if ok {
                    "La longitud coincide con la declarada".to_string()
                } else {
                    format!(
                        "Longitud real {} ≠ declarada {:?}",
                        bytes.len(),
                        manifest.get("byte_length")
                    )
                }
            );
        }
    }
    if claimed.has("MULTI_SIG") {
        let params = claimed.get("MULTI_SIG").cloned().unwrap_or(JsonValue::Null);
        let min_signatures = params.get("min_signatures").and_then(JsonValue::as_f64);
        let required_roles: Vec<String> = params
            .get("required_roles")
            .and_then(JsonValue::as_array)
            .map(|rs| rs.iter().filter_map(JsonValue::as_str).collect())
            .unwrap_or_default();
        if !signatures_all_valid || comp_status("signature_set") != Some(ComponentStatus::Ok) {
            set_predicate!(
                "MULTI_SIG",
                PredicateStatus::Fail,
                "El conjunto de firmas no verifica en su totalidad contra el registro de claves del paquete".to_string()
            );
        } else if min_signatures.is_some_and(|m| (distinct_pubs.len() as f64) < m) {
            set_predicate!(
                "MULTI_SIG",
                PredicateStatus::Fail,
                format!(
                    "Solo {} claves distintas firmaron: se reclaman {}",
                    distinct_pubs.len(),
                    min_signatures.unwrap_or(0.0)
                )
            );
        } else if !required_roles.iter().all(|r| roles_present.contains(r)) {
            set_predicate!(
                "MULTI_SIG",
                PredicateStatus::Fail,
                "Falta algún rol exigido entre los firmantes".to_string()
            );
        } else {
            set_predicate!(
                "MULTI_SIG",
                PredicateStatus::Pass,
                format!(
                    "{} claves distintas registradas firmaron el manifiesto en los roles exigidos",
                    distinct_pubs.len()
                )
            );
        }
    } else {
        set_predicate!(
            "MULTI_SIG",
            PredicateStatus::NotChecked,
            "No reclamado en la atestación".to_string()
        );
    }
    if !claimed.has("TIME_BOUND") {
        set_predicate!(
            "TIME_BOUND",
            PredicateStatus::NotChecked,
            "No reclamado en la atestación".to_string()
        );
    } else if checkpoint.is_none() || comp_status("checkpoint") != Some(ComponentStatus::Ok) {
        set_predicate!(
            "TIME_BOUND",
            PredicateStatus::NotChecked,
            "Sin checkpoint certificado íntegro no hay cota temporal anclada que juzgar"
                .to_string()
        );
    } else {
        let params = claimed
            .get("TIME_BOUND")
            .cloned()
            .unwrap_or(JsonValue::Null);
        let created = manifest.get("created_at");
        let ck_created = checkpoint.as_ref().and_then(|c| c.get("created_at"));
        if js_str_lt(created, params.get("not_before"))
            || js_str_lt(params.get("not_after"), created)
        {
            set_predicate!(
                "TIME_BOUND",
                PredicateStatus::Fail,
                "El instante declarado de la atestación cae fuera de las cotas reclamadas"
                    .to_string()
            );
        } else if js_str_lt(ck_created, created) {
            set_predicate!(
                "TIME_BOUND",
                PredicateStatus::Fail,
                "El checkpoint es anterior al instante declarado: la cota no está anclada"
                    .to_string()
            );
        } else {
            set_predicate!(
                "TIME_BOUND",
                PredicateStatus::Pass,
                "La atestación existía en el checkpoint certificado y su instante cae dentro de las cotas reclamadas. Sin TSA externa no acredita marca temporal independiente (RFC 3161)".to_string()
            );
        }
    }
    if claimed.has("TEST_SUITE_PASS") {
        set_predicate!(
            "TEST_SUITE_PASS",
            PredicateStatus::NotChecked,
            "Requiere MT-DELIVERY-EVIDENCE-1 (E25); en D04 no se evalúa y por tanto no se afirma"
                .to_string()
        );
    } else {
        set_predicate!(
            "TEST_SUITE_PASS",
            PredicateStatus::NotChecked,
            "No reclamado en la atestación".to_string()
        );
    }

    let any_predicate_fail = predicates
        .values()
        .any(|p| p.status == PredicateStatus::Fail);
    let verdict = if components.has_fail() || any_predicate_fail {
        Verdict::Invalid
    } else if components.has_missing() {
        Verdict::Incomplete
    } else {
        Verdict::Valid
    };
    Judgment {
        verdict,
        components: components.all,
        errors,
        predicates,
        attribution: Some(attribution),
    }
}
