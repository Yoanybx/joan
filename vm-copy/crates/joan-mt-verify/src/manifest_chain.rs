//! Juicio de la cadena de manifiestos `MT-VALIDATOR-MANIFEST-CHAIN-1` y de
//! los certificados de finalidad v1/v2 — puerto de `judgeManifestChain`,
//! `judgeV1Certificate` y `judgeV2Certificate` de `mt-verify.ts`, con las
//! primitivas puras de `manifest-chain.ts` reproducidas desde la espec
//! (políticas autenticadas por red, huella canónica de manifiesto, mensaje
//! de posesión, tuplo de transición, supervivientes, proyección operativa).
//!
//! El quórum y las políticas salen de la tabla autenticada de ESTE juez,
//! nunca del paquete presentado.

use crate::json::{
    JsonValue, canonical_bytes, first_unknown_field, is_safe_integer,
    schema_field_not_allowed_message,
};
use crate::prims::{
    is_canonical_base64, is_ml_dsa_87_public_key, is_slh_dsa_shake_256s_public_key, mt_dual_1024,
    verify_ml_dsa_87_raw, verify_slh_dsa_shake_256s_raw,
};

/// Motivo estable de discrepancia de manifiesto (de `manifest-chain.ts`).
pub const VALIDATOR_MANIFEST_HASH_MISMATCH: &str = "VALIDATOR_MANIFEST_HASH_MISMATCH";

const FINALITY_CERTIFICATE_FIELDS: &[&str] = &["transition", "votes"];
const TRANSITION_DESCRIPTOR_FIELDS: &[&str] = &[
    "chain_id",
    "kind",
    "sequence",
    "prev_state",
    "transition_hash",
];
const VOTE_FIELDS: &[&str] = &["validator_id", "signature"];
const FINALITY_CERTIFICATE_V2_FIELDS: &[&str] =
    &["format", "transition", "epoch", "manifest_hash", "votes"];
const MANIFEST_CHAIN_SECTION_FIELDS: &[&str] = &["bootstrap", "manifests", "transitions"];
const MANIFEST_BOOTSTRAP_FIELDS: &[&str] = &[
    "format",
    "chain_id",
    "network_id",
    "genesis_hash",
    "bootstrap_epoch",
    "bootstrap_height",
    "initial_manifest_hash",
    "finality_policy_hash",
    "transition_policy_hash",
    "cold_authority",
    "finality_activation_height",
];
const COLD_AUTHORITY_FIELDS: &[&str] = &["custodians", "threshold"];
const COLD_CUSTODIAN_FIELDS: &[&str] = &["custodian_id", "public_key"];
const CANONICAL_MANIFEST_FIELDS: &[&str] = &[
    "format",
    "schema_version",
    "chain_id",
    "network_id",
    "epoch",
    "effective_height",
    "prev_manifest_hash",
    "finality_policy_hash",
    "transition_policy_hash",
    "validators",
];
const CANONICAL_MANIFEST_ENTRY_FIELDS: &[&str] = &[
    "validator_id",
    "public_key",
    "purpose",
    "proof_of_possession",
];
const SET_TRANSITION_FIELDS: &[&str] = &[
    "format",
    "schema_version",
    "chain_id",
    "network_id",
    "old_epoch",
    "new_epoch",
    "old_manifest_hash",
    "new_manifest_hash",
    "transition_height",
    "effective_height",
    "transition_policy_hash",
    "nonce",
    "retired_validator_ids",
    "added_validator_ids",
    "survivor_signatures",
    "cold_signatures",
];
const SURVIVOR_SIGNATURE_FIELDS: &[&str] = &["validator_id", "signature"];
const COLD_SIGNATURE_FIELDS: &[&str] = &["custodian_id", "signature"];

/* ------------------------------------------------------------------ */
/* Políticas autenticadas por red (NETWORK_POLICIES)                   */
/* ------------------------------------------------------------------ */

/// Política autenticada de una red (tabla de este juez, no del paquete).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkPolicy {
    /// Id de red (`testnet` / `production`).
    pub network_id: &'static str,
    /// Id de cadena de la red.
    pub chain_id: &'static str,
    /// Número de validadores.
    pub validator_count: i64,
    /// Quórum de finalidad.
    pub quorum: i64,
    /// Umbral de la autoridad fría.
    pub cold_threshold: i64,
    /// Número de custodios fríos.
    pub cold_custodian_count: i64,
    /// Tope de sustituciones simultáneas (E-19).
    pub max_simultaneous_replacements: i64,
}

/// Política autenticada de una red por su id, si este juez la conoce.
#[must_use]
pub fn network_policy(network_id: &JsonValue) -> Option<NetworkPolicy> {
    if network_id.str_eq("testnet") {
        Some(NetworkPolicy {
            network_id: "testnet",
            chain_id: "million-tower-testnet-1",
            validator_count: 4,
            quorum: 3,
            cold_threshold: 2,
            cold_custodian_count: 3,
            max_simultaneous_replacements: 1,
        })
    } else if network_id.str_eq("production") {
        Some(NetworkPolicy {
            network_id: "production",
            chain_id: "million-tower-1",
            validator_count: 7,
            quorum: 5,
            cold_threshold: 2,
            cold_custodian_count: 3,
            max_simultaneous_replacements: 2,
        })
    } else {
        None
    }
}

fn policy_object(fields: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::object(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

/// Huella de la política de finalidad autenticada de una red.
#[must_use]
pub fn finality_policy_hash(policy: &NetworkPolicy) -> String {
    let obj = policy_object(vec![
        ("format", JsonValue::string("MT-FINALITY-POLICY-1")),
        ("chain_id", JsonValue::string(policy.chain_id)),
        ("network_id", JsonValue::string(policy.network_id)),
        ("validator_count", JsonValue::int(policy.validator_count)),
        ("quorum", JsonValue::int(policy.quorum)),
        ("signature_algorithm", JsonValue::string("ML-DSA-87")),
        (
            "finality_message_domain",
            JsonValue::string("MT-FINALITY-V1"),
        ),
        (
            "certificate_format",
            JsonValue::string("MT-FINALITY-CERTIFICATE-2"),
        ),
    ]);
    match canonical_bytes(&obj) {
        Ok(bytes) => mt_dual_1024(&bytes, Some("MT-FINALITY-POLICY-1")),
        Err(_) => String::new(),
    }
}

/// Huella de la política de transición autenticada de una red.
#[must_use]
pub fn transition_policy_hash(policy: &NetworkPolicy, cold_authority_seated: bool) -> String {
    let obj = policy_object(vec![
        ("format", JsonValue::string("MT-TRANSITION-POLICY-1")),
        ("chain_id", JsonValue::string(policy.chain_id)),
        ("network_id", JsonValue::string(policy.network_id)),
        (
            "cold_signature_algorithm",
            JsonValue::string("SLH-DSA-SHAKE-256s"),
        ),
        ("cold_threshold", JsonValue::int(policy.cold_threshold)),
        (
            "cold_custodian_count",
            JsonValue::int(policy.cold_custodian_count),
        ),
        (
            "cold_authority_seated",
            JsonValue::Bool(cold_authority_seated),
        ),
        (
            "max_simultaneous_replacements",
            JsonValue::int(policy.max_simultaneous_replacements),
        ),
        ("requires_proof_of_possession", JsonValue::Bool(true)),
        (
            "transition_message_domain",
            JsonValue::string("MT-VALIDATOR-SET-TRANSITION-1"),
        ),
    ]);
    match canonical_bytes(&obj) {
        Ok(bytes) => mt_dual_1024(&bytes, Some("MT-TRANSITION-POLICY-1")),
        Err(_) => String::new(),
    }
}

/* ------------------------------------------------------------------ */
/* Manifiesto canónico: núcleo, huella, posesión, proyección           */
/* ------------------------------------------------------------------ */

/// Núcleo del manifiesto canónico (sin pruebas de posesión).
///
/// # Errors
/// Si el manifiesto o una entrada no tienen la forma esperada (el TS lanza
/// al canonicalizar en ese caso y el juez lo trata como «no canonicalizable»).
pub fn manifest_core(m: &JsonValue) -> Result<JsonValue, String> {
    let validators = m
        .get("validators")
        .and_then(JsonValue::as_array)
        .ok_or("validators no es un array")?;
    let mut entries: Vec<JsonValue> = Vec::with_capacity(validators.len());
    for v in validators {
        if !v.is_object() {
            return Err("entrada de validador no es un objeto".to_string());
        }
        entries.push(JsonValue::object(vec![
            (
                "validator_id".to_string(),
                v.get("validator_id").cloned().unwrap_or(JsonValue::Null),
            ),
            (
                "public_key".to_string(),
                v.get("public_key").cloned().unwrap_or(JsonValue::Null),
            ),
            (
                "purpose".to_string(),
                v.get("purpose").cloned().unwrap_or(JsonValue::Null),
            ),
        ]));
    }
    let pick = |key: &str| m.get(key).cloned().unwrap_or(JsonValue::Null);
    Ok(JsonValue::object(vec![
        ("format".to_string(), pick("format")),
        ("schema_version".to_string(), pick("schema_version")),
        ("chain_id".to_string(), pick("chain_id")),
        ("network_id".to_string(), pick("network_id")),
        ("epoch".to_string(), pick("epoch")),
        ("effective_height".to_string(), pick("effective_height")),
        ("prev_manifest_hash".to_string(), pick("prev_manifest_hash")),
        (
            "finality_policy_hash".to_string(),
            pick("finality_policy_hash"),
        ),
        (
            "transition_policy_hash".to_string(),
            pick("transition_policy_hash"),
        ),
        ("validators".to_string(), JsonValue::Array(entries)),
    ]))
}

/// `H(M)` = MT-DUAL-1024 sobre JCS del núcleo, dominio `MT-VALIDATOR-MANIFEST-1`.
///
/// # Errors
/// Si el núcleo no se puede construir o canonicalizar.
pub fn canonical_manifest_hash(m: &JsonValue) -> Result<String, String> {
    let core = manifest_core(m)?;
    let bytes = canonical_bytes(&core).map_err(|e| e.message)?;
    Ok(mt_dual_1024(&bytes, Some("MT-VALIDATOR-MANIFEST-1")))
}

/// Mensaje de prueba de posesión `MT-VALIDATOR-POP-1` en bytes JCS.
///
/// # Errors
/// Si el mensaje no se puede canonicalizar.
pub fn pop_message_bytes(
    chain_id: &JsonValue,
    epoch: &JsonValue,
    manifest_hash: &str,
    validator_id: &JsonValue,
    public_key: &JsonValue,
) -> Result<Vec<u8>, String> {
    let obj = JsonValue::object(vec![
        (
            "domain".to_string(),
            JsonValue::string("MT-VALIDATOR-POP-1"),
        ),
        ("chain_id".to_string(), chain_id.clone()),
        ("epoch".to_string(), epoch.clone()),
        (
            "manifest_hash".to_string(),
            JsonValue::string(manifest_hash),
        ),
        ("validator_id".to_string(), validator_id.clone()),
        ("public_key".to_string(), public_key.clone()),
    ]);
    canonical_bytes(&obj).map_err(|e| e.message)
}

/// Proyección operativa de un manifiesto canónico (quórum de la política
/// autenticada de su red, nunca un quórum declarado).
#[must_use]
pub fn operational_manifest(m: &JsonValue) -> JsonValue {
    let quorum = m
        .get("network_id")
        .and_then(network_policy)
        .map_or(0, |p| p.quorum);
    let validators = m
        .get("validators")
        .and_then(JsonValue::as_array)
        .map(|entries| {
            entries
                .iter()
                .map(|v| {
                    JsonValue::object(vec![
                        (
                            "validator_id".to_string(),
                            v.get("validator_id").cloned().unwrap_or(JsonValue::Null),
                        ),
                        (
                            "public_key".to_string(),
                            v.get("public_key").cloned().unwrap_or(JsonValue::Null),
                        ),
                    ])
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    JsonValue::object(vec![
        (
            "format".to_string(),
            JsonValue::string("MT-VALIDATOR-MANIFEST-1"),
        ),
        (
            "chain_id".to_string(),
            m.get("chain_id").cloned().unwrap_or(JsonValue::Null),
        ),
        ("quorum".to_string(), JsonValue::int(quorum)),
        ("validators".to_string(), JsonValue::Array(validators)),
    ])
}

/// Supervivientes / retirados / añadidos entre dos manifiestos canónicos:
/// un id sobrevive solo si está en ambos con la MISMA clave. Las tres
/// listas salen ordenadas (orden UTF-16), como `survivorIds` del TS.
#[must_use]
pub fn survivor_ids(
    old_m: &JsonValue,
    new_m: &JsonValue,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let key_of = |m: &JsonValue| -> Vec<(String, String)> {
        m.get("validators")
            .and_then(JsonValue::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|v| {
                        let id = v.get("validator_id")?.as_str()?;
                        let key = v.get("public_key")?.as_str()?;
                        Some((id, key))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let old_entries = key_of(old_m);
    let new_entries = key_of(new_m);
    let find = |list: &[(String, String)], id: &str| {
        list.iter().find(|(k, _)| k == id).map(|(_, v)| v.clone())
    };
    let mut survivors: Vec<String> = Vec::new();
    let mut retired: Vec<String> = Vec::new();
    for (id, key) in &old_entries {
        if find(&new_entries, id).as_deref() == Some(key.as_str()) {
            survivors.push(id.clone());
        } else {
            retired.push(id.clone());
        }
    }
    let mut added: Vec<String> = Vec::new();
    for (id, key) in &new_entries {
        if find(&old_entries, id).as_deref() != Some(key.as_str()) {
            added.push(id.clone());
        }
    }
    survivors.sort();
    retired.sort();
    added.sort();
    (survivors, retired, added)
}

/// Bytes del tuplo vinculante de una transición (lo firman supervivientes
/// y autoridad fría).
///
/// # Errors
/// Si falta un campo del tuplo o no se puede canonicalizar.
pub fn transition_tuple_bytes(t: &JsonValue) -> Result<Vec<u8>, String> {
    let pick = |key: &str| -> Result<JsonValue, String> {
        t.get(key)
            .cloned()
            .ok_or_else(|| format!("falta el campo {key} del tuplo"))
    };
    let obj = JsonValue::object(vec![
        (
            "domain".to_string(),
            JsonValue::string("MT-VALIDATOR-SET-TRANSITION-1"),
        ),
        ("chain_id".to_string(), pick("chain_id")?),
        ("old_epoch".to_string(), pick("old_epoch")?),
        ("new_epoch".to_string(), pick("new_epoch")?),
        ("old_manifest_hash".to_string(), pick("old_manifest_hash")?),
        ("new_manifest_hash".to_string(), pick("new_manifest_hash")?),
        ("transition_height".to_string(), pick("transition_height")?),
        ("effective_height".to_string(), pick("effective_height")?),
        (
            "transition_policy_hash".to_string(),
            pick("transition_policy_hash")?,
        ),
        ("nonce".to_string(), pick("nonce")?),
    ]);
    canonical_bytes(&obj).map_err(|e| e.message)
}

/// Bytes del mensaje de finalidad v2 (`MT-FINALITY-V1`, vista 0).
///
/// # Errors
/// Si el descriptor o el mensaje no se pueden canonicalizar.
pub fn finality_message_v2_bytes(
    transition: &JsonValue,
    epoch: &JsonValue,
    manifest_hash: &JsonValue,
) -> Result<Vec<u8>, String> {
    let pick = |key: &str| -> Result<JsonValue, String> {
        transition
            .get(key)
            .cloned()
            .ok_or_else(|| format!("falta el campo {key} del descriptor"))
    };
    let obj = JsonValue::object(vec![
        ("domain".to_string(), JsonValue::string("MT-FINALITY-V1")),
        ("chain_id".to_string(), pick("chain_id")?),
        ("kind".to_string(), pick("kind")?),
        ("sequence".to_string(), pick("sequence")?),
        ("prev_state".to_string(), pick("prev_state")?),
        ("transition_hash".to_string(), pick("transition_hash")?),
        ("epoch".to_string(), epoch.clone()),
        ("view".to_string(), JsonValue::int(0)),
        ("manifest_hash".to_string(), manifest_hash.clone()),
    ]);
    canonical_bytes(&obj).map_err(|e| e.message)
}

/// Bytes firmados de un descriptor de transición v1 (`transitionBytes`).
///
/// # Errors
/// Si el descriptor no se puede canonicalizar.
pub fn transition_bytes(d: &JsonValue) -> Result<Vec<u8>, String> {
    let pick = |key: &str| -> JsonValue { d.get(key).cloned().unwrap_or(JsonValue::Null) };
    let obj = JsonValue::object(vec![
        ("chain_id".to_string(), pick("chain_id")),
        ("kind".to_string(), pick("kind")),
        ("prev_state".to_string(), pick("prev_state")),
        ("sequence".to_string(), pick("sequence")),
        ("transition_hash".to_string(), pick("transition_hash")),
    ]);
    canonical_bytes(&obj).map_err(|e| e.message)
}

/* ------------------------------------------------------------------ */
/* Certificados de finalidad                                           */
/* ------------------------------------------------------------------ */

/// Resultado del juicio de un certificado (`verifyCertificate` del TS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateJudgment {
    /// ¿El certificado verifica y alcanza el quórum?
    pub valid: bool,
    /// Firmantes distintos con voto válido.
    pub distinct_signers: usize,
    /// Motivos de rechazo.
    pub errors: Vec<String>,
}

/// `verifyCertificate`: esquema cerrado, votos de validadores del
/// manifiesto, firmas sobre `transitionBytes` y quórum del manifiesto.
#[must_use]
pub fn verify_certificate(manifest: &JsonValue, cert: &JsonValue) -> CertificateJudgment {
    let mut errors: Vec<String> = Vec::new();
    if let Some(f) = first_unknown_field(cert, FINALITY_CERTIFICATE_FIELDS) {
        errors.push(schema_field_not_allowed_message(
            "el certificado de finalidad",
            &f,
        ));
    }
    let transition = cert.get("transition").cloned().unwrap_or(JsonValue::Null);
    if let Some(f) = first_unknown_field(&transition, TRANSITION_DESCRIPTOR_FIELDS) {
        errors.push(schema_field_not_allowed_message(
            "el descriptor de transición del certificado",
            &f,
        ));
    }
    let votes = cert.get("votes").and_then(JsonValue::as_array);
    if let Some(votes) = votes {
        for vote in votes {
            if let Some(f) = first_unknown_field(vote, VOTE_FIELDS) {
                errors.push(schema_field_not_allowed_message(
                    "un voto del certificado",
                    &f,
                ));
            }
        }
    }
    if !errors.is_empty() {
        return CertificateJudgment {
            valid: false,
            distinct_signers: 0,
            errors,
        };
    }
    let manifest_chain = manifest.get("chain_id").and_then(JsonValue::as_str);
    let cert_chain = transition.get("chain_id").and_then(JsonValue::as_str);
    if cert_chain != manifest_chain {
        errors.push(format!(
            "El certificado es de otra cadena ({} != {})",
            cert_chain.as_deref().unwrap_or("undefined"),
            manifest_chain.as_deref().unwrap_or("undefined")
        ));
    }
    let msg = transition_bytes(&transition).ok();
    let entries = manifest
        .get("validators")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let mut distinct: Vec<String> = Vec::new();
    if let Some(votes) = votes {
        for vote in votes {
            let Some(vid) = vote.get("validator_id").and_then(JsonValue::as_str) else {
                errors.push("Voto de un validador fuera del manifiesto: undefined".to_string());
                continue;
            };
            let entry = entries.iter().find(|e| {
                e.get("validator_id").and_then(JsonValue::as_str).as_deref() == Some(vid.as_str())
            });
            let Some(entry) = entry else {
                errors.push(format!("Voto de un validador fuera del manifiesto: {vid}"));
                continue;
            };
            let pub_key = entry.get("public_key").and_then(JsonValue::as_str);
            let sig_text = vote.get("signature").and_then(JsonValue::as_str);
            let ok = match (pub_key, sig_text, &msg) {
                (Some(pk), Some(sig), Some(msg)) => {
                    let sig_bytes = crate::prims::b64_decode_lenient(&sig);
                    verify_ml_dsa_87_raw(&pk, msg, &sig_bytes)
                }
                _ => false,
            };
            if !ok {
                errors.push(format!("Firma inválida de {vid}"));
                continue;
            }
            if !distinct.contains(&vid) {
                distinct.push(vid);
            }
        }
    } else {
        errors.push("El certificado no trae la lista de votos".to_string());
    }
    if let Some(quorum) = manifest.get("quorum").and_then(JsonValue::as_f64)
        && (distinct.len() as f64) < quorum
    {
        errors.push(format!(
            "Quórum no alcanzado: {}/{} firmantes distintos",
            distinct.len(),
            quorum
        ));
    }
    CertificateJudgment {
        valid: errors.is_empty(),
        distinct_signers: distinct.len(),
        errors,
    }
}

/// `judgeV1Certificate`: presentación estricta FC-02 por delante (ningún
/// voto con firma no canónica llega al decodificador tolerante) y después
/// `verifyCertificate`.
#[must_use]
pub fn judge_v1_certificate(manifest: &JsonValue, cert: &JsonValue) -> CertificateJudgment {
    if cert.is_object()
        && let Some(votes) = cert.get("votes").and_then(JsonValue::as_array)
    {
        let mut bad: Vec<String> = Vec::new();
        for vote in votes {
            if vote.is_object()
                && let Some(sig) = vote.get("signature")
                && let Some(sig_text) = sig.as_str()
                && !is_canonical_base64(&sig_text)
            {
                let vid = vote
                    .get("validator_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_else(|| "?".to_string());
                bad.push(format!("El voto de {vid} del certificado v1 no es base64 canónico: la presentación estricta rechaza relleno o caracteres fuera del alfabeto"));
            }
        }
        if !bad.is_empty() {
            return CertificateJudgment {
                valid: false,
                distinct_signers: 0,
                errors: bad,
            };
        }
    }
    verify_certificate(manifest, cert)
}

/// `judgeV2Certificate`: juicio de un certificado v2 contra el manifiesto
/// EN VIGOR en su altura. Devuelve la lista de motivos (vacía = válido).
#[must_use]
pub fn judge_v2_certificate(
    manifest: &JsonValue,
    cert: &JsonValue,
    expected_transition: &JsonValue,
) -> Vec<String> {
    let mut errors: Vec<String> = Vec::new();
    if !cert.is_object() {
        return vec!["El certificado v2 no es un objeto".to_string()];
    }
    if let Some(f) = first_unknown_field(cert, FINALITY_CERTIFICATE_V2_FIELDS) {
        errors.push(schema_field_not_allowed_message(
            "el certificado de finalidad v2",
            &f,
        ));
    }
    if !matches!(cert.get("format"), Some(v) if v.str_eq("MT-FINALITY-CERTIFICATE-2")) {
        errors.push("El certificado no es un MT-FINALITY-CERTIFICATE-2".to_string());
    }
    let Some(transition) = cert.get("transition") else {
        errors.push("El certificado v2 no trae el descriptor de transición".to_string());
        return errors;
    };
    if !transition.is_object() {
        errors.push("El certificado v2 no trae el descriptor de transición".to_string());
        return errors;
    }
    if let Some(f) = first_unknown_field(transition, TRANSITION_DESCRIPTOR_FIELDS) {
        errors.push(schema_field_not_allowed_message(
            "el descriptor de transición del certificado v2",
            &f,
        ));
    }
    match (
        crate::json::canonicalize(transition),
        crate::json::canonicalize(expected_transition),
    ) {
        (Ok(a), Ok(b)) => {
            if a != b {
                errors.push(
                    "El descriptor de transición del certificado v2 no corresponde al bloque esperado"
                        .to_string(),
                );
            }
        }
        _ => errors.push(
            "El descriptor de transición del certificado v2 no se puede canonicalizar".to_string(),
        ),
    }
    let manifest_chain = manifest.get("chain_id").and_then(JsonValue::as_str);
    if transition.get("chain_id").and_then(JsonValue::as_str) != manifest_chain {
        errors.push("El certificado v2 es de otra cadena".to_string());
    }
    let manifest_epoch = manifest.get("epoch").and_then(JsonValue::as_f64);
    let cert_epoch = cert.get("epoch").and_then(JsonValue::as_f64);
    if cert_epoch != manifest_epoch {
        errors.push(format!(
            "El certificado v2 declara la época {:?} pero el manifiesto en vigor en su altura es de la época {:?}",
            cert.get("epoch"),
            manifest.get("epoch")
        ));
    }
    let expected_hash = canonical_manifest_hash(manifest).ok();
    if let Some(expected) = &expected_hash {
        if cert
            .get("manifest_hash")
            .and_then(JsonValue::as_str)
            .as_deref()
            != Some(expected.as_str())
        {
            errors.push(format!(
                "{VALIDATOR_MANIFEST_HASH_MISMATCH}: el certificado v2 compromete un manifiesto que no es el vigente en su altura"
            ));
        }
    } else {
        errors.push("El manifiesto en vigor no se puede canonicalizar para su huella".to_string());
    }
    let Some(policy) = manifest.get("network_id").and_then(network_policy) else {
        errors.push("Red sin política autenticada".to_string());
        return errors;
    };
    let epoch = cert.get("epoch").cloned().unwrap_or(JsonValue::Null);
    let manifest_hash = cert
        .get("manifest_hash")
        .cloned()
        .unwrap_or(JsonValue::Null);
    let msg = finality_message_v2_bytes(transition, &epoch, &manifest_hash).ok();
    if msg.is_none() {
        errors.push("El mensaje de finalidad v2 no se puede canonicalizar".to_string());
    }
    let votes = cert.get("votes").and_then(JsonValue::as_array);
    if votes.is_none() || votes.is_some_and(std::vec::Vec::is_empty) {
        errors.push("El certificado v2 no trae votos".to_string());
    }
    let entries = manifest
        .get("validators")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let key_of = |vid: &str| -> Option<String> {
        entries
            .iter()
            .find(|e| e.get("validator_id").and_then(JsonValue::as_str).as_deref() == Some(vid))
            .and_then(|e| e.get("public_key").and_then(JsonValue::as_str))
    };
    if let Some(votes) = votes {
        // Orden estrictamente ascendente por validator_id.
        let ids: Vec<Option<String>> = votes
            .iter()
            .map(|v| v.get("validator_id").and_then(JsonValue::as_str))
            .collect();
        let ordered = ids.iter().enumerate().all(|(idx, id)| {
            idx == 0
                || (ids[idx - 1].is_some()
                    && id.is_some()
                    && ids[idx - 1].as_deref() < id.as_deref())
        });
        if !ordered {
            errors.push("Los votos del certificado v2 no vienen en orden estrictamente ascendente por validator_id (presentación canónica)".to_string());
        }
        let mut valid: Vec<String> = Vec::new();
        for (j, vote) in votes.iter().enumerate() {
            if !vote.is_object() {
                errors.push(format!("El voto {j} del certificado v2 no es un objeto"));
                continue;
            }
            if let Some(f) = first_unknown_field(vote, VOTE_FIELDS) {
                errors.push(schema_field_not_allowed_message(
                    &format!("el voto {j} del certificado v2"),
                    &f,
                ));
            }
            let Some(vid) = vote.get("validator_id").and_then(JsonValue::as_str) else {
                errors.push(format!(
                    "El voto {j} del certificado v2 no es de un validador del manifiesto vigente en su altura"
                ));
                continue;
            };
            let Some(pub_key) = key_of(&vid) else {
                errors.push(format!(
                    "El voto {j} del certificado v2 no es de un validador del manifiesto vigente en su altura"
                ));
                continue;
            };
            let sig_text = vote.get("signature").and_then(JsonValue::as_str);
            let canonical = sig_text.as_deref().is_some_and(is_canonical_base64);
            if !canonical {
                errors.push(format!("El voto de {vid} en el certificado v2 no es base64 canónico: la presentación estricta rechaza relleno o caracteres fuera del alfabeto (FC-02)"));
                continue;
            }
            let ok = match (sig_text, &msg) {
                (Some(sig), Some(msg)) => {
                    let sig_bytes = crate::prims::b64_decode_lenient(&sig);
                    verify_ml_dsa_87_raw(&pub_key, msg, &sig_bytes)
                }
                _ => false,
            };
            if !ok {
                errors.push(format!(
                    "El voto de {vid} en el certificado v2 no verifica sobre el mensaje MT-FINALITY-V1"
                ));
            } else if !valid.contains(&vid) {
                valid.push(vid);
            }
        }
        if (valid.len() as i64) < policy.quorum {
            errors.push(format!(
                "El certificado v2 reúne {} votos válidos de validadores distintos: el quórum autenticado es {}",
                valid.len(),
                policy.quorum
            ));
        }
    }
    errors
}

/// ¿Tiene este valor la forma de un `MT-FINALITY-CERTIFICATE-2`?
#[must_use]
pub fn is_v2_certificate_shape(cert: &JsonValue) -> bool {
    cert.is_object()
        && matches!(cert.get("format"), Some(v) if v.str_eq("MT-FINALITY-CERTIFICATE-2"))
}

/* ------------------------------------------------------------------ */
/* Juicio de la cadena de manifiestos                                  */
/* ------------------------------------------------------------------ */

/// Resultado del juicio propio de una sección de cadena de manifiestos.
#[derive(Debug, Clone)]
pub struct ManifestChainJudgment {
    /// Motivos de rechazo (vacío = cadena íntegra).
    pub errors: Vec<String>,
    /// Bootstrap presentado, si era un objeto.
    pub bootstrap: Option<JsonValue>,
    /// Manifiestos canónicos presentados (solo los que eran objetos).
    pub manifests: Vec<JsonValue>,
    /// Huella calculada de cada manifiesto por posición ("" si no se pudo).
    pub hashes: Vec<String>,
    /// Manifiesto vigente (solo si el juicio no tuvo errores).
    pub current: Option<JsonValue>,
    /// Huella del manifiesto vigente.
    pub current_hash: Option<String>,
}

impl ManifestChainJudgment {
    /// Manifiesto en vigor a una altura (el último con
    /// `effective_height` ≤ altura).
    #[must_use]
    pub fn manifest_at_height(&self, height: i64) -> Option<&JsonValue> {
        let mut found: Option<&JsonValue> = None;
        for m in &self.manifests {
            if let Some(eh) = m.get("effective_height").and_then(JsonValue::as_f64) {
                #[allow(clippy::cast_possible_truncation)]
                let eh_i = eh as i64;
                if is_safe_integer(eh) && height >= eh_i {
                    found = Some(m);
                }
            }
        }
        found
    }
}

fn num_eq(v: &JsonValue, n: i64) -> bool {
    v.as_f64().is_some_and(|x| {
        #[allow(clippy::cast_possible_truncation)]
        let xi = x as i64;
        is_safe_integer(x) && xi == n
    })
}

fn is_hex_256(v: &JsonValue) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 256
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

fn json_string_array(v: Option<&JsonValue>) -> Option<Vec<String>> {
    let arr = v?.as_array()?;
    let mut out: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?);
    }
    Some(out)
}

fn finish_judgment(
    errors: Vec<String>,
    bootstrap: Option<JsonValue>,
    manifests: Vec<JsonValue>,
    hashes: Vec<String>,
) -> ManifestChainJudgment {
    let (current, current_hash) = if errors.is_empty() && !manifests.is_empty() {
        (manifests.last().cloned(), hashes.last().cloned())
    } else {
        (None, None)
    };
    ManifestChainJudgment {
        errors,
        bootstrap,
        manifests,
        hashes,
        current,
        current_hash,
    }
}

/// Juicio propio de una sección `manifest_chain` (bootstrap + manifiestos
/// + transiciones E-19), espejo de `judgeManifestChain` de `mt-verify.ts`.
/// `ctx_genesis_hash` es el hash del génesis del paquete, si la ruta lo
/// conoce (la ruta de puente no lo aporta).
#[must_use]
pub fn judge_manifest_chain(
    section_raw: &JsonValue,
    ctx_chain_id: &str,
    ctx_genesis_hash: Option<&str>,
) -> ManifestChainJudgment {
    let mut errors: Vec<String> = Vec::new();
    let mut manifests: Vec<JsonValue> = Vec::new();
    let mut hashes: Vec<String> = Vec::new();

    if !section_raw.is_object() {
        errors.push("La sección de cadena de manifiestos no es un objeto".to_string());
        return finish_judgment(errors, None, manifests, hashes);
    }
    if let Some(f) = first_unknown_field(section_raw, MANIFEST_CHAIN_SECTION_FIELDS) {
        errors.push(schema_field_not_allowed_message(
            "la sección de cadena de manifiestos",
            &f,
        ));
    }
    let section_manifests = section_raw.get("manifests").and_then(JsonValue::as_array);
    let section_transitions = section_raw.get("transitions").and_then(JsonValue::as_array);
    if section_manifests.is_none_or(std::vec::Vec::is_empty) {
        errors.push("La cadena de manifiestos no trae ningún manifiesto".to_string());
        return finish_judgment(errors, None, manifests, hashes);
    }
    if section_transitions.is_none() {
        errors.push("La cadena de manifiestos no trae la lista de transiciones".to_string());
        return finish_judgment(errors, None, manifests, hashes);
    }
    let section_manifests = section_manifests.cloned().unwrap_or_default();
    let section_transitions = section_transitions.cloned().unwrap_or_default();
    if section_transitions.len() != section_manifests.len().saturating_sub(1) {
        errors.push(format!(
            "La cadena trae {} transiciones para {} manifiestos (debe haber exactamente una por sucesor)",
            section_transitions.len(),
            section_manifests.len()
        ));
    }

    // --- Bootstrap ---
    let Some(bootstrap) = section_raw.get("bootstrap").cloned() else {
        errors.push("La cadena de manifiestos no trae bootstrap".to_string());
        return finish_judgment(errors, None, manifests, hashes);
    };
    if !bootstrap.is_object() {
        errors.push("La cadena de manifiestos no trae bootstrap".to_string());
        return finish_judgment(errors, None, manifests, hashes);
    }
    let bs = bootstrap.clone();
    if let Some(f) = first_unknown_field(&bs, MANIFEST_BOOTSTRAP_FIELDS) {
        errors.push(schema_field_not_allowed_message(
            "el bootstrap de la cadena de manifiestos",
            &f,
        ));
    }
    if !matches!(bs.get("format"), Some(v) if v.str_eq("MT-VALIDATOR-MANIFEST-BOOTSTRAP-1")) {
        errors.push("El bootstrap no es un MT-VALIDATOR-MANIFEST-BOOTSTRAP-1".to_string());
    }
    let Some(policy) = bs.get("network_id").and_then(network_policy) else {
        errors.push(format!(
            "El bootstrap declara una red sin política autenticada en este verificador: {}",
            bs.get("network_id")
                .map_or("undefined".to_string(), |v| format!("{v:?}"))
        ));
        return finish_judgment(errors, Some(bs), manifests, hashes);
    };
    let bs_chain = bs.get("chain_id").and_then(JsonValue::as_str);
    if bs_chain.as_deref() != Some(ctx_chain_id) || bs_chain.as_deref() != Some(policy.chain_id) {
        errors.push(format!(
            "El bootstrap es de otra cadena ({})",
            bs_chain.as_deref().unwrap_or("undefined")
        ));
    }
    if !is_hex_256(bs.get("genesis_hash").unwrap_or(&JsonValue::Null)) {
        errors.push("El bootstrap no trae un genesis_hash MT-DUAL-1024".to_string());
    } else if let Some(genesis_ctx) = ctx_genesis_hash
        && bs
            .get("genesis_hash")
            .and_then(JsonValue::as_str)
            .as_deref()
            != Some(genesis_ctx)
    {
        errors.push(format!(
                "{VALIDATOR_MANIFEST_HASH_MISMATCH}: el hash del génesis del bootstrap no coincide con el génesis del paquete"
            ));
    }
    for field in [
        "bootstrap_epoch",
        "bootstrap_height",
        "finality_activation_height",
    ] {
        let ok = bs
            .get(field)
            .and_then(JsonValue::as_f64)
            .is_some_and(|n| is_safe_integer(n) && n >= 0.0);
        if !ok {
            errors.push(format!("{field} no es un valor válido"));
        }
    }
    if !is_hex_256(bs.get("initial_manifest_hash").unwrap_or(&JsonValue::Null)) {
        errors.push("El bootstrap no trae un initial_manifest_hash MT-DUAL-1024".to_string());
    }
    let cold_authority = bs.get("cold_authority");
    let cold_seated = cold_authority.is_some_and(|v| !matches!(v, JsonValue::Null));
    if bs
        .get("finality_policy_hash")
        .and_then(JsonValue::as_str)
        .as_deref()
        != Some(finality_policy_hash(&policy).as_str())
    {
        errors.push(
            "La política de finalidad del bootstrap no es la política autenticada de la red"
                .to_string(),
        );
    }
    if bs
        .get("transition_policy_hash")
        .and_then(JsonValue::as_str)
        .as_deref()
        != Some(transition_policy_hash(&policy, cold_seated).as_str())
    {
        errors.push("La política de transición del bootstrap no es la política autenticada de la red para su autoridad fría declarada".to_string());
    }
    let bootstrap_epoch = bs.get("bootstrap_epoch").and_then(JsonValue::as_safe_int);
    let bootstrap_height = bs.get("bootstrap_height").and_then(JsonValue::as_safe_int);
    let mut cold_map: Vec<(String, String)> = Vec::new();
    if cold_seated {
        let ca = cold_authority.cloned().unwrap_or(JsonValue::Null);
        if ca.is_object() {
            if let Some(f) = first_unknown_field(&ca, COLD_AUTHORITY_FIELDS) {
                errors.push(schema_field_not_allowed_message(
                    "la autoridad fría del bootstrap",
                    &f,
                ));
            }
            if !ca
                .get("threshold")
                .is_some_and(|v| num_eq(v, policy.cold_threshold))
            {
                errors.push(format!(
                    "El umbral frío del bootstrap no es el de la política autenticada ({})",
                    policy.cold_threshold
                ));
            }
            let custodians = ca.get("custodians").and_then(JsonValue::as_array);
            if custodians.is_none() {
                errors.push("La autoridad fría no trae la lista de custodios".to_string());
            }
            let custodians = custodians.cloned().unwrap_or_default();
            if custodians.len() as i64 != policy.cold_custodian_count {
                errors.push(format!(
                    "La autoridad fría debe tener {} custodios (política autenticada); trae {}",
                    policy.cold_custodian_count,
                    custodians.len()
                ));
            }
            let mut cids: Vec<String> = Vec::new();
            let mut ckeys: Vec<String> = Vec::new();
            for (i, c) in custodians.iter().enumerate() {
                if !c.is_object() {
                    errors.push(format!(
                        "El custodio frío {i} del bootstrap no es un objeto"
                    ));
                    continue;
                }
                if let Some(f) = first_unknown_field(c, COLD_CUSTODIAN_FIELDS) {
                    errors.push(schema_field_not_allowed_message(
                        &format!("el custodio frío {i} del bootstrap"),
                        &f,
                    ));
                }
                let cid = c.get("custodian_id").and_then(JsonValue::as_str);
                match &cid {
                    Some(id) if !id.is_empty() => {
                        if cids.contains(id) {
                            errors.push(format!("custodian_id duplicado en el bootstrap: {id}"));
                        } else {
                            cids.push(id.clone());
                        }
                    }
                    _ => errors.push(format!("El custodio frío {i} no declara custodian_id")),
                }
                let ckey = c.get("public_key").and_then(JsonValue::as_str);
                match &ckey {
                    Some(k) if is_slh_dsa_shake_256s_public_key(k) => {
                        if ckeys.contains(k) {
                            errors.push("Dos custodios fríos del bootstrap comparten la misma clave pública".to_string());
                        } else {
                            ckeys.push(k.clone());
                        }
                    }
                    _ => errors.push(format!(
                        "La clave del custodio frío {i} no es una clave pública SLH-DSA-SHAKE-256s canónica"
                    )),
                }
                if let (Some(id), Some(k)) = (&cid, &ckey) {
                    cold_map.push((id.clone(), k.clone()));
                }
            }
        } else {
            errors.push("La autoridad fría del bootstrap no es un objeto".to_string());
        }
    }

    // --- Manifiestos: forma, huella y posesión ---
    hashes = vec![String::new(); section_manifests.len()];
    for (i, m_raw) in section_manifests.iter().enumerate() {
        if !m_raw.is_object() {
            errors.push(format!("El manifiesto {i} de la cadena no es un objeto"));
            continue;
        }
        let m = m_raw;
        if let Some(f) = first_unknown_field(m, CANONICAL_MANIFEST_FIELDS) {
            errors.push(schema_field_not_allowed_message(
                &format!("el manifiesto {i} de la cadena"),
                &f,
            ));
        }
        if !matches!(m.get("format"), Some(v) if v.str_eq("MT-VALIDATOR-MANIFEST-1"))
            || !matches!(m.get("schema_version"), Some(v) if v.str_eq("1"))
        {
            errors.push(format!(
                "El manifiesto {i} no es un MT-VALIDATOR-MANIFEST-1 schema_version \"1\""
            ));
        }
        if m.get("chain_id").and_then(JsonValue::as_str) != bs_chain
            || m.get("network_id").and_then(JsonValue::as_str).as_deref() != Some(policy.network_id)
        {
            errors.push(format!(
                "El manifiesto {i} no pertenece a la cadena/red del bootstrap"
            ));
        }
        let epoch_ok = match (
            m.get("epoch").and_then(JsonValue::as_safe_int),
            bootstrap_epoch,
        ) {
            (Some(e), Some(be)) => e == be + i as i64,
            _ => false,
        };
        if !epoch_ok {
            errors.push(format!(
                "El manifiesto {i} declara una época no consecutiva desde la del bootstrap"
            ));
        }
        let eff = m.get("effective_height").and_then(JsonValue::as_safe_int);
        match eff {
            None => errors.push(format!(
                "La altura efectiva del manifiesto {i} no es válida"
            )),
            Some(h) if h < 0 => {
                errors.push(format!(
                    "La altura efectiva del manifiesto {i} no es válida"
                ));
            }
            Some(h) => {
                if i == 0 {
                    if bootstrap_height.is_some_and(|bh| h != bh) {
                        errors.push(format!(
                            "El manifiesto inicial entra en vigor en {h} pero el bootstrap declara otro corte"
                        ));
                    }
                } else if let Some(prev) = manifests
                    .get(i - 1)
                    .and_then(|pm| pm.get("effective_height").and_then(JsonValue::as_safe_int))
                    && h <= prev
                {
                    errors.push(format!(
                        "El manifiesto {i} no entra en vigor estrictamente tras el anterior"
                    ));
                }
            }
        }
        if i == 0 {
            let epoch = m.get("epoch").and_then(JsonValue::as_safe_int);
            let prev_hash = m
                .get("prev_manifest_hash")
                .cloned()
                .unwrap_or(JsonValue::Null);
            if epoch == Some(0) && !matches!(prev_hash, JsonValue::Null) {
                errors.push(
                    "El manifiesto de la época 0 debe declarar prev_manifest_hash null".to_string(),
                );
            } else if epoch.is_some_and(|e| e > 0) && !is_hex_256(&prev_hash) {
                errors.push("El manifiesto inicial con corte debe declarar la huella (no verificable aquí) de su predecesor anterior al corte".to_string());
            }
        } else if !hashes[i - 1].is_empty()
            && m.get("prev_manifest_hash")
                .and_then(JsonValue::as_str)
                .as_deref()
                != Some(hashes[i - 1].as_str())
        {
            errors.push(format!(
                    "{VALIDATOR_MANIFEST_HASH_MISMATCH}: el manifiesto {i} declara prev_manifest_hash distinto de la huella de su predecesor"
                ));
        }
        if m.get("finality_policy_hash") != bs.get("finality_policy_hash") {
            errors.push(format!(
                "El manifiesto {i} declara una política de finalidad distinta de la anclada en la raíz (política cambiada desde el manifiesto)"
            ));
        }
        if m.get("transition_policy_hash") != bs.get("transition_policy_hash") {
            errors.push(format!(
                "El manifiesto {i} declara una política de transición distinta de la anclada en la raíz"
            ));
        }
        let entries = m.get("validators").and_then(JsonValue::as_array);
        if entries.is_none() {
            errors.push(format!("El manifiesto {i} no trae la lista de validadores"));
        }
        let entries = entries.cloned().unwrap_or_default();
        if entries.len() as i64 != policy.validator_count {
            errors.push(format!(
                "El manifiesto {i} debe tener {} validadores (política autenticada de la red); trae {}",
                policy.validator_count,
                entries.len()
            ));
        }
        let mut ids: Vec<String> = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        for (j, v) in entries.iter().enumerate() {
            if !v.is_object() {
                errors.push(format!("La entrada {j} del manifiesto {i} no es un objeto"));
                continue;
            }
            if let Some(f) = first_unknown_field(v, CANONICAL_MANIFEST_ENTRY_FIELDS) {
                errors.push(schema_field_not_allowed_message(
                    &format!("la entrada {j} del manifiesto {i}"),
                    &f,
                ));
            }
            match v.get("validator_id").and_then(JsonValue::as_str) {
                Some(id) if !id.is_empty() => {
                    if ids.contains(&id) {
                        errors.push(format!("validator_id duplicado en el manifiesto {i}: {id}"));
                    } else {
                        ids.push(id);
                    }
                }
                _ => errors.push(format!(
                    "La entrada {j} del manifiesto {i} no declara validator_id"
                )),
            }
            match v.get("public_key").and_then(JsonValue::as_str) {
                Some(k) if is_ml_dsa_87_public_key(&k) => {
                    if keys.contains(&k) {
                        errors.push(format!(
                            "La misma clave pública sirve a dos validadores en el manifiesto {i}"
                        ));
                    } else {
                        keys.push(k);
                    }
                }
                _ => errors.push(format!(
                    "La clave de la entrada {j} del manifiesto {i} no es una clave pública ML-DSA-87 canónica"
                )),
            }
            if !matches!(v.get("purpose"), Some(p) if p.str_eq("finality")) {
                errors.push(format!(
                    "La entrada {j} del manifiesto {i} declara un propósito no autorizado"
                ));
            }
        }
        let hash = match canonical_manifest_hash(m) {
            Ok(h) => h,
            Err(e) => {
                errors.push(format!(
                    "El manifiesto {i} no se puede canonicalizar para su huella: {e}"
                ));
                String::new()
            }
        };
        hashes[i] = hash.clone();
        manifests.push(m.clone());
        if !hash.is_empty() {
            for v in &entries {
                let vid = v.get("validator_id").and_then(JsonValue::as_str);
                let pub_key = v.get("public_key").and_then(JsonValue::as_str);
                let pop = v.get("proof_of_possession").and_then(JsonValue::as_str);
                if !v.is_object() || pub_key.is_none() || pop.is_none() {
                    errors.push(format!(
                        "La entrada de {} del manifiesto {i} no trae prueba de posesión",
                        vid.as_deref().unwrap_or("undefined")
                    ));
                    continue;
                }
                let (pub_key, pop) = (pub_key.unwrap_or_default(), pop.unwrap_or_default());
                if !is_canonical_base64(&pop) {
                    errors.push(format!(
                        "La prueba de posesión de {} en el manifiesto {i} no es base64 canónico: la presentación estricta rechaza relleno o caracteres fuera del alfabeto (FC-02)",
                        vid.as_deref().unwrap_or("?")
                    ));
                    continue;
                }
                let ok = pop_message_bytes(
                    m.get("chain_id").unwrap_or(&JsonValue::Null),
                    m.get("epoch").unwrap_or(&JsonValue::Null),
                    &hash,
                    v.get("validator_id").unwrap_or(&JsonValue::Null),
                    v.get("public_key").unwrap_or(&JsonValue::Null),
                )
                .is_ok_and(|msg| {
                    verify_ml_dsa_87_raw(&pub_key, &msg, &crate::prims::b64_decode_lenient(&pop))
                });
                if !ok {
                    errors.push(format!(
                        "La prueba de posesión de {} en el manifiesto {i} no verifica",
                        vid.as_deref().unwrap_or("?")
                    ));
                }
            }
        }
    }
    if !errors.is_empty() {
        return finish_judgment(errors, Some(bs), manifests, hashes);
    }

    // --- Encadenamiento y autorización de transiciones ---
    if hashes.first().map(String::as_str)
        != bs
            .get("initial_manifest_hash")
            .and_then(JsonValue::as_str)
            .as_deref()
    {
        errors.push(format!(
            "{VALIDATOR_MANIFEST_HASH_MISMATCH}: H(M0) calculado desde el manifiesto inicial del paquete no coincide con el initial_manifest_hash del bootstrap"
        ));
    }
    let mut seen_nonces: Vec<String> = Vec::new();
    let mut seen_tuples: Vec<String> = Vec::new();
    for k in 0..section_transitions.len() {
        let t_raw = &section_transitions[k];
        let (Some(old_m), Some(new_m)) = (manifests.get(k), manifests.get(k + 1)) else {
            errors.push(format!(
                "La transición {k} o sus manifiestos no son objetos"
            ));
            continue;
        };
        if !t_raw.is_object() {
            errors.push(format!(
                "La transición {k} o sus manifiestos no son objetos"
            ));
            continue;
        }
        let t = t_raw;
        if let Some(f) = first_unknown_field(t, SET_TRANSITION_FIELDS) {
            errors.push(schema_field_not_allowed_message(
                &format!("la transición {k} de la cadena"),
                &f,
            ));
        }
        if !matches!(t.get("format"), Some(v) if v.str_eq("MT-VALIDATOR-SET-TRANSITION-1"))
            || !matches!(t.get("schema_version"), Some(v) if v.str_eq("1"))
        {
            errors.push(format!(
                "La transición {k} no es una MT-VALIDATOR-SET-TRANSITION-1 schema_version \"1\""
            ));
        }
        if t.get("chain_id").and_then(JsonValue::as_str) != bs_chain
            || t.get("network_id").and_then(JsonValue::as_str).as_deref() != Some(policy.network_id)
        {
            errors.push(format!("La transición {k} no es de esta cadena/red"));
        }
        let t_old = t.get("old_epoch").and_then(JsonValue::as_safe_int);
        let t_new = t.get("new_epoch").and_then(JsonValue::as_safe_int);
        let m_old = old_m.get("epoch").and_then(JsonValue::as_safe_int);
        let m_new = new_m.get("epoch").and_then(JsonValue::as_safe_int);
        if t_old != m_old || t_new != m_new || t_new != t_old.map(|o| o + 1) {
            errors.push(format!("La transición {k} no enlaza épocas consecutivas"));
        }
        if t.get("old_manifest_hash")
            .and_then(JsonValue::as_str)
            .as_deref()
            != hashes.get(k).map(String::as_str)
        {
            errors.push(format!(
                "{VALIDATOR_MANIFEST_HASH_MISMATCH}: la transición {k} no coincide con el manifiesto anterior (old_manifest_hash distinto de su huella)"
            ));
        }
        if t.get("new_manifest_hash")
            .and_then(JsonValue::as_str)
            .as_deref()
            != hashes.get(k + 1).map(String::as_str)
        {
            errors.push(format!(
                "{VALIDATOR_MANIFEST_HASH_MISMATCH}: la transición {k} no coincide con el manifiesto sucesor (new_manifest_hash distinto de su huella)"
            ));
        }
        let t_eff = t.get("effective_height").and_then(JsonValue::as_f64);
        let t_height = t.get("transition_height").and_then(JsonValue::as_f64);
        let new_eff = new_m.get("effective_height").and_then(JsonValue::as_f64);
        if t_eff != new_eff || t_height != t_eff.map(|e| e - 1.0) {
            errors.push(format!(
                "La transición {k} declara alturas incoherentes: effective_height debe ser transition_height + 1"
            ));
        }
        if let (Some(old_eff), Some(th)) = (
            old_m
                .get("effective_height")
                .and_then(JsonValue::as_safe_int),
            t.get("transition_height").and_then(JsonValue::as_f64),
        ) && th < old_eff as f64
        {
            errors.push(format!(
                    "La transición {k} se produce antes de que el conjunto saliente entrara en vigor (activación retroactiva)"
                ));
        }
        if t.get("transition_policy_hash") != bs.get("transition_policy_hash") {
            errors.push(format!(
                "La transición {k} declara una política de transición distinta de la anclada en la raíz"
            ));
        }
        match t.get("nonce").and_then(JsonValue::as_str) {
            Some(n) if !n.is_empty() => {
                if seen_nonces.contains(&n) {
                    errors.push(format!(
                        "La transición {k} reutiliza el nonce de otra transición (replay de transición)"
                    ));
                } else {
                    seen_nonces.push(n);
                }
            }
            _ => errors.push(format!("La transición {k} no declara nonce")),
        }
        let (survivors, retired, added) = survivor_ids(old_m, new_m);
        if json_string_array(t.get("retired_validator_ids")) != Some(retired.clone()) {
            errors.push(format!(
                "Los retirados declarados de la transición {k} no son los derivados de ambos manifiestos"
            ));
        }
        if json_string_array(t.get("added_validator_ids")) != Some(added.clone()) {
            errors.push(format!(
                "Los añadidos declarados de la transición {k} no son los derivados de ambos manifiestos"
            ));
        }
        if retired.is_empty() {
            errors.push(format!(
                "La transición {k} no sustituye a nadie: una transición sin cambios no es una ceremonia E-19 válida"
            ));
        } else if retired.len() as i64 > policy.max_simultaneous_replacements {
            errors.push(format!(
                "La transición {k} sustituye {} validadores a la vez: el tope autenticado es {}",
                retired.len(),
                policy.max_simultaneous_replacements
            ));
        }
        let tuple_bytes = match transition_tuple_bytes(t) {
            Ok(b) => {
                let key = crate::prims::hex_encode(&b);
                if seen_tuples.contains(&key) {
                    errors.push(format!(
                        "La transición {k} repite el tuplo vinculante de otra transición (replay)"
                    ));
                } else {
                    seen_tuples.push(key);
                }
                Some(b)
            }
            Err(e) => {
                errors.push(format!(
                    "El tuplo de la transición {k} no se puede canonicalizar: {e}"
                ));
                None
            }
        };
        // Autorización 1: quórum de supervivientes del conjunto saliente.
        let old_keys: Vec<(String, String)> = old_m
            .get("validators")
            .and_then(JsonValue::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|v| {
                        Some((
                            v.get("validator_id")?.as_str()?,
                            v.get("public_key")?.as_str()?,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let sigs = t.get("survivor_signatures").and_then(JsonValue::as_array);
        if sigs.is_none() {
            errors.push(format!(
                "La transición {k} no trae firmas de supervivientes"
            ));
        }
        let sigs = sigs.cloned().unwrap_or_default();
        let sig_ids: Vec<Option<String>> = sigs
            .iter()
            .map(|s| s.get("validator_id").and_then(JsonValue::as_str))
            .collect();
        let sig_ordered = sig_ids.iter().enumerate().all(|(idx, id)| {
            idx == 0
                || (sig_ids[idx - 1].is_some()
                    && id.is_some()
                    && sig_ids[idx - 1].as_deref() < id.as_deref())
        });
        if !sig_ordered {
            errors.push(format!(
                "Las firmas de supervivientes de la transición {k} no vienen en orden estrictamente ascendente por validator_id (presentación canónica)"
            ));
        }
        let mut valid_survivors: Vec<String> = Vec::new();
        for (j, s) in sigs.iter().enumerate() {
            if !s.is_object() {
                errors.push(format!(
                    "La firma de superviviente {j} de la transición {k} no es un objeto"
                ));
                continue;
            }
            if let Some(f) = first_unknown_field(s, SURVIVOR_SIGNATURE_FIELDS) {
                errors.push(schema_field_not_allowed_message(
                    &format!("la firma de superviviente {j} de la transición {k}"),
                    &f,
                ));
            }
            let Some(vid) = s.get("validator_id").and_then(JsonValue::as_str) else {
                errors.push(format!(
                    "La firma {j} de la transición {k} no es de un superviviente del conjunto saliente (retirado, rotado o ajeno)"
                ));
                continue;
            };
            if !survivors.contains(&vid) {
                errors.push(format!(
                    "La firma {j} de la transición {k} no es de un superviviente del conjunto saliente (retirado, rotado o ajeno)"
                ));
                continue;
            }
            let sig_text = s.get("signature").and_then(JsonValue::as_str);
            if !sig_text.as_deref().is_some_and(is_canonical_base64) {
                errors.push(format!(
                    "La firma del superviviente {vid} en la transición {k} no es base64 canónico: la presentación estricta rechaza relleno o caracteres fuera del alfabeto (FC-02)"
                ));
                continue;
            }
            let key = old_keys
                .iter()
                .find(|(id, _)| *id == vid)
                .map(|(_, k)| k.clone());
            let ok = match (key, &tuple_bytes, sig_text) {
                (Some(key), Some(tb), Some(sig)) => {
                    verify_ml_dsa_87_raw(&key, tb, &crate::prims::b64_decode_lenient(&sig))
                }
                _ => false,
            };
            if !ok {
                errors.push(format!(
                    "La firma del superviviente {vid} en la transición {k} no verifica sobre el tuplo"
                ));
            } else if !valid_survivors.contains(&vid) {
                valid_survivors.push(vid);
            }
        }
        if (valid_survivors.len() as i64) < policy.quorum {
            errors.push(format!(
                "La transición {k} reúne {} firmas válidas de supervivientes distintos: el quórum autenticado del conjunto saliente es {}",
                valid_survivors.len(),
                policy.quorum
            ));
        }
        // Autorización 2: autoridad fría sobre el MISMO tuplo.
        let cold_sigs = t.get("cold_signatures").and_then(JsonValue::as_array);
        if cold_sigs.is_none() {
            errors.push(format!("La transición {k} no trae firmas frías"));
        }
        let cold_sigs = cold_sigs.cloned().unwrap_or_default();
        if cold_seated {
            let cold_ids: Vec<Option<String>> = cold_sigs
                .iter()
                .map(|s| s.get("custodian_id").and_then(JsonValue::as_str))
                .collect();
            let cold_ordered = cold_ids.iter().enumerate().all(|(idx, id)| {
                idx == 0
                    || (cold_ids[idx - 1].is_some()
                        && id.is_some()
                        && cold_ids[idx - 1].as_deref() < id.as_deref())
            });
            if !cold_ordered {
                errors.push(format!(
                    "Las firmas frías de la transición {k} no vienen en orden estrictamente ascendente por custodian_id (presentación canónica)"
                ));
            }
            let mut valid_cold: Vec<String> = Vec::new();
            for (j, s) in cold_sigs.iter().enumerate() {
                if !s.is_object() {
                    errors.push(format!(
                        "La firma fría {j} de la transición {k} no es un objeto"
                    ));
                    continue;
                }
                if let Some(f) = first_unknown_field(s, COLD_SIGNATURE_FIELDS) {
                    errors.push(schema_field_not_allowed_message(
                        &format!("la firma fría {j} de la transición {k}"),
                        &f,
                    ));
                }
                let Some(cid) = s.get("custodian_id").and_then(JsonValue::as_str) else {
                    errors.push(format!(
                        "La firma fría {j} de la transición {k} no es de un custodio de la autoridad fría anclada en la raíz"
                    ));
                    continue;
                };
                let Some((_, cold_key)) = cold_map.iter().find(|(id, _)| *id == cid) else {
                    errors.push(format!(
                        "La firma fría {j} de la transición {k} no es de un custodio de la autoridad fría anclada en la raíz"
                    ));
                    continue;
                };
                let cold_key = cold_key.clone();
                let sig_text = s.get("signature").and_then(JsonValue::as_str);
                if !sig_text.as_deref().is_some_and(is_canonical_base64) {
                    errors.push(format!(
                        "La firma fría del custodio {cid} en la transición {k} no es base64 canónico: la presentación estricta rechaza relleno o caracteres fuera del alfabeto (FC-02)"
                    ));
                    continue;
                }
                let ok = match (&tuple_bytes, sig_text) {
                    (Some(tb), Some(sig)) => verify_slh_dsa_shake_256s_raw(
                        &cold_key,
                        tb,
                        &crate::prims::b64_decode_lenient(&sig),
                    ),
                    _ => false,
                };
                if !ok {
                    errors.push(format!(
                        "La firma fría del custodio {cid} en la transición {k} no verifica sobre el tuplo"
                    ));
                } else if !valid_cold.contains(&cid) {
                    valid_cold.push(cid);
                }
            }
            if (valid_cold.len() as i64) < policy.cold_threshold {
                errors.push(format!(
                    "La transición {k} reúne {} firmas frías válidas de custodios distintos: la autoridad fría exige {}-de-{}",
                    valid_cold.len(),
                    policy.cold_threshold,
                    policy.cold_custodian_count
                ));
            }
        } else {
            errors.push(format!(
                "La transición {k} es una ceremonia E-19 pero la raíz no tiene autoridad fría asentada: ninguna transición es autorizable en esta red"
            ));
        }
    }
    finish_judgment(errors, Some(bs), manifests, hashes)
}

/// El manifiesto plano del paquete ¿es la proyección del vigente encadenado?
#[must_use]
pub fn flat_matches_chained(flat: &JsonValue, chained: &JsonValue) -> bool {
    let projected = operational_manifest(chained);
    if flat.get("chain_id") != projected.get("chain_id")
        || flat.get("quorum") != projected.get("quorum")
    {
        return false;
    }
    let (Some(flat_validators), Some(proj_validators)) = (
        flat.get("validators").and_then(JsonValue::as_array),
        projected.get("validators").and_then(JsonValue::as_array),
    ) else {
        return false;
    };
    if flat_validators.len() != proj_validators.len() {
        return false;
    }
    let mut flat_by_id: Vec<(String, String)> = Vec::new();
    for v in flat_validators {
        let (Some(id), Some(key)) = (
            v.get("validator_id").and_then(JsonValue::as_str),
            v.get("public_key").and_then(JsonValue::as_str),
        ) else {
            return false;
        };
        if flat_by_id.iter().any(|(k, _)| *k == id) {
            return false;
        }
        flat_by_id.push((id, key));
    }
    proj_validators.iter().all(|v| {
        let id = v.get("validator_id").and_then(JsonValue::as_str);
        let key = v.get("public_key").and_then(JsonValue::as_str);
        match (id, key) {
            (Some(id), Some(key)) => flat_by_id
                .iter()
                .find(|(k, _)| *k == id)
                .is_some_and(|(_, fk)| *fk == key),
            _ => false,
        }
    })
}
