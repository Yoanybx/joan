//! Juez `MT-BRIDGE-PROOF-1` — puerto de `verifyBridgeProof` de
//! `mt-verify.ts` (paso A5). La extranjera del paquete es FOREIGN-SIM-1,
//! simulada y local: el paquete debe declararlo en su etiqueta.
//!
//! Extensión del lado JOAN (plan de aplicación, Paso 1): cuando el
//! llamante aporta anclas de manifiesto desde la configuración autenticada
//! (`TrustAnchors`), la raíz de la cadena de manifiestos se contrasta
//! contra ellas; una contradicción rechaza la atribución y el paquete.
//! Sin anclas aportadas, el juicio es exactamente el del TS (que en esta
//! ruta no tiene canal de anclas).

use crate::Components;
use crate::json::{
    JsonValue, canonical_bytes, first_unknown_field, schema_field_not_allowed_message,
};
use crate::manifest_chain::{
    VALIDATOR_MANIFEST_HASH_MISMATCH, flat_matches_chained, judge_manifest_chain,
    judge_v1_certificate, operational_manifest,
};
use crate::prims::{b64_decode_lenient, mt_dual_1024, verify_slh_dsa_shake_256s_raw};
use crate::{
    Attribution, AttributionStatus, ComponentStatus, Judgment, MtPrimitives, TrustAnchors,
};

const EXPECTED_CHAIN_ID: &str = "million-tower-testnet-1";
const FOREIGN_CHAIN_ID_V: &str = "FOREIGN-SIM-1";
const FOREIGN_LABEL_V: &str = "SIMULATED_FOREIGN_CHAIN";
const ZERO_HASH_1024: &str = concat!(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000"
);

const BRIDGE_PROOF_PACKAGE_FIELDS: &[&str] = &[
    "format",
    "chain_id",
    "label",
    "validator_manifest",
    "lock_proof",
    "burn_proof",
    "foreign_records",
    "manifest_chain",
];
const VALIDATOR_MANIFEST_FIELDS: &[&str] = &["format", "chain_id", "quorum", "validators"];
const VALIDATOR_MANIFEST_ENTRY_FIELDS: &[&str] = &["validator_id", "public_key"];
const BRIDGE_LOCK_PROOF_FIELDS: &[&str] = &["format", "label", "entry", "checkpoint"];
const OPLOG_ENTRY_FIELDS: &[&str] = &[
    "op_seq",
    "kind",
    "brick_number",
    "from_commitment",
    "to_commitment",
    "price_cents",
    "reference",
    "prev_oplog_hash",
    "entry_hash",
    "finality",
];
const STATE_CHECKPOINT_FIELDS: &[&str] = &[
    "format",
    "chain_id",
    "epoch",
    "version",
    "state_root",
    "block_root",
    "oplog_merkle_root",
    "latest_brick",
    "latest_op_seq",
    "timestamp_ms",
    "checkpoint_public_key",
    "signature",
];
const FOREIGN_RECORD_FIELDS: &[&str] = &["seq", "kind", "data", "prev_hash", "hash"];
const FOREIGN_BURN_PROOF_FIELDS: &[&str] = &[
    "format",
    "label",
    "foreign_chain_id",
    "brick_number",
    "burner_account",
    "burn_seq",
    "burn_record_hash",
    "proof_hash",
];

/// Juicio completo de un paquete `MT-BRIDGE-PROOF-1`.
#[must_use]
pub fn verify_bridge_proof(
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

    components.set("format", ComponentStatus::Ok, None);
    if let Some(f) = first_unknown_field(pkg, BRIDGE_PROOF_PACKAGE_FIELDS) {
        fail!(
            "format",
            schema_field_not_allowed_message("el paquete MT-BRIDGE-PROOF-1", &f)
        );
    }

    let chain_id = pkg.get("chain_id").cloned().unwrap_or(JsonValue::Null);
    match chain_id.as_str() {
        None => missing!("chain_id", "El paquete no declara chain_id".to_string()),
        Some(ref id) if id != EXPECTED_CHAIN_ID => {
            fail!("chain_id", format!("Cadena inesperada: {id}"));
        }
        Some(_) => components.set("chain_id", ComponentStatus::Ok, None),
    }
    let chain_id_str = chain_id.as_str().unwrap_or_default();

    if matches!(pkg.get("label"), Some(v) if v.str_eq(FOREIGN_LABEL_V)) {
        components.set("label", ComponentStatus::Ok, None);
    } else {
        fail!(
            "label",
            format!(
                "El paquete debe declarar la extranjera simulada ({FOREIGN_LABEL_V}); declara: {}",
                pkg.get("label")
                    .map_or("undefined".to_string(), |v| format!("{v:?}"))
            )
        );
    }

    let manifest = pkg.get("validator_manifest");
    let manifest_usable = manifest
        .is_some_and(|m| m.is_object() && m.get("validators").is_some_and(JsonValue::is_array));
    if !manifest_usable {
        missing!(
            "validator_manifest",
            "El paquete no trae el manifiesto público de validadores".to_string()
        );
    } else if let Some(m) = manifest {
        if !matches!(m.get("format"), Some(v) if v.str_eq("MT-VALIDATOR-MANIFEST-1")) {
            fail!(
                "validator_manifest",
                format!(
                    "El manifiesto no es un MT-VALIDATOR-MANIFEST-1 (format={})",
                    m.get("format")
                        .map_or("undefined".to_string(), |v| format!("{v:?}"))
                )
            );
        }
        if let Some(f) = first_unknown_field(m, VALIDATOR_MANIFEST_FIELDS) {
            fail!(
                "validator_manifest",
                schema_field_not_allowed_message("el manifiesto de validadores del paquete", &f)
            );
        }
        let validators = m.get("validators").and_then(JsonValue::as_array);
        if let Some(validators) = validators {
            for (i, ve) in validators.iter().enumerate() {
                if !ve.is_object() {
                    fail!(
                        "validator_manifest",
                        format!("La entrada de validador {i} del manifiesto no es un objeto")
                    );
                    continue;
                }
                if let Some(f) = first_unknown_field(ve, VALIDATOR_MANIFEST_ENTRY_FIELDS) {
                    fail!(
                        "validator_manifest",
                        schema_field_not_allowed_message(
                            &format!("la entrada de validador {i} del manifiesto"),
                            &f
                        )
                    );
                }
            }
            let mut seen_ids: Vec<String> = Vec::new();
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
        if m.get("chain_id") != Some(&chain_id) {
            fail!(
                "validator_manifest",
                "El manifiesto es de otra cadena".to_string()
            );
        } else if !crate::json::num_eq(m.get("quorum"), 3)
            || validators.is_none_or(|v| v.len() != 4)
        {
            fail!(
                "validator_manifest",
                format!(
                    "El manifiesto no declara 4 validadores con quórum 3 (quórum={}, n={})",
                    m.get("quorum")
                        .map_or("undefined".to_string(), |v| format!("{v:?}")),
                    validators.map_or(0, std::vec::Vec::len)
                )
            );
        }
        if !components.has_fail_named("validator_manifest") {
            components.set("validator_manifest", ComponentStatus::Ok, None);
        }
    }

    // --- Cadena de manifiestos (esta ruta declara la atribución no
    // anclada salvo que el llamante aporte anclas: extensión JOAN) ---
    let bridge_section = pkg.get("manifest_chain");
    let section_present = bridge_section.is_some_and(|s| !matches!(s, JsonValue::Null));
    let anchor_initial = anchors.initial_manifest_hash.as_deref();
    let anchor_current = anchors.current_manifest_hash.as_deref();
    let attribution: Option<Attribution>;
    if section_present {
        let judgment = judge_manifest_chain(
            bridge_section.unwrap_or(&JsonValue::Null),
            &chain_id_str,
            None,
        );
        if judgment.errors.is_empty() {
            components.set(
                "validator_manifest_chain",
                ComponentStatus::Ok,
                Some(
                    "Cadena de manifiestos íntegra: bootstrap coherente, encadenamiento sin huecos, posesión y autorización de cada transición verificadas"
                        .to_string(),
                ),
            );
            let mut flat_failed = false;
            if manifest_usable
                && let (Some(m), Some(current)) = (manifest, &judgment.current)
                && !flat_matches_chained(m, current)
            {
                flat_failed = true;
                fail!(
                    "validator_manifest_chain",
                    format!(
                        "{VALIDATOR_MANIFEST_HASH_MISMATCH}: el manifiesto presentado no coincide con el manifiesto vigente de la cadena de manifiestos del paquete (H del vigente: {})",
                        judgment.current_hash.as_deref().unwrap_or("")
                    )
                );
            }
            if flat_failed {
                components.set(
                    "validator_attribution",
                    ComponentStatus::Fail,
                    Some(
                        "El manifiesto presentado contradice el manifiesto vigente de su propia cadena: la atribución queda rechazada"
                            .to_string(),
                    ),
                );
                attribution = Some(Attribution {
                    status: AttributionStatus::Invalid,
                    from_height: judgment
                        .bootstrap
                        .as_ref()
                        .and_then(|b| b.get("bootstrap_height"))
                        .and_then(JsonValue::as_safe_int)
                        .unwrap_or(0) as u64,
                    detail: "El manifiesto del paquete no es el manifiesto vigente de la cadena que el propio paquete presenta".to_string(),
                });
            } else if anchor_initial.is_some() || anchor_current.is_some() {
                let mut anchor_failed = false;
                if let Some(expected) = anchor_initial {
                    let boot = judgment.bootstrap.as_ref();
                    let boot_initial = boot
                        .and_then(|b| b.get("initial_manifest_hash"))
                        .and_then(JsonValue::as_str);
                    if boot_initial.as_deref() != Some(expected)
                        || judgment.hashes.first().map(String::as_str) != Some(expected)
                    {
                        fail!(
                            "validator_manifest_anchor",
                            format!(
                                "{VALIDATOR_MANIFEST_HASH_MISMATCH}: el bootstrap de la cadena presentada no es el bootstrap publicado o H(M0) no coincide con el ancla externa"
                            )
                        );
                        anchor_failed = true;
                    } else {
                        components.set("validator_manifest_anchor", ComponentStatus::Ok, None);
                    }
                }
                if let Some(expected) = anchor_current {
                    if judgment.current_hash.as_deref() == Some(expected) {
                        components.set("current_manifest_anchor", ComponentStatus::Ok, None);
                    } else {
                        fail!(
                            "current_manifest_anchor",
                            format!(
                                "{VALIDATOR_MANIFEST_HASH_MISMATCH}: H del manifiesto vigente no coincide con el ancla actual aportada"
                            )
                        );
                        anchor_failed = true;
                    }
                }
                if anchor_failed {
                    components.set(
                        "validator_attribution",
                        ComponentStatus::Fail,
                        Some(
                            "Se aportó un ancla de manifiesto y el juicio la contradice: la atribución de finalidad queda rechazada"
                                .to_string(),
                        ),
                    );
                    attribution = Some(Attribution {
                        status: AttributionStatus::Invalid,
                        from_height: judgment
                            .bootstrap
                            .as_ref()
                            .and_then(|b| b.get("bootstrap_height"))
                            .and_then(JsonValue::as_safe_int)
                            .unwrap_or(0) as u64,
                        detail: "El ancla de manifiesto aportada contradice la cadena presentada: atribución rechazada".to_string(),
                    });
                } else {
                    components.set(
                        "validator_attribution",
                        ComponentStatus::Ok,
                        Some(
                            "Atribución anclada: la raíz de la cadena coincide con el ancla externa aportada"
                                .to_string(),
                        ),
                    );
                    attribution = Some(Attribution {
                        status: AttributionStatus::Anchored,
                        from_height: 0,
                        detail: "Atribución anclada contra el ancla externa del manifiesto inicial"
                            .to_string(),
                    });
                }
            } else {
                components.set(
                    "validator_attribution",
                    ComponentStatus::Skipped,
                    Some(
                        "Esta ruta no contrasta la raíz de la cadena contra un valor externo: la atribución se declara no anclada aquí (la ruta de ladrillos con initial_validator_manifest_hash sí la ancla)"
                            .to_string(),
                    ),
                );
                attribution = Some(Attribution {
                    status: AttributionStatus::Unanchored,
                    from_height: judgment
                        .bootstrap
                        .as_ref()
                        .and_then(|b| b.get("bootstrap_height"))
                        .and_then(JsonValue::as_safe_int)
                        .unwrap_or(0) as u64,
                    detail:
                        "Cadena íntegra por dentro, raíz no contrastada contra un valor externo"
                            .to_string(),
                });
            }
        } else {
            fail!("validator_manifest_chain", judgment.errors.join("; "));
            components.set(
                "validator_attribution",
                ComponentStatus::Fail,
                Some(
                    "La cadena de manifiestos no verifica: la atribución queda rechazada"
                        .to_string(),
                ),
            );
            attribution = Some(Attribution {
                status: AttributionStatus::Invalid,
                from_height: judgment
                    .bootstrap
                    .as_ref()
                    .and_then(|b| b.get("bootstrap_height"))
                    .and_then(JsonValue::as_safe_int)
                    .unwrap_or(0) as u64,
                detail: "La cadena de manifiestos presentada no verifica".to_string(),
            });
        }
    } else {
        components.set(
            "validator_manifest_chain",
            ComponentStatus::Skipped,
            Some(
                "El paquete no trae cadena de manifiestos (formato previo a MT-VALIDATOR-MANIFEST-CHAIN-1): su manifiesto es autodeclarado y la atribución de finalidad NO está anclada"
                    .to_string(),
            ),
        );
        if anchor_initial.is_some() || anchor_current.is_some() {
            fail!(
                "validator_manifest_anchor",
                format!(
                    "{VALIDATOR_MANIFEST_HASH_MISMATCH}: se aportó el ancla externa del manifiesto inicial pero el paquete no trae cadena de manifiestos que contrastar"
                )
            );
            components.set(
                "validator_attribution",
                ComponentStatus::Fail,
                Some(
                    "Se aportó un ancla de manifiesto y el paquete no trae la cadena que el ancla exige contrastar: la atribución queda rechazada"
                        .to_string(),
                ),
            );
            attribution = Some(Attribution {
                status: AttributionStatus::Invalid,
                from_height: 0,
                detail: "El ancla de manifiesto aportada exige una cadena que el paquete no trae: atribución rechazada".to_string(),
            });
        } else {
            components.set(
                "validator_attribution",
                ComponentStatus::Skipped,
                Some(
                    "Sin cadena de manifiestos: la atribución descansa solo en el manifiesto autodeclarado del paquete"
                        .to_string(),
                ),
            );
            attribution = Some(Attribution {
                status: AttributionStatus::Unanchored,
                from_height: 0,
                detail: "El paquete no trae cadena de manifiestos: atribución no anclada (manifiesto autodeclarado)".to_string(),
            });
        }
    }
    let _ = operational_manifest; // (la proyección se usa vía flat_matches_chained)

    // --- Prueba de bloqueo ---
    let lock_proof = pkg.get("lock_proof");
    let mut entry: Option<JsonValue> = None;
    if lock_proof.is_none_or(|lp| !lp.is_object()) {
        missing!(
            "lock_proof",
            "El paquete no trae la prueba de bloqueo MT-BRIDGE-LOCK-PROOF-1".to_string()
        );
        components.set(
            "lock_checkpoint",
            ComponentStatus::Missing,
            Some("Sin prueba de bloqueo no hay checkpoint que juzgar".to_string()),
        );
        errors.push(
            "lock_checkpoint: Sin prueba de bloqueo no hay checkpoint que juzgar".to_string(),
        );
    } else if let Some(lp) = lock_proof {
        if let Some(f) = first_unknown_field(lp, BRIDGE_LOCK_PROOF_FIELDS) {
            fail!(
                "lock_proof",
                schema_field_not_allowed_message(
                    "la prueba MT-BRIDGE-LOCK-PROOF-1 del paquete",
                    &f
                )
            );
        }
        if !matches!(lp.get("format"), Some(v) if v.str_eq("MT-BRIDGE-LOCK-PROOF-1"))
            || !matches!(lp.get("label"), Some(v) if v.str_eq(FOREIGN_LABEL_V))
        {
            fail!(
                "lock_proof",
                "La prueba de bloqueo no es un MT-BRIDGE-LOCK-PROOF-1 de la extranjera simulada"
                    .to_string()
            );
        }
        let raw_entry = lp.get("entry");
        if raw_entry.is_none_or(|e| !e.is_object()) {
            fail!(
                "lock_proof",
                "La prueba de bloqueo no trae el registro BRIDGE_LOCK del diario".to_string()
            );
        } else if let Some(e) = raw_entry {
            if let Some(f) = first_unknown_field(e, OPLOG_ENTRY_FIELDS) {
                fail!(
                    "lock_proof",
                    schema_field_not_allowed_message("el registro MT-OPLOG-1 de la prueba", &f)
                );
            }
            entry = Some(e.clone());
            if !matches!(e.get("kind"), Some(v) if v.str_eq("BRIDGE_LOCK")) {
                fail!(
                    "lock_proof",
                    format!(
                        "El registro de la prueba es de tipo {}, no BRIDGE_LOCK",
                        e.get("kind")
                            .map_or("undefined".to_string(), |v| format!("{v:?}"))
                    )
                );
            }
            // Huella del registro recomputada desde su núcleo.
            let core = {
                let mut pairs: Vec<(String, JsonValue)> = vec![
                    (
                        "brick_number".to_string(),
                        e.get("brick_number").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "from_commitment".to_string(),
                        e.get("from_commitment").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "kind".to_string(),
                        e.get("kind").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "op_seq".to_string(),
                        e.get("op_seq").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "prev_oplog_hash".to_string(),
                        e.get("prev_oplog_hash").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "price_cents".to_string(),
                        e.get("price_cents").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "to_commitment".to_string(),
                        e.get("to_commitment").cloned().unwrap_or(JsonValue::Null),
                    ),
                ];
                if let Some(reference) = e.get("reference") {
                    pairs.push(("reference".to_string(), reference.clone()));
                }
                JsonValue::object(pairs)
            };
            match canonical_bytes(&core) {
                Ok(bytes) => {
                    let recomputed = mt_dual_1024(&bytes, Some("MT-OPLOG-ENTRY-1"));
                    if e.get("entry_hash").and_then(JsonValue::as_str).as_deref()
                        != Some(recomputed.as_str())
                    {
                        fail!(
                            "lock_proof",
                            "La huella del registro BRIDGE_LOCK no coincide con su contenido (registro alterado)"
                                .to_string()
                        );
                    }
                }
                Err(e2) => {
                    fail!(
                        "lock_proof",
                        format!(
                            "El registro BRIDGE_LOCK no se puede canonicalizar: {}",
                            e2.message
                        )
                    );
                }
            }
            // Certificado de finalidad del registro.
            let finality = e.get("finality");
            if finality.is_none_or(|f| !f.is_object()) {
                fail!(
                    "lock_proof",
                    "El registro no trae certificado de finalidad".to_string()
                );
            } else if let Some(fin) = finality {
                let kind = e
                    .get("kind")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default();
                let expected_kind = match kind.as_str() {
                    "TRANSFER" => "OPLOG_TRANSFER",
                    "BRIDGE_LOCK" => "OPLOG_BRIDGE_LOCK",
                    "BRIDGE_UNLOCK" => "OPLOG_BRIDGE_UNLOCK",
                    _ => "",
                };
                let expected_transition = JsonValue::object(vec![
                    ("chain_id".to_string(), chain_id.clone()),
                    ("kind".to_string(), JsonValue::string(expected_kind)),
                    (
                        "sequence".to_string(),
                        e.get("op_seq").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "prev_state".to_string(),
                        e.get("prev_oplog_hash").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "transition_hash".to_string(),
                        e.get("entry_hash").cloned().unwrap_or(JsonValue::Null),
                    ),
                ]);
                let transition_value = fin.get("transition").cloned().unwrap_or(JsonValue::Null);
                let transition_matches = matches!(
                    (
                        crate::json::canonicalize(&transition_value),
                        crate::json::canonicalize(&expected_transition)
                    ),
                    (Ok(a), Ok(b)) if a == b
                );
                if !transition_matches {
                    fail!(
                        "lock_proof",
                        "El certificado de finalidad no corresponde a este registro".to_string()
                    );
                }
                if manifest_usable && let Some(m) = manifest {
                    let vc = judge_v1_certificate(m, fin);
                    if !vc.valid {
                        fail!(
                            "lock_proof",
                            format!(
                                "Certificado de finalidad inválido ({})",
                                vc.errors.join("; ")
                            )
                        );
                    }
                }
            }
            if !components.has_fail_named("lock_proof") {
                components.set("lock_proof", ComponentStatus::Ok, None);
            }
        }

        // Checkpoint que cubre el bloqueo.
        let checkpoint = lp.get("checkpoint");
        if checkpoint.is_none_or(|c| !c.is_object()) {
            missing!(
                "lock_checkpoint",
                "La prueba de bloqueo no trae el checkpoint de casa".to_string()
            );
        } else if let Some(ck) = checkpoint {
            if let Some(f) = first_unknown_field(ck, STATE_CHECKPOINT_FIELDS) {
                fail!(
                    "lock_checkpoint",
                    schema_field_not_allowed_message(
                        "el checkpoint MT-STATE-CHECKPOINT-1 de la prueba",
                        &f
                    )
                );
            } else if !matches!(ck.get("format"), Some(v) if v.str_eq("MT-STATE-CHECKPOINT-1"))
                || !matches!(ck.get("version"), Some(v) if v.str_eq("MT-CHECKPOINT-1"))
                || ck.get("chain_id") != Some(&chain_id)
            {
                fail!(
                    "lock_checkpoint",
                    "El checkpoint no es un MT-STATE-CHECKPOINT-1 de esta cadena".to_string()
                );
            } else if !checkpoint_shape_ok(ck) {
                fail!(
                    "lock_checkpoint",
                    "El checkpoint tiene campos malformados".to_string()
                );
            } else {
                let core_bytes = canonical_bytes(&JsonValue::object(vec![
                    (
                        "block_root".to_string(),
                        ck.get("block_root").cloned().unwrap_or(JsonValue::Null),
                    ),
                    ("chain_id".to_string(), chain_id.clone()),
                    (
                        "height".to_string(),
                        ck.get("latest_brick").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "last_op_seq".to_string(),
                        ck.get("latest_op_seq").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "oplog_merkle_root".to_string(),
                        ck.get("oplog_merkle_root")
                            .cloned()
                            .unwrap_or(JsonValue::Null),
                    ),
                ]));
                let expected_state_root = core_bytes
                    .as_ref()
                    .ok()
                    .map(|b| mt_dual_1024(b, Some("MT-CHECKPOINT-STATE-1")));
                if expected_state_root.as_deref()
                    == ck.get("state_root").and_then(JsonValue::as_str).as_deref()
                {
                    let signed_core = canonical_bytes(&JsonValue::object(vec![
                        (
                            "block_root".to_string(),
                            ck.get("block_root").cloned().unwrap_or(JsonValue::Null),
                        ),
                        (
                            "chain_id".to_string(),
                            ck.get("chain_id").cloned().unwrap_or(JsonValue::Null),
                        ),
                        (
                            "checkpoint_public_key".to_string(),
                            ck.get("checkpoint_public_key")
                                .cloned()
                                .unwrap_or(JsonValue::Null),
                        ),
                        (
                            "epoch".to_string(),
                            ck.get("epoch").cloned().unwrap_or(JsonValue::Null),
                        ),
                        (
                            "format".to_string(),
                            ck.get("format").cloned().unwrap_or(JsonValue::Null),
                        ),
                        (
                            "latest_brick".to_string(),
                            ck.get("latest_brick").cloned().unwrap_or(JsonValue::Null),
                        ),
                        (
                            "latest_op_seq".to_string(),
                            ck.get("latest_op_seq").cloned().unwrap_or(JsonValue::Null),
                        ),
                        (
                            "oplog_merkle_root".to_string(),
                            ck.get("oplog_merkle_root")
                                .cloned()
                                .unwrap_or(JsonValue::Null),
                        ),
                        (
                            "state_root".to_string(),
                            ck.get("state_root").cloned().unwrap_or(JsonValue::Null),
                        ),
                        (
                            "timestamp_ms".to_string(),
                            ck.get("timestamp_ms").cloned().unwrap_or(JsonValue::Null),
                        ),
                        (
                            "version".to_string(),
                            ck.get("version").cloned().unwrap_or(JsonValue::Null),
                        ),
                    ]));
                    let sig_ok = match (
                        ck.get("checkpoint_public_key").and_then(JsonValue::as_str),
                        ck.get("signature").and_then(JsonValue::as_str),
                        &signed_core,
                    ) {
                        (Some(pk), Some(sig), Ok(bytes)) => {
                            verify_slh_dsa_shake_256s_raw(&pk, bytes, &b64_decode_lenient(&sig))
                        }
                        _ => false,
                    };
                    if !sig_ok {
                        fail!(
                            "lock_checkpoint",
                            "La firma SLH-DSA-SHAKE-256s del checkpoint no verifica".to_string()
                        );
                    } else if let Some(e) = &entry {
                        let covers = ck
                            .get("latest_op_seq")
                            .and_then(JsonValue::as_f64)
                            .zip(e.get("op_seq").and_then(JsonValue::as_f64))
                            .is_some_and(|(latest, op)| latest >= op);
                        if covers {
                            components.set(
                                "lock_checkpoint",
                                ComponentStatus::Ok,
                                Some(
                                    "Checkpoint verificado: raíz de estado recomputada y firma SLH-DSA válida; la raíz de bloques queda atestada por la firma (el paquete no trae bloques)"
                                        .to_string(),
                                ),
                            );
                        } else {
                            fail!(
                                "lock_checkpoint",
                                "El checkpoint no cubre el op_seq del bloqueo".to_string()
                            );
                        }
                    } else {
                        components.set("lock_checkpoint", ComponentStatus::Ok, None);
                    }
                } else {
                    fail!(
                        "lock_checkpoint",
                        "La raíz de estado del checkpoint no es la función pública de sus componentes declarados"
                            .to_string()
                    );
                }
            }
        }
    }

    // --- Registros extranjeros ---
    let records = pkg.get("foreign_records");
    let mut parsed_records: Option<Vec<JsonValue>> = None;
    let mut mint_by_brick: Vec<(i64, MintInfo)> = Vec::new();
    match records.and_then(JsonValue::as_array) {
        None => missing!(
            "foreign_records",
            "El paquete no trae la copia de registros de la extranjera".to_string()
        ),
        Some(list) if list.is_empty() => {
            fail!(
                "foreign_records",
                "La copia de registros está vacía: falta el génesis extranjero".to_string()
            );
            parsed_records = Some(list.clone());
        }
        Some(list) => {
            parsed_records = Some(list.clone());
            let mut prev = ZERO_HASH_1024.to_string();
            let mut broken = false;
            for (i, r) in list.iter().enumerate() {
                if !r.is_object() {
                    fail!(
                        "foreign_records",
                        format!("El registro en posición {i} no es un objeto JSON")
                    );
                    broken = true;
                    continue;
                }
                if let Some(f) = first_unknown_field(r, FOREIGN_RECORD_FIELDS) {
                    fail!(
                        "foreign_records",
                        schema_field_not_allowed_message("el registro extranjero del paquete", &f)
                    );
                }
                if !crate::json::num_eq(r.get("seq"), i as i64) {
                    fail!(
                        "foreign_records",
                        format!(
                            "Registro en posición {i} declara seq={}",
                            r.get("seq")
                                .map_or("undefined".to_string(), |v| format!("{v:?}"))
                        )
                    );
                }
                if r.get("prev_hash").and_then(JsonValue::as_str).as_deref() != Some(prev.as_str())
                {
                    fail!(
                        "foreign_records",
                        format!(
                            "Registro {}: prev_hash no encadena con el registro anterior",
                            r.get("seq")
                                .map_or("undefined".to_string(), |v| format!("{v:?}"))
                        )
                    );
                }
                let recomputed = canonical_bytes(&JsonValue::object(vec![
                    (
                        "data".to_string(),
                        r.get("data").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "kind".to_string(),
                        r.get("kind").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "prev_hash".to_string(),
                        r.get("prev_hash").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "seq".to_string(),
                        r.get("seq").cloned().unwrap_or(JsonValue::Null),
                    ),
                ]))
                .map(|b| mt_dual_1024(&b, Some("MT-FOREIGN-SIM-1")));
                match recomputed {
                    Ok(h)
                        if r.get("hash").and_then(JsonValue::as_str).as_deref()
                            == Some(h.as_str()) => {}
                    Ok(_) => fail!(
                        "foreign_records",
                        format!(
                            "Registro {}: la huella MT-DUAL-1024 no coincide (contenido alterado)",
                            r.get("seq")
                                .map_or("undefined".to_string(), |v| format!("{v:?}"))
                        )
                    ),
                    Err(_) => fail!(
                        "foreign_records",
                        format!(
                            "Registro {}: no se puede canonicalizar para recomputar su huella",
                            r.get("seq")
                                .map_or("undefined".to_string(), |v| format!("{v:?}"))
                        )
                    ),
                }
                if let Some(h) = r.get("hash").and_then(JsonValue::as_str) {
                    prev = h;
                }
                if matches!(r.get("kind"), Some(v) if v.str_eq("WRAPPED_MINT"))
                    && let Some(data) = r.get("data")
                    && let Some(brick) = data.get("brick_number").and_then(JsonValue::as_safe_int)
                {
                    mint_by_brick.push((
                        brick,
                        MintInfo {
                            seq: r.get("seq").and_then(JsonValue::as_safe_int).unwrap_or(0),
                            lock_op_seq: data
                                .get("lock_op_seq")
                                .cloned()
                                .unwrap_or(JsonValue::Null),
                            lock_entry_hash: data
                                .get("lock_entry_hash")
                                .cloned()
                                .unwrap_or(JsonValue::Null),
                            holder: data.get("holder").cloned().unwrap_or(JsonValue::Null),
                        },
                    ));
                }
            }
            let genesis_ok = list.first().is_some_and(|g| {
                g.is_object()
                    && matches!(g.get("kind"), Some(v) if v.str_eq("GENESIS"))
                    && g.get("data").is_some_and(|d| {
                        d.is_object()
                            && matches!(d.get("chain_id"), Some(v) if v.str_eq(FOREIGN_CHAIN_ID_V))
                            && matches!(d.get("label"), Some(v) if v.str_eq(FOREIGN_LABEL_V))
                    })
            });
            if !broken && !genesis_ok {
                fail!(
                    "foreign_records",
                    "El génesis de la copia no declara FOREIGN-SIM-1 (SIMULATED_FOREIGN_CHAIN)"
                        .to_string()
                );
            }
            if !components.has_fail_named("foreign_records") {
                components.set("foreign_records", ComponentStatus::Ok, None);
            }
        }
    }

    // --- Prueba de quema ---
    let burn_proof = pkg.get("burn_proof");
    if burn_proof.is_none() {
        missing!(
            "burn_proof",
            "El paquete no declara el campo burn_proof (debe venir, aunque sea null)".to_string()
        );
    } else if burn_proof.is_some_and(|b| matches!(b, JsonValue::Null)) {
        components.set(
            "burn_proof",
            ComponentStatus::Skipped,
            Some(
                "El paquete no trae prueba de quema: el retorno no se ejecutó o no se exportó; el desbloqueo no se juzga"
                    .to_string(),
            ),
        );
    } else if burn_proof.is_some_and(|b| !b.is_object()) {
        fail!(
            "burn_proof",
            "La prueba de quema no es un objeto JSON".to_string()
        );
    } else if let Some(bp) = burn_proof {
        if let Some(f) = first_unknown_field(bp, FOREIGN_BURN_PROOF_FIELDS) {
            fail!(
                "burn_proof",
                schema_field_not_allowed_message(
                    "la prueba MT-FOREIGN-BURN-PROOF-1 del paquete",
                    &f
                )
            );
        }
        if !matches!(bp.get("format"), Some(v) if v.str_eq("MT-FOREIGN-BURN-PROOF-1"))
            || !matches!(bp.get("label"), Some(v) if v.str_eq(FOREIGN_LABEL_V))
            || !matches!(bp.get("foreign_chain_id"), Some(v) if v.str_eq(FOREIGN_CHAIN_ID_V))
        {
            fail!(
                "burn_proof",
                "La prueba no es un MT-FOREIGN-BURN-PROOF-1 de FOREIGN-SIM-1".to_string()
            );
        }
        let core = JsonValue::object(vec![
            (
                "brick_number".to_string(),
                bp.get("brick_number").cloned().unwrap_or(JsonValue::Null),
            ),
            (
                "burn_record_hash".to_string(),
                bp.get("burn_record_hash")
                    .cloned()
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "burn_seq".to_string(),
                bp.get("burn_seq").cloned().unwrap_or(JsonValue::Null),
            ),
            (
                "burner_account".to_string(),
                bp.get("burner_account").cloned().unwrap_or(JsonValue::Null),
            ),
            (
                "foreign_chain_id".to_string(),
                JsonValue::string(FOREIGN_CHAIN_ID_V),
            ),
            (
                "format".to_string(),
                JsonValue::string("MT-FOREIGN-BURN-PROOF-1"),
            ),
        ]);
        match canonical_bytes(&core) {
            Ok(bytes) => {
                let recomputed = mt_dual_1024(&bytes, Some("MT-BRIDGE-BURN-PROOF-1"));
                if bp.get("proof_hash").and_then(JsonValue::as_str).as_deref()
                    != Some(recomputed.as_str())
                {
                    fail!(
                        "burn_proof",
                        "La huella de la prueba de quema no coincide con su contenido".to_string()
                    );
                }
            }
            Err(_) => {
                fail!(
                    "burn_proof",
                    "La prueba de quema no se puede canonicalizar para recomputar su huella"
                        .to_string()
                );
            }
        }
        if let Some(e) = &entry
            && bp.get("brick_number") != e.get("brick_number")
        {
            fail!(
                "burn_proof",
                "La quema no es del ladrillo bloqueado".to_string()
            );
        }
        if let Some(list) = &parsed_records {
            let seq = bp.get("burn_seq").and_then(JsonValue::as_safe_int);
            let rec = seq.and_then(|s| list.get(s as usize));
            let rec_ok = rec.is_some_and(|r| {
                r.is_object()
                    && matches!(r.get("kind"), Some(v) if v.str_eq("WRAPPED_BURN"))
                    && r.get("hash") == bp.get("burn_record_hash")
            });
            if !rec_ok {
                fail!(
                    "burn_proof",
                    "La copia extranjera no contiene el registro de quema declarado por la prueba"
                        .to_string()
                );
            } else if let Some(r) = rec {
                let data = r.get("data");
                let data_ok = data.is_some_and(|d| {
                    d.is_object()
                        && d.get("brick_number") == bp.get("brick_number")
                        && d.get("burner") == bp.get("burner_account")
                });
                if !data_ok {
                    fail!(
                        "burn_proof",
                        "El registro de quema de la copia no corresponde al ladrillo ni al quemador de la prueba"
                            .to_string()
                    );
                }
            }
        }
        if !components.has_fail_named("burn_proof") {
            components.set("burn_proof", ComponentStatus::Ok, None);
        }
    }

    // --- Cruce entre superficies ---
    match (&entry, &parsed_records) {
        (None, _) => {
            components.set(
                "cross_surface",
                ComponentStatus::Skipped,
                Some("Sin registro de bloqueo legible no hay cruce que juzgar".to_string()),
            );
        }
        (Some(_), None) => {
            components.set(
                "cross_surface",
                ComponentStatus::Skipped,
                Some("Sin copia de registros no hay cruce que juzgar".to_string()),
            );
        }
        (Some(e), Some(_)) => {
            let brick = e.get("brick_number").and_then(JsonValue::as_safe_int);
            let mint = brick.and_then(|b| {
                mint_by_brick
                    .iter()
                    .find(|(num, _)| *num == b)
                    .map(|(_, info)| info)
            });
            match mint {
                None => fail!(
                    "cross_surface",
                    format!(
                        "La copia extranjera no corrobora ninguna acuñación de envuelta para el ladrillo {} (paquete exportado antes del wrap o registros ajenos al cruce)",
                        brick.unwrap_or(0)
                    )
                ),
                Some(info) => {
                    if info.lock_op_seq != *e.get("op_seq").unwrap_or(&JsonValue::Null)
                        || info.lock_entry_hash != *e.get("entry_hash").unwrap_or(&JsonValue::Null)
                    {
                        fail!(
                            "cross_surface",
                            "La acuñación extranjera no corresponde a este registro de bloqueo (op_seq o huella distintos)"
                                .to_string()
                        );
                    } else if info.holder != *e.get("reference").unwrap_or(&JsonValue::Null) {
                        fail!(
                            "cross_surface",
                            "La envuelta no nació a favor de la cuenta que el bloqueo fijó"
                                .to_string()
                        );
                    } else {
                        let burn_seq = pkg
                            .get("burn_proof")
                            .filter(|b| b.is_object())
                            .and_then(|b| b.get("burn_seq"))
                            .and_then(JsonValue::as_f64);
                        if burn_seq.is_some_and(|bs| (info.seq as f64) >= bs) {
                            fail!(
                                "cross_surface",
                                "La quema declarada no es posterior a la acuñación en la copia extranjera"
                                    .to_string()
                            );
                        } else {
                            components.set(
                                "cross_surface",
                                ComponentStatus::Ok,
                                Some(
                                    "La copia extranjera corrobora la envuelta de este bloqueo exacto, a la cuenta fijada"
                                        .to_string(),
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    let verdict = components.verdict();
    Judgment {
        verdict,
        components: components.all,
        errors,
        predicates: std::collections::BTreeMap::new(),
        attribution,
    }
}

struct MintInfo {
    seq: i64,
    lock_op_seq: JsonValue,
    lock_entry_hash: JsonValue,
    holder: JsonValue,
}

fn checkpoint_shape_ok(ck: &JsonValue) -> bool {
    let latest_brick = ck.get("latest_brick").and_then(JsonValue::as_f64);
    let latest_op_seq = ck.get("latest_op_seq").and_then(JsonValue::as_f64);
    latest_brick.is_some_and(|n| crate::json::is_safe_integer(n) && n >= 0.0)
        && latest_op_seq.is_some_and(crate::json::is_safe_integer)
        && ck
            .get("oplog_merkle_root")
            .is_some_and(|v| matches!(v, JsonValue::String(_)))
        && ck
            .get("block_root")
            .is_some_and(|v| matches!(v, JsonValue::String(_)))
        && ck
            .get("state_root")
            .is_some_and(|v| matches!(v, JsonValue::String(_)))
        && ck.get("epoch").and_then(JsonValue::as_f64).is_some()
        && ck.get("timestamp_ms").and_then(JsonValue::as_f64).is_some()
        && ck
            .get("checkpoint_public_key")
            .and_then(JsonValue::as_str)
            .is_some()
        && ck.get("signature").and_then(JsonValue::as_str).is_some()
}
