//! joan-mt-verify — juez offline del lado JOAN para artefactos de la Torre.
//!
//! Puerto del juez del productor (`mt-verify.ts`) construido desde la
//! espec pública y los paquetes reales, sin código del productor:
//! MT-DUAL-1024 / `H_MT` (§5.1), JCS de subconjunto cerrado, esquemas
//! cerrados por sección e importación estricta de claves SPKI.
//!
//! Doctrina (ESPEC-INTERFAZ-JOAN-OMTIVO-M5 §4, Addendum M5):
//! - Frontera de bytes exactos: se juzga con el algoritmo del emisor.
//!   `joan-canonical` (JSON propio + SHA-256 por dominio) NO se usa para
//!   artefactos MT; JCS/MT-DUAL-1024/H_MT se reproducen desde la espec.
//! - Esquema cerrado: un campo fuera de esquema rechaza nombrando el campo.
//! - Veredicto por componentes; integridad != atribución; nunca un
//!   `verified: true` genérico. `CURRENT_STATE_UNKNOWN` viaja siempre.
//! - El quórum y el manifiesto vigente salen de la configuración
//!   autenticada del llamante (`TrustAnchors`), NUNCA del manifiesto
//!   presentado.

// Puerto fiel de una implementación de referencia cuyo contrato son
// los vectores de paridad (tests/parity.rs): la estructura del código
// sigue a la referencia y las conversiones numéricas operan sobre
// valores ya acotados por la validación de cada capa (enteros JSON
// seguros, unidades UTF-16, longitudes internas del paquete). Por eso
// este crate admite, acotado a su propio árbol, los lints pedantes de
// estilo que el puerto dispara; el resto de la puerta clippy del
// workspace se aplica sin excepciones (incluidos los deny de
// unwrap/expect/panic).
#![allow(
    clippy::assigning_clones,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::doc_lazy_continuation,
    clippy::float_cmp,
    clippy::format_push_string,
    clippy::many_single_char_names,
    clippy::match_same_arms,
    clippy::needless_range_loop,
    clippy::semicolon_if_nothing_returned,
    clippy::should_implement_trait,
    clippy::too_many_lines,
    clippy::used_underscore_binding
)]

pub mod json;
pub mod manifest_chain;
pub mod prims;

mod attestation;
mod bridge;

use std::collections::BTreeMap;
use std::fmt;

pub use json::{JsString, JsonValue};

// ---------------------------------------------------------------------------
// Veredictos y componentes (esquema cerrado, espejo de mt-verify.ts)
// ---------------------------------------------------------------------------

/// Veredicto global del juicio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Todo lo juzgable verifica y ningún predicado falla.
    Valid,
    /// Algún componente o predicado falla.
    Invalid,
    /// Falta alguna pieza necesaria para decidir.
    Incomplete,
    /// El paquete no es juzgable (no es un objeto, formato sin juez, …).
    NotVerifiable,
}

/// Estado de un componente del juicio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentStatus {
    /// Verifica.
    Ok,
    /// Falla (contradice la espec o el paquete).
    Fail,
    /// La pieza no viene en el paquete.
    Missing,
    /// Declaradamente no juzgado en esta ruta.
    Skipped,
}

/// Un componente juzgado, en el orden en que el juez lo fijó.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Nombre cerrado del componente.
    pub name: &'static str,
    /// Estado final.
    pub status: ComponentStatus,
    /// Detalle legible (concatenado con «; » si se fijó varias veces).
    pub detail: Option<String>,
}

/// Estado de un predicado reclamado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredicateStatus {
    /// El predicado se acredita.
    Pass,
    /// El predicado se contradice.
    Fail,
    /// No reclamado o no comprobable offline.
    NotChecked,
}

/// Resultado de un predicado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredicateResult {
    /// Estado.
    pub status: PredicateStatus,
    /// Texto canónico «proves only» del catálogo cerrado (F2-12): se copia
    /// del catálogo, nunca es una cadena libre del paquete juzgado.
    pub proves_only: &'static str,
    /// Detalle del juicio.
    pub detail: String,
}

/// Componentes del juicio MT-ATTESTATION-PROOF-1 (mt-verify.ts, D04).
pub const ATTESTATION_COMPONENTS: &[&str] = &[
    "format",
    "chain_id",
    "manifest_schema",
    "manifest_canonical",
    "claims",
    "key_registry",
    "signature_set",
    "artifact_digest",
    "package_integrity",
    "record_commitment",
    "checkpoint",
    "evidence_inclusion",
    "checkpoint_finality",
    "checkpoint_archive",
    "genesis",
    "constitution_anchor",
    "validator_manifest",
    "validator_manifest_chain",
    "block_linkage",
    "block_fingerprints",
    "validator_signatures",
    "finality_certificates",
    "chain_tip_binding",
    "validator_manifest_anchor",
    "current_manifest_anchor",
    "external_anchor",
    "validator_attribution",
    "audit_trail",
];

/// Componentes del juicio MT-BRIDGE-PROOF-1 (mt-verify.ts, cierre A5).
pub const BRIDGE_COMPONENTS: &[&str] = &[
    "format",
    "chain_id",
    "label",
    "validator_manifest",
    "validator_manifest_chain",
    "validator_attribution",
    "lock_proof",
    "lock_checkpoint",
    "foreign_records",
    "burn_proof",
    "cross_surface",
];

/// Catálogo cerrado de predicados (enterprise.ts / mt-verify.ts).
pub const PREDICATE_IDS: &[&str] = &[
    "HASH_MATCH",
    "FILE_SIZE",
    "SCHEMA_VALID",
    "TIME_BOUND",
    "MULTI_SIG",
    "TEST_SUITE_PASS",
];

/// Resultado completo de un juicio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgment {
    /// Veredicto global.
    pub verdict: Verdict,
    /// Componentes en el orden en que el juez los fijó.
    pub components: Vec<Component>,
    /// Errores legibles («componente: motivo»).
    pub errors: Vec<String>,
    /// Solo en atestación: resultados por predicado + `CURRENT_STATE_UNKNOWN`.
    pub predicates: BTreeMap<String, PredicateResult>,
    /// Degradación de atribución, separada de la integridad.
    pub attribution: Option<Attribution>,
}

/// Atribución de finalidad, separada del veredicto de integridad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    /// Estado de la atribución.
    pub status: AttributionStatus,
    /// Altura desde la que la atribución está acreditada.
    pub from_height: u64,
    /// Detalle legible.
    pub detail: String,
}

/// Estado de la atribución de finalidad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributionStatus {
    /// La raíz se contrastó contra un ancla externa aportada.
    Anchored,
    /// Cadena íntegra por dentro, raíz no contrastada.
    Unanchored,
    /// La atribución solo se acredita desde una altura posterior.
    Partial,
    /// Un ancla aportada contradice la cadena: atribución rechazada.
    Invalid,
}

// ---------------------------------------------------------------------------
// Errores nombrados (fail-closed; ESPEC §6 + errores de juicio)
// ---------------------------------------------------------------------------

/// Error nombrado del juez.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MtVerifyError {
    /// El paquete no es un objeto JSON / JSON no estricto.
    NotAnObject,
    /// Formato no reconocido o sin juez del lado JOAN.
    UnknownFormat(String),
    /// Campo fuera del esquema cerrado (se nombra el campo).
    SchemaFieldNotAllowed {
        /// Ámbito del objeto juzgado.
        scope: &'static str,
        /// Campo rechazado.
        field: String,
    },
    /// Falta un campo obligatorio (se nombra el campo).
    SchemaFieldMissing {
        /// Ámbito del objeto juzgado.
        scope: &'static str,
        /// Campo ausente.
        field: String,
    },
    /// Primitiva aún no fijada por el inventario (Paso 0.2): juicio imposible.
    PrimitiveMissing(&'static str),
    /// Un valor no se puede canonicalizar en el subconjunto JCS cerrado.
    JcsError(String),
    /// La firma de una entrega webhook no verifica sobre los bytes exactos.
    EventSignatureInvalid,
}

impl fmt::Display for MtVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAnObject => {
                write!(f, "MT_RECEIPT_INVALID: el paquete no es un objeto JSON")
            }
            Self::UnknownFormat(x) => {
                write!(f, "NOT_VERIFIABLE: formato sin juez del lado JOAN: {x}")
            }
            Self::SchemaFieldNotAllowed { scope, field } => {
                write!(
                    f,
                    "MT_RECEIPT_INVALID: {scope}: campo no permitido «{field}» (esquema cerrado)"
                )
            }
            Self::SchemaFieldMissing { scope, field } => {
                write!(
                    f,
                    "MT_RECEIPT_INVALID: {scope}: falta el campo obligatorio «{field}»"
                )
            }
            Self::PrimitiveMissing(p) => write!(f, "NOT_VERIFIABLE: primitiva ausente: {p}"),
            Self::JcsError(m) => write!(f, "JCS: {m}"),
            Self::EventSignatureInvalid => write!(f, "MT_EVENT_SIGNATURE_INVALID"),
        }
    }
}
impl std::error::Error for MtVerifyError {}

// ---------------------------------------------------------------------------
// Primitivas inyectadas (fijadas en el Paso 0.2)
// ---------------------------------------------------------------------------

/// Primitivas criptográficas y de canonicalización que el juez consume.
pub trait MtPrimitives {
    /// `H_MT(domain`, data) = SHA3-512(f) || SHA-512(f),
    /// f = utf8(domain) || 0x00 || `UINT64_BE(len(data))` || data. Hex 256.
    ///
    /// # Errors
    /// `MtVerifyError` si la primitiva no está disponible.
    fn h_mt(&self, domain: &str, data: &[u8]) -> Result<String, MtVerifyError>;
    /// MT-DUAL-1024 sobre bytes, sin dominio.
    ///
    /// # Errors
    /// `MtVerifyError` si la primitiva no está disponible.
    fn mt_dual_1024(&self, data: &[u8]) -> Result<String, MtVerifyError>;
    /// MT-DUAL-1024 con dominio: input efectivo
    /// `utf8("MT-DUAL-1024|<dominio>|") || datos` para ambos hashes.
    ///
    /// # Errors
    /// `MtVerifyError` si la primitiva no está disponible.
    fn mt_dual_1024_domain(&self, data: &[u8], domain: &str) -> Result<String, MtVerifyError>;
    /// JCS de subconjunto cerrado: bytes canónicos de un valor JSON.
    ///
    /// # Errors
    /// `MtVerifyError::JcsError` si el valor no es canonicalizable.
    fn jcs_canonical_bytes(&self, value: &JsonValue) -> Result<Vec<u8>, MtVerifyError>;
    /// Verificación ML-DSA-87 (clave pública SPKI base64 estándar estricta).
    ///
    /// # Errors
    /// `MtVerifyError` si la primitiva no está disponible.
    fn verify_ml_dsa_87(
        &self,
        public_key_b64: &str,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<bool, MtVerifyError>;
    /// Verificación SLH-DSA-SHAKE-256s (firma de archivo del checkpoint).
    ///
    /// # Errors
    /// `MtVerifyError` si la primitiva no está disponible.
    fn verify_slh_dsa_shake_256s(
        &self,
        public_key_b64: &str,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<bool, MtVerifyError>;
}

/// Primitivas reales del inventario (Paso 0.2): SHA2/SHA3 de la casa,
/// ML-DSA-87 y SLH-DSA-SHAKE-256s de `RustCrypto`, JCS propio.
pub struct StandardPrimitives;

impl MtPrimitives for StandardPrimitives {
    fn h_mt(&self, domain: &str, data: &[u8]) -> Result<String, MtVerifyError> {
        Ok(prims::h_mt(domain, data))
    }
    fn mt_dual_1024(&self, data: &[u8]) -> Result<String, MtVerifyError> {
        Ok(prims::mt_dual_1024(data, None))
    }
    fn mt_dual_1024_domain(&self, data: &[u8], domain: &str) -> Result<String, MtVerifyError> {
        Ok(prims::mt_dual_1024(data, Some(domain)))
    }
    fn jcs_canonical_bytes(&self, value: &JsonValue) -> Result<Vec<u8>, MtVerifyError> {
        json::canonical_bytes(value).map_err(|e| MtVerifyError::JcsError(e.message))
    }
    fn verify_ml_dsa_87(
        &self,
        public_key_b64: &str,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<bool, MtVerifyError> {
        Ok(prims::verify_ml_dsa_87_raw(public_key_b64, msg, sig))
    }
    fn verify_slh_dsa_shake_256s(
        &self,
        public_key_b64: &str,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<bool, MtVerifyError> {
        Ok(prims::verify_slh_dsa_shake_256s_raw(
            public_key_b64,
            msg,
            sig,
        ))
    }
}

/// Marcador de posición honesto: todo juicio que necesite una primitiva
/// devuelve `NOT_VERIFIABLE` nombrándola. NUNCA devuelve Ok.
pub struct UnimplementedPrimitives;
impl MtPrimitives for UnimplementedPrimitives {
    fn h_mt(&self, _: &str, _: &[u8]) -> Result<String, MtVerifyError> {
        Err(MtVerifyError::PrimitiveMissing("H_MT (SHA3-512 + SHA-512)"))
    }
    fn mt_dual_1024(&self, _: &[u8]) -> Result<String, MtVerifyError> {
        Err(MtVerifyError::PrimitiveMissing("MT-DUAL-1024 (SHA3/SHAKE)"))
    }
    fn mt_dual_1024_domain(&self, _: &[u8], _: &str) -> Result<String, MtVerifyError> {
        Err(MtVerifyError::PrimitiveMissing("MT-DUAL-1024 (SHA3/SHAKE)"))
    }
    fn jcs_canonical_bytes(&self, _: &JsonValue) -> Result<Vec<u8>, MtVerifyError> {
        Err(MtVerifyError::PrimitiveMissing("RFC 8785 JCS"))
    }
    fn verify_ml_dsa_87(&self, _: &str, _: &[u8], _: &[u8]) -> Result<bool, MtVerifyError> {
        Err(MtVerifyError::PrimitiveMissing("ML-DSA-87"))
    }
    fn verify_slh_dsa_shake_256s(
        &self,
        _: &str,
        _: &[u8],
        _: &[u8],
    ) -> Result<bool, MtVerifyError> {
        Err(MtVerifyError::PrimitiveMissing("SLH-DSA-SHAKE-256s"))
    }
}

// ---------------------------------------------------------------------------
// Parseo desde bytes (la puerta de entrada del juez)
// ---------------------------------------------------------------------------

/// Parsea JSON con la semántica de `JSON.parse` (la del juez TS: laxo,
/// claves duplicadas con último valor en la primera posición).
///
/// # Errors
/// `MtVerifyError::NotAnObject` si los bytes no son JSON válido en UTF-8.
pub fn parse_json(bytes: &[u8]) -> Result<JsonValue, MtVerifyError> {
    let text = String::from_utf8_lossy(bytes);
    json::parse_json(&text).map_err(|_| MtVerifyError::NotAnObject)
}

/// Parsea JSON estricto (puerto de `parseStrictJson` de `jcs.ts`): sin
/// claves duplicadas, sin `__proto__`, solo enteros seguros.
///
/// # Errors
/// `MtVerifyError` con el motivo del rechazo.
pub fn parse_strict_json(bytes: &[u8]) -> Result<JsonValue, MtVerifyError> {
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| MtVerifyError::NotAnObject)?;
    json::parse_strict_json(&text).map_err(|e| MtVerifyError::JcsError(e.message))
}

// ---------------------------------------------------------------------------
// Anclas de confianza (desde la configuración autenticada del llamante,
// NUNCA desde el paquete presentado)
// ---------------------------------------------------------------------------

/// Anclas externas contra las que se contrasta el paquete.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustAnchors {
    /// Huella constitucional publicada.
    pub constitution_fingerprint: Option<String>,
    /// Hash del bloque génesis publicado.
    pub genesis_hash: Option<String>,
    /// H(M0): huella del manifiesto inicial del bootstrap publicado.
    pub initial_manifest_hash: Option<String>,
    /// H del manifiesto vigente publicado.
    pub current_manifest_hash: Option<String>,
}

// ---------------------------------------------------------------------------
// Acumulador de componentes con la semántica EXACTA de `Components` de
// mt-verify.ts: un FAIL registrado se sustituye por FAIL/MISSING/SKIPPED
// posteriores pero NUNCA por OK; al re-fijar con detalle, el detalle se
// concatena con «; ».
// ---------------------------------------------------------------------------

/// Acumulador ordenado de componentes del juicio.
#[derive(Debug, Default)]
pub(crate) struct Components {
    /// Componentes en orden de primera fijación.
    pub all: Vec<Component>,
}

impl Components {
    /// Fija (o re-fija) un componente con la semántica del TS.
    pub fn set(&mut self, name: &'static str, status: ComponentStatus, detail: Option<String>) {
        if let Some(c) = self.all.iter_mut().find(|c| c.name == name) {
            if c.status == ComponentStatus::Fail && status == ComponentStatus::Ok {
                return;
            }
            c.status = status;
            if let Some(d) = detail {
                c.detail = Some(match c.detail.take() {
                    Some(prev) => format!("{prev}; {d}"),
                    None => d,
                });
            }
            return;
        }
        self.all.push(Component {
            name,
            status,
            detail,
        });
    }

    /// ¿Hay algún componente en FAIL?
    pub fn has_fail(&self) -> bool {
        self.all.iter().any(|c| c.status == ComponentStatus::Fail)
    }

    /// ¿Hay algún componente en FAIL con este nombre?
    pub fn has_fail_named(&self, name: &str) -> bool {
        self.all
            .iter()
            .any(|c| c.name == name && c.status == ComponentStatus::Fail)
    }

    /// ¿Hay algún componente en MISSING?
    pub fn has_missing(&self) -> bool {
        self.all
            .iter()
            .any(|c| c.status == ComponentStatus::Missing)
    }

    /// Estado actual de un componente, si se fijó.
    pub fn status_of(&self, name: &str) -> Option<ComponentStatus> {
        self.all.iter().find(|c| c.name == name).map(|c| c.status)
    }

    /// Veredicto por agregación de componentes (sin predicados).
    pub fn verdict(&self) -> Verdict {
        if self.has_fail() {
            Verdict::Invalid
        } else if self.has_missing() {
            Verdict::Incomplete
        } else {
            Verdict::Valid
        }
    }
}

fn not_verifiable(msg: String) -> Judgment {
    Judgment {
        verdict: Verdict::NotVerifiable,
        components: vec![Component {
            name: "format",
            status: ComponentStatus::Fail,
            detail: Some(msg.clone()),
        }],
        errors: vec![msg],
        predicates: BTreeMap::new(),
        attribution: None,
    }
}

// ---------------------------------------------------------------------------
// Entrada pública: despacho por formato (esquema cerrado)
// ---------------------------------------------------------------------------

/// Formato del paquete de puente.
pub const FORMAT_BRIDGE: &str = "MT-BRIDGE-PROOF-1";
/// Formato del paquete de atestación.
pub const FORMAT_ATTESTATION: &str = "MT-ATTESTATION-PROOF-1";
/// Formato de la entrega webhook.
pub const FORMAT_WEBHOOK_DELIVERY: &str = "MT-WEBHOOK-DELIVERY-1";
/// Cadena de la testnet.
pub const TESTNET_CHAIN_ID: &str = "million-tower-testnet-1";

/// Juzga un paquete autocontenido por sus bytes exactos. Formato sin juez
/// => `NOT_VERIFIABLE` (nunca se acepta por confianza; espejo de
/// `receipt-verify.mjs` de M5 y de `verifyJoanReceipt`).
#[must_use]
pub fn verify_package(
    package_bytes: &[u8],
    prims: &dyn MtPrimitives,
    anchors: &TrustAnchors,
) -> Judgment {
    let pkg = match parse_json(package_bytes) {
        Ok(v) => v,
        Err(e) => return not_verifiable(e.to_string()),
    };
    if !pkg.is_object() {
        return Judgment {
            verdict: Verdict::NotVerifiable,
            components: vec![Component {
                name: "format",
                status: ComponentStatus::Fail,
                detail: Some("El paquete no es un objeto JSON".to_string()),
            }],
            errors: vec!["El paquete no es un objeto JSON".to_string()],
            predicates: BTreeMap::new(),
            attribution: None,
        };
    }
    match pkg.get("format").and_then(json::JsonValue::as_str) {
        Some(f) if f == FORMAT_BRIDGE => verify_bridge_proof(&pkg, prims, anchors),
        Some(f) if f == FORMAT_ATTESTATION => verify_attestation_proof(&pkg, prims, anchors),
        Some(other) => not_verifiable(format!("Formato {other:?} sin juez del lado JOAN")),
        None => not_verifiable("El paquete no declara «format»".to_string()),
    }
}

// ---------------------------------------------------------------------------
// Esquemas cerrados de la atestación (compartidos con el juez)
// ---------------------------------------------------------------------------

/// Campos del paquete MT-ATTESTATION-PROOF-1.
pub const ATTESTATION_PACKAGE_FIELDS: &[&str] = &[
    "format",
    "version",
    "network",
    "chain_id",
    "suite_id",
    "constitution_fingerprint",
    "record_id",
    "package_digest",
    "manifest",
    "manifest_canonical",
    "claims",
    "signature_set",
    "key_registry",
    "artifact",
    "evidence",
    "audit_trail",
    "chain_evidence",
];
/// Campos del manifiesto MT-EVIDENCE-MANIFEST-1.
pub const MANIFEST_FIELDS: &[&str] = &[
    "manifest_version",
    "chain_id",
    "tenant_ref",
    "record_id",
    "record_type",
    "artifact_id",
    "artifact_digest",
    "artifact_media_type",
    "byte_length",
    "confidentiality",
    "claims_digest",
    "created_at",
    "expires_at",
    "previous_record_id",
    "policy_id",
    "anchor_profile",
];
/// Campos de una entrada del registro de claves.
pub const KEY_REGISTRY_FIELDS: &[&str] = &[
    "key_id",
    "tenant_ref",
    "public_key",
    "algorithm",
    "purpose",
    "status",
    "created_at",
    "expires_at",
    "key_fingerprint",
    "pop_signature_b64u",
    "registration_statement_digest",
];
/// Campos de una firma del conjunto.
pub const SIGNATURE_FIELDS: &[&str] = &[
    "signer_key_id",
    "role",
    "context",
    "signature_b64u",
    "signed_at",
];
/// Campos del checkpoint MT-CHECKPOINT-1.
pub const CHECKPOINT_FIELDS: &[&str] = &[
    "checkpoint_version",
    "network_id",
    "chain_id",
    "checkpoint_seq",
    "evidence_tree_size",
    "evidence_tree_root",
    "previous_checkpoint_digest",
    "tip_block_height",
    "tip_block_hash",
    "validator_set_id",
    "created_at",
];
/// Campos de un evento del rastro de auditoría.
pub const AUDIT_EVENT_FIELDS: &[&str] = &[
    "event_type",
    "occurred_at",
    "actor",
    "payload_digest",
    "record_event_index",
    "previous_record_event_digest",
    "record_event_digest",
];

/// Juicio de un paquete MT-BRIDGE-PROOF-1 (ver `bridge.rs`).
#[must_use]
pub fn verify_bridge_proof(
    pkg: &JsonValue,
    prims: &dyn MtPrimitives,
    anchors: &TrustAnchors,
) -> Judgment {
    bridge::verify_bridge_proof(pkg, prims, anchors)
}

/// Juicio de un paquete MT-ATTESTATION-PROOF-1 (ver `attestation.rs`).
#[must_use]
pub fn verify_attestation_proof(
    pkg: &JsonValue,
    prims: &dyn MtPrimitives,
    anchors: &TrustAnchors,
) -> Judgment {
    attestation::verify_attestation_proof(pkg, prims, anchors)
}

// ---------------------------------------------------------------------------
// MT-WEBHOOK-DELIVERY-1 — verificación de entregas (antes de mirar el contenido)
// ---------------------------------------------------------------------------

/// Espejo de `verifyWebhookDelivery` (webhooks.ts): firma ML-DSA-87 sobre
/// los bytes EXACTOS del cuerpo recibido, con la clave pública de entrega.
/// La firma viaja en base64 estándar y se decodifica con la tolerancia de
/// `Buffer.from(..., "base64")` de Node; la clave se importa en estricto.
/// Devuelve false ante cualquier problema: sin firma válida, la entrega
/// no existe (la inbox la cuenta como INVALID / `MT_EVENT_SIGNATURE_INVALID`).
#[must_use]
pub fn verify_webhook_delivery(
    body_bytes: &[u8],
    signature_b64: &str,
    public_key_b64: &str,
    prims: &dyn MtPrimitives,
) -> bool {
    let sig = crate::prims::b64_decode_lenient(signature_b64);
    prims
        .verify_ml_dsa_87(public_key_b64, body_bytes, &sig)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formato_desconocido_es_not_verifiable() {
        let j = not_verifiable("x".to_string());
        assert_eq!(j.verdict, Verdict::NotVerifiable);
    }

    #[test]
    fn sin_primitivas_ninguna_entrega_verifica() {
        // Fail-closed: con UnimplementedPrimitives, verify devuelve false.
        assert!(!verify_webhook_delivery(
            b"{}",
            "c2ln",
            "a2V5",
            &UnimplementedPrimitives
        ));
    }

    #[test]
    fn components_fail_nunca_se_degrada_a_ok() {
        let mut c = Components::default();
        c.set("x", ComponentStatus::Fail, Some("uno".to_string()));
        c.set("x", ComponentStatus::Ok, None);
        assert_eq!(c.status_of("x"), Some(ComponentStatus::Fail));
        c.set("x", ComponentStatus::Missing, Some("dos".to_string()));
        assert_eq!(c.status_of("x"), Some(ComponentStatus::Missing));
        assert_eq!(
            c.all[0].detail.as_deref(),
            Some("uno; dos"),
            "el detalle se concatena al re-fijar"
        );
    }

    #[test]
    fn paquete_no_objeto_es_not_verifiable() {
        let j = verify_package(b"[1,2,3]", &StandardPrimitives, &TrustAnchors::default());
        assert_eq!(j.verdict, Verdict::NotVerifiable);
    }
}
