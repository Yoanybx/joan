//! Adaptador C4 sobre D04 real (puerto de d04-enterprise-client.mjs del
//! Motor 7): la capa de ADAPTADOR emite permisos y construye la intención
//! firmada del agente; la intención viaja como ARTEFACTO de un registro de
//! evidencia D04 (manifiesto + claims + doble firma owner/attester), se
//! sella el checkpoint y el recibo es el paquete MT-ATTESTATION-PROOF-1
//! exportado, juzgado en local por joan-mt-verify.
//!
//! Diferencia con la fixture JS: allí el servicio era en proceso; aquí
//! todo pasa por el cliente HTTP D04 (peticiones firmadas §15.3,
//! idempotencia §19 con clave = `record_id` derivado). La firma de la
//! intención se verifica ANTES de crear nada: una intención inválida crea
//! CERO registros (J7-09).

use std::collections::BTreeMap;
use std::path::PathBuf;

use joan_mt_verify::json::{JsonValue, canonical_bytes};
use joan_mt_verify::prims::{
    MlDsa87Keypair, b64_decode_lenient, b64_encode_std, b64_encode_url, h_mt, mt_dual_1024,
    verify_ml_dsa_87_raw,
};
use sha2::{Digest as _, Sha256};

use super::case_client::CasePlatform;
use super::permit_gate::cmp_decimal;
use super::{
    EnterpriseClient, EnterpriseError, EvidenceCreateRequest, KeyPurpose, MlDsaRequestSigner,
    OperationResult, OperationState, OperationSubmission, Permit, PermitIssuance, PermitRequest,
    StdHttpTransport, iso_from_unix_ms, now_unix_ms,
};

/// `chain_id` de la testnet D04.
pub const TESTNET_CHAIN_ID: &str = "million-tower-testnet-1";

/// Tabla hex minúscula para los UUID derivados.
const HEX: &[u8; 16] = b"0123456789abcdef";

struct Reservation {
    /// Permiso reservado: se conserva completo, como en el adaptador de
    /// referencia (la puerta lo revalida al enviar la operación).
    #[allow(dead_code)]
    permit: Permit,
    req: PermitRequest,
}

struct SettlementEntry {
    intent_digest: String,
    record_id: String,
}

/// Configuración del adaptador.
pub struct D04AdapterConfig {
    /// URL base del servidor D04 (`http://127.0.0.1:<puerto>`).
    pub base_url: String,
    /// Token de operador (crear tenant y sellar checkpoints).
    pub operator_token: String,
    /// Fichero de estado del adaptador (mapas settlement/sobre).
    pub state_file: PathBuf,
    /// Nombre visible del tenant a crear.
    pub tenant_display_name: String,
    /// Tope presupuestario de la capa de permisos.
    pub budget_cap_minor: String,
    /// Semilla del firmante de permisos (servicio).
    pub service_seed: [u8; 32],
    /// Semilla del firmante de webhooks.
    pub webhook_seed: [u8; 32],
    /// Semilla del agente JOAN (firma las intenciones).
    pub agent_seed: [u8; 32],
    /// Semilla del owner del tenant.
    pub owner_seed: [u8; 32],
    /// Semilla del attester del tenant.
    pub attester_seed: [u8; 32],
}

/// Adaptador de caso sobre el servidor D04 real.
pub struct D04CaseAdapter {
    client: EnterpriseClient<StdHttpTransport, MlDsaRequestSigner>,
    owner_keypair: MlDsa87Keypair,
    agent_keypair: MlDsa87Keypair,
    service_keypair: MlDsa87Keypair,
    webhook_keypair: MlDsa87Keypair,
    budget_cap_minor: String,
    /// `tenant_id` del tenant creado.
    pub tenant_id: String,
    /// `tenant_ref` del tenant creado.
    pub tenant_ref: String,
    /// `key_id` del owner registrado.
    pub owner_key_id: String,
    /// `key_id` del attester registrado.
    pub attester_key_id: String,
    reservations: BTreeMap<String, Reservation>,
    reservation_counter: u64,
    settlements: BTreeMap<String, SettlementEntry>,
    envelopes: BTreeMap<String, JsonValue>,
    polls: BTreeMap<String, u32>,
    unknown_polls_before_settle: u32,
    event_seq: u64,
    last_event_hash: Option<String>,
    delivered: Vec<(String, String)>,
    state_file: PathBuf,
    now_ms: Box<dyn Fn() -> i64>,
}

impl D04CaseAdapter {
    /// Abre el adaptador: crea el tenant por la ruta de operador y
    /// registra las claves owner y attester con su `PoP`.
    ///
    /// # Errors
    /// `EnterpriseError` si el servidor rechaza cualquier paso.
    pub fn open(config: D04AdapterConfig) -> Result<Self, EnterpriseError> {
        let transport = StdHttpTransport::new(&config.base_url)?;
        let signer = MlDsaRequestSigner::from_seed(&config.attester_seed);
        let mut client = EnterpriseClient {
            transport,
            signer,
            tenant_credential: String::new(),
            tenant_id: String::new(),
            tenant_ref: String::new(),
            signing_key_id: String::new(),
            operator_token: Some(config.operator_token.clone()),
        };
        let (tenant_id, tenant_ref, credential) =
            client.create_tenant(&config.tenant_display_name)?;
        client.tenant_credential = credential;
        tenant_id.clone_into(&mut client.tenant_id);
        tenant_ref.clone_into(&mut client.tenant_ref);
        let owner_keypair = MlDsa87Keypair::from_seed(&config.owner_seed);
        let owner_entry =
            client.register_key(&tenant_id, &owner_keypair, KeyPurpose::TenantOwnerSigning)?;
        let attester_entry = client.register_key(
            &tenant_id,
            &MlDsa87Keypair::from_seed(&config.attester_seed),
            KeyPurpose::TenantAttesterSigning,
        )?;
        attester_entry.key_id.clone_into(&mut client.signing_key_id);
        let mut adapter = Self {
            client,
            owner_keypair,
            agent_keypair: MlDsa87Keypair::from_seed(&config.agent_seed),
            service_keypair: MlDsa87Keypair::from_seed(&config.service_seed),
            webhook_keypair: MlDsa87Keypair::from_seed(&config.webhook_seed),
            budget_cap_minor: config.budget_cap_minor,
            tenant_id,
            tenant_ref,
            owner_key_id: owner_entry.key_id,
            attester_key_id: attester_entry.key_id,
            reservations: BTreeMap::new(),
            reservation_counter: 0,
            settlements: BTreeMap::new(),
            envelopes: BTreeMap::new(),
            polls: BTreeMap::new(),
            unknown_polls_before_settle: 0,
            event_seq: 0,
            last_event_hash: None,
            delivered: Vec::new(),
            state_file: config.state_file,
            now_ms: Box::new(now_unix_ms),
        };
        adapter.load_state();
        Ok(adapter)
    }

    /// Cliente HTTP subyacente (para las pruebas de contrato del Paso 3).
    #[must_use]
    pub fn client(&self) -> &EnterpriseClient<StdHttpTransport, MlDsaRequestSigner> {
        &self.client
    }

    /// Firmante attester del adaptador (el que firma las peticiones
    /// §15.3); expuesto para las sondas de contrato del Paso 3.
    #[must_use]
    pub fn attester_signer(&self) -> &MlDsaRequestSigner {
        &self.client.signer
    }

    /// Consultas `OUTCOME_UNKNOWN` simuladas antes de liquidar (batería).
    pub fn set_unknown_polls_before_settle(&mut self, polls: u32) {
        self.unknown_polls_before_settle = polls;
    }

    /// Liquidaciones registradas por el adaptador.
    #[must_use]
    pub fn settlement_count(&self) -> usize {
        self.settlements.len()
    }

    /// Entregas de webhook emitidas: (cuerpo, firma base64 estándar).
    #[must_use]
    pub fn delivered_events(&self) -> &[(String, String)] {
        &self.delivered
    }

    /// Clave pública del agente (la que firman las intenciones).
    #[must_use]
    pub fn agent_public_key(&self) -> String {
        self.agent_keypair.public_key_spki_b64()
    }

    fn load_state(&mut self) {
        let Ok(text) = std::fs::read_to_string(&self.state_file) else {
            return;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            return;
        };
        if let Some(map) = value.get("settlements").and_then(|v| v.as_object()) {
            for (id, entry) in map {
                let (Some(digest), Some(record)) = (
                    entry.get("intent_digest").and_then(|v| v.as_str()),
                    entry.get("record_id").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                self.settlements.insert(
                    id.clone(),
                    SettlementEntry {
                        intent_digest: digest.to_string(),
                        record_id: record.to_string(),
                    },
                );
            }
        }
        if let Some(map) = value.get("envelopes").and_then(|v| v.as_object()) {
            for (id, envelope) in map {
                if let Some(mt) = serde_to_mt(envelope) {
                    self.envelopes.insert(id.clone(), mt);
                }
            }
        }
    }

    fn persist_state(&self) {
        let mut settlements = serde_json::Map::new();
        for (id, entry) in &self.settlements {
            settlements.insert(
                id.clone(),
                serde_json::json!({
                    "intent_digest": entry.intent_digest,
                    "record_id": entry.record_id,
                }),
            );
        }
        let mut envelopes = serde_json::Map::new();
        for (id, envelope) in &self.envelopes {
            if let Ok(bytes) = canonical_bytes(envelope)
                && let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes)
            {
                envelopes.insert(id.clone(), value);
            }
        }
        let doc = serde_json::json!({ "settlements": settlements, "envelopes": envelopes });
        if let Some(parent) = self.state_file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = self.state_file.with_extension("tmp");
        if std::fs::write(&tmp, doc.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, &self.state_file);
        }
    }

    fn sign_permit(&self, permit: &Permit) -> String {
        let unsigned = permit.to_json_value(false);
        let bytes = canonical_bytes(&unsigned).unwrap_or_default();
        b64_encode_std(&self.service_keypair.sign(&bytes))
    }

    fn emit_event(&mut self, topic: &str, settlement_id: &str, state: &str) {
        self.event_seq += 1;
        let seq = self.event_seq;
        let now = (self.now_ms)();
        let prev_hash = self
            .last_event_hash
            .clone()
            .unwrap_or_else(|| "0".repeat(256));
        let data = JsonValue::object(vec![
            (
                "settlement_id".to_string(),
                JsonValue::string(settlement_id),
            ),
            ("state".to_string(), JsonValue::string(state)),
        ]);
        let core = JsonValue::object(vec![
            ("event_seq".to_string(), JsonValue::int(seq as i64)),
            ("event_id".to_string(), JsonValue::string(&seq.to_string())),
            ("topic".to_string(), JsonValue::string(topic)),
            ("timestamp_ms".to_string(), JsonValue::int(now)),
            ("data".to_string(), data.clone()),
            ("prev_hash".to_string(), JsonValue::string(&prev_hash)),
        ]);
        let event_hash = mt_dual_1024(
            &canonical_bytes(&core).unwrap_or_default(),
            Some("MT-EVENT-1"),
        );
        self.last_event_hash = Some(event_hash.clone());
        let event = JsonValue::object(vec![
            ("event_seq".to_string(), JsonValue::int(seq as i64)),
            ("event_id".to_string(), JsonValue::string(&seq.to_string())),
            ("topic".to_string(), JsonValue::string(topic)),
            ("timestamp_ms".to_string(), JsonValue::int(now)),
            ("data".to_string(), data),
            ("prev_hash".to_string(), JsonValue::string(&prev_hash)),
            ("event_hash".to_string(), JsonValue::string(&event_hash)),
        ]);
        let envelope = JsonValue::object(vec![
            (
                "format".to_string(),
                JsonValue::string("MT-WEBHOOK-DELIVERY-1"),
            ),
            (
                "delivery_id".to_string(),
                JsonValue::string(&format!("DLV-D04-{seq}")),
            ),
            ("endpoint_id".to_string(), JsonValue::string("joan-inbox")),
            ("timestamp_ms".to_string(), JsonValue::int(now)),
            ("event".to_string(), event),
        ]);
        let body = canonical_bytes(&envelope)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let signature = b64_encode_std(&self.webhook_keypair.sign(body.as_bytes()));
        self.delivered.push((body, signature));
    }

    /* ---------------- La intención firmada del agente ---------------- */

    /// Construye y firma la intención del caso con la clave del agente.
    /// Los bytes canónicos de este sobre son el artefacto del registro.
    #[must_use]
    pub fn build_signed_intent(
        &self,
        settlement_id: &str,
        permit_ref: &str,
        req: &PermitRequest,
    ) -> JsonValue {
        let now = (self.now_ms)();
        let intent = JsonValue::object(vec![
            (
                "format".to_string(),
                JsonValue::string("MT-JOAN-CASE-INTENT-1"),
            ),
            (
                "settlement_id".to_string(),
                JsonValue::string(settlement_id),
            ),
            ("permit_ref".to_string(), JsonValue::string(permit_ref)),
            (
                "tenant_ref".to_string(),
                JsonValue::string(&self.tenant_ref),
            ),
            ("agent_id".to_string(), JsonValue::string(&req.agent_id)),
            ("recipient".to_string(), JsonValue::string(&req.recipient)),
            (
                "amount_minor".to_string(),
                JsonValue::string(&req.amount_minor),
            ),
            ("currency".to_string(), JsonValue::string(&req.currency)),
            ("provider".to_string(), JsonValue::string(&req.provider)),
            (
                "nonce".to_string(),
                JsonValue::string(&format!("n-{settlement_id}")),
            ),
            (
                "issued_at".to_string(),
                JsonValue::string(&iso_from_unix_ms(now)),
            ),
            (
                "expires_at".to_string(),
                JsonValue::string(&iso_from_unix_ms(now + 300_000)),
            ),
        ]);
        let signature = b64_encode_url(
            &self
                .agent_keypair
                .sign(&canonical_bytes(&intent).unwrap_or_default()),
        );
        JsonValue::object(vec![
            ("intent".to_string(), intent),
            ("signature_b64u".to_string(), JsonValue::string(&signature)),
            (
                "agent_public_key".to_string(),
                JsonValue::string(&self.agent_keypair.public_key_spki_b64()),
            ),
        ])
    }

    /// Verifica firma y ligadura de un sobre de intención. Fail-closed:
    /// `AGENT_SIGNATURE_INVALID` / `MT_CAPABILITY_DENIED` / `AGENT_INTENT_EXPIRED`.
    ///
    /// # Errors
    /// `EnterpriseError` con el código exacto de la batería J7.
    pub fn verify_signed_intent(
        &self,
        envelope: &JsonValue,
        settlement_id: &str,
        permit_ref: &str,
        req: &PermitRequest,
    ) -> Result<(), EnterpriseError> {
        let invalid = |m: &str| EnterpriseError::SignatureInvalid(m.to_string());
        let Some(intent) = envelope.get("intent") else {
            return Err(invalid("Sobre de intención mal formado"));
        };
        let Some(signature_b64u) = envelope
            .get("signature_b64u")
            .and_then(joan_mt_verify::JsonValue::as_str)
        else {
            return Err(invalid("Sobre de intención mal formado"));
        };
        let Some(agent_public_key) = envelope
            .get("agent_public_key")
            .and_then(joan_mt_verify::JsonValue::as_str)
        else {
            return Err(invalid("Sobre de intención mal formado"));
        };
        if agent_public_key != self.agent_keypair.public_key_spki_b64() {
            return Err(invalid(
                "La clave del agente no es la registrada en el adaptador",
            ));
        }
        let sig = b64_decode_lenient(&signature_b64u);
        let intent_bytes =
            canonical_bytes(intent).map_err(|_| invalid("La intención no es canonicalizable"))?;
        if !verify_ml_dsa_87_raw(&agent_public_key, &intent_bytes, &sig) {
            return Err(invalid("La firma de la intención del agente no verifica"));
        }
        let field = |name: &str| intent.get(name).and_then(joan_mt_verify::JsonValue::as_str);
        if field("settlement_id").as_deref() != Some(settlement_id)
            || field("permit_ref").as_deref() != Some(permit_ref)
            || field("recipient").as_deref() != Some(req.recipient.as_str())
            || field("amount_minor").as_deref() != Some(req.amount_minor.as_str())
            || field("currency").as_deref() != Some(req.currency.as_str())
            || field("provider").as_deref() != Some(req.provider.as_str())
        {
            return Err(EnterpriseError::CapabilityDenied(
                "La intención no está ligada a (settlement_id, permiso, destinatario, importe, moneda, proveedor)".to_string(),
            ));
        }
        let expires = field("expires_at")
            .and_then(|s| super::unix_ms_from_iso(&s))
            .unwrap_or(i64::MIN);
        if expires < (self.now_ms)() {
            return Err(EnterpriseError::Server {
                code: "AGENT_INTENT_EXPIRED".to_string(),
                message: "La intención del agente expiró".to_string(),
                retryable: false,
            });
        }
        Ok(())
    }

    /* ---------------- C-2 · Operación sobre D04 real ----------------- */

    /// Somete un sobre de intención ya construido (la batería lo usa para
    /// los caminos de rechazo). La firma se verifica ANTES de tocar el
    /// servicio: una intención inválida crea CERO registros.
    ///
    /// # Errors
    /// `EnterpriseError` de la verificación, del conflicto de liquidación
    /// o del servidor D04.
    // Puerto fiel del adaptador de referencia: una sola función por
    // la secuencia verificar → registrar → sellar de la espec C4.
    #[allow(clippy::too_many_lines)]
    pub fn submit_signed_intent(
        &mut self,
        op: &OperationSubmission,
        envelope: &JsonValue,
        req: &PermitRequest,
    ) -> Result<OperationResult, EnterpriseError> {
        self.verify_signed_intent(envelope, &op.settlement_id, &op.permit_ref, req)?;
        let artifact_bytes = canonical_bytes(envelope).map_err(|e| {
            EnterpriseError::MalformedEnvelope(format!("sobre no canonicalizable: {}", e.message))
        })?;
        let intent_digest = h_mt("MT:ARTIFACT:V1", &artifact_bytes);
        if let Some(prior) = self.settlements.get(&op.settlement_id) {
            if prior.intent_digest != intent_digest {
                return Err(EnterpriseError::Server {
                    code: "MT_SETTLEMENT_CONFLICT".to_string(),
                    message: format!(
                        "La settlement_id {} ya liquidó otra intención: una clave, una liquidación",
                        op.settlement_id
                    ),
                    retryable: false,
                });
            }
            let record_id = prior.record_id.clone();
            return Ok(OperationResult {
                settlement_id: op.settlement_id.clone(),
                state: self.state_of(&record_id)?,
                duplicate: true,
            });
        }

        let now = (self.now_ms)();
        let claims = JsonValue::Array(vec![
            JsonValue::object(vec![
                ("predicate_id".to_string(), JsonValue::string("HASH_MATCH")),
                ("parameters".to_string(), JsonValue::object(vec![])),
            ]),
            JsonValue::object(vec![
                ("predicate_id".to_string(), JsonValue::string("FILE_SIZE")),
                ("parameters".to_string(), JsonValue::object(vec![])),
            ]),
            JsonValue::object(vec![
                (
                    "predicate_id".to_string(),
                    JsonValue::string("SCHEMA_VALID"),
                ),
                ("parameters".to_string(), JsonValue::object(vec![])),
            ]),
            JsonValue::object(vec![
                ("predicate_id".to_string(), JsonValue::string("TIME_BOUND")),
                (
                    "parameters".to_string(),
                    JsonValue::object(vec![
                        (
                            "not_before".to_string(),
                            JsonValue::string(&iso_from_unix_ms(now - 3_600_000)),
                        ),
                        (
                            "not_after".to_string(),
                            JsonValue::string(&iso_from_unix_ms(now + 3_600_000)),
                        ),
                    ]),
                ),
            ]),
            JsonValue::object(vec![
                ("predicate_id".to_string(), JsonValue::string("MULTI_SIG")),
                (
                    "parameters".to_string(),
                    JsonValue::object(vec![
                        ("min_signatures".to_string(), JsonValue::int(2)),
                        (
                            "required_roles".to_string(),
                            JsonValue::Array(vec![
                                JsonValue::string("TENANT_OWNER"),
                                JsonValue::string("TENANT_ATTESTER"),
                            ]),
                        ),
                    ]),
                ),
            ]),
        ]);
        // D04 exige record_id en formato UUID: derivado determinista de
        // la settlement_id (misma clave → mismo UUID → mismo registro).
        let record_id = derive_record_id(&op.settlement_id);
        let claims_digest = h_mt(
            "MT:CLAIMS:V1",
            &canonical_bytes(&claims).unwrap_or_default(),
        );
        let manifest = JsonValue::object(vec![
            (
                "manifest_version".to_string(),
                JsonValue::string("MT-EVIDENCE-MANIFEST-1"),
            ),
            ("chain_id".to_string(), JsonValue::string(TESTNET_CHAIN_ID)),
            (
                "tenant_ref".to_string(),
                JsonValue::string(&self.tenant_ref),
            ),
            ("record_id".to_string(), JsonValue::string(&record_id)),
            ("record_type".to_string(), JsonValue::string("ATTESTATION")),
            (
                "artifact_id".to_string(),
                JsonValue::string(&format!("joan-intent-{}", op.settlement_id)),
            ),
            (
                "artifact_digest".to_string(),
                JsonValue::string(&intent_digest),
            ),
            (
                "artifact_media_type".to_string(),
                JsonValue::string("application/json"),
            ),
            (
                "byte_length".to_string(),
                JsonValue::int(artifact_bytes.len() as i64),
            ),
            ("confidentiality".to_string(), JsonValue::string("PUBLIC")),
            (
                "claims_digest".to_string(),
                JsonValue::string(&claims_digest),
            ),
            (
                "created_at".to_string(),
                JsonValue::string(&iso_from_unix_ms(now)),
            ),
            ("expires_at".to_string(), JsonValue::Null),
            ("previous_record_id".to_string(), JsonValue::Null),
            (
                "policy_id".to_string(),
                JsonValue::string("MT-ATTEST-POLICY-1"),
            ),
            (
                "anchor_profile".to_string(),
                JsonValue::string("ALTIVO_TESTNET"),
            ),
        ]);
        let m_digest = h_mt(
            "MT:MANIFEST:V1",
            &canonical_bytes(&manifest).unwrap_or_default(),
        );
        let sign_one = |kp: &MlDsa87Keypair, key_id: &str, role: &str, context: &str| {
            let msg = signing_message_bytes(TESTNET_CHAIN_ID, context, &m_digest);
            JsonValue::object(vec![
                ("signer_key_id".to_string(), JsonValue::string(key_id)),
                ("role".to_string(), JsonValue::string(role)),
                ("context".to_string(), JsonValue::string(context)),
                (
                    "signature_b64u".to_string(),
                    JsonValue::string(&b64_encode_url(&kp.sign(&msg))),
                ),
                (
                    "signed_at".to_string(),
                    JsonValue::string(&iso_from_unix_ms((self.now_ms)())),
                ),
            ])
        };
        let signature_set = JsonValue::object(vec![
            (
                "format".to_string(),
                JsonValue::string("MT-SIGNATURE-SET-1"),
            ),
            ("record_id".to_string(), JsonValue::string(&record_id)),
            ("manifest_digest".to_string(), JsonValue::string(&m_digest)),
            (
                "signatures".to_string(),
                JsonValue::Array(vec![
                    sign_one(
                        &self.owner_keypair,
                        self.owner_key_id.as_str(),
                        "TENANT_OWNER",
                        "MT-EVIDENCE-OWNER-V1",
                    ),
                    sign_one(
                        self.client.signer.keypair(),
                        self.attester_key_id.as_str(),
                        "TENANT_ATTESTER",
                        "MT-EVIDENCE-ATTESTER-V1",
                    ),
                ]),
            ),
        ]);
        let to_text = |v: &JsonValue| -> Result<String, EnterpriseError> {
            let bytes = canonical_bytes(v).map_err(|e| {
                EnterpriseError::MalformedEnvelope(format!(
                    "JSON no canonicalizable: {}",
                    e.message
                ))
            })?;
            String::from_utf8(bytes).map_err(|e| EnterpriseError::MalformedEnvelope(e.to_string()))
        };
        let create = EvidenceCreateRequest {
            manifest_json: to_text(&manifest)?,
            claims_json: to_text(&claims)?,
            signature_set_json: to_text(&signature_set)?,
            artifact_content_b64u: Some(b64_encode_url(&artifact_bytes)),
        };
        let response = self.client.submit_evidence_record(&create, &record_id)?;
        // Sellado del checkpoint (acción de operador en la testnet): sin
        // checkpoint no hay paquete juzgable como final.
        self.client.seal_checkpoint()?;
        self.settlements.insert(
            op.settlement_id.clone(),
            SettlementEntry {
                intent_digest,
                record_id: response.record_id.clone(),
            },
        );
        self.persist_state();
        let state = if self.unknown_polls_before_settle > 0 {
            OperationState::OutcomeUnknown
        } else {
            OperationState::SettledPaid
        };
        self.emit_event("settlement.updated", &op.settlement_id, state.as_str());
        Ok(OperationResult {
            settlement_id: op.settlement_id.clone(),
            state,
            duplicate: false,
        })
    }

    fn state_of(&self, record_id: &str) -> Result<OperationState, EnterpriseError> {
        match self.client.get_record(record_id) {
            Ok(view) => Ok(if view.checkpoint_seq.is_some() {
                OperationState::SettledPaid
            } else {
                OperationState::Locked
            }),
            Err(EnterpriseError::Server { code, .. }) if code == "MT_NOT_FOUND" => {
                Ok(OperationState::NotFound)
            }
            Err(e) => Err(e),
        }
    }
}

/// Mensaje firmado §6.2: "MT-SIGNED-STATEMENT-V1" ‖ 0x00 ‖ `chain_id` ‖
/// 0x00 ‖ context ‖ 0x00 ‖ `manifest_digest`.
#[must_use]
pub fn signing_message_bytes(chain_id: &str, context: &str, manifest_digest_hex: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"MT-SIGNED-STATEMENT-V1");
    out.push(0);
    out.extend_from_slice(chain_id.as_bytes());
    out.push(0);
    out.extend_from_slice(context.as_bytes());
    out.push(0);
    out.extend_from_slice(manifest_digest_hex.as_bytes());
    out
}

/// `record_id` UUID determinista de la `settlement_id` (sha256 de
/// "JOAN-C4:<id>" con los nibbles de versión/variante forzados).
#[must_use]
pub fn derive_record_id(settlement_id: &str) -> String {
    let digest = Sha256::digest(format!("JOAN-C4:{settlement_id}").as_bytes());
    let mut h = String::with_capacity(64);
    for b in &digest {
        h.push(HEX[usize::from(b >> 4)] as char);
        h.push(HEX[usize::from(b & 0x0f)] as char);
    }
    let variant_nibble = 8 + (u8::from_str_radix(&h[16..17], 16).unwrap_or(0) % 4);
    let variant_hex = format!("{variant_nibble:x}");
    format!(
        "{}-{}-4{}-{}{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        variant_hex,
        &h[17..20],
        &h[20..32]
    )
}

fn serde_to_mt(value: &serde_json::Value) -> Option<JsonValue> {
    match value {
        serde_json::Value::Null => Some(JsonValue::Null),
        serde_json::Value::Bool(b) => Some(JsonValue::Bool(*b)),
        serde_json::Value::Number(n) => n.as_i64().map(JsonValue::int),
        serde_json::Value::String(s) => Some(JsonValue::string(s)),
        serde_json::Value::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                out.push(serde_to_mt(item)?);
            }
            Some(JsonValue::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut pairs = Vec::new();
            for (k, v) in map {
                pairs.push((k.clone(), serde_to_mt(v)?));
            }
            Some(JsonValue::object(pairs))
        }
    }
}

impl CasePlatform for D04CaseAdapter {
    fn request_permit(&mut self, req: &PermitRequest) -> Result<PermitIssuance, EnterpriseError> {
        self.reservation_counter += 1;
        let reservation_id = format!("reservation-{}", self.reservation_counter);
        let over = cmp_decimal(&req.amount_minor, &self.budget_cap_minor)
            == Some(std::cmp::Ordering::Greater);
        let now = (self.now_ms)();
        let mut permit = Permit {
            format: "MT-POLICY-PERMIT-1".to_string(),
            reservation_id: reservation_id.clone(),
            tenant_id: req.tenant_id.clone(),
            agent_id: req.agent_id.clone(),
            recipient: req.recipient.clone(),
            amount_minor: req.amount_minor.clone(),
            currency: req.currency.clone(),
            provider: req.provider.clone(),
            single_use: true,
            issued_at: iso_from_unix_ms(now),
            expires_at: iso_from_unix_ms(now + 60_000),
            policy_version: "1".to_string(),
            decision: if over { "DENY" } else { "ALLOW" }.to_string(),
            service_signature: String::new(),
        };
        permit.service_signature = self.sign_permit(&permit);
        let fields = permit.fields_present();
        self.reservations.insert(
            reservation_id,
            Reservation {
                permit: permit.clone(),
                req: req.clone(),
            },
        );
        Ok(PermitIssuance { permit, fields })
    }

    fn submit_operation(
        &mut self,
        op: &OperationSubmission,
    ) -> Result<OperationResult, EnterpriseError> {
        // Reintento sobre una clave ya liquidada: se juzga contra la
        // intención ALMACENADA (misma ligadura ⇒ mismo registro; otra
        // ligadura ⇒ conflicto dentro de submit_signed_intent).
        if let Some(stored) = self.envelopes.get(&op.settlement_id).cloned()
            && self.settlements.contains_key(&op.settlement_id)
        {
            let intent = stored.get("intent").cloned().unwrap_or(JsonValue::Null);
            let field = |name: &str| {
                intent
                    .get(name)
                    .and_then(joan_mt_verify::JsonValue::as_str)
                    .unwrap_or_default()
            };
            let stored_req = PermitRequest {
                tenant_id: self.tenant_id.clone(),
                agent_id: field("agent_id"),
                recipient: field("recipient"),
                amount_minor: field("amount_minor"),
                currency: field("currency"),
                provider: field("provider"),
            };
            let presented = self.reservations.get(&op.permit_ref).map(|r| &r.req);
            let same_binding = presented.is_none_or(|p| {
                p.recipient == stored_req.recipient
                    && p.amount_minor == stored_req.amount_minor
                    && p.currency == stored_req.currency
                    && p.provider == stored_req.provider
            });
            if same_binding {
                let retry_op = OperationSubmission {
                    settlement_id: op.settlement_id.clone(),
                    idempotency_key: op.idempotency_key.clone(),
                    permit_ref: field("permit_ref"),
                };
                return self.submit_signed_intent(&retry_op, &stored, &stored_req);
            }
            // Otra ligadura bajo la misma clave: se construye la
            // intención presentada (sin sobrescribir la almacenada) y
            // el mapa la falla como conflicto de liquidación.
            let reservation = self.reservations.get(&op.permit_ref).ok_or_else(|| {
                EnterpriseError::CapabilityDenied(format!("Permiso desconocido: {}", op.permit_ref))
            })?;
            let req = reservation.req.clone();
            let presented_envelope =
                self.build_signed_intent(&op.settlement_id, &op.permit_ref, &req);
            return self.submit_signed_intent(op, &presented_envelope, &req);
        }
        let reservation = self.reservations.get(&op.permit_ref).ok_or_else(|| {
            EnterpriseError::CapabilityDenied(format!("Permiso desconocido: {}", op.permit_ref))
        })?;
        let req = reservation.req.clone();
        let envelope = if let Some(existing) = self.envelopes.get(&op.settlement_id) {
            existing.clone()
        } else {
            let built = self.build_signed_intent(&op.settlement_id, &op.permit_ref, &req);
            self.envelopes
                .insert(op.settlement_id.clone(), built.clone());
            self.persist_state();
            built
        };
        self.submit_signed_intent(op, &envelope, &req)
    }

    fn get_operation_status(
        &mut self,
        settlement_id: &str,
    ) -> Result<OperationResult, EnterpriseError> {
        let Some(entry) = self.settlements.get(settlement_id) else {
            return Ok(OperationResult {
                settlement_id: settlement_id.to_string(),
                state: OperationState::NotFound,
                duplicate: false,
            });
        };
        let record_id = entry.record_id.clone();
        if self.unknown_polls_before_settle > 0 {
            let polls = self.polls.get(settlement_id).copied().unwrap_or(0) + 1;
            self.polls.insert(settlement_id.to_string(), polls);
            if polls <= self.unknown_polls_before_settle {
                return Ok(OperationResult {
                    settlement_id: settlement_id.to_string(),
                    state: OperationState::OutcomeUnknown,
                    duplicate: false,
                });
            }
        }
        Ok(OperationResult {
            settlement_id: settlement_id.to_string(),
            state: self.state_of(&record_id)?,
            duplicate: false,
        })
    }

    fn fetch_receipt_package(
        &mut self,
        settlement_id: &str,
    ) -> Result<Option<Vec<u8>>, EnterpriseError> {
        let Some(entry) = self.settlements.get(settlement_id) else {
            return Ok(None);
        };
        let record_id = entry.record_id.clone();
        let view = self.client.get_record(&record_id)?;
        if view.checkpoint_seq.is_none() {
            return Ok(None);
        }
        Ok(Some(self.client.export_attestation_package(&record_id)?))
    }

    fn webhook_public_key(&self) -> String {
        self.webhook_keypair.public_key_spki_b64()
    }

    fn service_public_key(&self) -> String {
        self.service_keypair.public_key_spki_b64()
    }
}
