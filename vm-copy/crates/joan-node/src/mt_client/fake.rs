//! Doble fiel de la plataforma (puerto de fake-enterprise.mjs del
//! adaptador M5): misma forma de permisos, mismos eventos encadenados,
//! misma semántica de duplicados y de `OUTCOME_UNKNOWN`. Sirve a las
//! baterías del lado JOAN sin red; NO es la plataforma real y nunca se
//! presenta como tal.

use std::collections::BTreeMap;

use joan_mt_verify::json::{JsonValue, canonical_bytes};
use joan_mt_verify::prims::{MlDsa87Keypair, b64_encode_std, mt_dual_1024};

use super::case_client::CasePlatform;
use super::permit_gate::cmp_decimal;
use super::{
    EnterpriseError, OperationResult, OperationState, OperationSubmission, Permit, PermitIssuance,
    PermitRequest, iso_from_unix_ms, now_unix_ms,
};

struct FakeSettlement {
    state: OperationState,
    polls: u32,
    #[allow(dead_code)]
    permit_ref: String,
}

/// Doble en memoria de la plataforma empresarial.
pub struct FakeEnterprise {
    budget_cap_minor: String,
    service_keypair: MlDsa87Keypair,
    webhook_keypair: MlDsa87Keypair,
    reservation_counter: u64,
    settlements: BTreeMap<String, FakeSettlement>,
    unknown_polls_before_settle: u32,
    bridge_receipt: Option<Vec<u8>>,
    delivered: Vec<(String, String)>,
    event_seq: u64,
    last_event_hash: Option<String>,
    now_ms: Box<dyn Fn() -> i64>,
}

impl Default for FakeEnterprise {
    fn default() -> Self {
        Self::new([7u8; 32], [9u8; 32])
    }
}

impl FakeEnterprise {
    /// Doble con semillas fijas (determinista para baterías).
    #[must_use]
    pub fn new(service_seed: [u8; 32], webhook_seed: [u8; 32]) -> Self {
        Self {
            budget_cap_minor: "100000".to_string(),
            service_keypair: MlDsa87Keypair::from_seed(&service_seed),
            webhook_keypair: MlDsa87Keypair::from_seed(&webhook_seed),
            reservation_counter: 0,
            settlements: BTreeMap::new(),
            unknown_polls_before_settle: 0,
            bridge_receipt: None,
            delivered: Vec::new(),
            event_seq: 0,
            last_event_hash: None,
            now_ms: Box::new(now_unix_ms),
        }
    }

    /// Tope presupuestario del doble (unidades menores, decimal).
    pub fn set_budget_cap_minor(&mut self, cap: &str) {
        self.budget_cap_minor = cap.to_string();
    }

    /// Consultas que devuelven `OUTCOME_UNKNOWN` antes de liquidar.
    pub fn set_unknown_polls_before_settle(&mut self, polls: u32) {
        self.unknown_polls_before_settle = polls;
    }

    /// Recibo puente que `fetch_receipt_package` devolverá al liquidar.
    pub fn set_bridge_receipt(&mut self, package_bytes: Vec<u8>) {
        self.bridge_receipt = Some(package_bytes);
    }

    /// Liquidaciones creadas (una por `settlement_id`, siempre).
    #[must_use]
    pub fn settlement_count(&self) -> usize {
        self.settlements.len()
    }

    /// Entregas de webhook emitidas: (cuerpo, firma base64 estándar).
    #[must_use]
    pub fn delivered_events(&self) -> &[(String, String)] {
        &self.delivered
    }

    fn sign_permit(&self, permit: &Permit) -> String {
        let unsigned = permit.to_json_value(false);
        let bytes = canonical_bytes(&unsigned).unwrap_or_default();
        b64_encode_std(&self.service_keypair.sign(&bytes))
    }

    /// Emite un permiso a medida (los overrides se aplican y se RE-FIRMA,
    /// como issueCustomPermit del JS): para baterías de ligadura.
    pub fn issue_custom_permit(
        &mut self,
        req: &PermitRequest,
        mutate: impl FnOnce(&mut Permit),
    ) -> PermitIssuance {
        let mut issuance = self.issue_permit(req);
        mutate(&mut issuance.permit);
        issuance.permit.service_signature = self.sign_permit(&issuance.permit);
        issuance
    }

    fn emit_event(&mut self, topic: &str, settlement_id: &str, state: &str) {
        self.event_seq += 1;
        let seq = self.event_seq;
        let now = (self.now_ms)();
        let prev_hash = self
            .last_event_hash
            .clone()
            .unwrap_or_else(|| "0".repeat(256));
        let core = JsonValue::object(vec![
            ("event_seq".to_string(), JsonValue::int(seq as i64)),
            ("event_id".to_string(), JsonValue::string(&seq.to_string())),
            ("topic".to_string(), JsonValue::string(topic)),
            ("timestamp_ms".to_string(), JsonValue::int(now)),
            (
                "data".to_string(),
                JsonValue::object(vec![
                    (
                        "settlement_id".to_string(),
                        JsonValue::string(settlement_id),
                    ),
                    ("state".to_string(), JsonValue::string(state)),
                ]),
            ),
            ("prev_hash".to_string(), JsonValue::string(&prev_hash)),
        ]);
        let core_bytes = canonical_bytes(&core).unwrap_or_default();
        let event_hash = mt_dual_1024(&core_bytes, Some("MT-EVENT-1"));
        self.last_event_hash = Some(event_hash.clone());
        let event = JsonValue::object(vec![
            ("event_seq".to_string(), JsonValue::int(seq as i64)),
            ("event_id".to_string(), JsonValue::string(&seq.to_string())),
            ("topic".to_string(), JsonValue::string(topic)),
            ("timestamp_ms".to_string(), JsonValue::int(now)),
            (
                "data".to_string(),
                JsonValue::object(vec![
                    (
                        "settlement_id".to_string(),
                        JsonValue::string(settlement_id),
                    ),
                    ("state".to_string(), JsonValue::string(state)),
                ]),
            ),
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
                JsonValue::string(&format!("DLV-FAKE-{seq}")),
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
}

impl FakeEnterprise {
    /// Emisión interna del doble (infalible: la denegación por
    /// presupuesto es una emisión con decisión DENY, no un error).
    pub fn issue_permit(&mut self, req: &PermitRequest) -> PermitIssuance {
        self.reservation_counter += 1;
        let over = cmp_decimal(&req.amount_minor, &self.budget_cap_minor)
            == Some(std::cmp::Ordering::Greater);
        let now = (self.now_ms)();
        let mut permit = Permit {
            format: "MT-POLICY-PERMIT-1".to_string(),
            reservation_id: format!("reservation-{}", self.reservation_counter),
            tenant_id: req.tenant_id.clone(),
            agent_id: req.agent_id.clone(),
            recipient: req.recipient.clone(),
            amount_minor: req.amount_minor.clone(),
            currency: req.currency.clone(),
            provider: req.provider.clone(),
            single_use: true,
            issued_at: iso_from_unix_ms(now),
            expires_at: iso_from_unix_ms(now + 300_000),
            policy_version: "1".to_string(),
            decision: if over { "DENY" } else { "ALLOW" }.to_string(),
            service_signature: String::new(),
        };
        permit.service_signature = self.sign_permit(&permit);
        let fields = permit.fields_present();
        PermitIssuance { permit, fields }
    }
}

impl CasePlatform for FakeEnterprise {
    fn request_permit(&mut self, req: &PermitRequest) -> Result<PermitIssuance, EnterpriseError> {
        Ok(self.issue_permit(req))
    }

    fn submit_operation(
        &mut self,
        op: &OperationSubmission,
    ) -> Result<OperationResult, EnterpriseError> {
        if let Some(existing) = self.settlements.get(&op.settlement_id) {
            return Ok(OperationResult {
                settlement_id: op.settlement_id.clone(),
                state: existing.state,
                duplicate: true,
            });
        }
        let state = if self.unknown_polls_before_settle > 0 {
            OperationState::OutcomeUnknown
        } else {
            OperationState::SettledPaid
        };
        self.settlements.insert(
            op.settlement_id.clone(),
            FakeSettlement {
                state,
                polls: 0,
                permit_ref: op.permit_ref.clone(),
            },
        );
        self.emit_event("settlement.updated", &op.settlement_id, state.as_str());
        Ok(OperationResult {
            settlement_id: op.settlement_id.clone(),
            state,
            duplicate: false,
        })
    }

    fn get_operation_status(
        &mut self,
        settlement_id: &str,
    ) -> Result<OperationResult, EnterpriseError> {
        if !self.settlements.contains_key(settlement_id) {
            return Ok(OperationResult {
                settlement_id: settlement_id.to_string(),
                state: OperationState::NotFound,
                duplicate: false,
            });
        }
        let mut became_settled = false;
        if let Some(entry) = self.settlements.get_mut(settlement_id)
            && entry.state == OperationState::OutcomeUnknown
        {
            entry.polls += 1;
            if entry.polls > self.unknown_polls_before_settle {
                entry.state = OperationState::SettledPaid;
                became_settled = true;
            }
        }
        if became_settled {
            self.emit_event("settlement.updated", settlement_id, "SETTLED_PAID");
        }
        Ok(OperationResult {
            settlement_id: settlement_id.to_string(),
            state: self.settlements[settlement_id].state,
            duplicate: false,
        })
    }

    fn fetch_receipt_package(
        &mut self,
        settlement_id: &str,
    ) -> Result<Option<Vec<u8>>, EnterpriseError> {
        let settled = self
            .settlements
            .get(settlement_id)
            .is_some_and(|s| s.state == OperationState::SettledPaid);
        if !settled {
            return Ok(None);
        }
        if let Some(receipt) = &self.bridge_receipt {
            return Ok(Some(receipt.clone()));
        }
        let doc = JsonValue::object(vec![
            (
                "format".to_string(),
                JsonValue::string("MT-DOUBLE-RECEIPT-0"),
            ),
            (
                "settlement_id".to_string(),
                JsonValue::string(settlement_id),
            ),
            (
                "note".to_string(),
                JsonValue::string(
                    "Recibo del doble: no es un formato juzgable por joan-mt-verify (C-2 pendiente).",
                ),
            ),
        ]);
        Ok(Some(canonical_bytes(&doc).unwrap_or_default()))
    }

    fn webhook_public_key(&self) -> String {
        self.webhook_keypair.public_key_spki_b64()
    }

    fn service_public_key(&self) -> String {
        self.service_keypair.public_key_spki_b64()
    }
}
