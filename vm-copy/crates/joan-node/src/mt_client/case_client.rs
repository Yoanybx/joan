//! Cliente de caso JOAN (puerto fiel de joan-case-client.mjs del adaptador
//! M5, ESPEC §5/C4): permiso → consumo → sumisión única por clave estable →
//! reconciliación por la MISMA clave si el desenlace es `OUTCOME_UNKNOWN` →
//! recibo juzgado EN LOCAL por joan-mt-verify y archivado como evidencia.
//!
//! Invariantes que esta composición garantiza:
//! - Sin permiso válido consumido no hay sumisión posible (la puerta corre
//!   ANTES de `submit_operation`; si lanza, el caso muere sin enviar nada).
//! - Una liquidación por `case_id`, bajo una sola clave de idempotencia:
//!   reintentar el caso reusa la clave y el registro previo.
//! - Un recibo solo es `FINAL_VALID` si el juez local dice VALID; cualquier
//!   otro veredicto deja la evidencia en `PENDING_C2_FORMAT`.
//! - `OUTCOME_UNKNOWN` sostenido hasta agotar las consultas deja el caso en
//!   `MT_OUTCOME_UNKNOWN_HELD` con evidencia HELD: nunca se re-paga a ciegas.

use joan_mt_verify::{
    AttributionStatus, ComponentStatus, Judgment, PredicateStatus, StandardPrimitives,
    TrustAnchors, Verdict,
};

use super::permit_gate::{ConsumedStore, ExpectedOperation, PermitGate};
use super::{
    EnterpriseError, OperationResult, OperationState, OperationSubmission, PermitIssuance,
    PermitRequest,
};

/// Plataforma de caso: la superficie C-1/C-2/C-3 que un backend concreto
/// (doble fiel, adaptador D04, cliente HTTP crudo) ofrece al caso.
pub trait CasePlatform {
    /// Emite un permiso para la operación pedida (C-1).
    ///
    /// # Errors
    /// `EnterpriseError` si la plataforma no emite (p. ej. `NOT_IMPLEMENTED`
    /// en el cliente HTTP crudo: el caso muere fail-closed).
    fn request_permit(&mut self, req: &PermitRequest) -> Result<PermitIssuance, EnterpriseError>;
    /// Somete la operación bajo su clave de idempotencia (C-2).
    ///
    /// # Errors
    /// `EnterpriseError` si la sumisión es rechazada.
    fn submit_operation(
        &mut self,
        op: &OperationSubmission,
    ) -> Result<OperationResult, EnterpriseError>;
    /// Consulta el estado por la clave estable (reconciliación).
    ///
    /// # Errors
    /// `EnterpriseError` si la consulta es rechazada.
    fn get_operation_status(
        &mut self,
        settlement_id: &str,
    ) -> Result<OperationResult, EnterpriseError>;
    /// Descarga el paquete-recibo de una operación finalizada (C-3);
    /// `None` si aún no hay recibo.
    ///
    /// # Errors
    /// `EnterpriseError` si la descarga es rechazada.
    fn fetch_receipt_package(
        &mut self,
        settlement_id: &str,
    ) -> Result<Option<Vec<u8>>, EnterpriseError>;
    /// Clave pública del canal de webhooks de la plataforma.
    fn webhook_public_key(&self) -> String;
    /// Clave pública del firmante de permisos de la plataforma.
    fn service_public_key(&self) -> String;
}

/// Petición de ejecución de un caso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseRequest {
    /// Identificador del caso (= `settlement_id` = clave de idempotencia).
    pub case_id: String,
    /// Tenant del caso.
    pub tenant_id: String,
    /// Agente que ejecuta.
    pub agent_id: String,
    /// Destinatario ligado.
    pub recipient: String,
    /// Proveedor ligado.
    pub provider: String,
    /// Moneda ligada.
    pub currency: String,
    /// Importe ligado (entero en texto).
    pub amount_minor: String,
    /// Consultas máximas de reconciliación (25 en el JS por defecto).
    pub max_polls: u32,
}

/// Estado de evidencia del caso al cerrar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceStatus {
    /// Recibo juzgado VALID en local y archivado.
    FinalValid,
    /// Hubo recibo pero no alcanzó VALID (o el formato no es juzgable).
    PendingC2Format,
    /// `OUTCOME_UNKNOWN` sostenido: fondos retenidos, evidencia en espera.
    Held,
    /// La operación no llegó a un estado con recibo.
    None,
}

/// Desenlace de un caso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseOutcome {
    /// Caso ejecutado.
    pub case_id: String,
    /// Estado final (cadena del contrato; "`MT_OUTCOME_UNKNOWN_HELD`" si se
    /// retuvo por desenlace desconocido).
    pub final_state: String,
    /// Estado de la evidencia.
    pub evidence_status: EvidenceStatus,
    /// Consultas de reconciliación realizadas.
    pub polls: u32,
    /// Juicio local del recibo serializado, si lo hubo.
    pub judgment_json: Option<String>,
}

/// Archivo de evidencia: el recibo juzgado se conserva como evidencia
/// referenciada (la implementación de producción usa joan-evidence).
pub trait EvidenceArchive {
    /// Archiva el paquete-recibo y su juicio local para el caso.
    ///
    /// # Errors
    /// Cadena de error del archivo.
    fn archive_foreign_receipt(
        &mut self,
        case_id: &str,
        package_bytes: &[u8],
        judgment_json: &str,
    ) -> Result<(), String>;
}

/// Juez de recibos: juzga bytes y devuelve (veredicto, juicio serializado).
pub trait ReceiptJudge {
    /// Juzga un paquete-recibo por sus bytes exactos.
    fn judge(&self, package_bytes: &[u8]) -> (String, String);
}

/// Serializa un `Judgment` de joan-mt-verify en la forma JSON estable que
/// consumen el archivo y la comparación §3.6 con el juez TS.
#[must_use]
pub fn judgment_to_json(j: &Judgment) -> String {
    let verdict = match j.verdict {
        Verdict::Valid => "VALID",
        Verdict::Invalid => "INVALID",
        Verdict::Incomplete => "INCOMPLETE",
        Verdict::NotVerifiable => "NOT_VERIFIABLE",
    };
    let components: Vec<serde_json::Value> = j
        .components
        .iter()
        .map(|c| {
            let status = match c.status {
                ComponentStatus::Ok => "OK",
                ComponentStatus::Fail => "FAIL",
                ComponentStatus::Missing => "MISSING",
                ComponentStatus::Skipped => "SKIPPED",
            };
            serde_json::json!({ "name": c.name, "status": status, "detail": c.detail })
        })
        .collect();
    let mut predicates = serde_json::Map::new();
    for (id, p) in &j.predicates {
        let status = match p.status {
            PredicateStatus::Pass => "PASS",
            PredicateStatus::Fail => "FAIL",
            PredicateStatus::NotChecked => "NOT_CHECKED",
        };
        predicates.insert(
            id.clone(),
            serde_json::json!({ "status": status, "proves_only": p.proves_only, "detail": p.detail }),
        );
    }
    let attribution = j.attribution.as_ref().map(|a| {
        let status = match a.status {
            AttributionStatus::Anchored => "ANCHORED",
            AttributionStatus::Unanchored => "UNANCHORED",
            AttributionStatus::Partial => "PARTIAL",
            AttributionStatus::Invalid => "INVALID",
        };
        serde_json::json!({ "status": status, "from_height": a.from_height, "detail": a.detail })
    });
    serde_json::json!({
        "verdict": verdict,
        "components": components,
        "errors": j.errors,
        "predicates": predicates,
        "attribution": attribution,
    })
    .to_string()
}

/// Juez de producción: joan-mt-verify con las anclas de la configuración
/// autenticada del llamante (nunca del paquete).
pub struct MtReceiptJudge {
    /// Anclas externas del juicio.
    pub anchors: TrustAnchors,
}

impl ReceiptJudge for MtReceiptJudge {
    fn judge(&self, package_bytes: &[u8]) -> (String, String) {
        let judgment =
            joan_mt_verify::verify_package(package_bytes, &StandardPrimitives, &self.anchors);
        let json = judgment_to_json(&judgment);
        let verdict = match judgment.verdict {
            Verdict::Valid => "VALID",
            Verdict::Invalid => "INVALID",
            Verdict::Incomplete => "INCOMPLETE",
            Verdict::NotVerifiable => "NOT_VERIFIABLE",
        }
        .to_string();
        (verdict, json)
    }
}

/// Cliente de caso: compone puerta + plataforma + juez + archivo.
pub struct JoanCaseClient<'a, P: CasePlatform, V: Fn(&super::Permit) -> bool> {
    platform: &'a mut P,
    permit_gate: PermitGate<V>,
}

impl<'a, P: CasePlatform, V: Fn(&super::Permit) -> bool> JoanCaseClient<'a, P, V> {
    /// Cliente sobre la plataforma dada con su puerta de permisos.
    pub fn new(platform: &'a mut P, permit_gate: PermitGate<V>) -> Self {
        Self {
            platform,
            permit_gate,
        }
    }

    /// Ejecuta el caso completo (composición del JS, en orden).
    ///
    /// # Errors
    /// El error que detenga el caso (permiso, puerta, plataforma o
    /// archivo): en los tres primeros casos no se sometió nada más allá
    /// del punto de fallo, y sin permiso consumido no se sometió nada.
    pub fn execute_case(
        &mut self,
        req: &CaseRequest,
        store: &dyn ConsumedStore,
        judge: &dyn ReceiptJudge,
        archive: &mut dyn EvidenceArchive,
    ) -> Result<CaseOutcome, EnterpriseError> {
        // 1) Permiso y consumo ANTES de cualquier sumisión.
        let issuance = self.platform.request_permit(&PermitRequest {
            tenant_id: req.tenant_id.clone(),
            agent_id: req.agent_id.clone(),
            recipient: req.recipient.clone(),
            amount_minor: req.amount_minor.clone(),
            currency: req.currency.clone(),
            provider: req.provider.clone(),
        })?;
        let expected = ExpectedOperation {
            recipient: req.recipient.clone(),
            provider: req.provider.clone(),
            currency: req.currency.clone(),
            amount_minor: req.amount_minor.clone(),
        };
        self.permit_gate.assert_usable_and_consume(
            &issuance.permit,
            &issuance.fields,
            &expected,
            store,
        )?;

        // 2) Sumisión única bajo la clave estable del caso.
        let mut result = self.platform.submit_operation(&OperationSubmission {
            settlement_id: req.case_id.clone(),
            idempotency_key: req.case_id.clone(),
            permit_ref: issuance.permit.reservation_id.clone(),
        })?;

        // 3) Reconciliación por la MISMA clave mientras el desenlace no
        // sea firme (OUTCOME_UNKNOWN o LOCKED), hasta max_polls.
        let mut polls: u32 = 0;
        while matches!(
            result.state,
            OperationState::OutcomeUnknown | OperationState::Locked
        ) && polls < req.max_polls
        {
            result = self.platform.get_operation_status(&req.case_id)?;
            polls += 1;
        }
        if result.state == OperationState::OutcomeUnknown {
            return Ok(CaseOutcome {
                case_id: req.case_id.clone(),
                final_state: "MT_OUTCOME_UNKNOWN_HELD".to_string(),
                evidence_status: EvidenceStatus::Held,
                polls,
                judgment_json: None,
            });
        }
        if result.state != OperationState::SettledPaid {
            return Ok(CaseOutcome {
                case_id: req.case_id.clone(),
                final_state: result.state.as_str().to_string(),
                evidence_status: EvidenceStatus::None,
                polls,
                judgment_json: None,
            });
        }

        // 4) Recibo: juicio LOCAL y archivo como evidencia.
        let Some(package) = self.platform.fetch_receipt_package(&req.case_id)? else {
            return Ok(CaseOutcome {
                case_id: req.case_id.clone(),
                final_state: result.state.as_str().to_string(),
                evidence_status: EvidenceStatus::PendingC2Format,
                polls,
                judgment_json: None,
            });
        };
        let (verdict, judgment_json) = judge.judge(&package);
        archive
            .archive_foreign_receipt(&req.case_id, &package, &judgment_json)
            .map_err(EnterpriseError::Unavailable)?;
        Ok(CaseOutcome {
            case_id: req.case_id.clone(),
            final_state: result.state.as_str().to_string(),
            evidence_status: if verdict == "VALID" {
                EvidenceStatus::FinalValid
            } else {
                EvidenceStatus::PendingC2Format
            },
            polls,
            judgment_json: Some(judgment_json),
        })
    }
}

/// Construye el verificador de firma de servicio de la puerta a partir de
/// la clave pública del servicio: firma ML-DSA-87 (base64 estándar) sobre
/// los bytes JCS del permiso SIN el campo `service_signature` (espejo de
/// `signPermitBody`/`verify` del adaptador JS).
pub fn service_signature_verifier(
    service_public_key_b64: String,
) -> impl Fn(&super::Permit) -> bool {
    move |permit: &super::Permit| {
        let unsigned = permit.to_json_value(false);
        let Ok(bytes) = joan_mt_verify::json::canonical_bytes(&unsigned) else {
            return false;
        };
        let sig = joan_mt_verify::prims::b64_decode_lenient(&permit.service_signature);
        joan_mt_verify::prims::verify_ml_dsa_87_raw(&service_public_key_b64, &bytes, &sig)
    }
}
