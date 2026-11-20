//! Batería del lado JOAN (Paso 4 del paquete Mac; espejo R-B01…R-B23 de
//! la batería M5 battery-joan.mjs, contra el doble fiel en memoria y
//! evidencia real de testnet — el paquete puente de los fixtures de
//! paridad de joan-mt-verify).

use std::path::PathBuf;

use joan_mt_verify::TrustAnchors;
use joan_mt_verify::prims::MlDsa87Keypair;
use joan_node::mt_client::archive::JoanEvidenceArchive;
use joan_node::mt_client::case_client::{
    CaseOutcome, CasePlatform, CaseRequest, EvidenceArchive, EvidenceStatus, JoanCaseClient,
    MtReceiptJudge, ReceiptJudge, service_signature_verifier,
};
use joan_node::mt_client::fake::FakeEnterprise;
use joan_node::mt_client::permit_gate::{ExpectedOperation, FileConsumedStore, PermitGate};
use joan_node::mt_client::webhook_inbox::{
    FileInboxStore, MtDeliveryVerifier, ReceiveOutcome, WebhookInbox,
};
use joan_node::mt_client::{EnterpriseError, Permit, PermitRequest, now_unix_ms};

type TestResult = Result<(), String>;

fn err<T, E: std::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

fn bridge_package_bytes() -> Result<Vec<u8>, String> {
    let path = PathBuf::from("../joan-mt-verify/tests/fixtures/par-b01.json");
    let text = err(std::fs::read_to_string(&path))?;
    let fixture: serde_json::Value = err(serde_json::from_str(&text))?;
    let package = fixture
        .get("package")
        .cloned()
        .ok_or_else(|| "fixture sin package".to_string())?;
    err(serde_json::to_vec(&package))
}

fn base_request() -> PermitRequest {
    PermitRequest {
        tenant_id: "t1".to_string(),
        agent_id: "a1".to_string(),
        recipient: "ext-alice".to_string(),
        amount_minor: "250".to_string(),
        currency: "USD".to_string(),
        provider: "fake-provider".to_string(),
    }
}

fn base_expected() -> ExpectedOperation {
    ExpectedOperation {
        recipient: "ext-alice".to_string(),
        provider: "fake-provider".to_string(),
        currency: "USD".to_string(),
        amount_minor: "250".to_string(),
    }
}

fn base_case(case_id: &str) -> CaseRequest {
    CaseRequest {
        case_id: case_id.to_string(),
        tenant_id: "t1".to_string(),
        agent_id: "a1".to_string(),
        recipient: "ext-alice".to_string(),
        provider: "fake-provider".to_string(),
        currency: "USD".to_string(),
        amount_minor: "250".to_string(),
        max_polls: 25,
    }
}

fn gate_for(service_public_key: String) -> PermitGate<impl Fn(&Permit) -> bool> {
    // La puerta se construye desde la clave pública COPIADA: así el
    // verificador no retiene ningún préstamo sobre la plataforma y esta
    // puede usarse mutable en el cliente de caso.
    PermitGate::new(service_signature_verifier(service_public_key), now_unix_ms)
}

struct CountingArchive {
    calls: usize,
    verdicts: Vec<String>,
}

impl CountingArchive {
    fn new() -> Self {
        Self {
            calls: 0,
            verdicts: Vec::new(),
        }
    }
}

impl EvidenceArchive for CountingArchive {
    fn archive_foreign_receipt(
        &mut self,
        _case_id: &str,
        _package_bytes: &[u8],
        judgment_json: &str,
    ) -> Result<(), String> {
        self.calls += 1;
        let value: serde_json::Value =
            serde_json::from_str(judgment_json).map_err(|e| e.to_string())?;
        let verdict = value
            .get("verdict")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?")
            .to_string();
        self.verdicts.push(verdict);
        Ok(())
    }
}

fn judge_default() -> MtReceiptJudge {
    MtReceiptJudge {
        anchors: TrustAnchors::default(),
    }
}

/* ---------------- Recibos (R-B01…R-B04) ---------------- */

#[test]
fn r_b01_recibo_puente_real_valid() -> TestResult {
    let bytes = bridge_package_bytes()?;
    let (verdict, _json) = judge_default().judge(&bytes);
    assert_eq!(verdict, "VALID");
    Ok(())
}

#[test]
fn r_b02_paquete_manipulado_no_valid() -> TestResult {
    let mut value: serde_json::Value = err(serde_json::from_slice(&bridge_package_bytes()?))?;
    value["foreign_records"][0]["amount"] = serde_json::json!(999_999);
    let bytes = err(serde_json::to_vec(&value))?;
    let (verdict, _json) = judge_default().judge(&bytes);
    assert_ne!(verdict, "VALID");
    Ok(())
}

#[test]
fn r_b03_campo_fuera_de_esquema_no_valid() -> TestResult {
    let mut value: serde_json::Value = err(serde_json::from_slice(&bridge_package_bytes()?))?;
    value["campo_inventado"] = serde_json::json!(1);
    let bytes = err(serde_json::to_vec(&value))?;
    let (verdict, _json) = judge_default().judge(&bytes);
    assert_ne!(verdict, "VALID");
    Ok(())
}

#[test]
fn r_b04_formato_del_doble_not_verifiable() -> TestResult {
    let doc = serde_json::json!({ "format": "MT-DOUBLE-RECEIPT-0", "settlement_id": "x" });
    let bytes = err(serde_json::to_vec(&doc))?;
    let (verdict, _json) = judge_default().judge(&bytes);
    assert_eq!(verdict, "NOT_VERIFIABLE");
    Ok(())
}

/* ---------------- Puerta de permisos (R-B05…R-B12) ---------------- */

#[test]
fn r_b05_b06_permiso_se_consume_una_vez_y_persiste() -> TestResult {
    let dir = err(tempfile::tempdir())?;
    let store = FileConsumedStore::new(dir.path().join("permits.json"));
    let mut fake = FakeEnterprise::default();
    let gate = gate_for(fake.service_public_key());
    let issuance = err(fake.request_permit(&base_request()))?;
    err(gate.assert_usable_and_consume(
        &issuance.permit,
        &issuance.fields,
        &base_expected(),
        &store,
    ))?;
    // Reutilizar en la misma puerta → MT_PERMIT_ALREADY_CONSUMED.
    let again = gate.assert_usable_and_consume(
        &issuance.permit,
        &issuance.fields,
        &base_expected(),
        &store,
    );
    assert_eq!(
        again.map_err(|e| e.code().to_string()),
        Err("MT_PERMIT_ALREADY_CONSUMED".to_string())
    );
    // Tras «reinicio» (almacén nuevo sobre el mismo fichero) sigue consumido.
    let store2 = FileConsumedStore::new(dir.path().join("permits.json"));
    assert!(err(
        gate.is_consumed(&issuance.permit.reservation_id, &store2)
    )?);
    Ok(())
}

#[test]
fn r_b07_importe_mayor_que_permiso_budget_exceeded() -> TestResult {
    let mut fake = FakeEnterprise::default();
    let gate = gate_for(fake.service_public_key());
    let issuance = err(fake.request_permit(&base_request()))?;
    let mut expected = base_expected();
    expected.amount_minor = "251".to_string();
    let result = gate.validate(&issuance.permit, &issuance.fields, &expected);
    assert_eq!(
        result.map_err(|e| e.code().to_string()),
        Err("MT_BUDGET_EXCEEDED".to_string())
    );
    Ok(())
}

#[test]
#[allow(clippy::unnecessary_wraps)] // firma uniforme de la batería R-B
fn r_b08_destinatario_distinto_capability_denied() -> TestResult {
    let mut fake = FakeEnterprise::default();
    let gate = gate_for(fake.service_public_key());
    let mut req = base_request();
    req.recipient = "ext-mallory".to_string();
    let issuance = fake.issue_custom_permit(&req, |_p| {});
    // issue_custom_permit emite con el req dado (destinatario mallory) y
    // re-firma: la puerta lo juzga contra el destinatario esperado alice.
    let result = gate.validate(&issuance.permit, &issuance.fields, &base_expected());
    assert_eq!(
        result.map_err(|e| e.code().to_string()),
        Err("MT_CAPABILITY_DENIED".to_string())
    );
    Ok(())
}

#[test]
#[allow(clippy::unnecessary_wraps)] // firma uniforme de la batería R-B
fn r_b09_permiso_expirado_capability_denied() -> TestResult {
    let mut fake = FakeEnterprise::default();
    let gate = gate_for(fake.service_public_key());
    let issuance = fake.issue_custom_permit(&base_request(), |p| {
        p.expires_at = joan_node::mt_client::iso_from_unix_ms(now_unix_ms() - 1000);
    });
    let result = gate.validate(&issuance.permit, &issuance.fields, &base_expected());
    assert_eq!(
        result.map_err(|e| e.code().to_string()),
        Err("MT_CAPABILITY_DENIED".to_string())
    );
    Ok(())
}

#[test]
fn r_b10_campo_fuera_de_esquema_en_permiso() -> TestResult {
    let mut fake = FakeEnterprise::default();
    let gate = gate_for(fake.service_public_key());
    let issuance = err(fake.request_permit(&base_request()))?;
    let mut fields = issuance.fields.clone();
    fields.push("campo_x".to_string());
    let result = gate.validate(&issuance.permit, &fields, &base_expected());
    assert_eq!(
        result.map_err(|e| e.code().to_string()),
        Err("MT_CAPABILITY_DENIED".to_string())
    );
    Ok(())
}

#[test]
fn r_b11_firma_de_servicio_falsa() -> TestResult {
    let mut fake = FakeEnterprise::default();
    let gate = gate_for(fake.service_public_key());
    let mut issuance = err(fake.request_permit(&base_request()))?;
    // Re-firmar el permiso con OTRA clave: la puerta verifica contra la
    // clave pública del servicio del doble.
    let other = MlDsa87Keypair::from_seed(&[42u8; 32]);
    let unsigned = issuance.permit.to_json_value(false);
    let bytes = err(joan_mt_verify::json::canonical_bytes(&unsigned))?;
    issuance.permit.service_signature = joan_mt_verify::prims::b64_encode_std(&other.sign(&bytes));
    let result = gate.validate(&issuance.permit, &issuance.fields, &base_expected());
    assert_eq!(
        result.map_err(|e| e.code().to_string()),
        Err("AGENT_SIGNATURE_INVALID".to_string())
    );
    Ok(())
}

#[test]
fn r_b12_permiso_deny_sobre_presupuesto() -> TestResult {
    let dir = err(tempfile::tempdir())?;
    let store = FileConsumedStore::new(dir.path().join("permits-tiny.json"));
    let mut fake = FakeEnterprise::default();
    fake.set_budget_cap_minor("100");
    let gate = gate_for(fake.service_public_key());
    let issuance = err(fake.request_permit(&base_request()))?;
    assert_eq!(issuance.permit.decision, "DENY");
    let result = gate.assert_usable_and_consume(
        &issuance.permit,
        &issuance.fields,
        &base_expected(),
        &store,
    );
    assert_eq!(
        result.map_err(|e| e.code().to_string()),
        Err("MT_CAPABILITY_DENIED".to_string())
    );
    Ok(())
}

/* ---------------- Inbox de eventos (R-B13…R-B17) ---------------- */

fn inbox_for(fake: &FakeEnterprise) -> WebhookInbox<MtDeliveryVerifier> {
    WebhookInbox::new(fake.webhook_public_key(), MtDeliveryVerifier, || {
        joan_node::mt_client::iso_from_unix_ms(now_unix_ms())
    })
}

#[test]
fn r_b13_a_b17_inbox_aplica_deduplica_y_persiste() -> TestResult {
    let dir = err(tempfile::tempdir())?;
    let store_path = dir.path().join("inbox.json");
    let mut fake = FakeEnterprise::default();
    // Un caso completo emite los eventos del doble.
    let case_store = FileConsumedStore::new(dir.path().join("permits.json"));
    let gate = gate_for(fake.service_public_key());
    let mut client = JoanCaseClient::new(&mut fake, gate);
    let mut archive = CountingArchive::new();
    let outcome: CaseOutcome = err(client.execute_case(
        &base_case("case-x"),
        &case_store,
        &judge_default(),
        &mut archive,
    ))?;
    assert_eq!(outcome.final_state, "SETTLED_PAID");
    drop(client);

    let events = fake.delivered_events().to_vec();
    assert!(!events.is_empty());
    let (body1, sig1) = events[0].clone();

    let store = FileInboxStore::new(store_path.clone());
    let inbox = inbox_for(&fake);
    // B13: entrega válida se aplica.
    assert_eq!(
        inbox.receive(&body1, &sig1, &store),
        ReceiveOutcome::Applied
    );
    // B14: re-entrega byte a byte → DUPLICATE.
    assert_eq!(
        inbox.receive(&body1, &sig1, &store),
        ReceiveOutcome::Duplicate
    );
    // B15: firma falsificada con otra clave → INVALID.
    let other = MlDsa87Keypair::from_seed(&[77u8; 32]);
    let forged = joan_mt_verify::prims::b64_encode_std(&other.sign(body1.as_bytes()));
    assert!(matches!(
        inbox.receive(&body1, &forged, &store),
        ReceiveOutcome::Invalid(_)
    ));
    // B16: cuerpo manipulado tras firmar → INVALID.
    let tampered = body1.replace("SETTLED_PAID", "REFUNDED");
    assert!(matches!(
        inbox.receive(&tampered, &sig1, &store),
        ReceiveOutcome::Invalid(_)
    ));
    // B17: tras «reinicio» (bandeja nueva, mismo almacén) sigue aplicado.
    let inbox2 = inbox_for(&fake);
    assert_eq!(
        inbox2.receive(&body1, &sig1, &store),
        ReceiveOutcome::Duplicate
    );
    Ok(())
}

/* ---------------- Flujo completo del caso (R-B18…R-B23) ---------------- */

#[test]
fn r_b18_caso_completo_final_valid_con_puente_real() -> TestResult {
    let dir = err(tempfile::tempdir())?;
    let store = FileConsumedStore::new(dir.path().join("permits-case.json"));
    let mut fake = FakeEnterprise::default();
    fake.set_bridge_receipt(bridge_package_bytes()?);
    let gate = gate_for(fake.service_public_key());
    let mut client = JoanCaseClient::new(&mut fake, gate);
    let mut archive = CountingArchive::new();
    let outcome = err(client.execute_case(
        &base_case("case-001"),
        &store,
        &judge_default(),
        &mut archive,
    ))?;
    assert_eq!(outcome.final_state, "SETTLED_PAID");
    assert_eq!(outcome.evidence_status, EvidenceStatus::FinalValid);
    assert_eq!(archive.calls, 1);
    assert_eq!(archive.verdicts, vec!["VALID".to_string()]);
    Ok(())
}

#[test]
fn r_b19_eventos_del_caso_aplicados_exactamente_una_vez() -> TestResult {
    let dir = err(tempfile::tempdir())?;
    let store = FileConsumedStore::new(dir.path().join("permits.json"));
    let mut fake = FakeEnterprise::default();
    fake.set_bridge_receipt(bridge_package_bytes()?);
    let gate = gate_for(fake.service_public_key());
    let mut client = JoanCaseClient::new(&mut fake, gate);
    let mut archive = CountingArchive::new();
    err(client.execute_case(
        &base_case("case-001"),
        &store,
        &judge_default(),
        &mut archive,
    ))?;
    drop(client);

    let inbox_store = FileInboxStore::new(dir.path().join("inbox-case.json"));
    let inbox = inbox_for(&fake);
    let mut applied = 0usize;
    let mut invalid = 0usize;
    for (body, sig) in fake.delivered_events() {
        match inbox.receive(body, sig, &inbox_store) {
            ReceiveOutcome::Applied => applied += 1,
            ReceiveOutcome::Invalid(_) => invalid += 1,
            ReceiveOutcome::Duplicate => {}
        }
    }
    assert!(applied >= 1, "applied={applied}");
    assert_eq!(invalid, 0);
    Ok(())
}

#[test]
fn r_b20_resumision_misma_clave_una_sola_liquidacion() -> TestResult {
    let dir = err(tempfile::tempdir())?;
    let store = FileConsumedStore::new(dir.path().join("permits.json"));
    let mut fake = FakeEnterprise::default();
    fake.set_bridge_receipt(bridge_package_bytes()?);
    let gate = gate_for(fake.service_public_key());
    let mut client = JoanCaseClient::new(&mut fake, gate);
    let mut archive = CountingArchive::new();
    err(client.execute_case(
        &base_case("case-001"),
        &store,
        &judge_default(),
        &mut archive,
    ))?;
    drop(client);
    // Re-sumisión directa con la misma settlement_id (ADV-06).
    let again = err(
        fake.submit_operation(&joan_node::mt_client::OperationSubmission {
            settlement_id: "case-001".to_string(),
            idempotency_key: "case-001".to_string(),
            permit_ref: "reservation-x".to_string(),
        }),
    )?;
    assert!(again.duplicate);
    assert_eq!(fake.settlement_count(), 1);
    Ok(())
}

#[test]
fn r_b21_b22_outcome_unknown_se_reconcilia_y_recibo_doble_pendiente() -> TestResult {
    let dir = err(tempfile::tempdir())?;
    let store = FileConsumedStore::new(dir.path().join("permits-u.json"));
    let mut fake = FakeEnterprise::default();
    fake.set_unknown_polls_before_settle(3);
    let gate = gate_for(fake.service_public_key());
    let mut client = JoanCaseClient::new(&mut fake, gate);
    let mut archive = CountingArchive::new();
    let outcome = err(client.execute_case(
        &base_case("case-u1"),
        &store,
        &judge_default(),
        &mut archive,
    ))?;
    assert_eq!(outcome.final_state, "SETTLED_PAID");
    assert_eq!(fake.settlement_count(), 1);
    // B22: el recibo del doble no es un formato juzgable → PENDING_C2_FORMAT.
    assert_eq!(outcome.evidence_status, EvidenceStatus::PendingC2Format);
    Ok(())
}

#[test]
fn r_b23_sin_permiso_valido_no_se_somete_nada() -> TestResult {
    let dir = err(tempfile::tempdir())?;
    let store = FileConsumedStore::new(dir.path().join("permits-deny.json"));
    let mut fake = FakeEnterprise::default();
    fake.set_budget_cap_minor("10");
    let gate = gate_for(fake.service_public_key());
    let mut client = JoanCaseClient::new(&mut fake, gate);
    let mut archive = CountingArchive::new();
    let result = client.execute_case(
        &base_case("case-deny"),
        &store,
        &judge_default(),
        &mut archive,
    );
    let code = match result {
        Ok(outcome) => format!("sin error: {outcome:?}"),
        Err(e) => e.code().to_string(),
    };
    assert_eq!(code, "MT_CAPABILITY_DENIED");
    assert_eq!(fake.settlement_count(), 0);
    Ok(())
}

/* ------------- Archivo de evidencia + caso JOAN (aceptación) -------- */

#[test]
fn aceptacion_c4_doble_archivo_y_caso_joan() -> TestResult {
    use joan_canonical::digest_bytes;
    use joan_case::{
        CaseState, CaseTransition, NewCase, create_case, transition_case, verify_case,
    };

    let dir = err(tempfile::tempdir())?;
    let store = FileConsumedStore::new(dir.path().join("permits.json"));
    let mut fake = FakeEnterprise::default();
    fake.set_bridge_receipt(bridge_package_bytes()?);

    // El caso JOAN avanza por su vía legal hasta EvidenceCollection.
    let digest =
        |domain: &str, seed: &str| digest_bytes(domain, seed.as_bytes()).map_err(|e| e.to_string());
    let mut case = err(create_case(&NewCase {
        schema: "joan.new-dispute-case.v0".to_string(),
        case_id: "case-001".to_string(),
        contract_digest: digest("joan.test.contract.v1", "contract")?,
        transaction_digest: digest("joan.test.transaction.v1", "tx")?,
        claimant_id: "joan-agent-a1".to_string(),
        respondent_id: "omtivo-platform".to_string(),
        policy_digest: digest("joan.test.policy.v1", "policy")?,
        value_microunits: 250,
    }))?;
    let authority = digest("joan.test.authority.v1", "authority")?;
    let step = |case: joan_case::DisputeCase,
                to: CaseState,
                key: &str|
     -> Result<joan_case::DisputeCase, String> {
        let (next, _receipt) = transition_case(
            &case,
            &CaseTransition {
                schema: "joan.case-transition.v0".to_string(),
                expected_case_digest: case.case_digest.clone(),
                expected_revision: case.revision,
                from: case.state,
                to,
                actor_id: "joan-mt-client".to_string(),
                authority_ref: authority.clone(),
                idempotency_key: key.to_string(),
                reason_code: "C4-FLOW".to_string(),
                evidence_refs: vec![],
            },
        )
        .map_err(|e| e.to_string())?;
        Ok(next)
    };
    case = step(case, CaseState::IntakeValidation, "t1")?;
    case = step(case, CaseState::Accepted, "t2")?;
    case = step(case, CaseState::PreservationHold, "t3")?;
    case = step(case, CaseState::NoticeServed, "t4")?;
    case = step(case, CaseState::ResponseWindow, "t5")?;
    case = step(case, CaseState::EvidenceCollection, "t6")?;

    // Flujo C4 contra el doble con archivo REAL en joan-evidence.
    let gate = gate_for(fake.service_public_key());
    let mut client = JoanCaseClient::new(&mut fake, gate);
    let mut archive = JoanEvidenceArchive::new("case-001")?;
    let outcome = err(client.execute_case(
        &base_case("case-001"),
        &store,
        &judge_default(),
        &mut archive,
    ))?;
    assert_eq!(outcome.evidence_status, EvidenceStatus::FinalValid);
    err(archive.verify())?;
    let items = archive.graph().items.len();
    assert!(items >= 2, "ítems archivados: {items}");

    // Solo con un juicio VALID archivado el caso puede bloquear evidencia.
    case = step(case, CaseState::EvidenceLocked, "t7")?;
    assert_eq!(case.state, CaseState::EvidenceLocked);
    err(verify_case(&case))?;
    Ok(())
}

#[test]
fn http_crudo_superficies_c1_c2_not_implemented() -> TestResult {
    use joan_node::mt_client::{
        EnterpriseClient, MlDsaRequestSigner, PermitRequest as PR, StdHttpTransport,
    };
    // El cliente HTTP crudo (sin plataforma de caso) declara las
    // superficies C-1/C-2 como NOT_IMPLEMENTED: el caso muere fail-closed.
    let transport = err(StdHttpTransport::new("http://127.0.0.1:9"))?;
    let client = EnterpriseClient {
        transport,
        signer: MlDsaRequestSigner::from_seed(&[1u8; 32]),
        tenant_credential: String::new(),
        tenant_id: String::new(),
        tenant_ref: String::new(),
        signing_key_id: String::new(),
        operator_token: None,
    };
    let result = client.request_permit(&PR {
        tenant_id: "t1".to_string(),
        agent_id: "a1".to_string(),
        recipient: "ext-alice".to_string(),
        amount_minor: "250".to_string(),
        currency: "USD".to_string(),
        provider: "fake-provider".to_string(),
    });
    assert_eq!(
        result.map_err(|e: EnterpriseError| e.code().to_string()),
        Err("MT_ENTERPRISE_NOT_IMPLEMENTED".to_string())
    );
    Ok(())
}
