//! Contrato contra el servidor D04 REAL (Pasos 3b y 5 del paquete Mac).
//!
//! Estos tests se SALTAN si no hay servidor: la variable de entorno
//! `JOAN_MT_D04_CONFIG` apunta a un JSON {`base_url`, `operator_token`,
//! anchors: {`constitution_fingerprint`, `genesis_hash`,
//! `initial_manifest_hash`, `current_manifest_hash`}} producido por el
//! andamiaje que levanta el servidor (buildD04World +
//! createEnterpriseServer en un directorio temporal).
//!
//! Cubren: registro de claves con `PoP` válida e inválida, creación
//! idempotente de registros (§19), rechazo sin firma / nonce repetido /
//! fuera de ventana (§15.3), exportación + juicio local del paquete, y la
//! aceptación C4 completa contra D04 (doble primero en la batería del
//! Paso 4; aquí contra el servidor real), incluida la intención forjada
//! (espejo de J7-09) y la comparación §3.6 (el test vuelca paquete +
//! anclas + juicio Rust en `JOAN_MT_SHARED_DIR` para el juez TS).

use std::path::PathBuf;

use joan_mt_verify::TrustAnchors;
use joan_mt_verify::json::JsonValue;
use joan_mt_verify::prims::MlDsa87Keypair;
use joan_node::mt_client::archive::JoanEvidenceArchive;
use joan_node::mt_client::case_client::{
    CasePlatform, CaseRequest, EvidenceStatus, JoanCaseClient, MtReceiptJudge,
    service_signature_verifier,
};
use joan_node::mt_client::d04_adapter::{D04AdapterConfig, D04CaseAdapter};
use joan_node::mt_client::permit_gate::{FileConsumedStore, PermitGate};
use joan_node::mt_client::{
    EnterpriseError, HttpTransport, KeyPurpose, OperationSubmission, PermitRequest, RequestSigner,
    SignedHeaders, StdHttpTransport, iso_from_unix_ms, now_unix_ms,
};

type TestResult = Result<(), String>;

fn err<T, E: std::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

struct D04Config {
    base_url: String,
    operator_token: String,
    anchors: TrustAnchors,
}

fn load_config() -> Option<D04Config> {
    let path = std::env::var("JOAN_MT_D04_CONFIG").ok()?;
    let text = std::fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let anchors = value
        .get("anchors")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let pick = |name: &str| {
        anchors
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    Some(D04Config {
        base_url: value.get("base_url")?.as_str()?.to_string(),
        operator_token: value.get("operator_token")?.as_str()?.to_string(),
        anchors: TrustAnchors {
            constitution_fingerprint: pick("constitution_fingerprint"),
            genesis_hash: pick("genesis_hash"),
            initial_manifest_hash: pick("initial_manifest_hash"),
            current_manifest_hash: pick("current_manifest_hash"),
        },
    })
}

fn open_adapter(cfg: &D04Config, tag: &str) -> Result<D04CaseAdapter, String> {
    let dir = std::env::temp_dir().join(format!(
        "joan-mt-d04-test-{tag}-{}-{}",
        std::process::id(),
        now_unix_ms()
    ));
    err(std::fs::create_dir_all(&dir))?;
    // El registro de claves de D04 es global por clave pública: cada
    // adaptador de prueba deriva sus pares del tag para no colisionar
    // con los de los demás adaptadores contra el mismo servidor.
    let tagmix = tag.bytes().fold(0u8, u8::wrapping_add);
    err(D04CaseAdapter::open(D04AdapterConfig {
        base_url: cfg.base_url.clone(),
        operator_token: cfg.operator_token.clone(),
        state_file: dir.join("adapter-state.json"),
        tenant_display_name: format!("JOAN Rust contract {tag}"),
        budget_cap_minor: "100000".to_string(),
        service_seed: [0x0b ^ tagmix; 32],
        webhook_seed: [0x0c ^ tagmix; 32],
        agent_seed: [0x0d ^ tagmix; 32],
        owner_seed: [0x0e ^ tagmix; 32],
        attester_seed: [0x0f ^ tagmix; 32],
    }))
}

fn base_case(case_id: &str, tenant_id: &str) -> CaseRequest {
    CaseRequest {
        case_id: case_id.to_string(),
        tenant_id: tenant_id.to_string(),
        agent_id: "a1".to_string(),
        recipient: "ext-alice".to_string(),
        provider: "fake-provider".to_string(),
        currency: "USD".to_string(),
        amount_minor: "250".to_string(),
        max_polls: 25,
    }
}

#[test]
#[allow(clippy::too_many_lines)] // contrato §15.3 completo en una pasada
fn d04_contrato_registro_y_rechazos() -> TestResult {
    let Some(cfg) = load_config() else {
        eprintln!("SKIP: sin JOAN_MT_D04_CONFIG (servidor D04 no levantado)");
        return Ok(());
    };
    let adapter = open_adapter(&cfg, "contract")?;
    let client = adapter.client();

    // (a) PoP inválida: núcleo de la clave A firmado por la clave B.
    {
        let key_a = MlDsa87Keypair::from_seed(&[21u8; 32]);
        let key_b = MlDsa87Keypair::from_seed(&[22u8; 32]);
        let public_a = key_a.public_key_spki_b64();
        let der = joan_mt_verify::prims::b64_decode_lenient(&public_a);
        let fingerprint = joan_mt_verify::prims::h_mt("MT:KEY:V1", &der);
        let core = JsonValue::object(vec![
            (
                "format".to_string(),
                JsonValue::string("MT-KEY-REGISTRATION-1"),
            ),
            (
                "tenant_ref".to_string(),
                JsonValue::string(&adapter.tenant_ref),
            ),
            ("public_key".to_string(), JsonValue::string(&public_a)),
            (
                "purpose".to_string(),
                JsonValue::string(KeyPurpose::TenantOwnerSigning.as_str()),
            ),
            (
                "key_fingerprint".to_string(),
                JsonValue::string(&fingerprint),
            ),
        ]);
        let core_bytes = err(joan_mt_verify::json::canonical_bytes(&core))?;
        let pop_bad = joan_mt_verify::prims::b64_encode_url(&key_b.sign(&core_bytes));
        let body = serde_json::json!({
            "public_key": public_a,
            "purpose": "TENANT_OWNER_SIGNING",
            "pop_signature_b64u": pop_bad,
        });
        let raw = err(serde_json::to_vec(&body))?;
        let path = format!("/v1/tenants/{}/keys", adapter.tenant_id);
        let transport = err(StdHttpTransport::new(&cfg.base_url))?;
        let (status, _resp) = err(transport.post_bearer(&path, &raw, &client.tenant_credential))?;
        assert!(status >= 400, "PoP inválida aceptada (HTTP {status})");
    }

    // (b) Rechazos §15.3: sin firma, nonce repetido y fuera de ventana.
    {
        let transport = err(StdHttpTransport::new(&cfg.base_url))?;
        // Sin cabeceras de firma (solo bearer) → 401 MT_UNAUTHENTICATED.
        let (status, _r) =
            err(transport.post_bearer("/v1/evidence/records", b"{}", &client.tenant_credential))?;
        assert_eq!(status, 401, "sin firma no rechazado como 401");

        // Petición firmada dos veces con el MISMO nonce: la segunda es
        // replay (el nonce se registra tras verificar la firma, aunque el
        // cuerpo luego falle esquema).
        let body = b"{}".to_vec();
        let signer = adapter.attester_signer();
        let timestamp = iso_from_unix_ms(now_unix_ms());
        let nonce = "nonce-replay-probe-1".to_string();
        let signature = err(signer.sign_http_request(
            &adapter.attester_key_id,
            "POST",
            "/v1/evidence/records",
            &body,
            &timestamp,
            &nonce,
            "idem-replay-probe",
        ))?;
        let headers = SignedHeaders {
            key_id: adapter.attester_key_id.clone(),
            timestamp: timestamp.clone(),
            nonce,
            idempotency_key: "idem-replay-probe".to_string(),
            signature_b64u: signature,
        };
        let (_s1, _r1) = err(transport.post_signed("/v1/evidence/records", &body, &headers))?;
        let (s2, r2) = err(transport.post_signed("/v1/evidence/records", &body, &headers))?;
        let text2 = String::from_utf8_lossy(&r2).to_string();
        assert!(
            s2 == 409 && text2.contains("MT_REPLAY_DETECTED"),
            "replay no detectado: HTTP {s2} {text2}"
        );

        // Fuera de ventana (timestamp de hace 10 minutos) → MT_REQUEST_EXPIRED.
        let old_ts = iso_from_unix_ms(now_unix_ms() - 600_000);
        let sig_old = err(signer.sign_http_request(
            &adapter.attester_key_id,
            "POST",
            "/v1/evidence/records",
            &body,
            &old_ts,
            "nonce-window-probe-1",
            "idem-window-probe",
        ))?;
        let headers_old = SignedHeaders {
            key_id: adapter.attester_key_id.clone(),
            timestamp: old_ts,
            nonce: "nonce-window-probe-1".to_string(),
            idempotency_key: "idem-window-probe".to_string(),
            signature_b64u: sig_old,
        };
        let (s3, r3) = err(transport.post_signed("/v1/evidence/records", &body, &headers_old))?;
        let text3 = String::from_utf8_lossy(&r3).to_string();
        assert!(
            text3.contains("MT_REQUEST_EXPIRED"),
            "fuera de ventana no rechazado: HTTP {s3} {text3}"
        );
    }
    Ok(())
}

#[test]
fn d04_aceptacion_c4_completa() -> TestResult {
    let Some(cfg) = load_config() else {
        eprintln!("SKIP: sin JOAN_MT_D04_CONFIG (servidor D04 no levantado)");
        return Ok(());
    };
    let mut adapter = open_adapter(&cfg, "acceptance")?;
    let tenant_id = adapter.tenant_id.clone();
    let case_req = base_case("case-d04-001", &tenant_id);
    let dir = err(tempfile::tempdir())?;
    let store = FileConsumedStore::new(dir.path().join("permits.json"));
    let gate = PermitGate::new(
        service_signature_verifier(adapter.service_public_key()),
        now_unix_ms,
    );
    let judge = MtReceiptJudge {
        anchors: cfg.anchors.clone(),
    };
    let mut archive = JoanEvidenceArchive::new("case-d04-001")?;
    let outcome = {
        let mut client = JoanCaseClient::new(&mut adapter, gate);
        err(client.execute_case(&case_req, &store, &judge, &mut archive))?
    };
    assert_eq!(outcome.final_state, "SETTLED_PAID");
    assert_eq!(outcome.evidence_status, EvidenceStatus::FinalValid);
    err(archive.verify())?;
    assert_eq!(adapter.settlement_count(), 1);

    // Reejecutar el mismo caso (misma clave) no duplica la liquidación.
    let gate2 = PermitGate::new(
        service_signature_verifier(adapter.service_public_key()),
        now_unix_ms,
    );
    let mut archive2 = JoanEvidenceArchive::new("case-d04-001")?;
    let outcome2 = {
        let mut client2 = JoanCaseClient::new(&mut adapter, gate2);
        err(client2.execute_case(&case_req, &store, &judge, &mut archive2))?
    };
    assert_eq!(outcome2.final_state, "SETTLED_PAID");
    assert_eq!(adapter.settlement_count(), 1);

    // §3.6: volcar paquete + anclas + juicio Rust para el juez TS.
    if let Ok(shared) = std::env::var("JOAN_MT_SHARED_DIR") {
        let shared = PathBuf::from(shared);
        err(std::fs::create_dir_all(&shared))?;
        let package = err(adapter.fetch_receipt_package("case-d04-001"))?
            .ok_or_else(|| "sin paquete exportable".to_string())?;
        err(std::fs::write(shared.join("paquete.json"), &package))?;
        let anchors_json = serde_json::json!({
            "constitution_fingerprint": cfg.anchors.constitution_fingerprint,
            "genesis_hash": cfg.anchors.genesis_hash,
            "initial_manifest_hash": cfg.anchors.initial_manifest_hash,
            "current_manifest_hash": cfg.anchors.current_manifest_hash,
        });
        err(std::fs::write(
            shared.join("anclas.json"),
            err(serde_json::to_vec_pretty(&anchors_json))?,
        ))?;
        let judgment = outcome
            .judgment_json
            .clone()
            .ok_or_else(|| "sin juicio en el desenlace".to_string())?;
        err(std::fs::write(shared.join("juicio-rust.json"), judgment))?;
    }
    Ok(())
}

#[test]
fn d04_intencion_forjada_cero_registros() -> TestResult {
    let Some(cfg) = load_config() else {
        eprintln!("SKIP: sin JOAN_MT_D04_CONFIG (servidor D04 no levantado)");
        return Ok(());
    };
    let mut adapter = open_adapter(&cfg, "forged")?;
    // Sobre firmado por OTRA clave de agente (J7-09): debe morir en la
    // verificación local del adaptador, con CERO registros creados.
    let req = PermitRequest {
        tenant_id: adapter.tenant_id.clone(),
        agent_id: "a1".to_string(),
        recipient: "ext-alice".to_string(),
        amount_minor: "250".to_string(),
        currency: "USD".to_string(),
        provider: "fake-provider".to_string(),
    };
    let forged = {
        let envelope = adapter.build_signed_intent("case-forged-1", "reservation-1", &req);
        // Sustituir la clave del agente por una ajena y re-firmar con ella:
        // la clave no es la registrada → AGENT_SIGNATURE_INVALID.
        let other = MlDsa87Keypair::from_seed(&[99u8; 32]);
        let intent = envelope
            .get("intent")
            .cloned()
            .ok_or_else(|| "sobre sin intent".to_string())?;
        let sig = joan_mt_verify::prims::b64_encode_url(
            &other.sign(&err(joan_mt_verify::json::canonical_bytes(&intent))?),
        );
        JsonValue::object(vec![
            ("intent".to_string(), intent),
            ("signature_b64u".to_string(), JsonValue::string(&sig)),
            (
                "agent_public_key".to_string(),
                JsonValue::string(&other.public_key_spki_b64()),
            ),
        ])
    };
    let op = OperationSubmission {
        settlement_id: "case-forged-1".to_string(),
        idempotency_key: "case-forged-1".to_string(),
        permit_ref: "reservation-1".to_string(),
    };
    let result = adapter.submit_signed_intent(&op, &forged, &req);
    assert_eq!(
        result.map_err(|e: EnterpriseError| e.code().to_string()),
        Err("AGENT_SIGNATURE_INVALID".to_string())
    );
    assert_eq!(adapter.settlement_count(), 0);
    // Y el registro derivado jamás existió en el servidor.
    let record_id = joan_node::mt_client::d04_adapter::derive_record_id("case-forged-1");
    let lookup = adapter.client().get_record(&record_id);
    assert!(
        lookup.is_err(),
        "existe un registro de la intención forjada"
    );
    Ok(())
}

#[test]
fn d04_idempotencia_http_mismo_sobre_mismo_registro() -> TestResult {
    let Some(cfg) = load_config() else {
        eprintln!("SKIP: sin JOAN_MT_D04_CONFIG (servidor D04 no levantado)");
        return Ok(());
    };
    let mut adapter = open_adapter(&cfg, "idem")?;
    let req = PermitRequest {
        tenant_id: adapter.tenant_id.clone(),
        agent_id: "a1".to_string(),
        recipient: "ext-alice".to_string(),
        amount_minor: "250".to_string(),
        currency: "USD".to_string(),
        provider: "fake-provider".to_string(),
    };
    let envelope = adapter.build_signed_intent("case-idem-1", "reservation-1", &req);
    let op = OperationSubmission {
        settlement_id: "case-idem-1".to_string(),
        idempotency_key: "case-idem-1".to_string(),
        permit_ref: "reservation-1".to_string(),
    };
    let first = err(adapter.submit_signed_intent(&op, &envelope, &req))?;
    assert!(!first.duplicate);
    let second = err(adapter.submit_signed_intent(&op, &envelope, &req))?;
    assert!(second.duplicate);
    assert_eq!(adapter.settlement_count(), 1);
    // Exportación + juicio local del paquete exportado: VALID con anclas.
    let package = err(adapter.fetch_receipt_package("case-idem-1"))?
        .ok_or_else(|| "sin paquete".to_string())?;
    let judgment =
        joan_mt_verify::verify_package(&package, &joan_mt_verify::StandardPrimitives, &cfg.anchors);
    assert_eq!(judgment.verdict, joan_mt_verify::Verdict::Valid);
    Ok(())
}
