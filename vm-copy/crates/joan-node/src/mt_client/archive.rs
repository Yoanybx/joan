//! Archivo del recibo juzgado como evidencia JOAN (Paso 4 del paquete):
//! el paquete extranjero y su juicio local entran en el grafo de
//! evidencia del caso (joan-evidence) como ítems referenciados por
//! huella, con la relación `DerivedFrom` juicio → paquete. El grafo se
//! verifica tras cada archivo: un recibo solo sostiene la transición del
//! caso a `EvidenceLocked` si su juicio archivado es VALID.

use std::time::{SystemTime, UNIX_EPOCH};

use joan_canonical::{Digest, digest_bytes};

fn digest(domain: &str, bytes: &[u8]) -> Result<Digest, String> {
    digest_bytes(domain, bytes).map_err(|e| e.to_string())
}
use joan_evidence::{
    Confidentiality, EvidenceGraph, EvidenceItem, EvidenceMutation, EvidenceMutationRequest,
    EvidenceRelation, EvidenceRelationKind, EvidenceVerification, create_evidence_graph,
    mutate_evidence, verify_evidence_graph,
};

use super::case_client::EvidenceArchive;

/// Archivo de evidencia respaldado por un `EvidenceGraph` de joan-evidence.
pub struct JoanEvidenceArchive {
    graph: EvidenceGraph,
    counter: u64,
}

impl JoanEvidenceArchive {
    /// Archivo nuevo para el caso dado.
    ///
    /// # Errors
    /// Cadena de error de joan-evidence.
    pub fn new(case_id: &str) -> Result<Self, String> {
        let graph = create_evidence_graph(case_id).map_err(|e| e.to_string())?;
        Ok(Self { graph, counter: 0 })
    }

    /// El grafo actual (para verificación e inspección).
    #[must_use]
    pub fn graph(&self) -> &EvidenceGraph {
        &self.graph
    }

    /// ¿El grafo verifica íntegro?
    ///
    /// # Errors
    /// Cadena de error de joan-evidence.
    pub fn verify(&self) -> Result<(), String> {
        verify_evidence_graph(&self.graph).map_err(|e| e.to_string())
    }

    fn mutate(&mut self, case_id: &str, mutation: EvidenceMutation) -> Result<(), String> {
        self.counter += 1;
        let request = EvidenceMutationRequest {
            schema: "joan.evidence-mutation-request.v0".to_string(),
            expected_graph_root: self.graph.graph_root.clone(),
            expected_revision: self.graph.revision,
            actor_id: "joan-mt-client".to_string(),
            authority_ref: digest("joan.mt-foreign-receipt.authority.v1", case_id.as_bytes())?,
            idempotency_key: format!("mt-archive-{case_id}-{}", self.counter),
            mutation,
        };
        let (graph, _receipt) =
            mutate_evidence(&self.graph, &request).map_err(|e| e.to_string())?;
        self.graph = graph;
        Ok(())
    }
}

fn verdict_of(judgment_json: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(judgment_json).ok()?;
    value
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

fn package_source(package_bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(package_bytes);
    if text.contains("\"MT-ATTESTATION-PROOF-1\"") {
        "MT-ATTESTATION-PROOF-1".to_string()
    } else if text.contains("\"MT-BRIDGE-PROOF-1\"") {
        "MT-BRIDGE-PROOF-1".to_string()
    } else {
        "MT-FOREIGN-RECEIPT".to_string()
    }
}

fn now_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl EvidenceArchive for JoanEvidenceArchive {
    fn archive_foreign_receipt(
        &mut self,
        case_id: &str,
        package_bytes: &[u8],
        judgment_json: &str,
    ) -> Result<(), String> {
        let verdict = verdict_of(judgment_json).unwrap_or_else(|| "NOT_VERIFIABLE".to_string());
        let verification = match verdict.as_str() {
            "VALID" => EvidenceVerification::Verified,
            "INVALID" => EvidenceVerification::Rejected,
            _ => EvidenceVerification::Unverified,
        };
        let n = self.counter + 1;
        let package_id = format!("mt-receipt-{case_id}-{n}");
        let judgment_id = format!("mt-judgment-{case_id}-{n}");
        let acquired = now_epoch_seconds();
        self.mutate(
            case_id,
            EvidenceMutation::AddItem {
                item: EvidenceItem {
                    evidence_id: package_id.clone(),
                    issuer_id: "OMTIVO".to_string(),
                    content_digest: digest("joan.mt-foreign-receipt.v1", package_bytes)?,
                    source: package_source(package_bytes),
                    acquired_at_epoch_seconds: acquired,
                    content_type: "application/json".to_string(),
                    relevance_code: "MT-RECEIPT".to_string(),
                    confidentiality: Confidentiality::Public,
                    verification,
                },
            },
        )?;
        self.mutate(
            case_id,
            EvidenceMutation::AddItem {
                item: EvidenceItem {
                    evidence_id: judgment_id.clone(),
                    issuer_id: "JOAN-LOCAL-JUDGE".to_string(),
                    content_digest: digest("joan.mt-local-judgment.v1", judgment_json.as_bytes())?,
                    source: "joan-mt-verify".to_string(),
                    acquired_at_epoch_seconds: acquired,
                    content_type: "application/json".to_string(),
                    relevance_code: "MT-JUDGMENT".to_string(),
                    confidentiality: Confidentiality::Public,
                    verification,
                },
            },
        )?;
        self.mutate(
            case_id,
            EvidenceMutation::AddRelation {
                relation: EvidenceRelation {
                    relation_id: format!("mt-judgment-of-{case_id}-{n}"),
                    from_evidence_id: judgment_id,
                    to_evidence_id: package_id,
                    kind: EvidenceRelationKind::DerivedFrom,
                },
            },
        )?;
        self.verify()
    }
}
