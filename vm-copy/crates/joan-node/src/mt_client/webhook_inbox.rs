//! Bandeja de webhooks firmados (puerto fiel de webhook-inbox.mjs del
//! adaptador M5, ESPEC §3 P-4; añade persistencia en fichero):
//! verificación ML-DSA-87 ANTES de parsear; la identidad de un evento es
//! (`event_seq`, `event_hash`); duplicados de transporte no se reaplican;
//! un cuerpo manipulado no es evento.

use std::collections::BTreeMap;

/// Evento extraído de un sobre ya verificado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookEvent {
    /// Secuencia global del evento.
    pub event_seq: u64,
    /// Huella encadenada del evento.
    pub event_hash: String,
    /// Tema del evento.
    pub topic: String,
}

/// Resultado de recibir una entrega.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveOutcome {
    /// Evento nuevo aplicado.
    Applied,
    /// Evento ya aplicado (duplicado de transporte).
    Duplicate,
    /// Entrega inválida (firma, formato o persistencia), con el motivo.
    Invalid(String),
}

/// Verificador inyectado (la implementación real vive en joan-mt-verify).
pub trait DeliveryVerifier {
    /// ¿La firma cubre exactamente estos bytes del cuerpo?
    fn verify(&self, public_key_b64: &str, body: &[u8], signature_b64: &str) -> bool;
}

/// Registro de un evento aplicado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedRecord {
    /// Tema del evento.
    pub topic: String,
    /// Marca de aplicación (ISO-8601).
    pub applied_at: String,
}

/// Almacén de eventos aplicados (persistente).
pub trait InboxStore {
    /// Carga el mapa de eventos aplicados.
    ///
    /// # Errors
    /// Cadena de error del almacén.
    fn load(&self) -> Result<BTreeMap<String, AppliedRecord>, String>;
    /// Guarda el mapa completo.
    ///
    /// # Errors
    /// Cadena de error del almacén.
    fn save(&self, applied: &BTreeMap<String, AppliedRecord>) -> Result<(), String>;
}

/// Almacén de bandeja en fichero JSON (objeto clave → {topic, `applied_at`};
/// escritura atómica por rename).
pub struct FileInboxStore {
    path: std::path::PathBuf,
}

impl FileInboxStore {
    /// Almacén en la ruta dada.
    #[must_use]
    pub fn new(path: std::path::PathBuf) -> Self {
        Self { path }
    }
    /// Ruta del fichero.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl InboxStore for FileInboxStore {
    fn load(&self) -> Result<BTreeMap<String, AppliedRecord>, String> {
        if !self.path.exists() {
            return Ok(BTreeMap::new());
        }
        let text = std::fs::read_to_string(&self.path).map_err(|e| e.to_string())?;
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let Some(object) = value.as_object() else {
            return Err("fichero de bandeja sin forma de objeto".to_string());
        };
        let mut out = BTreeMap::new();
        for (key, record) in object {
            let topic = record
                .get("topic")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "registro de bandeja sin topic".to_string())?
                .to_string();
            let applied_at = record
                .get("applied_at")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "registro de bandeja sin applied_at".to_string())?
                .to_string();
            out.insert(key.clone(), AppliedRecord { topic, applied_at });
        }
        Ok(out)
    }

    fn save(&self, applied: &BTreeMap<String, AppliedRecord>) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut object = serde_json::Map::new();
        for (key, record) in applied {
            object.insert(
                key.clone(),
                serde_json::json!({ "topic": record.topic, "applied_at": record.applied_at }),
            );
        }
        let text =
            serde_json::to_string(&serde_json::Value::Object(object)).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Extracción del evento de un sobre ya verificado criptográficamente
/// (parseo lenient del juez: la firma cubre los bytes exactos; la
/// extracción solo lee `event_seq/event_hash/topic` tras comprobar el
/// formato del sobre).
fn extract_event(body_text: &str) -> Option<WebhookEvent> {
    let value = joan_mt_verify::json::parse_json(body_text).ok()?;
    let format = value.get("format")?.as_str()?;
    if format != "MT-WEBHOOK-DELIVERY-1" {
        return None;
    }
    let event = value.get("event")?;
    let seq = event.get("event_seq")?.as_safe_int()?;
    if seq < 0 {
        return None;
    }
    let hash = event.get("event_hash")?.as_str()?;
    let topic = event.get("topic")?.as_str()?;
    Some(WebhookEvent {
        event_seq: seq as u64,
        event_hash: hash,
        topic,
    })
}

/// Bandeja con clave pública del emisor fijada por configuración.
pub struct WebhookInbox<V: DeliveryVerifier> {
    public_key_b64: String,
    verifier: V,
    now_iso: Box<dyn Fn() -> String>,
}

impl<V: DeliveryVerifier> WebhookInbox<V> {
    /// Bandeja con su verificador y un reloj ISO-8601 inyectable.
    pub fn new(
        public_key_b64: String,
        verifier: V,
        now_iso: impl Fn() -> String + 'static,
    ) -> Self {
        Self {
            public_key_b64,
            verifier,
            now_iso: Box::new(now_iso),
        }
    }

    /// Clave de identidad de un evento: "{seq}:{hash}".
    #[must_use]
    pub fn event_key(event: &WebhookEvent) -> String {
        format!("{}:{}", event.event_seq, event.event_hash)
    }

    /// Recibe una entrega: verifica, extrae, deduplica y persiste.
    ///
    /// # Errors
    /// Nunca: el resultado es el propio `ReceiveOutcome`.
    pub fn receive(
        &self,
        body_text: &str,
        signature_b64: &str,
        store: &dyn InboxStore,
    ) -> ReceiveOutcome {
        if !self
            .verifier
            .verify(&self.public_key_b64, body_text.as_bytes(), signature_b64)
        {
            return ReceiveOutcome::Invalid(
                "firma de la entrega inválida (o sobre manipulado)".to_string(),
            );
        }
        let Some(event) = extract_event(body_text) else {
            return ReceiveOutcome::Invalid("sobre sin evento válido".to_string());
        };
        let key = Self::event_key(&event);
        let mut applied = match store.load() {
            Ok(map) => map,
            Err(e) => return ReceiveOutcome::Invalid(format!("MT_INBOX_PERSISTENCE_FAILED: {e}")),
        };
        if applied.contains_key(&key) {
            return ReceiveOutcome::Duplicate;
        }
        applied.insert(
            key.clone(),
            AppliedRecord {
                topic: event.topic.clone(),
                applied_at: (self.now_iso)(),
            },
        );
        if let Err(e) = store.save(&applied) {
            return ReceiveOutcome::Invalid(format!("MT_INBOX_PERSISTENCE_FAILED: {e}"));
        }
        ReceiveOutcome::Applied
    }

    /// ¿El evento ya se aplicó?
    ///
    /// # Errors
    /// Cadena de error del almacén.
    pub fn has_applied(
        &self,
        event: &WebhookEvent,
        store: &dyn InboxStore,
    ) -> Result<bool, String> {
        Ok(store.load()?.contains_key(&Self::event_key(event)))
    }
}

/// Verificador real de entregas (delega en joan-mt-verify).
pub struct MtDeliveryVerifier;

impl DeliveryVerifier for MtDeliveryVerifier {
    fn verify(&self, public_key_b64: &str, body: &[u8], signature_b64: &str) -> bool {
        joan_mt_verify::verify_webhook_delivery(
            body,
            signature_b64,
            public_key_b64,
            &joan_mt_verify::StandardPrimitives,
        )
    }
}
