//! Puerta de permisos JOAN (puerto fiel de permit-gate.mjs del adaptador
//! M5, ESPEC §3 P-1/P-2): el permiso se consume UNA vez y solo tras pasar
//! validación completa (firma del servicio, expiración, ligadura exacta de
//! destinatario/proveedor/moneda/importe).
//!
//! Orden de validación (el del JS, porque las baterías lo miden):
//! objeto → campo desconocido → format → ALLOW → `single_use` → firma del
//! servicio → expiración → destinatario → proveedor → moneda → importe
//! (importe < querido ⇒ `MT_BUDGET_EXCEEDED`; importe != querido ⇒
//! `MT_CAPABILITY_DENIED`, ligadura exacta). Los importes se comparan como
//! enteros decimales arbitrarios (semántica `BigInt`), sin pasar por f64/i128.

use std::collections::BTreeSet;

use super::{EnterpriseError, Permit};

/// Campos cerrados del `PolicyPermit`.
pub const PERMIT_FIELDS: [&str; 14] = [
    "format",
    "reservation_id",
    "tenant_id",
    "agent_id",
    "recipient",
    "amount_minor",
    "currency",
    "provider",
    "single_use",
    "issued_at",
    "expires_at",
    "policy_version",
    "decision",
    "service_signature",
];

/// Operación que el caso quiere ejecutar (ligadura esperada).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedOperation {
    /// Destinatario esperado.
    pub recipient: String,
    /// Proveedor esperado.
    pub provider: String,
    /// Moneda esperada.
    pub currency: String,
    /// Importe esperado en unidades menores (entero en texto).
    pub amount_minor: String,
}

/// Almacén de permisos consumidos (persistente: reiniciar no resucita
/// permisos — batería B06).
pub trait ConsumedStore {
    /// Carga el conjunto de `reservation_id` consumidos.
    ///
    /// # Errors
    /// Cadena de error del almacén.
    fn load(&self) -> Result<BTreeSet<String>, String>;
    /// Guarda el conjunto completo.
    ///
    /// # Errors
    /// Cadena de error del almacén.
    fn save(&self, consumed: &BTreeSet<String>) -> Result<(), String>;
}

/// Almacén de consumidos en fichero JSON (array ordenado; escritura
/// atómica por rename, como el adaptador JS).
pub struct FileConsumedStore {
    path: std::path::PathBuf,
}

impl FileConsumedStore {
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

impl ConsumedStore for FileConsumedStore {
    fn load(&self) -> Result<BTreeSet<String>, String> {
        if !self.path.exists() {
            return Ok(BTreeSet::new());
        }
        let text = std::fs::read_to_string(&self.path).map_err(|e| e.to_string())?;
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let Some(array) = value.as_array() else {
            return Err("fichero de consumidos sin forma de array".to_string());
        };
        let mut out = BTreeSet::new();
        for item in array {
            let Some(s) = item.as_str() else {
                return Err("fichero de consumidos con elemento no textual".to_string());
            };
            out.insert(s.to_string());
        }
        Ok(out)
    }

    fn save(&self, consumed: &BTreeSet<String>) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let array: Vec<serde_json::Value> = consumed
            .iter()
            .map(|s| serde_json::Value::String(s.clone()))
            .collect();
        let text =
            serde_json::to_string(&serde_json::Value::Array(array)).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Compara dos enteros decimales (BigInt): devuelve Ordering o `None` si
/// alguno no es un entero decimal con signo opcional.
pub(crate) fn cmp_decimal(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    fn normalize(s: &str) -> Option<(bool, String)> {
        let (neg, digits) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s.strip_prefix('+').unwrap_or(s)),
        };
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let trimmed = digits.trim_start_matches('0');
        let canon = if trimmed.is_empty() { "0" } else { trimmed };
        Some((neg && canon != "0", canon.to_string()))
    }
    let (na, da) = normalize(a)?;
    let (nb, db) = normalize(b)?;
    if na != nb {
        return Some(if na {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        });
    }
    let by_len = da.len().cmp(&db.len());
    let ord = if by_len == std::cmp::Ordering::Equal {
        da.cmp(&db)
    } else {
        by_len
    };
    Some(if na { ord.reverse() } else { ord })
}

/// Puerta de permisos con verificador de firma inyectado (la clave pública
/// del servicio vive en la configuración del gate, como en el JS) y reloj
/// inyectable.
pub struct PermitGate<V: Fn(&Permit) -> bool> {
    verify_service_signature: V,
    now_ms: Box<dyn Fn() -> i64>,
}

impl<V: Fn(&Permit) -> bool> PermitGate<V> {
    /// Puerta con verificador y reloj (milisegundos Unix).
    pub fn new(verify_service_signature: V, now_ms: impl Fn() -> i64 + 'static) -> Self {
        Self {
            verify_service_signature,
            now_ms: Box::new(now_ms),
        }
    }

    /// Validación completa del permiso contra la operación esperada.
    /// `fields` = los campos presentes en el permiso TAL COMO LLEGÓ (la
    /// comprobación de campo desconocido corre sobre la llegada, antes de
    /// cualquier otra cosa, como en el JS).
    ///
    /// # Errors
    /// `EnterpriseError` con el código exacto de la batería (orden JS).
    pub fn validate(
        &self,
        permit: &Permit,
        fields: &[String],
        expected: &ExpectedOperation,
    ) -> Result<(), EnterpriseError> {
        let denied = |m: &str| EnterpriseError::CapabilityDenied(m.to_string());
        for field in fields {
            if !PERMIT_FIELDS.contains(&field.as_str()) {
                return Err(denied(&format!("campo desconocido en el permiso: {field}")));
            }
        }
        if permit.format != "MT-POLICY-PERMIT-1" {
            return Err(denied("format de permiso no soportado"));
        }
        if permit.decision != "ALLOW" {
            return Err(denied("el permiso no es ALLOW"));
        }
        if !permit.single_use {
            return Err(denied("el permiso no es de un solo uso"));
        }
        if !(self.verify_service_signature)(permit) {
            return Err(EnterpriseError::SignatureInvalid(
                "firma del servicio inválida".to_string(),
            ));
        }
        let expires_ms = super::unix_ms_from_iso(&permit.expires_at)
            .ok_or_else(|| denied("expires_at no parseable"))?;
        if expires_ms <= (self.now_ms)() {
            return Err(denied("permiso expirado"));
        }
        if permit.recipient != expected.recipient {
            return Err(denied("destinatario no ligado"));
        }
        if permit.provider != expected.provider {
            return Err(denied("proveedor no ligado"));
        }
        if permit.currency != expected.currency {
            return Err(denied("moneda no ligada"));
        }
        let cmp = cmp_decimal(&permit.amount_minor, &expected.amount_minor)
            .ok_or_else(|| denied("importe no entero"))?;
        match cmp {
            std::cmp::Ordering::Less => {
                return Err(EnterpriseError::BudgetExceeded(
                    "el permiso cubre menos que la operación".to_string(),
                ));
            }
            std::cmp::Ordering::Greater => {
                return Err(denied("importe no ligado exactamente"));
            }
            std::cmp::Ordering::Equal => {}
        }
        Ok(())
    }

    /// Valida y consume en el acto (insertar + persistir): un permiso que
    /// falla no se consume; uno consumido jamás se reutiliza.
    ///
    /// # Errors
    /// El error de validación, `MT_PERMIT_ALREADY_CONSUMED` si ya se usó, o
    /// `MT_ENTERPRISE_UNAVAILABLE` si la persistencia falla.
    pub fn assert_usable_and_consume(
        &self,
        permit: &Permit,
        fields: &[String],
        expected: &ExpectedOperation,
        store: &dyn ConsumedStore,
    ) -> Result<(), EnterpriseError> {
        self.validate(permit, fields, expected)?;
        let mut consumed = store.load().map_err(EnterpriseError::Unavailable)?;
        if consumed.contains(&permit.reservation_id) {
            return Err(EnterpriseError::PermitAlreadyConsumed(format!(
                "permiso ya consumido: {}",
                permit.reservation_id
            )));
        }
        consumed.insert(permit.reservation_id.clone());
        store
            .save(&consumed)
            .map_err(EnterpriseError::Unavailable)?;
        Ok(())
    }

    /// ¿El permiso ya fue consumido?
    ///
    /// # Errors
    /// `EnterpriseError::Unavailable` si el almacén falla.
    pub fn is_consumed(
        &self,
        reservation_id: &str,
        store: &dyn ConsumedStore,
    ) -> Result<bool, EnterpriseError> {
        Ok(store
            .load()
            .map_err(EnterpriseError::Unavailable)?
            .contains(reservation_id))
    }
}
