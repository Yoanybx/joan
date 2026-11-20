//! Cliente empresarial MT del lado JOAN (ESPEC §2; contrato real D04).
//!
//! Contrato real (million-tower/src/enterprise-server.ts):
//! - Sobres {`request_id`, `tenant_id`, `chain_id`, `network_id:"TESTNET`",
//!   `schema_version:"mt.enterprise.v1`", status, `generated_at`, data, errors[]}.
//! - El tenant se deriva de la identidad autenticada, NUNCA de un encabezado.
//! - Escrituras firmadas §15.3 con ventana de 120 s, nonce único e
//!   Idempotency-Key; idempotencia §19 (misma clave+huella => respuesta
//!   original; misma clave+otra huella => `MT_IDEMPOTENCY_KEY_REUSE`).
//! - La exportación devuelve el paquete MT-ATTESTATION-PROOF-1 crudo.
//! - POST /v1/verify-jobs es verificación ALOJADA («OMTIVO-hosted
//!   verification — not independent»): contraste opcional, NUNCA juez.
//!
//! Transporte: HTTP/1.1 sobre `std::net` (la ventana D04 es local/testnet;
//! el TLS de producción queda fuera de esta ventana y el transporte lo
//! declara: una base `https://` devuelve `MT_ENTERPRISE_UNAVAILABLE`, nunca
//! degrada a texto plano). La biblioteca no se engancha al CLI: los
//! comandos Genesis no ganan red (regla del repo).

pub mod archive;
pub mod case_client;
pub mod d04_adapter;
pub mod fake;
pub mod permit_gate;
pub mod webhook_inbox;

use std::fmt;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use joan_mt_verify::json::{JsonValue, canonical_bytes};
use joan_mt_verify::prims::{MlDsa87Keypair, b64_encode_url, h_mt, mt_dual_1024};

/// Versión del sobre de la API empresarial.
pub const SCHEMA_VERSION: &str = "mt.enterprise.v1";
/// Etiqueta obligatoria de la verificación alojada (nunca un juez).
pub const HOSTED_EVALUATOR_LABEL: &str = "OMTIVO-hosted verification — not independent";
/// Ventana máxima de la petición firmada §15.3, en milisegundos.
pub const REQUEST_MAX_SKEW_MS: i64 = 120_000;
/// Contexto del mensaje de petición §15.3.
pub const HTTP_REQUEST_CONTEXT: &str = "MT-HTTP-REQUEST-V1";

/// Error nombrado del cliente empresarial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnterpriseError {
    /// Superficie aún no construida (permiso/pago/liquidación de la espec
    /// C-1/C-2 no son rutas de D04): la ausencia nunca autoriza.
    NotImplemented(&'static str),
    /// Plataforma indisponible: JOAN encola y NO ejecuta a ciegas.
    Unavailable(String),
    /// `MT_CAPABILITY_DENIED`.
    CapabilityDenied(String),
    /// `MT_BUDGET_EXCEEDED`.
    BudgetExceeded(String),
    /// `MT_PERMIT_ALREADY_CONSUMED`.
    PermitAlreadyConsumed(String),
    /// `AGENT_SIGNATURE_INVALID`.
    SignatureInvalid(String),
    /// `MT_IDEMPOTENCY_KEY_REUSE`.
    IdempotencyKeyReuse(String),
    /// `MT_REPLAY_DETECTED`.
    ReplayDetected(String),
    /// `MT_REQUEST_EXPIRED`.
    RequestExpired(String),
    /// Error devuelto por el servidor, con su código estable MT_*.
    Server {
        /// Código MT_* del sobre de error.
        code: String,
        /// Mensaje del servidor.
        message: String,
        /// ¿Es reintentable según el servidor?
        retryable: bool,
    },
    /// El sobre de respuesta no cumple el contrato (forma inesperada).
    MalformedEnvelope(String),
}

impl EnterpriseError {
    /// Código estable del error.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::NotImplemented(_) => "MT_ENTERPRISE_NOT_IMPLEMENTED",
            Self::Unavailable(_) => "MT_ENTERPRISE_UNAVAILABLE",
            Self::CapabilityDenied(_) => "MT_CAPABILITY_DENIED",
            Self::BudgetExceeded(_) => "MT_BUDGET_EXCEEDED",
            Self::PermitAlreadyConsumed(_) => "MT_PERMIT_ALREADY_CONSUMED",
            Self::SignatureInvalid(_) => "AGENT_SIGNATURE_INVALID",
            Self::IdempotencyKeyReuse(_) => "MT_IDEMPOTENCY_KEY_REUSE",
            Self::ReplayDetected(_) => "MT_REPLAY_DETECTED",
            Self::RequestExpired(_) => "MT_REQUEST_EXPIRED",
            Self::Server { code, .. } => code,
            Self::MalformedEnvelope(_) => "MT_VALIDATION_ERROR",
        }
    }
}
impl fmt::Display for EnterpriseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.code(), self)
    }
}
impl std::error::Error for EnterpriseError {}

/* ------------------------------------------------------------------ */
/* Tiempo (ISO-8601 UTC con milisegundos, sin dependencias)            */
/* ------------------------------------------------------------------ */

/// Milisegundos Unix actuales.
#[must_use]
pub fn now_unix_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Formatea milisegundos Unix como ISO-8601 UTC con milisegundos
/// (`2026-11-08T04:37:00.123Z`), la forma que `Date.parse` acepta.
#[must_use]
pub fn iso_from_unix_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let (y, mo, d) = civil_from_days(days);
    let hh = rem / 3_600_000;
    let mm = (rem % 3_600_000) / 60_000;
    let ss = (rem % 60_000) / 1000;
    let mmm = rem % 1000;
    format!("{y:04}-{mo:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{mmm:03}Z")
}

/// Parsea ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS(.sss)?Z`) a milisegundos
/// Unix; `None` si la forma o la fecha no son válidas (espejo de
/// `Date.parse` devolviendo NaN para la puerta de permisos).
#[must_use]
pub fn unix_ms_from_iso(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 && b.len() != 24 {
        return None;
    }
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let shape = digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && b.get(4) == Some(&b'-')
        && digit(5)
        && digit(6)
        && b.get(7) == Some(&b'-')
        && digit(8)
        && digit(9)
        && b.get(10) == Some(&b'T')
        && digit(11)
        && digit(12)
        && b.get(13) == Some(&b':')
        && digit(14)
        && digit(15)
        && b.get(16) == Some(&b':')
        && digit(17)
        && digit(18);
    if !shape {
        return None;
    }
    let frac_ms: i64 = if b.len() == 24 {
        if b.get(19) != Some(&b'.')
            || !digit(20)
            || !digit(21)
            || !digit(22)
            || b.get(23) != Some(&b'Z')
        {
            return None;
        }
        s[20..23].parse().ok()?
    } else {
        if b.get(19) != Some(&b'Z') {
            return None;
        }
        0
    };
    let num = |from: usize, len: usize| -> Option<i64> { s[from..from + len].parse().ok() };
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hh, mm, ss) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&mo) || hh >= 24 || mm >= 60 || ss >= 60 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d < 1 || d > days_in_month[(mo - 1) as usize] {
        return None;
    }
    let days = days_from_civil(y, mo as u32, d as u32);
    Some(days * 86_400_000 + hh * 3_600_000 + mm * 60_000 + ss * 1000 + frac_ms)
}

/// Nonce aleatorio (16 bytes de /dev/urandom en hex) para §15.3.
#[must_use]
pub fn random_nonce() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    if buf.iter().all(|b| *b == 0) {
        // Sin fuente de azar disponible: mezcla el reloj con el pid
        // (degradado declarado; el servidor rechaza nonces repetidos).
        let mix = (now_unix_ms() as u64) ^ u64::from(std::process::id()).rotate_left(17);
        buf[..8].copy_from_slice(&mix.to_be_bytes());
        buf[8..].copy_from_slice(&(mix ^ 0xa5a5_a5a5_a5a5_a5a5).to_be_bytes());
    }
    let mut out = String::with_capacity(32);
    for b in &buf {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/* ------------------------------------------------------------------ */
/* Transporte                                                          */
/* ------------------------------------------------------------------ */

/// Cabeceras de una petición firmada §15.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    /// X-MT-Key-ID.
    pub key_id: String,
    /// X-MT-Timestamp (ISO-8601 UTC).
    pub timestamp: String,
    /// X-MT-Nonce.
    pub nonce: String,
    /// X-MT-Idempotency-Key.
    pub idempotency_key: String,
    /// X-MT-Signature (base64url).
    pub signature_b64u: String,
}

/// Transporte inyectado.
pub trait HttpTransport {
    /// GET con credencial bearer opcional → (estado HTTP, cuerpo).
    ///
    /// # Errors
    /// `EnterpriseError::Unavailable` si el transporte falla.
    fn get(&self, path: &str, bearer: Option<&str>) -> Result<(u16, Vec<u8>), EnterpriseError>;
    /// POST con firma §15.3 → (estado HTTP, cuerpo).
    ///
    /// # Errors
    /// `EnterpriseError::Unavailable` si el transporte falla.
    fn post_signed(
        &self,
        path: &str,
        body: &[u8],
        headers: &SignedHeaders,
    ) -> Result<(u16, Vec<u8>), EnterpriseError>;
    /// POST con credencial bearer → (estado HTTP, cuerpo).
    ///
    /// # Errors
    /// `EnterpriseError::Unavailable` si el transporte falla.
    fn post_bearer(
        &self,
        path: &str,
        body: &[u8],
        bearer: &str,
    ) -> Result<(u16, Vec<u8>), EnterpriseError>;
    /// POST con token de operador (rutas de operador de D04).
    ///
    /// # Errors
    /// `EnterpriseError::Unavailable` si el transporte falla.
    fn post_operator(
        &self,
        path: &str,
        body: &[u8],
        operator_token: &str,
    ) -> Result<(u16, Vec<u8>), EnterpriseError>;
}

/// Transporte HTTP/1.1 sobre TCP (solo `http://`; ver la nota del módulo).
pub struct StdHttpTransport {
    host: String,
    port: u16,
}

impl StdHttpTransport {
    /// Construye desde la URL base (`http://host[:port]`).
    ///
    /// # Errors
    /// `Unavailable` si la base no es una URL http con host.
    pub fn new(base_url: &str) -> Result<Self, EnterpriseError> {
        let rest = base_url.strip_prefix("http://").ok_or_else(|| {
            EnterpriseError::Unavailable(format!(
                "base no http:// (el TLS queda fuera de esta ventana): {base_url}"
            ))
        })?;
        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| {
                    EnterpriseError::Unavailable(format!("puerto inválido en {base_url}"))
                })?,
            ),
            None => (authority.to_string(), 80),
        };
        if host.is_empty() {
            return Err(EnterpriseError::Unavailable(format!(
                "base sin host: {base_url}"
            )));
        }
        Ok(Self { host, port })
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        extra_headers: &[(String, String)],
    ) -> Result<(u16, Vec<u8>), EnterpriseError> {
        let mut stream = TcpStream::connect((self.host.as_str(), self.port)).map_err(|e| {
            EnterpriseError::Unavailable(format!("conexión {}:{}: {e}", self.host, self.port))
        })?;
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| EnterpriseError::Unavailable(e.to_string()))?;
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n",
            self.host, self.port
        );
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(b) = body {
            head.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .and_then(|()| match body {
                Some(b) => stream.write_all(b),
                None => Ok(()),
            })
            .map_err(|e| EnterpriseError::Unavailable(format!("escritura HTTP: {e}")))?;
        let mut raw: Vec<u8> = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| EnterpriseError::Unavailable(format!("lectura HTTP: {e}")))?;
        parse_http_response(&raw)
    }
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), EnterpriseError> {
    let text = String::from_utf8_lossy(raw);
    let (head, body_bytes) = match text.find("\r\n\r\n") {
        Some(at) => (text[..at].to_string(), raw[at + 4..].to_vec()),
        None => {
            return Err(EnterpriseError::Unavailable(
                "respuesta HTTP sin cabecera completa".to_string(),
            ));
        }
    };
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| EnterpriseError::Unavailable("línea de estado HTTP ilegible".to_string()))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse().ok();
            }
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let body = if chunked {
        decode_chunked(&body_bytes)
    } else if let Some(n) = content_length {
        body_bytes.into_iter().take(n).collect()
    } else {
        body_bytes
    };
    Ok((status, body))
}

fn decode_chunked(raw: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut rest = raw;
    loop {
        let Some(nl) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&rest[..nl]).to_string();
        let Ok(size) = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16)
        else {
            break;
        };
        rest = &rest[nl + 2..];
        if size == 0 || rest.len() < size {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    out
}

impl HttpTransport for StdHttpTransport {
    fn get(&self, path: &str, bearer: Option<&str>) -> Result<(u16, Vec<u8>), EnterpriseError> {
        let headers: Vec<(String, String)> = match bearer {
            Some(b) => vec![("Authorization".to_string(), format!("Bearer {b}"))],
            None => Vec::new(),
        };
        self.request("GET", path, None, &headers)
    }

    fn post_signed(
        &self,
        path: &str,
        body: &[u8],
        headers: &SignedHeaders,
    ) -> Result<(u16, Vec<u8>), EnterpriseError> {
        let extra = vec![
            ("X-MT-Key-ID".to_string(), headers.key_id.clone()),
            ("X-MT-Timestamp".to_string(), headers.timestamp.clone()),
            ("X-MT-Nonce".to_string(), headers.nonce.clone()),
            (
                "X-MT-Idempotency-Key".to_string(),
                headers.idempotency_key.clone(),
            ),
            ("X-MT-Signature".to_string(), headers.signature_b64u.clone()),
        ];
        self.request("POST", path, Some(body), &extra)
    }

    fn post_bearer(
        &self,
        path: &str,
        body: &[u8],
        bearer: &str,
    ) -> Result<(u16, Vec<u8>), EnterpriseError> {
        let extra = vec![("Authorization".to_string(), format!("Bearer {bearer}"))];
        self.request("POST", path, Some(body), &extra)
    }

    fn post_operator(
        &self,
        path: &str,
        body: &[u8],
        operator_token: &str,
    ) -> Result<(u16, Vec<u8>), EnterpriseError> {
        let extra = vec![(
            "X-MT-Operator-Token".to_string(),
            operator_token.to_string(),
        )];
        self.request("POST", path, Some(body), &extra)
    }
}

/* ------------------------------------------------------------------ */
/* Firmante §15.3 / PoP §13.3                                          */
/* ------------------------------------------------------------------ */

/// Firma de peticiones inyectada (la clave privada del agente no sale del
/// lado JOAN; la plataforma nunca custodia claves de agente).
pub trait RequestSigner {
    /// Mensaje §15.3: "MT-HTTP-REQUEST-V1" || 0x00 ||
    /// método\nruta\nhuella_cuerpo(MT-DUAL-1024 hex)\ntimestamp\nnonce\nidem
    ///
    /// # Errors
    /// `EnterpriseError` si la firma no se puede producir.
    fn sign_http_request(
        &self,
        key_id: &str,
        method: &str,
        path: &str,
        body: &[u8],
        timestamp: &str,
        nonce: &str,
        idempotency_key: &str,
    ) -> Result<String, EnterpriseError>;
    /// Prueba de posesión al registrar la clave (§13.3): firma ML-DSA-87
    /// sobre los bytes JCS del núcleo MT-KEY-REGISTRATION-1.
    ///
    /// # Errors
    /// `EnterpriseError` si la firma no se puede producir.
    fn sign_key_registration_pop(&self, core_jcs_bytes: &[u8]) -> Result<String, EnterpriseError>;
}

/// Firmante ML-DSA-87 con un par de claves propio.
pub struct MlDsaRequestSigner {
    keypair: MlDsa87Keypair,
}

impl MlDsaRequestSigner {
    /// Firmante desde una semilla de 32 bytes.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            keypair: MlDsa87Keypair::from_seed(seed),
        }
    }

    /// El par de claves (la pública se registra; la privada no sale).
    #[must_use]
    pub fn keypair(&self) -> &MlDsa87Keypair {
        &self.keypair
    }
}

/// Bytes del mensaje §15.3.
#[must_use]
pub fn http_request_message_bytes(
    method: &str,
    path: &str,
    body_digest_hex: &str,
    timestamp: &str,
    nonce: &str,
    idempotency_key: &str,
) -> Vec<u8> {
    let joined =
        format!("{method}\n{path}\n{body_digest_hex}\n{timestamp}\n{nonce}\n{idempotency_key}");
    let mut out = Vec::with_capacity(HTTP_REQUEST_CONTEXT.len() + 1 + joined.len());
    out.extend_from_slice(HTTP_REQUEST_CONTEXT.as_bytes());
    out.push(0);
    out.extend_from_slice(joined.as_bytes());
    out
}

impl RequestSigner for MlDsaRequestSigner {
    fn sign_http_request(
        &self,
        _key_id: &str,
        method: &str,
        path: &str,
        body: &[u8],
        timestamp: &str,
        nonce: &str,
        idempotency_key: &str,
    ) -> Result<String, EnterpriseError> {
        let digest = mt_dual_1024(body, None);
        let msg =
            http_request_message_bytes(method, path, &digest, timestamp, nonce, idempotency_key);
        let sig = self.keypair.sign(&msg);
        if sig.is_empty() {
            return Err(EnterpriseError::SignatureInvalid(
                "firma §15.3 no producida".to_string(),
            ));
        }
        Ok(b64_encode_url(&sig))
    }

    fn sign_key_registration_pop(&self, core_jcs_bytes: &[u8]) -> Result<String, EnterpriseError> {
        let sig = self.keypair.sign(core_jcs_bytes);
        if sig.is_empty() {
            return Err(EnterpriseError::SignatureInvalid(
                "firma PoP no producida".to_string(),
            ));
        }
        Ok(b64_encode_url(&sig))
    }
}

/* ------------------------------------------------------------------ */
/* Sobre de respuesta                                                  */
/* ------------------------------------------------------------------ */

fn parse_envelope(status: u16, body: &[u8]) -> Result<serde_json::Value, EnterpriseError> {
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|e| {
        EnterpriseError::MalformedEnvelope(format!("respuesta no JSON ({status}): {e}"))
    })?;
    if value.get("status").and_then(serde_json::Value::as_str) == Some("ERROR") {
        let first = value
            .get("errors")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let code = first
            .get("code")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("MT_INTERNAL")
            .to_string();
        let message = first
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let retryable = first
            .get("retryable")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        return Err(match code.as_str() {
            "MT_REQUEST_EXPIRED" => EnterpriseError::RequestExpired(message),
            "MT_REPLAY_DETECTED" => EnterpriseError::ReplayDetected(message),
            "MT_IDEMPOTENCY_KEY_REUSE" => EnterpriseError::IdempotencyKeyReuse(message),
            "MT_SIGNATURE_INVALID" => EnterpriseError::SignatureInvalid(message),
            _ => EnterpriseError::Server {
                code,
                message,
                retryable,
            },
        });
    }
    if status >= 400 {
        return Err(EnterpriseError::Server {
            code: format!("HTTP_{status}"),
            message: String::from_utf8_lossy(body).into_owned(),
            retryable: status >= 500,
        });
    }
    Ok(value)
}

fn envelope_data(value: &serde_json::Value) -> Result<serde_json::Value, EnterpriseError> {
    value
        .get("data")
        .cloned()
        .ok_or_else(|| EnterpriseError::MalformedEnvelope("sobre sin «data»".to_string()))
}

fn data_str(data: &serde_json::Value, field: &str) -> Result<String, EnterpriseError> {
    data.get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| EnterpriseError::MalformedEnvelope(format!("data sin «{field}» de texto")))
}

/* ------------------------------------------------------------------ */
/* Cliente                                                             */
/* ------------------------------------------------------------------ */

/// Cliente empresarial contra D04.
pub struct EnterpriseClient<T: HttpTransport, S: RequestSigner> {
    /// Transporte inyectado.
    pub transport: T,
    /// Firmante de peticiones (§15.3) y de la `PoP` de SU clave.
    pub signer: S,
    /// Credencial del tenant para lecturas (bearer). La escritura va firmada.
    pub tenant_credential: String,
    /// Tenant al que pertenece la credencial (para rutas con `tenant_id`).
    pub tenant_id: String,
    /// Pseudónimo del tenant (para el núcleo de registro de claves).
    pub tenant_ref: String,
    /// `key_id` de la clave del firmante, una vez registrada.
    pub signing_key_id: String,
    /// Token de operador (solo rutas de operador; opcional).
    pub operator_token: Option<String>,
}

impl<T: HttpTransport, S: RequestSigner> EnterpriseClient<T, S> {
    /// POST /v1/tenants — ruta de operador: crea el tenant y devuelve
    /// (`tenant_id`, `tenant_ref`, `api_credential`).
    ///
    /// # Errors
    /// `EnterpriseError` si no hay token de operador o el servidor rechaza.
    pub fn create_tenant(
        &self,
        display_name: &str,
    ) -> Result<(String, String, String), EnterpriseError> {
        let token = self.operator_token.as_deref().ok_or_else(|| {
            EnterpriseError::CapabilityDenied("crear tenant exige token de operador".to_string())
        })?;
        let body = serde_json::json!({ "display_name": display_name });
        let raw = serde_json::to_vec(&body)
            .map_err(|e| EnterpriseError::MalformedEnvelope(e.to_string()))?;
        let (status, resp) = self.transport.post_operator("/v1/tenants", &raw, token)?;
        let data = envelope_data(&parse_envelope(status, &resp)?)?;
        Ok((
            data_str(&data, "tenant_id")?,
            data_str(&data, "tenant_ref")?,
            data_str(&data, "api_credential")?,
        ))
    }

    /// POST /v1/checkpoints/seal — ruta de operador: sella el checkpoint
    /// con todos los registros pendientes y devuelve su secuencia.
    ///
    /// # Errors
    /// `EnterpriseError` si no hay token de operador o el servidor rechaza.
    pub fn seal_checkpoint(&self) -> Result<u64, EnterpriseError> {
        let token = self.operator_token.as_deref().ok_or_else(|| {
            EnterpriseError::CapabilityDenied("sellar exige token de operador".to_string())
        })?;
        let (status, resp) = self
            .transport
            .post_operator("/v1/checkpoints/seal", b"{}", token)?;
        let data = envelope_data(&parse_envelope(status, &resp)?)?;
        data.get("checkpoint_seq")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                EnterpriseError::MalformedEnvelope("seal sin checkpoint_seq".to_string())
            })
    }

    /// POST /`v1/tenants/{tenant_id}/keys` — registra la clave pública del
    /// par dado con su prueba de posesión (§13.3). El servidor guarda SOLO
    /// la clave pública.
    ///
    /// # Errors
    /// `EnterpriseError` si el servidor rechaza el registro.
    pub fn register_key(
        &self,
        tenant_id: &str,
        keypair: &MlDsa87Keypair,
        purpose: KeyPurpose,
    ) -> Result<KeyRegistryEntry, EnterpriseError> {
        let public_key = keypair.public_key_spki_b64();
        let der = joan_mt_verify::prims::b64_decode_lenient(&public_key);
        let fingerprint = h_mt("MT:KEY:V1", &der);
        let core = JsonValue::object(vec![
            (
                "format".to_string(),
                JsonValue::string("MT-KEY-REGISTRATION-1"),
            ),
            (
                "tenant_ref".to_string(),
                JsonValue::string(&self.tenant_ref),
            ),
            ("public_key".to_string(), JsonValue::string(&public_key)),
            ("purpose".to_string(), JsonValue::string(purpose.as_str())),
            (
                "key_fingerprint".to_string(),
                JsonValue::string(&fingerprint),
            ),
        ]);
        let core_bytes = canonical_bytes(&core).map_err(|e| {
            EnterpriseError::MalformedEnvelope(format!(
                "núcleo de registro no canonicalizable: {}",
                e.message
            ))
        })?;
        // La PoP la firma el DUEÑO de la clave, no necesariamente el
        // firmante de peticiones del cliente: se firma con el par dado.
        let pop = {
            let sig = keypair.sign(&core_bytes);
            if sig.is_empty() {
                return Err(EnterpriseError::SignatureInvalid(
                    "firma PoP no producida".to_string(),
                ));
            }
            b64_encode_url(&sig)
        };
        let body = serde_json::json!({
            "public_key": public_key,
            "purpose": purpose.as_str(),
            "pop_signature_b64u": pop,
        });
        let raw = serde_json::to_vec(&body)
            .map_err(|e| EnterpriseError::MalformedEnvelope(e.to_string()))?;
        let path = format!("/v1/tenants/{tenant_id}/keys");
        let (status, resp) = self
            .transport
            .post_bearer(&path, &raw, &self.tenant_credential)?;
        let data = envelope_data(&parse_envelope(status, &resp)?)?;
        Ok(KeyRegistryEntry {
            key_id: data_str(&data, "key_id")?,
            tenant_ref: data_str(&data, "tenant_ref")?,
            public_key: data_str(&data, "public_key")?,
            algorithm: data_str(&data, "algorithm")?,
            purpose,
            status: data_str(&data, "status")?,
            key_fingerprint: data_str(&data, "key_fingerprint")?,
        })
    }

    /// POST /v1/evidence/records — sobre cerrado MT-EVIDENCE-CREATE-REQ-1,
    /// petición firmada §15.3 e idempotente §19 por `idempotency_key`.
    ///
    /// # Errors
    /// `EnterpriseError` con el código del servidor (firma, replay,
    /// ventana, reutilización de clave de idempotencia, validación).
    pub fn submit_evidence_record(
        &self,
        req: &EvidenceCreateRequest,
        idempotency_key: &str,
    ) -> Result<EvidenceCreateResponse, EnterpriseError> {
        // El cuerpo se construye byte a byte: ES la entrada de la huella
        // §15.3 y de la idempotencia §19.
        let mut body = String::from("{\"manifest\":");
        body.push_str(&req.manifest_json);
        body.push_str(",\"claims\":");
        body.push_str(&req.claims_json);
        body.push_str(",\"signature_set\":");
        body.push_str(&req.signature_set_json);
        if let Some(content) = &req.artifact_content_b64u {
            body.push_str(",\"artifact_content_b64u\":\"");
            body.push_str(content);
            body.push('"');
        }
        body.push('}');
        let body_bytes = body.into_bytes();
        let timestamp = iso_from_unix_ms(now_unix_ms());
        let nonce = random_nonce();
        let signature = self.signer.sign_http_request(
            &self.signing_key_id,
            "POST",
            "/v1/evidence/records",
            &body_bytes,
            &timestamp,
            &nonce,
            idempotency_key,
        )?;
        let headers = SignedHeaders {
            key_id: self.signing_key_id.clone(),
            timestamp,
            nonce,
            idempotency_key: idempotency_key.to_string(),
            signature_b64u: signature,
        };
        let (status, resp) =
            self.transport
                .post_signed("/v1/evidence/records", &body_bytes, &headers)?;
        let data = envelope_data(&parse_envelope(status, &resp)?)?;
        Ok(EvidenceCreateResponse {
            record_id: data_str(&data, "record_id")?,
            package_digest: data_str(&data, "package_digest")?,
            record_commitment: data_str(&data, "record_commitment")?,
            anchor_status: data_str(&data, "anchor_status")?,
            leaf_index: data.get("leaf_index").and_then(serde_json::Value::as_u64),
            duplicate: data
                .get("duplicate")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
        })
    }

    /// GET /`v1/evidence/records/{record_id`} con credencial del tenant.
    ///
    /// # Errors
    /// `EnterpriseError` si el servidor rechaza la lectura.
    pub fn get_record(&self, record_id: &str) -> Result<RecordView, EnterpriseError> {
        let path = format!("/v1/evidence/records/{record_id}");
        let (status, resp) = self.transport.get(&path, Some(&self.tenant_credential))?;
        let data = envelope_data(&parse_envelope(status, &resp)?)?;
        Ok(RecordView {
            record_id: data_str(&data, "record_id")?,
            tenant_ref: data_str(&data, "tenant_ref")?,
            anchor_status: data_str(&data, "anchor_status")?,
            package_digest: data_str(&data, "package_digest")?,
            record_commitment: data_str(&data, "record_commitment")?,
            checkpoint_seq: data
                .get("checkpoint_seq")
                .and_then(serde_json::Value::as_u64),
        })
    }

    /// GET /`v1/evidence/records/{record_id}/export` — devuelve los BYTES
    /// del paquete MT-ATTESTATION-PROOF-1 crudo, para juzgarlos
    /// localmente con joan-mt-verify. El juicio nunca se delega.
    ///
    /// # Errors
    /// `EnterpriseError` si el servidor rechaza la exportación.
    pub fn export_attestation_package(&self, record_id: &str) -> Result<Vec<u8>, EnterpriseError> {
        let path = format!("/v1/evidence/records/{record_id}/export");
        let (status, resp) = self.transport.get(&path, Some(&self.tenant_credential))?;
        if status >= 400 {
            // La exportación no usa sobre en éxito; en error sí puede venir.
            let _ = parse_envelope(status, &resp)?;
            return Err(EnterpriseError::Server {
                code: format!("HTTP_{status}"),
                message: "exportación rechazada".to_string(),
                retryable: status >= 500,
            });
        }
        Ok(resp)
    }

    /// GET /`v1/audit/records/{record_id`} — traza de auditoría por registro
    /// (bytes del sobre de datos, para inspección del llamante).
    ///
    /// # Errors
    /// `EnterpriseError` si el servidor rechaza la lectura.
    pub fn get_audit_trail(&self, record_id: &str) -> Result<Vec<u8>, EnterpriseError> {
        let path = format!("/v1/audit/records/{record_id}");
        let (status, resp) = self.transport.get(&path, Some(&self.tenant_credential))?;
        let value = parse_envelope(status, &resp)?;
        let data = envelope_data(&value)?;
        serde_json::to_vec(&data).map_err(|e| EnterpriseError::MalformedEnvelope(e.to_string()))
    }

    // -- Superficies de la espec C4 que D04 NO expone: error nombrado ------
    /// C-1 `PolicyPermit`: sin superficie real, fail-closed.
    ///
    /// # Errors
    /// Siempre `MT_ENTERPRISE_NOT_IMPLEMENTED`.
    pub fn request_permit(&self, _req: &PermitRequest) -> Result<Permit, EnterpriseError> {
        Err(EnterpriseError::NotImplemented(
            "request_permit: MT-POLICY-PERMIT-1 no es una ruta de D04",
        ))
    }
    /// C-2 operación de pago / MT-SETTLEMENT-REGISTRY-3: idem.
    ///
    /// # Errors
    /// Siempre `MT_ENTERPRISE_NOT_IMPLEMENTED`.
    pub fn submit_operation(
        &self,
        _op: &OperationSubmission,
    ) -> Result<OperationState, EnterpriseError> {
        Err(EnterpriseError::NotImplemented(
            "submit_operation: el registro de liquidación no es una ruta de D04",
        ))
    }
    /// C-2 consulta por clave estable (reconciliación; nunca un segundo pago).
    ///
    /// # Errors
    /// Siempre `MT_ENTERPRISE_NOT_IMPLEMENTED`.
    pub fn get_operation_status(
        &self,
        _settlement_id: &str,
    ) -> Result<OperationState, EnterpriseError> {
        Err(EnterpriseError::NotImplemented("get_operation_status"))
    }
    /// C-3 descarga del recibo de una operación de pago finalizada.
    ///
    /// # Errors
    /// Siempre `MT_ENTERPRISE_NOT_IMPLEMENTED`.
    pub fn fetch_receipt_package(&self, _settlement_id: &str) -> Result<Vec<u8>, EnterpriseError> {
        Err(EnterpriseError::NotImplemented("fetch_receipt_package"))
    }
}

/// Propósito de una clave del registro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose {
    /// `TENANT_OWNER_SIGNING`.
    TenantOwnerSigning,
    /// `TENANT_ATTESTER_SIGNING`.
    TenantAttesterSigning,
}
impl KeyPurpose {
    /// La cadena del propósito en el contrato.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TenantOwnerSigning => "TENANT_OWNER_SIGNING",
            Self::TenantAttesterSigning => "TENANT_ATTESTER_SIGNING",
        }
    }
}

/// Entrada del registro de claves devuelta por el servidor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRegistryEntry {
    /// Identificador derivado de la huella.
    pub key_id: String,
    /// Pseudónimo del tenant.
    pub tenant_ref: String,
    /// Clave pública SPKI base64.
    pub public_key: String,
    /// Algoritmo ("ML-DSA-87").
    pub algorithm: String,
    /// Propósito registrado.
    pub purpose: KeyPurpose,
    /// Estado (ACTIVE | SUSPENDED | REVOKED | EXPIRED).
    pub status: String,
    /// Huella `H_MT` de la clave.
    pub key_fingerprint: String,
}

/// Petición de creación de registro de evidencia.
#[derive(Debug, Clone, PartialEq)]
pub struct EvidenceCreateRequest {
    /// JSON del manifiesto ya construido por el llamante.
    pub manifest_json: String,
    /// JSON de las claims.
    pub claims_json: String,
    /// JSON del conjunto de firmas.
    pub signature_set_json: String,
    /// Bytes del artefacto PUBLIC en base64url; None si PRIVATE (prohibido
    /// enviar bytes de un artefacto PRIVATE: solo viaja su huella).
    pub artifact_content_b64u: Option<String>,
}

/// Respuesta de creación de registro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceCreateResponse {
    /// `record_id` del registro creado o preexistente (duplicado §19).
    pub record_id: String,
    /// Huella del paquete.
    pub package_digest: String,
    /// Compromiso del registro.
    pub record_commitment: String,
    /// Estado de ancla del registro.
    pub anchor_status: String,
    /// Índice de hoja si ya está en un árbol sellado.
    pub leaf_index: Option<u64>,
    /// true si la petición era un duplicado idempotente (§19).
    pub duplicate: bool,
}

/// Vista de un registro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordView {
    /// `record_id`.
    pub record_id: String,
    /// Pseudónimo del tenant.
    pub tenant_ref: String,
    /// Estado de ancla.
    pub anchor_status: String,
    /// Huella del paquete.
    pub package_digest: String,
    /// Compromiso del registro.
    pub record_commitment: String,
    /// Secuencia del checkpoint que lo certifica, si lo hay.
    pub checkpoint_seq: Option<u64>,
}

/// Petición de permiso C-1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermitRequest {
    /// Tenant solicitante.
    pub tenant_id: String,
    /// Agente solicitante.
    pub agent_id: String,
    /// Destinatario ligado.
    pub recipient: String,
    /// Importe en unidades menores (entero en texto).
    pub amount_minor: String,
    /// Moneda.
    pub currency: String,
    /// Proveedor.
    pub provider: String,
}

/// `PolicyPermit` (ESPEC §2 C-1; campos = `PERMIT_FIELDS` del adaptador JS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permit {
    /// "MT-POLICY-PERMIT-1".
    pub format: String,
    /// Identificador de la reserva.
    pub reservation_id: String,
    /// Tenant.
    pub tenant_id: String,
    /// Agente.
    pub agent_id: String,
    /// Destinatario ligado.
    pub recipient: String,
    /// Importe ligado (entero en texto).
    pub amount_minor: String,
    /// Moneda ligada.
    pub currency: String,
    /// Proveedor ligado.
    pub provider: String,
    /// Un solo uso.
    pub single_use: bool,
    /// Emisión (ISO-8601).
    pub issued_at: String,
    /// Expiración (ISO-8601).
    pub expires_at: String,
    /// Versión de política.
    pub policy_version: String,
    /// "ALLOW" | "DENY".
    pub decision: String,
    /// Firma del servicio sobre el permiso sin este campo (base64 std).
    pub service_signature: String,
}

impl Permit {
    /// Los campos presentes, en el orden del contrato (para la puerta).
    #[must_use]
    pub fn fields_present(&self) -> Vec<String> {
        permit_gate::PERMIT_FIELDS
            .iter()
            .map(|f| (*f).to_string())
            .collect()
    }

    /// El permiso como valor JSON (para firma y verificación de firma).
    #[must_use]
    pub fn to_json_value(&self, include_signature: bool) -> JsonValue {
        let mut pairs: Vec<(String, JsonValue)> = vec![
            ("format".to_string(), JsonValue::string(&self.format)),
            (
                "reservation_id".to_string(),
                JsonValue::string(&self.reservation_id),
            ),
            ("tenant_id".to_string(), JsonValue::string(&self.tenant_id)),
            ("agent_id".to_string(), JsonValue::string(&self.agent_id)),
            ("recipient".to_string(), JsonValue::string(&self.recipient)),
            (
                "amount_minor".to_string(),
                JsonValue::string(&self.amount_minor),
            ),
            ("currency".to_string(), JsonValue::string(&self.currency)),
            ("provider".to_string(), JsonValue::string(&self.provider)),
            ("single_use".to_string(), JsonValue::Bool(self.single_use)),
            ("issued_at".to_string(), JsonValue::string(&self.issued_at)),
            (
                "expires_at".to_string(),
                JsonValue::string(&self.expires_at),
            ),
            (
                "policy_version".to_string(),
                JsonValue::string(&self.policy_version),
            ),
            ("decision".to_string(), JsonValue::string(&self.decision)),
        ];
        if include_signature {
            pairs.push((
                "service_signature".to_string(),
                JsonValue::string(&self.service_signature),
            ));
        }
        JsonValue::object(pairs)
    }
}

/// Sumisión de una operación C-2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationSubmission {
    /// Clave estable global de liquidación.
    pub settlement_id: String,
    /// Clave de idempotencia (idéntica a `settlement_id` en el flujo de caso).
    pub idempotency_key: String,
    /// Referencia al permiso consumido.
    pub permit_ref: String,
}

/// Estado de una operación C-2 (cadenas del contrato JS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    /// LOCKED.
    Locked,
    /// `SETTLED_PAID`.
    SettledPaid,
    /// `REFUNDED_EXPIRED`.
    RefundedExpired,
    /// `DISPUTE_FROZEN`.
    DisputeFrozen,
    /// `SETTLEMENT_HOLD`.
    SettlementHold,
    /// `OUTCOME_UNKNOWN`.
    OutcomeUnknown,
    /// FAILED.
    Failed,
    /// `NOT_FOUND`.
    NotFound,
}

impl OperationState {
    /// La cadena del contrato.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Locked => "LOCKED",
            Self::SettledPaid => "SETTLED_PAID",
            Self::RefundedExpired => "REFUNDED_EXPIRED",
            Self::DisputeFrozen => "DISPUTE_FROZEN",
            Self::SettlementHold => "SETTLEMENT_HOLD",
            Self::OutcomeUnknown => "OUTCOME_UNKNOWN",
            Self::Failed => "FAILED",
            Self::NotFound => "NOT_FOUND",
        }
    }
}

/// Resultado de someter o consultar una operación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationResult {
    /// Clave de liquidación.
    pub settlement_id: String,
    /// Estado actual.
    pub state: OperationState,
    /// true si era una re-sumisión idempotente.
    pub duplicate: bool,
}

/// Emisión de un permiso por una plataforma de caso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermitIssuance {
    /// El permiso emitido.
    pub permit: Permit,
    /// Campos presentes en el permiso tal como se emitió (para la puerta).
    pub fields: Vec<String>,
}
