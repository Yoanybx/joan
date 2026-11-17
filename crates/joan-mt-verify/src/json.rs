//! JSON con semántica ECMAScript fiel, para reproducir byte a byte el
//! juicio de la cadena (que corre sobre JS):
//!
//! - Las cadenas se guardan como secuencias de unidades de código UTF-16
//!   (`JsString`): el orden JCS es por unidades UTF-16 y un surrogado
//!   solitario es un error nombrado, no una pérdida silenciosa.
//! - Los números son `f64` (semántica `Number` de JS); la canonicalización
//!   JCS de la casa solo admite enteros seguros y rechaza lo demás.
//! - Dos parsers: el laxo (`parse_json`, espejo de `JSON.parse`: claves
//!   duplicadas con último valor, flotantes admitidos) y el estricto
//!   (`parse_strict_json`, puerto de `parseStrictJson` de `jcs.ts`:
//!   duplicadas rechazadas, `__proto__` rechazado, solo enteros seguros).

use std::cmp::Ordering;
use std::fmt;

/// Cadena de texto como secuencia de unidades de código UTF-16.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct JsString(pub Vec<u16>);

impl JsString {
    /// Construye desde un `&str` UTF-8.
    #[must_use]
    pub fn from_str(s: &str) -> Self {
        Self(s.encode_utf16().collect())
    }

    /// ¿Es exactamente esta cadena (comparación por unidades UTF-16)?
    #[must_use]
    pub fn eq_str(&self, s: &str) -> bool {
        self.0.iter().copied().eq(s.encode_utf16())
    }

    /// La cadena como UTF-8, si no contiene surrogados solitarios.
    #[must_use]
    pub fn as_utf8(&self) -> Option<String> {
        String::from_utf16(&self.0).ok()
    }

    /// La cadena como UTF-8 con reemplazo de surrogados solitarios
    /// (solo para mensajes de error y depuración).
    #[must_use]
    pub fn to_utf8_lossy(&self) -> String {
        String::from_utf16_lossy(&self.0)
    }

    /// La cadena si es ASCII puro (atajo frecuente: huellas, ids, formatos).
    #[must_use]
    pub fn as_ascii(&self) -> Option<String> {
        if self.0.iter().all(|u| *u < 0x80) {
            Some(self.0.iter().map(|u| *u as u8 as char).collect())
        } else {
            None
        }
    }

    /// Longitud en unidades de código UTF-16.
    #[must_use]
    pub fn len_units(&self) -> usize {
        self.0.len()
    }

    /// ¿Está vacía?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl PartialOrd for JsString {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for JsString {
    /// Orden lexicográfico por unidades UTF-16 (el `sort()` por defecto de JS).
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl fmt::Display for JsString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_utf8_lossy())
    }
}

/// Valor JSON con semántica JS. Los objetos conservan el orden de
/// inserción y claves únicas (el parser laxo conserva la primera posición
/// y el último valor, como `JSON.parse`).
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    /// `null`
    Null,
    /// `true` / `false`
    Bool(bool),
    /// Número JS (`f64`).
    Number(f64),
    /// Cadena (unidades UTF-16).
    String(JsString),
    /// Array ordenado.
    Array(Vec<JsonValue>),
    /// Objeto con claves únicas en orden de primera aparición.
    Object(Vec<(JsString, JsonValue)>),
}

impl JsonValue {
    /// Busca una clave en un objeto.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(pairs) => pairs.iter().find(|(k, _)| k.eq_str(key)).map(|(_, v)| v),
            _ => None,
        }
    }

    /// ¿Es un objeto?
    #[must_use]
    pub fn is_object(&self) -> bool {
        matches!(self, JsonValue::Object(_))
    }

    /// ¿Es un array?
    #[must_use]
    pub fn is_array(&self) -> bool {
        matches!(self, JsonValue::Array(_))
    }

    /// Pares del objeto, si lo es.
    #[must_use]
    pub fn as_object(&self) -> Option<&Vec<(JsString, JsonValue)>> {
        match self {
            JsonValue::Object(pairs) => Some(pairs),
            _ => None,
        }
    }

    /// Elementos del array, si lo es.
    #[must_use]
    pub fn as_array(&self) -> Option<&Vec<JsonValue>> {
        match self {
            JsonValue::Array(items) => Some(items),
            _ => None,
        }
    }

    /// La cadena, si lo es.
    #[must_use]
    pub fn as_js_string(&self) -> Option<&JsString> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    /// La cadena como UTF-8, si es cadena y no tiene surrogados solitarios.
    #[must_use]
    pub fn as_str(&self) -> Option<String> {
        self.as_js_string().and_then(JsString::as_utf8)
    }

    /// ¿Es esta cadena exactamente `s`?
    #[must_use]
    pub fn str_eq(&self, s: &str) -> bool {
        self.as_js_string().is_some_and(|j| j.eq_str(s))
    }

    /// El número como `f64`, si lo es.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// El número como entero seguro, si es un entero seguro de JS.
    #[must_use]
    pub fn as_safe_int(&self) -> Option<i64> {
        self.as_f64().and_then(|n| {
            if is_safe_integer(n) {
                #[allow(clippy::cast_possible_truncation)]
                Some(n as i64)
            } else {
                None
            }
        })
    }

    /// Construye un objeto desde pares (sin duplicar claves: la última gana
    /// conservando la primera posición, como en JS).
    #[must_use]
    pub fn object(pairs: Vec<(String, JsonValue)>) -> JsonValue {
        let mut out: Vec<(JsString, JsonValue)> = Vec::new();
        for (k, v) in pairs {
            let key = JsString::from_str(&k);
            if let Some(slot) = out.iter_mut().find(|(ek, _)| *ek == key) {
                slot.1 = v;
            } else {
                out.push((key, v));
            }
        }
        JsonValue::Object(out)
    }

    /// Construye una cadena desde un `&str`.
    #[must_use]
    pub fn string(s: &str) -> JsonValue {
        JsonValue::String(JsString::from_str(s))
    }

    /// Construye un número entero.
    #[must_use]
    pub fn int(n: i64) -> JsonValue {
        #[allow(clippy::cast_precision_loss)]
        JsonValue::Number(n as f64)
    }
}

/// ¿Es `n` un entero seguro de JS (|n| ≤ 2^53 − 1 y sin fracción)?
#[must_use]
pub fn is_safe_integer(n: f64) -> bool {
    n.is_finite() && n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0
}

/// Error de parseo o de canonicalización, con el código de la casa (JCS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    /// Código estable (`JCS_INVALID_JSON`, `JCS_DUPLICATE_KEY`, …).
    pub code: &'static str,
    /// Mensaje legible.
    pub message: String,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for JsonError {}

fn err(code: &'static str, message: impl Into<String>) -> JsonError {
    JsonError {
        code,
        message: message.into(),
    }
}

/* ------------------------------------------------------------------ */
/* Parsers                                                             */
/* ------------------------------------------------------------------ */

struct Scanner {
    units: Vec<u16>,
    pos: usize,
    strict: bool,
}

impl Scanner {
    fn peek(&self) -> Option<u16> {
        self.units.get(self.pos).copied()
    }

    fn fail<T>(&self, code: &'static str, msg: impl Into<String>) -> Result<T, JsonError> {
        let msg: String = msg.into();
        Err(err(code, format!("{msg} (posición {})", self.pos)))
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == 0x20 || c == 0x09 || c == 0x0a || c == 0x0d {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_string(&mut self) -> Result<JsString, JsonError> {
        // units[pos] == '"'
        self.pos += 1;
        let mut out: Vec<u16> = Vec::new();
        loop {
            let Some(c) = self.peek() else {
                return self.fail("JCS_INVALID_JSON", "String sin cerrar");
            };
            if c == 0x22 {
                self.pos += 1;
                return Ok(JsString(out));
            }
            if c == 0x5c {
                self.pos += 1;
                let Some(e) = self.peek() else {
                    return self.fail("JCS_INVALID_JSON", "Escape incompleto");
                };
                let simple = match e {
                    0x22 => Some(0x22),
                    0x5c => Some(0x5c),
                    0x2f => Some(0x2f),
                    0x62 => Some(0x08),
                    0x66 => Some(0x0c),
                    0x6e => Some(0x0a),
                    0x72 => Some(0x0d),
                    0x74 => Some(0x09),
                    _ => None,
                };
                if let Some(u) = simple {
                    out.push(u);
                    self.pos += 1;
                    continue;
                }
                if e == 0x75 {
                    // \uXXXX: exactamente 4 hex; la unidad se conserva tal
                    // cual (los surrogados no se combinan al parsear).
                    let hex: Vec<u16> = (1..=4)
                        .filter_map(|k| self.units.get(self.pos + k).copied())
                        .collect();
                    if hex.len() < 4
                        || !hex
                            .iter()
                            .all(|h| (*h as u8 as char).is_ascii_hexdigit() && *h < 0x80)
                    {
                        return self.fail("JCS_INVALID_JSON", "Escape \\u inválido");
                    }
                    let text: String = hex.iter().map(|h| *h as u8 as char).collect();
                    let Ok(unit) = u16::from_str_radix(&text, 16) else {
                        return self.fail("JCS_INVALID_JSON", "Escape \\u inválido");
                    };
                    out.push(unit);
                    self.pos += 5;
                    continue;
                }
                return self.fail("JCS_INVALID_JSON", "Escape no válido");
            }
            if c < 0x20 {
                return self.fail(
                    "JCS_INVALID_JSON",
                    "Carácter de control sin escapar en string",
                );
            }
            out.push(c);
            self.pos += 1;
        }
    }

    /// Número del parser estricto: puerto de `parseNumber` de `jcs.ts`.
    fn parse_number_strict(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(0x2d) {
            self.pos += 1;
        }
        // D-JCS-03: un «0» inicial no puede ir seguido de dígitos.
        if self.peek() == Some(0x30)
            && self
                .units
                .get(self.pos + 1)
                .is_some_and(|c| (0x30..=0x39).contains(c))
        {
            return self.fail(
                "JCS_INVALID_JSON",
                "Número con cero a la izquierda, prohibido por RFC 8259",
            );
        }
        while self.peek().is_some_and(|c| (0x30..=0x39).contains(&c)) {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.peek() == Some(0x2e) {
            is_float = true;
            self.pos += 1;
            while self.peek().is_some_and(|c| (0x30..=0x39).contains(&c)) {
                self.pos += 1;
            }
        }
        if self.peek() == Some(0x65) || self.peek() == Some(0x45) {
            is_float = true;
            self.pos += 1;
            if self.peek() == Some(0x2b) || self.peek() == Some(0x2d) {
                self.pos += 1;
            }
            while self.peek().is_some_and(|c| (0x30..=0x39).contains(&c)) {
                self.pos += 1;
            }
        }
        let raw: String = self.units[start..self.pos]
            .iter()
            .map(|u| *u as u8 as char)
            .collect();
        if raw.is_empty() || raw == "-" {
            return self.fail("JCS_INVALID_JSON", "Número inválido");
        }
        let Ok(n) = raw.parse::<f64>() else {
            return self.fail("JCS_INVALID_JSON", "Número inválido");
        };
        if is_float || !is_safe_integer(n) {
            return self.fail(
                "JCS_NON_INTEGER_NUMBER",
                format!("Número no entero seguro rechazado: {raw:?}"),
            );
        }
        Ok(JsonValue::Number(n))
    }

    /// Número del parser laxo: gramática RFC 8259 completa, como `JSON.parse`.
    fn parse_number_lenient(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(0x2d) {
            self.pos += 1;
        }
        // Entero: 0 | [1-9][0-9]*
        match self.peek() {
            Some(0x30) => {
                self.pos += 1;
            }
            Some(c) if (0x31..=0x39).contains(&c) => {
                while self.peek().is_some_and(|c| (0x30..=0x39).contains(&c)) {
                    self.pos += 1;
                }
            }
            _ => return self.fail("JCS_INVALID_JSON", "Número inválido"),
        }
        if self.peek() == Some(0x2e) {
            self.pos += 1;
            if !self.peek().is_some_and(|c| (0x30..=0x39).contains(&c)) {
                return self.fail("JCS_INVALID_JSON", "Número inválido: fracción sin dígitos");
            }
            while self.peek().is_some_and(|c| (0x30..=0x39).contains(&c)) {
                self.pos += 1;
            }
        }
        if self.peek() == Some(0x65) || self.peek() == Some(0x45) {
            self.pos += 1;
            if self.peek() == Some(0x2b) || self.peek() == Some(0x2d) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|c| (0x30..=0x39).contains(&c)) {
                return self.fail("JCS_INVALID_JSON", "Número inválido: exponente sin dígitos");
            }
            while self.peek().is_some_and(|c| (0x30..=0x39).contains(&c)) {
                self.pos += 1;
            }
        }
        let raw: String = self.units[start..self.pos]
            .iter()
            .map(|u| *u as u8 as char)
            .collect();
        let Ok(n) = raw.parse::<f64>() else {
            return self.fail("JCS_INVALID_JSON", "Número inválido");
        };
        Ok(JsonValue::Number(n))
    }

    fn parse_value(&mut self) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        let Some(c) = self.peek() else {
            return self.fail("JCS_INVALID_JSON", "Fin inesperado");
        };
        match c {
            0x7b => self.parse_object(),
            0x5b => self.parse_array(),
            0x22 => Ok(JsonValue::String(self.parse_string()?)),
            0x74 if self.eat_literal("true") => Ok(JsonValue::Bool(true)),
            0x66 if self.eat_literal("false") => Ok(JsonValue::Bool(false)),
            0x6e if self.eat_literal("null") => Ok(JsonValue::Null),
            0x2d => {
                if self.strict {
                    self.parse_number_strict()
                } else {
                    self.parse_number_lenient()
                }
            }
            c if (0x30..=0x39).contains(&c) => {
                if self.strict {
                    self.parse_number_strict()
                } else {
                    self.parse_number_lenient()
                }
            }
            _ => self.fail("JCS_INVALID_JSON", "Token inesperado"),
        }
    }

    fn eat_literal(&mut self, lit: &str) -> bool {
        let units: Vec<u16> = lit.encode_utf16().collect();
        if self.units[self.pos..].starts_with(&units) {
            self.pos += units.len();
            true
        } else {
            false
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, JsonError> {
        self.pos += 1; // '{'
        let mut pairs: Vec<(JsString, JsonValue)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(0x7d) {
            self.pos += 1;
            return Ok(JsonValue::Object(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(0x22) {
                return self.fail("JCS_INVALID_JSON", "Se esperaba una clave string");
            }
            let key = self.parse_string()?;
            if self.strict {
                if pairs.iter().any(|(k, _)| *k == key) {
                    return self.fail(
                        "JCS_DUPLICATE_KEY",
                        format!("Clave duplicada rechazada: {key}"),
                    );
                }
                // D-JCS-01: `__proto__` no sobrevive como propiedad propia.
                if key.eq_str("__proto__") {
                    return self.fail(
                        "JCS_FORBIDDEN_KEY",
                        "Clave rechazada: no sobrevive como propiedad propia: \"__proto__\"",
                    );
                }
            }
            self.skip_ws();
            if self.peek() != Some(0x3a) {
                return self.fail("JCS_INVALID_JSON", "Se esperaba ':'");
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if let Some(slot) = pairs.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = value;
            } else {
                pairs.push((key, value));
            }
            self.skip_ws();
            match self.peek() {
                Some(0x2c) => {
                    self.pos += 1;
                }
                Some(0x7d) => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(pairs));
                }
                _ => return self.fail("JCS_INVALID_JSON", "Se esperaba ',' o '}'"),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, JsonError> {
        self.pos += 1; // '['
        let mut items: Vec<JsonValue> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(0x5d) {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(0x2c) => {
                    self.pos += 1;
                }
                Some(0x5d) => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return self.fail("JCS_INVALID_JSON", "Se esperaba ',' o ']'"),
            }
        }
    }
}

fn parse_with(text: &str, strict: bool) -> Result<JsonValue, JsonError> {
    let mut scanner = Scanner {
        units: text.encode_utf16().collect(),
        pos: 0,
        strict,
    };
    let value = scanner.parse_value()?;
    scanner.skip_ws();
    if scanner.pos != scanner.units.len() {
        return scanner.fail("JCS_INVALID_JSON", "Contenido extra tras el valor JSON");
    }
    Ok(value)
}

/// Parser laxo, espejo de `JSON.parse`: claves duplicadas resueltas con el
/// último valor (primera posición), flotantes admitidos como `f64`.
///
/// # Errors
/// Devuelve `JsonError` (`JCS_INVALID_JSON`) si el texto no es JSON válido.
pub fn parse_json(text: &str) -> Result<JsonValue, JsonError> {
    parse_with(text, false)
}

/// Parser estricto, puerto de `parseStrictJson` (`jcs.ts`): rechaza claves
/// duplicadas (`JCS_DUPLICATE_KEY`), la clave `__proto__`
/// (`JCS_FORBIDDEN_KEY`), ceros a la izquierda y todo número que no sea un
/// entero seguro (`JCS_NON_INTEGER_NUMBER`).
///
/// # Errors
/// Devuelve `JsonError` con el código JCS correspondiente.
pub fn parse_strict_json(text: &str) -> Result<JsonValue, JsonError> {
    parse_with(text, true)
}

/// `numEq` de `mt-verify.ts`: igualdad numérica estricta entre un valor
/// del paquete y un entero esperado (`Object.is` sobre números JS).
#[must_use]
pub fn num_eq(value: Option<&JsonValue>, expected: i64) -> bool {
    #[allow(clippy::cast_precision_loss)]
    let expected_f64 = expected as f64;
    matches!(value, Some(JsonValue::Number(n)) if *n == expected_f64)
}

/* ------------------------------------------------------------------ */
/* Canonicalización JCS (subconjunto cerrado de la casa, RFC 8785)     */
/* ------------------------------------------------------------------ */

fn escape_string(s: &JsString) -> Result<String, JsonError> {
    let mut out = String::with_capacity(s.0.len() + 2);
    out.push('"');
    let mut i = 0;
    while i < s.0.len() {
        let c = s.0[i];
        match c {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x09 => out.push_str("\\t"),
            0x0a => out.push_str("\\n"),
            0x0c => out.push_str("\\f"),
            0x0d => out.push_str("\\r"),
            0x00..=0x1f => {
                out.push_str(&format!("\\u{c:04x}"));
            }
            0xd800..=0xdbff => {
                let next = s.0.get(i + 1).copied().unwrap_or(0);
                if (0xdc00..=0xdfff).contains(&next) {
                    let scalar =
                        0x1_0000u32 + ((u32::from(c) - 0xd800) << 10) + (u32::from(next) - 0xdc00);
                    if let Some(ch) = char::from_u32(scalar) {
                        out.push(ch);
                    }
                    i += 2;
                    continue;
                }
                return Err(err(
                    "JCS_LONE_SURROGATE",
                    "Surrogado alto sin pareja de surrogado bajo: RFC 8785 §3.2.2.2 exige terminar con error",
                ));
            }
            0xdc00..=0xdfff => {
                return Err(err(
                    "JCS_LONE_SURROGATE",
                    "Surrogado bajo sin pareja de surrogado alto: RFC 8785 §3.2.2.2 exige terminar con error",
                ));
            }
            _ => {
                if let Some(ch) = char::from_u32(u32::from(c)) {
                    out.push(ch);
                }
            }
        }
        i += 1;
    }
    out.push('"');
    Ok(out)
}

/// Serializa un valor a su forma canónica JCS (subconjunto cerrado):
/// claves ordenadas por unidades UTF-16, escapes de `JSON.stringify` y
/// SOLO enteros seguros como números (`-0` se serializa como `0`).
///
/// # Errors
/// `JCS_NON_INTEGER_NUMBER` si un número no es un entero seguro;
/// `JCS_LONE_SURROGATE` si una cadena contiene un surrogado solitario.
pub fn canonicalize(value: &JsonValue) -> Result<String, JsonError> {
    match value {
        JsonValue::Null => Ok("null".to_string()),
        JsonValue::Bool(true) => Ok("true".to_string()),
        JsonValue::Bool(false) => Ok("false".to_string()),
        JsonValue::Number(n) => {
            if is_safe_integer(*n) {
                #[allow(clippy::cast_possible_truncation)]
                let v = *n as i64;
                Ok(v.to_string())
            } else {
                Err(err(
                    "JCS_NON_INTEGER_NUMBER",
                    format!("JCS de MILLION TOWER solo admite enteros seguros; recibido: {n}"),
                ))
            }
        }
        JsonValue::String(s) => escape_string(s),
        JsonValue::Array(items) => {
            let mut parts: Vec<String> = Vec::with_capacity(items.len());
            for item in items {
                parts.push(canonicalize(item)?);
            }
            Ok(format!("[{}]", parts.join(",")))
        }
        JsonValue::Object(pairs) => {
            let mut sorted: Vec<&(JsString, JsonValue)> = pairs.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let mut parts: Vec<String> = Vec::with_capacity(sorted.len());
            for (k, v) in sorted {
                parts.push(format!("{}:{}", escape_string(k)?, canonicalize(v)?));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

/// Bytes UTF-8 de la forma canónica JCS de un valor.
///
/// # Errors
/// Los mismos que `canonicalize`.
pub fn canonical_bytes(value: &JsonValue) -> Result<Vec<u8>, JsonError> {
    Ok(canonicalize(value)?.into_bytes())
}

/// Primer campo de `obj` que no pertenece al esquema cerrado `allowed`
/// (en el orden de aparición), o `None` si no hay ninguno o no es objeto.
#[must_use]
pub fn first_unknown_field(obj: &JsonValue, allowed: &[&str]) -> Option<JsString> {
    let JsonValue::Object(pairs) = obj else {
        return None;
    };
    for (k, _) in pairs {
        if !allowed.iter().any(|a| k.eq_str(a)) {
            return Some(k.clone());
        }
    }
    None
}

/// Mensaje estable del rechazo por campo desconocido, nombrando el campo.
#[must_use]
pub fn schema_field_not_allowed_message(label: &str, field: &JsString) -> String {
    format!(
        "SCHEMA_FIELD_NOT_ALLOWED: campo no permitido en {label}: \"{field}\". El objeto es un esquema cerrado: ningún campo fuera de él se acepta ni se descarta en silencio."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_ordena_por_utf16_y_escapa() {
        let v = parse_json("{\"b\":1,\"a\":\"x\\n\\u0041\"}").ok();
        assert!(v.is_some());
        let c = v.and_then(|v| canonicalize(&v).ok());
        assert_eq!(c.as_deref(), Some("{\"a\":\"x\\nA\",\"b\":1}"));
    }

    #[test]
    fn estricto_rechaza_duplicadas_y_flotantes() {
        assert_eq!(
            parse_strict_json("{\"a\":1,\"a\":2}").err().map(|e| e.code),
            Some("JCS_DUPLICATE_KEY")
        );
        assert_eq!(
            parse_strict_json("{\"a\":1.5}").err().map(|e| e.code),
            Some("JCS_NON_INTEGER_NUMBER")
        );
        assert_eq!(
            parse_strict_json("{\"__proto__\":1}").err().map(|e| e.code),
            Some("JCS_FORBIDDEN_KEY")
        );
        assert_eq!(
            parse_strict_json("{\"a\":01}").err().map(|e| e.code),
            Some("JCS_INVALID_JSON")
        );
    }

    #[test]
    fn laxo_acepta_flotantes_y_duplicadas_ultimo_gana() {
        let v = parse_json("{\"a\":1,\"a\":2.5}");
        assert!(v.is_ok());
        if let Ok(v) = v {
            assert_eq!(v.get("a").and_then(JsonValue::as_f64), Some(2.5));
        }
    }

    #[test]
    fn surrogado_solitario_es_error_al_canonicalizar() {
        let v = parse_json("\"\\ud800\"");
        assert!(v.is_ok());
        if let Ok(v) = v {
            assert_eq!(
                canonicalize(&v).err().map(|e| e.code),
                Some("JCS_LONE_SURROGATE")
            );
        }
    }
}
