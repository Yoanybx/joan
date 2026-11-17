//! Primitivas reproducidas desde la espec de la cadena (sin código del
//! productor): MT-DUAL-1024 y `H_MT` (§5.1), base64 en sus tres regímenes
//! (canónico estricto, base64url estricto y decodificación tolerante de
//! Node), importación estricta de claves SPKI (DER canónico, OID exacto,
//! longitud exacta de la clave cruda) y verificación ML-DSA-87 /
//! SLH-DSA-SHAKE-256s vía los crates de `RustCrypto`.

use sha2::{Digest as Sha2Digest, Sha512};
use sha3::Sha3_512;

/* ------------------------------------------------------------------ */
/* Hex                                                                 */
/* ------------------------------------------------------------------ */

/// Codifica bytes como hex en minúsculas.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Decodifica hex estricto (longitud par, solo `[0-9a-f]`), como
/// `hexToBytesStrict` del productor.
#[must_use]
pub fn hex_decode_strict(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2)
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (0x61..=0x66).contains(&b))
    {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        #[allow(clippy::cast_possible_truncation)]
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

/// ¿Es una huella MT-DUAL-1024 / `H_MT` bien formada (256 hex minúsculas)?
#[must_use]
pub fn is_hex_256(s: &str) -> bool {
    s.len() == 256
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (0x61..=0x66).contains(&b))
}

/* ------------------------------------------------------------------ */
/* Base64: tres regímenes                                              */
/* ------------------------------------------------------------------ */

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_encode(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(alphabet[b0 >> 2] as char);
        out.push(alphabet[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(alphabet[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[b2 & 0x3f] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn b64_value(c: u8, url: bool) -> Option<u8> {
    let alphabet: &[u8; 64] = if url { B64_URL } else { B64_STD };
    alphabet.iter().position(|a| *a == c).map(|p| {
        #[allow(clippy::cast_possible_truncation)]
        let v = p as u8;
        v
    })
}

/// Base64 estándar con relleno (la presentación canónica de las claves).
#[must_use]
pub fn b64_encode_std(bytes: &[u8]) -> String {
    b64_encode(bytes, B64_STD, true)
}

/// Base64url sin relleno (la presentación de firmas y artefactos D04).
#[must_use]
pub fn b64_encode_url(bytes: &[u8]) -> String {
    b64_encode(bytes, B64_URL, false)
}

/// Decodificación base64 estándar ESTRICTA: la cadena debe ser exactamente
/// la codificación canónica de sus bytes (ida y vuelta exacta), como
/// `decodeStrictBase64` de `keys.ts`.
#[must_use]
pub fn b64_decode_strict_std(s: &str) -> Option<Vec<u8>> {
    let bytes = b64_decode_lenient(s);
    if b64_encode_std(&bytes) == s {
        Some(bytes)
    } else {
        None
    }
}

/// ¿Es la cadena base64 estándar canónico (presentación estricta FC-02)?
#[must_use]
pub fn is_canonical_base64(s: &str) -> bool {
    b64_decode_strict_std(s).is_some()
}

/// Decodificación base64url ESTRICTA: alfabeto cerrado `^[A-Za-z0-9_-]+$`
/// e ida y vuelta exacta, como `decodeB64UrlStrict` de `enterprise.ts`.
#[must_use]
pub fn b64_decode_strict_url(s: &str) -> Option<Vec<u8>> {
    if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == 0x2d || b == 0x5f)
    {
        return None;
    }
    let mut values: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.bytes() {
        values.push(b64_value(c, true)?);
    }
    let bytes = b64_from_values(&values);
    if b64_encode_url(&bytes) == s {
        Some(bytes)
    } else {
        None
    }
}

/// Decodificación tolerante, espejo de `Buffer.from(s, "base64")` de Node:
/// ignora caracteres fuera del alfabeto (y acepta también `-`/`_` como
/// `+`/`/`), tolera el relleno ausente o sobrante. Solo se usa donde el
/// juez TS decodifica así (firmas de votos y de entregas ya sometidas a
/// otros controles); nunca para importar claves.
#[must_use]
pub fn b64_decode_lenient(s: &str) -> Vec<u8> {
    let mut values: Vec<u8> = Vec::new();
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = match c {
            b'-' => Some(62),
            b'_' => Some(63),
            _ => b64_value(c, false),
        };
        if let Some(v) = v {
            values.push(v);
        }
    }
    b64_from_values(&values)
}

fn b64_from_values(values: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(values.len() * 3 / 4 + 3);
    for chunk in values.chunks(4) {
        let n = chunk.len();
        if n == 1 {
            break; // resto imposible: Node lo descarta
        }
        let v0 = chunk[0] as usize;
        let v1 = chunk[1] as usize;
        out.push((((v0 << 2) | (v1 >> 4)) & 0xff) as u8);
        if n > 2 {
            let v2 = chunk[2] as usize;
            out.push((((v1 << 4) | (v2 >> 2)) & 0xff) as u8);
            if n > 3 {
                let v3 = chunk[3] as usize;
                out.push((((v2 << 6) | v3) & 0xff) as u8);
            }
        }
    }
    out
}

/* ------------------------------------------------------------------ */
/* MT-DUAL-1024 y H_MT                                                 */
/* ------------------------------------------------------------------ */

fn sha3_512(data: &[u8]) -> [u8; 64] {
    let out = <Sha3_512 as sha3::Digest>::digest(data);
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&out);
    bytes
}

fn sha512(data: &[u8]) -> [u8; 64] {
    let out = <Sha512 as Sha2Digest>::digest(data);
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&out);
    bytes
}

/// MT-DUAL-1024: `hex(SHA3-512(input)) ‖ hex(SHA-512(input))`. Con
/// dominio, el input efectivo es `utf8("MT-DUAL-1024|<dominio>|") ‖ datos`
/// para AMBOS hashes (el dominio nunca se hashea por separado).
#[must_use]
pub fn mt_dual_1024(data: &[u8], domain: Option<&str>) -> String {
    let input: Vec<u8> = match domain {
        Some(d) => {
            let mut v = format!("MT-DUAL-1024|{d}|").into_bytes();
            v.extend_from_slice(data);
            v
        }
        None => data.to_vec(),
    };
    let a = hex_encode(&sha3_512(&input));
    let b = hex_encode(&sha512(&input));
    format!("{a}{b}")
}

/// `H_MT(domain, data)` de la spec empresarial §5.1: MT-DUAL-1024 sin
/// dominio del marco `utf8(domain) ‖ 0x00 ‖ UINT64_BE(len(data)) ‖ data`.
#[must_use]
pub fn h_mt(domain: &str, data: &[u8]) -> String {
    let mut frame: Vec<u8> = Vec::with_capacity(domain.len() + 9 + data.len());
    frame.extend_from_slice(domain.as_bytes());
    frame.push(0);
    frame.extend_from_slice(&(data.len() as u64).to_be_bytes());
    frame.extend_from_slice(data);
    mt_dual_1024(&frame, None)
}

/* ------------------------------------------------------------------ */
/* SPKI DER estricto (puerto del lector de `keys.ts`)                  */
/* ------------------------------------------------------------------ */

/// Contenido del OID de ML-DSA-87 (2.16.840.1.101.3.4.3.19).
pub const OID_ML_DSA_87: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
/// Contenido del OID de SLH-DSA-SHAKE-256s (2.16.840.1.101.3.4.3.30).
pub const OID_SLH_DSA_SHAKE_256S: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1e];

/// Longitud cruda de la clave pública ML-DSA-87.
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;
/// Longitud de la firma ML-DSA-87.
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4627;
/// Longitud cruda de la clave pública SLH-DSA-SHAKE-256s.
pub const SLH_DSA_SHAKE_256S_PUBLIC_KEY_BYTES: usize = 64;
/// Longitud de la firma SLH-DSA-SHAKE-256s.
pub const SLH_DSA_SHAKE_256S_SIGNATURE_BYTES: usize = 29792;

fn read_der_length(buf: &[u8], offset: usize) -> Option<(usize, usize)> {
    let first = *buf.get(offset)?;
    if first < 0x80 {
        return Some((first as usize, offset + 1));
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 2 || offset + 1 + n > buf.len() {
        return None;
    }
    let mut length: usize = 0;
    for k in 0..n {
        length = length * 256 + buf[offset + 1 + k] as usize;
    }
    if n == 1 && length < 128 {
        return None; // forma larga no canónica
    }
    if n == 2 && length < 256 {
        return None;
    }
    Some((length, offset + 1 + n))
}

fn read_der_tlv(buf: &[u8], offset: usize, tag: u8) -> Option<(usize, usize, usize)> {
    if *buf.get(offset)? != tag {
        return None;
    }
    let (length, next) = read_der_length(buf, offset + 1)?;
    let content_end = next.checked_add(length)?;
    if content_end > buf.len() {
        return None;
    }
    Some((next, content_end, content_end))
}

/// Extrae la clave cruda de un SPKI DER estricto, o `None` si no es
/// canónico: sin bytes sobrantes, OID exacto y BIT STRING sin bits sin usar.
#[must_use]
pub fn parse_spki_raw_key(der: &[u8], expected_oid: &[u8]) -> Option<Vec<u8>> {
    let (outer_start, _outer_end, outer_next) = read_der_tlv(der, 0, 0x30)?;
    if outer_next != der.len() {
        return None;
    }
    let (alg_start, alg_end, alg_next) = read_der_tlv(der, outer_start, 0x30)?;
    let (oid_start, oid_end, oid_next) = read_der_tlv(der, alg_start, 0x06)?;
    if oid_next != alg_end {
        return None;
    }
    if &der[oid_start..oid_end] != expected_oid {
        return None;
    }
    let (bits_start, bits_end, bits_next) = read_der_tlv(der, alg_next, 0x03)?;
    if bits_next != _outer_end {
        return None;
    }
    if der[bits_start] != 0 {
        return None;
    }
    Some(der[bits_start + 1..bits_end].to_vec())
}

fn der_length_bytes(length: usize) -> Vec<u8> {
    if length < 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        return vec![length as u8];
    }
    if length < 256 {
        #[allow(clippy::cast_possible_truncation)]
        return vec![0x81, length as u8];
    }
    #[allow(clippy::cast_possible_truncation)]
    let hi = (length >> 8) as u8;
    #[allow(clippy::cast_possible_truncation)]
    let lo = (length & 0xff) as u8;
    vec![0x82, hi, lo]
}

/// Construye el SPKI DER canónico de una clave cruda (la re-exportación
/// contra la que `keys.ts` contrasta la entrada).
#[must_use]
pub fn build_spki_der(oid: &[u8], raw_key: &[u8]) -> Vec<u8> {
    let mut alg = vec![0x30];
    let alg_body_len = 2 + oid.len();
    alg.extend_from_slice(&der_length_bytes(alg_body_len));
    alg.push(0x06);
    #[allow(clippy::cast_possible_truncation)]
    let oid_len = oid.len() as u8;
    alg.push(oid_len);
    alg.extend_from_slice(oid);
    let mut bits = vec![0x03];
    bits.extend_from_slice(&der_length_bytes(raw_key.len() + 1));
    bits.push(0);
    bits.extend_from_slice(raw_key);
    let mut out = vec![0x30];
    out.extend_from_slice(&der_length_bytes(alg.len() + bits.len()));
    out.extend_from_slice(&alg);
    out.extend_from_slice(&bits);
    out
}

/// Importación estricta de una clave pública: base64 canónico, SPKI DER
/// sin sobrantes con el OID esperado y la longitud cruda exacta. Devuelve
/// la clave cruda.
#[must_use]
pub fn import_public_key_strict(b64: &str, oid: &[u8], raw_len: usize) -> Option<Vec<u8>> {
    let der = b64_decode_strict_std(b64)?;
    let raw = parse_spki_raw_key(&der, oid)?;
    if raw.len() != raw_len {
        return None;
    }
    // Re-exportación byte-idéntica (canonicidad DER completa).
    if build_spki_der(oid, &raw) != der {
        return None;
    }
    Some(raw)
}

/// ¿Es esta cadena una clave pública ML-DSA-87 SPKI canónica estricta?
#[must_use]
pub fn is_ml_dsa_87_public_key(b64: &str) -> bool {
    import_public_key_strict(b64, &OID_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_BYTES).is_some()
}

/// ¿Es esta cadena una clave pública SLH-DSA-SHAKE-256s SPKI canónica estricta?
#[must_use]
pub fn is_slh_dsa_shake_256s_public_key(b64: &str) -> bool {
    import_public_key_strict(
        b64,
        &OID_SLH_DSA_SHAKE_256S,
        SLH_DSA_SHAKE_256S_PUBLIC_KEY_BYTES,
    )
    .is_some()
}

/* ------------------------------------------------------------------ */
/* Verificación y firma (nunca lanza: false ante cualquier problema,    */
/* como los envoltorios `verifyMlDsa87` / `verifySlhDsaShake256s`)      */
/* ------------------------------------------------------------------ */

/// Verifica una firma ML-DSA-87: la clave se importa en estricto (SPKI
/// canónico) y la firma debe tener la longitud exacta.
#[must_use]
pub fn verify_ml_dsa_87_raw(public_key_b64: &str, msg: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::signature::Verifier;
    let Some(raw) =
        import_public_key_strict(public_key_b64, &OID_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_BYTES)
    else {
        return false;
    };
    if sig.len() != ML_DSA_87_SIGNATURE_BYTES {
        return false;
    }
    let Ok(enc_key) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(raw.as_slice())
    else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&enc_key);
    let Ok(enc_sig) = ml_dsa::EncodedSignature::<ml_dsa::MlDsa87>::try_from(sig) else {
        return false;
    };
    let Some(signature) = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&enc_sig) else {
        return false;
    };
    vk.verify(msg, &signature).is_ok()
}

/// Verifica una firma SLH-DSA-SHAKE-256s: la clave se importa en estricto
/// (SPKI canónico) y la firma debe tener la longitud exacta.
#[must_use]
pub fn verify_slh_dsa_shake_256s_raw(public_key_b64: &str, msg: &[u8], sig: &[u8]) -> bool {
    use slh_dsa::signature::Verifier;
    let Some(raw) = import_public_key_strict(
        public_key_b64,
        &OID_SLH_DSA_SHAKE_256S,
        SLH_DSA_SHAKE_256S_PUBLIC_KEY_BYTES,
    ) else {
        return false;
    };
    if sig.len() != SLH_DSA_SHAKE_256S_SIGNATURE_BYTES {
        return false;
    }
    let Ok(vk) = slh_dsa::VerifyingKey::<slh_dsa::Shake256s>::try_from(raw.as_slice()) else {
        return false;
    };
    let Ok(signature) = slh_dsa::Signature::<slh_dsa::Shake256s>::try_from(sig) else {
        return false;
    };
    vk.verify(msg, &signature).is_ok()
}

/// Par de claves ML-DSA-87 derivado de una semilla de 32 bytes (para el
/// cliente empresarial y los dobles de prueba del lado JOAN).
pub struct MlDsa87Keypair {
    signing_key: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
}

impl MlDsa87Keypair {
    /// Deriva el par desde la semilla (`KeyGen` interno de FIPS 204).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut seed_arr = ml_dsa::Seed::default();
        seed_arr.copy_from_slice(seed);
        Self {
            signing_key: ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed_arr),
        }
    }

    /// Clave pública cruda (2592 bytes).
    #[must_use]
    pub fn public_key_raw(&self) -> Vec<u8> {
        let vk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa87> = self.signing_key.as_ref();
        vk.encode().as_slice().to_vec()
    }

    /// Clave pública SPKI en base64 estándar canónico (la forma de la cadena).
    #[must_use]
    pub fn public_key_spki_b64(&self) -> String {
        b64_encode_std(&build_spki_der(&OID_ML_DSA_87, &self.public_key_raw()))
    }

    /// Firma determinista (variante opcional de FIPS 204, contexto vacío).
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        use ml_dsa::signature::Signer;
        match self.signing_key.try_sign(msg) {
            Ok(sig) => sig.encode().as_slice().to_vec(),
            Err(_) => Vec::new(),
        }
    }
}

/// Par de claves SLH-DSA-SHAKE-256s derivado de una semilla de 32 bytes
/// (los tres componentes internos se derivan de ella; uso del lado JOAN:
/// dobles de prueba de archivo de checkpoint).
pub struct SlhDsaShake256sKeypair {
    signing_key: slh_dsa::SigningKey<slh_dsa::Shake256s>,
}

impl SlhDsaShake256sKeypair {
    /// Deriva el par desde la semilla (`KeyGen` interno de FIPS 205).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing_key: slh_dsa::SigningKey::<slh_dsa::Shake256s>::slh_keygen_internal(
                seed, seed, seed,
            ),
        }
    }

    /// Clave pública cruda (64 bytes).
    #[must_use]
    pub fn public_key_raw(&self) -> Vec<u8> {
        let vk: &slh_dsa::VerifyingKey<slh_dsa::Shake256s> = self.signing_key.as_ref();
        vk.to_bytes().as_slice().to_vec()
    }

    /// Clave pública SPKI en base64 estándar canónico (la forma de la cadena).
    #[must_use]
    pub fn public_key_spki_b64(&self) -> String {
        b64_encode_std(&build_spki_der(
            &OID_SLH_DSA_SHAKE_256S,
            &self.public_key_raw(),
        ))
    }

    /// Firma el mensaje (variante determinista del crate).
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        use slh_dsa::signature::Signer;
        match self.signing_key.try_sign(msg) {
            Ok(sig) => sig.to_vec(),
            Err(_) => Vec::new(),
        }
    }
}
