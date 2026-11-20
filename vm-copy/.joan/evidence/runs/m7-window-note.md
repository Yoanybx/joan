# Nota de ventana — Motor 7 (JOAN × Torre/OMTIVO), aplicación en la Mac

Fecha: 2026-11-09 · Compuerta: palabra expresa del dueño (2026-11-08
23:37 EST, «Aprobado lo que estás esperando de mí») · Sin commit: el
Paso 6 del paquete reserva el commit a la palabra del dueño tras ver
el diff.

## Sonda previa (medida, antes de escribir nada)

- HEAD `e5bd2064bdad01d6a16da7fcc1995faead3f073f`; árbol limpio salvo
  el no-rastreado preexistente `.joan/evidence/runs/run-1 2.json`
  (intacto al cierre).
- Suite base en el repo real, antes de aplicar: **234 pasadas, 0
  fallos** (`cargo test --workspace --locked`).
- Procesos del curso Investep no tocados en ningún momento
  (cloudflared y serve-investep vivos durante toda la ventana).

## Paso 0 — decisiones

Primitivas (workspace, `Cargo.toml` raíz; licencias verificadas
MIT/Apache-2.0 en el registro):

| Uso | Crate | Pin |
|---|---|---|
| SHA3-512 (MT-DUAL-1024) | `sha3` | `=0.10.9` |
| SHA-512 (MT-DUAL-1024) | `sha2` (ya en el workspace) | reutilizado |
| ML-DSA-87 (FIPS 204) | `ml-dsa` | `=0.1.2` |
| SLH-DSA-SHAKE-256s (FIPS 205) | `slh-dsa` | `=0.1.0` |
| Firma (tránsito de `slh-dsa`) | `signature` | `=2.3.0-pre.4` |

- El pin extra de `signature` es necesario: `slh-dsa 0.1.0` compila
  contra la generación `2.3.0-pre.4`; la unificación por defecto
  elige `pre.7` y la compilación de `slh-dsa` falla. Va declarado en
  `crates/joan-mt-verify/Cargo.toml` con su motivo.
- `Cargo.lock` regenerado: 20 paquetes nuevos (árboles
  ml-dsa/slh-dsa/sha3 + `joan-mt-verify`) y UN cambio de pin inducido
  (`rand_core 0.9.5 → 0.10.1`, por el árbol de firmas). La suite
  completa del workspace en verde es el árbitro de ese cambio.
- Alojamiento: `joan-trust` NO puede alojar las anclas MT (viajan
  como `TrustAnchors` del llamante, autenticadas por su configuración)
  y `joan-canonical` es el JCE propio de JOAN, no el JCS de MT. El
  juez es un crate nuevo, `joan-mt-verify`; el cliente enterprise vive
  en `joan-node` como submódulo nuevo `joan_node::mt_client` (la CLI y
  los comandos Genesis no se tocan).
...[truncated 3075 chars]
- **Paso 0.4: SOLO JUZGAR.** La extensión `PAYMENT` (D-19) queda sin
  adjudicar por el loop a la fecha de esta ventana; JOAN solo juzga y
  consume artefactos MT. Ningún código de esta aplicación acuña ni
  interpreta extensiones de pago.

## Pasos 1–5 — resultados

- **Paso 1 (juez `joan-mt-verify`):** batería de paridad contra el juez
  TS de referencia ejecutado (nunca vectores copiados a mano):
  **25/25 vectores, cero divergencias** (PAR-A01…A17, PAR-B01…B05,
  PAR-W01…W03).
- **Divergencia nombrada (del texto de la batería, no del código):**
  PAR-A04 — la batería esperaba INVALID para un campo extra de primer
  nivel en el paquete envolvente; el juez TS de referencia devuelve
  VALID (frontera de bytes exactos: el sobre se recorta antes de
  juzgar). Rust espeja al juez TS; la divergencia es entre el texto de
  la batería y el juez, y queda registrada aquí.
- **Paso 2:** matriz D-20 implementada en el juez (veredictos por
  componente; `CURRENT_STATE_UNKNOWN` siempre presente).
- **Paso 3 (cliente):** batería R-B01…R-B23 contra el doble fiel:
  **19/19 tests**. Contrato contra el servidor D04 real (§15.3):
  registro con prueba de posesión válido/inválido, petición sin firmar
  → 401, nonce repetido → 409 `MT_REPLAY_DETECTED`, ventana temporal →
  `MT_REQUEST_EXPIRED`.
- **§3.6:** el paquete exportado del servidor real se juzga con el juez
  TS y con el juez Rust: **CERO_DIVERGENCIAS** (veredicto, componentes,
  predicados y atribución).
- **Pasos 4–5 (C4 extremo a extremo):** abrir tenant, claves
  owner+attester, intención firmada, registro, sello y recibo juzgado
  localmente; el caso de `joan-case` solo alcanza `EvidenceLocked`
  tras un veredicto `FinalValid` archivado en `joan-evidence`.
  Intención forjada → `AGENT_SIGNATURE_INVALID` con **cero** registros
  creados (espejo de J7-09). Idempotencia HTTP: mismo sobre → mismo
  registro, sin duplicar.

## Puertas del repo

- `cargo fmt --check` limpio; clippy con `-D warnings` (all-targets,
  all-features) limpio sobre los paquetes tocados; doc-tests y build
  release de los paquetes tocados en verde.
- Sobre el juez se aplicó primero el autofix mecánico de clippy y cada
  corrección se reverificó con la batería de paridad completa. Quedan
  allows pedantes ACOTADOS y justificados en el propio código:
  `joan-mt-verify` (crate: conversiones acotadas, longitud de funciones
  del puerto fiel), `mt_client` (módulo: conversiones acotadas y firmas
  de la espec §15.3) y los arneses de test. Los deny del workspace
  (unwrap/expect/panic) se cumplen sin excepciones: los 9 `unwrap`
  iniciales se reescribieron con guardas fail-closed.
- Nota de entorno: dos tests preexistentes del CLI
  (`native_commands_require_explicit_machine_inputs`,
  `self_check_reports_founder_and_passes`) fallan en copias scratch
  bajo `/tmp` — demostrado con una copia pristina de control (mismos 2
  fallos sin cambios) — y pasan en el repo real, que es donde la suite
  completa de esta ventana corre.
