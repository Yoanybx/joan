//! Standalone, non-executing verification for JOAN bytecode artifacts.

use joan_ast::{
    AuthorityParameter, BinaryOperator, CanonicalExpression, CanonicalFunction, CanonicalMatchArm,
    CanonicalMatchPattern, CanonicalProgram, CanonicalRecordField, CanonicalStatement,
    EnumDeclaration, Expression, Function, InformationLabel, Parameter, Program, RecordDeclaration,
    RecordField, RecordFieldValue, Span, Statement, Type, UnaryOperator,
};
use joan_canonical::{Digest, Jce1Error, RegisteredDomainV1, digest_serializable_v1};
use joan_check::{CheckReceipt, check};
use joan_identity::{CanonicalAstIdentity, IdentityError, encode_canonical_ast};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Exact bytecode program schema accepted by this verifier.
pub const BYTECODE_PROGRAM_SCHEMA: &str = "joan.bytecode-program.v1";
/// Bytecode schema with linear authority slots.
pub const BYTECODE_PROGRAM_LINEAR_SCHEMA: &str = "joan.bytecode-program.v2";
/// Bytecode schema with tenant-purpose information-flow labels.
pub const BYTECODE_PROGRAM_INFORMATION_SCHEMA: &str = "joan.bytecode-program.v3";
/// Exact receipt schema emitted by this verifier.
pub const BYTECODE_VERIFICATION_RECEIPT_SCHEMA: &str = "joan.bytecode-verification-receipt.v0";
/// Verification receipt for linear bytecode.
pub const BYTECODE_VERIFICATION_LINEAR_RECEIPT_SCHEMA: &str =
    "joan.bytecode-verification-receipt.v1";
/// Verification receipt for information-flow bytecode.
pub const BYTECODE_VERIFICATION_INFORMATION_RECEIPT_SCHEMA: &str =
    "joan.bytecode-verification-receipt.v2";

const MAX_FUNCTIONS: usize = 1_024;
const MAX_ENUMS: usize = 256;
const MAX_VARIANTS_PER_ENUM: usize = 256;
const MAX_PAYLOAD_TYPES_PER_VARIANT: usize = 64;
const MAX_RECORDS: usize = 256;
const MAX_FIELDS_PER_RECORD: usize = 64;
const MIN_TUPLE_ELEMENTS: usize = 2;
const MAX_TUPLE_ELEMENTS: usize = 64;
const MIN_ARRAY_LENGTH: usize = 1;
const MAX_ARRAY_LENGTH: usize = 64;
const MAX_SLICE_LENGTH: usize = 64;
const MIN_MAP_CAPACITY: usize = 1;
const MAX_MAP_CAPACITY: usize = 64;
const MIN_SET_CAPACITY: usize = 1;
const MAX_SET_CAPACITY: usize = 64;
const MIN_LOOP_FUEL: u64 = 1;
const MAX_LOOP_FUEL: u64 = 1_024;
const MAX_PARAMETERS: usize = 64;
const MAX_LOCALS_PER_FUNCTION: usize = 100_064;
const MAX_STATEMENTS: usize = 100_000;
const MAX_EXPRESSION_NODES: usize = 200_000;
const MAX_EXPRESSION_DEPTH: usize = 256;
const MAX_INSTRUCTIONS_PER_FUNCTION: usize = 100_000;
const MAX_TOTAL_INSTRUCTIONS: u64 = 1_000_000;
const MAX_STACK_DEPTH: usize = 65_536;

/// One runtime value supported by the JOAN v0 VM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    tag = "type",
    content = "value",
    rename_all = "lowercase"
)]
pub enum Value {
    /// Signed 64-bit integer.
    I64(#[serde(with = "i64_decimal")] i64),
    /// Boolean.
    Bool(bool),
    /// UTF-8 string.
    String(String),
    /// Unit value.
    Unit,
    /// One variant of a declared enum (J1 slices L01-a/L01-b).
    Variant {
        /// Declared enum name.
        enum_name: String,
        /// Variant name inside the enum.
        variant: String,
        /// Payload values in declaration order; empty for unit variants, so
        /// L01-a value encodings stay byte-identical.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        payload: Vec<Value>,
    },
    /// One value of a declared record (J1 slice L01-d).
    ///
    /// Fields are stored sorted by field name — the one canonical layout
    /// every construction produces — so structural equality is exact.
    Record {
        /// Declared record name.
        record_name: String,
        /// Field values by field name, sorted by field name.
        fields: Vec<(String, Value)>,
    },
    /// One tuple value (J1 slice L01-e): element values in order. Tuples
    /// are structural, so the element list alone is the value's identity.
    Tuple(Vec<Value>),
    /// One fixed array value (J1 slice L02-a): element values in order,
    /// all of one type. Arrays are structural, so the element list alone
    /// is the value's identity.
    Array(Vec<Value>),
    /// One slice value (J1 slice L02-b): element values in order, all
    /// of one type; the vector's length is the value's run-time
    /// length, which may be 0. The declared maximum length lives in
    /// the value's type, never in the value itself.
    Slice(Vec<Value>),
    /// One bytes value (J1 slice L02-c): the raw byte sequence, whose
    /// length is the value's run-time length. Bytes carry no text
    /// interpretation; the vector alone is the value's identity.
    Bytes(Vec<u8>),
    /// One bounded map value (J1 slice L02-d): key/value entries in
    /// canonical (ascending key) order — the one layout every
    /// construction produces — so structural equality is exact. The
    /// declared capacity lives in the value's type, never in the
    /// value itself.
    Map(Vec<(Value, Value)>),
    /// One bounded set value (J1 slice L02-e): element values in
    /// canonical (ascending) order — the one layout every
    /// construction produces — so structural equality is exact. The
    /// declared capacity lives in the value's type, never in the
    /// value itself.
    Set(Vec<Value>),
}

/// The canonical order of two map key values (J1 slice L02-d):
/// numeric for integers, `false` before `true` for booleans, and
/// bytewise lexicographic for strings and byte sequences. Returns
/// `None` when either value is not a permitted key value or the two
/// keys have different shapes, so callers fail closed.
#[must_use]
pub fn map_key_order(left: &Value, right: &Value) -> Option<std::cmp::Ordering> {
    match (left, right) {
        (Value::I64(a), Value::I64(b)) => Some(a.cmp(b)),
        (Value::Bool(a), Value::Bool(b)) => Some(a.cmp(b)),
        (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
        (Value::Bytes(a), Value::Bytes(b)) => Some(a.cmp(b)),
        _ => None,
    }
}

/// Whether a value has one of the permitted map key shapes
/// (J1 slice L02-d): an integer, a boolean, a string or bytes.
#[must_use]
pub const fn is_map_key_value(value: &Value) -> bool {
    matches!(
        value,
        Value::I64(_) | Value::Bool(_) | Value::String(_) | Value::Bytes(_)
    )
}

/// Whether a type is one of the permitted map key types
/// (J1 slice L02-d): `i64`, `bool`, `string` or `bytes`.
#[must_use]
pub const fn is_map_key_type(value_type: &Type) -> bool {
    matches!(
        value_type,
        Type::I64 | Type::Bool | Type::String | Type::Bytes
    )
}

mod i64_decimal {
    use serde::{Deserialize, Deserializer, Serializer};

    #[allow(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde with modules require the serializer hook to borrow the field"
    )]
    pub fn serialize<S>(value: &i64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        let parsed = value.parse::<i64>().map_err(serde::de::Error::custom)?;
        if parsed.to_string() != value {
            return Err(serde::de::Error::custom(
                "i64 bytecode value is not canonical decimal text",
            ));
        }
        Ok(parsed)
    }
}

impl Value {
    fn value_type(&self) -> Type {
        match self {
            Self::I64(_) => Type::I64,
            Self::Bool(_) => Type::Bool,
            Self::String(_) => Type::String,
            Self::Unit => Type::Unit,
            Self::Variant { enum_name, .. } => Type::Named(enum_name.clone()),
            Self::Record { record_name, .. } => Type::Named(record_name.clone()),
            Self::Tuple(elements) => Type::Tuple(elements.iter().map(Self::value_type).collect()),
            Self::Array(elements) => Type::Array {
                // An empty array literal never survives verification
                // (the 1..=64 bound), so the unit element type used for
                // the empty case is never trusted.
                element: Box::new(elements.first().map_or(Type::Unit, Value::value_type)),
                length: elements.len(),
            },
            Self::Slice(elements) => Type::Slice {
                // A pushed slice literal is typed by its own element
                // count as its bound (J1 slice L02-b), so it can only
                // flow where that exact bound is declared. An empty
                // slice takes the unit element type, which is never
                // trusted, exactly as for arrays.
                element: Box::new(elements.first().map_or(Type::Unit, Value::value_type)),
                max_length: elements.len(),
            },
            Self::Bytes(_) => Type::Bytes,
            Self::Map(entries) => Type::Map {
                // A pushed map literal is typed by its own entry count
                // as its capacity (J1 slice L02-d), so it can only flow
                // where that exact capacity is declared. An empty map
                // takes the unit key and value types, which are never
                // trusted, exactly as for arrays and slices.
                key: Box::new(
                    entries
                        .first()
                        .map_or(Type::Unit, |(key, _)| key.value_type()),
                ),
                value: Box::new(
                    entries
                        .first()
                        .map_or(Type::Unit, |(_, value)| value.value_type()),
                ),
                capacity: entries.len(),
            },
            Self::Set(elements) => Type::Set {
                // A pushed set literal is typed by its own element
                // count as its capacity (J1 slice L02-e), so it can
                // only flow where that exact capacity is declared. An
                // empty set takes the unit element type, which is
                // never trusted, exactly as for maps.
                element: Box::new(elements.first().map_or(Type::Unit, Value::value_type)),
                capacity: elements.len(),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AbstractValue {
    value_type: Type,
    information: InformationLabel,
}

impl AbstractValue {
    fn public(value_type: Type) -> Self {
        Self {
            value_type,
            information: InformationLabel::Public,
        }
    }
}

/// One deterministic bytecode instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "op", rename_all = "kebab-case")]
pub enum Instruction {
    /// Push a constant.
    Push {
        /// Constant value.
        value: Value,
    },
    /// Copy an initialized local onto the value stack.
    LoadLocal {
        /// Zero-based frame slot.
        slot: usize,
    },
    /// Move a value into an uninitialized immutable local.
    StoreLocal {
        /// Zero-based frame slot.
        slot: usize,
    },
    /// Drop the top stack value.
    Pop,
    /// Negate an integer.
    Negate,
    /// Negate a boolean.
    Not,
    /// Add two integers.
    Add,
    /// Subtract two integers.
    Subtract,
    /// Multiply two integers.
    Multiply,
    /// Divide two integers.
    Divide,
    /// Compute integer remainder.
    Remainder,
    /// Compare equal primitive values.
    Equal,
    /// Compare unequal primitive values.
    NotEqual,
    /// Compare integers.
    Less,
    /// Compare integers.
    LessEqual,
    /// Compare integers.
    Greater,
    /// Compare integers.
    GreaterEqual,
    /// Boolean conjunction.
    And,
    /// Boolean disjunction.
    Or,
    /// Invoke one statically resolved function.
    Call {
        /// Function table index.
        function: usize,
        /// Number of arguments already on the value stack.
        argument_count: usize,
    },
    /// Record, but do not execute, a host-effect request.
    Request {
        /// Effect identifier.
        effect: String,
        /// Linear authority slot moved into this request.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authority: Option<String>,
        /// Exact request sink label in information-flow bytecode.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        information: Option<InformationLabel>,
        /// Number of arguments already on the value stack.
        argument_count: usize,
    },
    /// Build one payload-carrying enum variant from the top stack values (J1 slice L01-b).
    MakeVariant {
        /// Declared enum name.
        enum_name: String,
        /// Variant name inside the enum.
        variant: String,
        /// Number of payload values already on the value stack.
        argument_count: usize,
    },
    /// Test whether the top stack value is one variant, pushing the boolean
    /// result above it; the tested value stays in place (J1 slice L01-c).
    TestVariant {
        /// Declared enum name.
        enum_name: String,
        /// Variant name inside the enum.
        variant: String,
    },
    /// Pop a boolean and jump to `target` when it is false (J1 slice L01-c).
    /// Targets are always forward, so verified code still cannot loop.
    JumpIfFalse {
        /// Forward instruction index.
        target: usize,
    },
    /// Jump unconditionally to a forward `target` (J1 slice L01-c).
    Jump {
        /// Forward instruction index.
        target: usize,
    },
    /// Mark the head of a fuel-bounded loop and declare its
    /// per-entry pass budget (J1 slice L03-b). Executing it arms
    /// (or re-arms) the budget for the loop at this index.
    LoopBegin {
        /// Declared pass budget, within the J1 fuel bound.
        fuel: u64,
    },
    /// Consume one pass of the budget armed by the `LoopBegin` at
    /// `head` (J1 slice L03-b); a runtime error when no pass
    /// remains. Every backward pass crosses exactly one
    /// `LoopPass`, so the body runs at most the declared budget
    /// of times per entry.
    LoopPass {
        /// Instruction index of the loop head.
        head: usize,
    },
    /// The only backward edge in the instruction set (J1 slice
    /// L03-b): jump to the instruction after the `LoopBegin` at
    /// `head`. The verifier admits it only as the closing edge of
    /// the exact loop shape.
    JumpBack {
        /// Instruction index of the loop head.
        head: usize,
    },
    /// Push whether the iteration cursor armed by the `LoopBegin`
    /// at `head` still has an element in the collection value on
    /// top of the stack (J1 slice L03-c). The collection is
    /// peeked, not consumed: it rides the operand stack under
    /// the whole loop, the match-scrutinee discipline. The
    /// verifier admits this instruction only as the pinned
    /// condition of its own loop head.
    IterHasNext {
        /// Instruction index of the loop head.
        head: usize,
    },
    /// Push the element at the iteration cursor armed by the
    /// `LoopBegin` at `head` in the collection value on top of
    /// the stack — for a map, the (key, value) pair tuple — and
    /// advance the cursor by one (J1 slice L03-c). The
    /// collection is peeked, not consumed. The verifier admits
    /// this instruction only immediately after its own loop's
    /// `LoopPass`.
    IterElement {
        /// Instruction index of the loop head.
        head: usize,
    },
    /// The interior backward edge of a loop (J1 slice L03-d):
    /// jump to the instruction after the `LoopBegin` at `head`,
    /// re-testing the condition or the iteration cursor WITHOUT
    /// re-arming the fuel budget, touching the cursor, or
    /// consuming a pass — the pass it begins is consumed by the
    /// loop's own `LoopPass`, exactly as a fall-through pass is.
    /// The verifier admits it only strictly inside its own head's
    /// body region, naming the innermost such head, and discharges
    /// it with the same head-state restoration proof as
    /// `JumpBack`; unlike `JumpBack` it closes nothing and any
    /// number may name one head.
    LoopContinue {
        /// Instruction index of the loop head.
        head: usize,
    },
    /// Copy one payload field of the variant value on top of the stack into
    /// an uninitialized immutable local (J1 slice L01-c).
    BindVariantField {
        /// Declared enum name.
        enum_name: String,
        /// Variant name inside the enum.
        variant: String,
        /// Zero-based payload field index.
        field_index: usize,
        /// Zero-based frame slot receiving the field value.
        slot: usize,
    },
    /// Discard the value below the top of the stack, keeping the top
    /// (J1 slice L01-c); a finished `match` uses it to drop its scrutinee.
    PopSecond,
    /// Trap for a control-flow path the static checker proved impossible,
    /// such as falling through an exhaustive `match` (J1 slice L01-c).
    /// Executing it is a runtime error; verifying it requires nothing.
    Unreachable,
    /// Build one record value from the top stack values (J1 slice L01-d).
    /// The field values sit on the stack in the order `fields` names them,
    /// which is the canonical sorted-by-name order.
    MakeRecord {
        /// Declared record name.
        record_name: String,
        /// Field names in canonical (sorted) order.
        fields: Vec<String>,
    },
    /// Replace the record value on top of the stack with one of its field
    /// values (J1 slice L01-d).
    GetField {
        /// Declared field name of the record on top of the stack.
        field: String,
    },
    /// Build one tuple value from the top stack values (J1 slice L01-e).
    /// The element values sit on the stack in element order.
    MakeTuple {
        /// Number of element values already on the value stack.
        element_count: usize,
    },
    /// Replace the tuple value on top of the stack with one of its
    /// element values (J1 slice L01-e).
    GetIndex {
        /// Zero-based element index.
        index: usize,
    },
    /// Build one array value from the top stack values (J1 slice L02-a).
    /// The element values sit on the stack in element order and all
    /// share one type.
    MakeArray {
        /// Number of element values already on the value stack.
        element_count: usize,
    },
    /// Pop an `i64` index and the array or slice value below it, and
    /// push the element at that index (J1 slices L02-a/L02-b). The
    /// index is dynamic, so the instruction carries no operand.
    GetElement,
    /// Pop an `i64` length and the array or slice value below it, and
    /// push the slice holding the base's first `length` elements
    /// (J1 slice L02-b). The length is dynamic, so the instruction
    /// carries no operand.
    MakeSlice,
    /// Pop a slice value and push its run-time length as an `i64`
    /// (J1 slice L02-b). L02-c extends the same operation to bytes
    /// values, whose length is likewise carried by the value.
    SliceLength,
    /// Pop a string value and push its UTF-8 bytes (J1 slice L02-c).
    /// Encoding is total: every string encodes.
    EncodeBytes,
    /// Pop a bytes value and push the string it decodes to, validated
    /// as UTF-8 at run time (J1 slice L02-c). Decoding is fail-closed:
    /// invalid UTF-8 is a run-time error, never a lossy string.
    DecodeText,
    /// Build one map value from the top stack values (J1 slice L02-d).
    /// The stack holds key, value, key, value in entry order; the
    /// resulting map stores its entries in canonical key order.
    MakeMap {
        /// Number of key/value pairs already on the value stack.
        entry_count: usize,
    },
    /// Pop a key and the map value below it, and push whether the map
    /// holds an entry under that key (J1 slice L02-d). The key is
    /// dynamic, so the instruction carries no operand.
    MapContains,
    /// Build one set value from the top stack values (J1 slice
    /// L02-e). The stack holds the elements in source order; the
    /// resulting set stores them in canonical order.
    MakeSet {
        /// Number of element values already on the value stack.
        element_count: usize,
    },
    /// Return the only value on the frame stack.
    Return,
}

/// One effect-specific authority slot required for each function invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BytecodeAuthoritySlot {
    /// Slot name.
    pub name: String,
    /// Only effect this slot can authorize.
    pub effect: String,
}

/// One typed compiled function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BytecodeFunction {
    /// Function name.
    pub name: String,
    /// Number of parameter slots.
    pub parameter_count: usize,
    /// Ordered parameter types.
    pub parameter_types: Vec<Type>,
    /// Ordered parameter labels, present only in information-flow bytecode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_information: Option<Vec<InformationLabel>>,
    /// Total local slots, including parameters.
    pub local_count: usize,
    /// Ordered frame slot types, including parameters.
    pub local_types: Vec<Type>,
    /// Ordered frame-slot labels, present only in information-flow bytecode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_information: Option<Vec<InformationLabel>>,
    /// Declared return type.
    pub return_type: Type,
    /// Return label, present only in information-flow bytecode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_information: Option<InformationLabel>,
    /// Explicit sorted effect row.
    pub effects: Vec<String>,
    /// Sorted linear authority slots; absent only in legacy bytecode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_slots: Option<Vec<BytecodeAuthoritySlot>>,
    /// Ordered bytecode.
    pub instructions: Vec<Instruction>,
}

/// Complete deterministic bytecode artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BytecodeProgram {
    /// Artifact schema.
    pub schema: String,
    /// Module name.
    pub module: String,
    /// Canonical AST digest retained for compatibility and indexing.
    pub semantic_digest: Digest,
    /// Versioned JCE1 AST identity.
    pub semantic_identity: CanonicalAstIdentity,
    /// Exact span-free AST from which bytecode must be derived.
    pub canonical_ast: CanonicalProgram,
    /// Entrypoint function table index.
    pub entry_function: usize,
    /// Functions sorted by function name.
    pub functions: Vec<BytecodeFunction>,
}

/// Deterministic proof that an exact bytecode program passed without execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BytecodeVerificationReceipt {
    /// Receipt schema.
    pub schema: String,
    /// Always `verified`.
    pub status: String,
    /// Exact verifier profile.
    pub verifier: String,
    /// Typed identity of the complete bytecode payload.
    pub bytecode_digest: Digest,
    /// Canonical AST identity bound to the bytecode.
    pub semantic_digest: Digest,
    /// Number of verified functions.
    pub function_count: u64,
    /// Number of verified instructions.
    pub instruction_count: u64,
    /// Largest abstract operand-stack depth.
    pub max_stack_depth: u64,
    /// Exact code-generation binding rule.
    pub codegen_binding: String,
    /// Verifier effect policy.
    pub effect_profile: String,
}

/// Bytecode identity, structure, typing or code-generation failure.
#[derive(Debug, Error)]
pub enum BytecodeError {
    /// JCE1 canonicalization or typed hashing failed.
    #[error(transparent)]
    Jce1(#[from] Jce1Error),
    /// Canonical AST identity construction failed.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// Canonical AST failed the existing static checker.
    #[error("canonical AST failed static checks: {0}")]
    Static(String),
    /// Artifact contract or abstract bytecode validation failed.
    #[error("invalid bytecode: {0}")]
    Invalid(String),
    /// Supplied instructions differ from independently emitted instructions.
    #[error("bytecode does not match deterministic code generation from its canonical AST")]
    CodegenMismatch,
}

/// Verify a complete artifact without executing instructions or host effects.
pub fn verify_bytecode(
    program: &BytecodeProgram,
) -> Result<BytecodeVerificationReceipt, BytecodeError> {
    let (digest_domain, receipt_schema, effect_profile, codegen_binding) =
        bytecode_profile(&program.schema, &program.canonical_ast.schema)?;
    validate_canonical_shape(&program.canonical_ast)?;
    let check_receipt = check_canonical_ast(&program.canonical_ast)?;
    let encoded = encode_canonical_ast(&program.canonical_ast)?;
    if program.semantic_identity != encoded.identity {
        return Err(BytecodeError::Invalid(
            "semantic identity does not match the embedded canonical AST".to_owned(),
        ));
    }
    if program.semantic_digest != program.semantic_identity.digest {
        return Err(BytecodeError::Invalid(
            "semantic digest does not match the canonical AST identity".to_owned(),
        ));
    }
    if program.module != program.canonical_ast.module || program.module != check_receipt.module {
        return Err(BytecodeError::Invalid(
            "module does not match the embedded canonical AST".to_owned(),
        ));
    }

    let observation = verify_structure(program)?;
    let expected = independently_emit(&program.canonical_ast, encoded.identity)?;
    if program != &expected {
        return Err(BytecodeError::CodegenMismatch);
    }
    let bytecode_digest = digest_serializable_v1(digest_domain, program)?;
    Ok(BytecodeVerificationReceipt {
        schema: receipt_schema.to_owned(),
        status: "verified".to_owned(),
        verifier: "joan-standalone-bytecode-verifier-v0".to_owned(),
        bytecode_digest,
        semantic_digest: program.semantic_digest.clone(),
        function_count: u64::try_from(program.functions.len())
            .map_err(|_| BytecodeError::Invalid("function count exceeds u64".to_owned()))?,
        instruction_count: observation.instruction_count,
        max_stack_depth: u64::try_from(observation.max_stack_depth)
            .map_err(|_| BytecodeError::Invalid("stack depth exceeds u64".to_owned()))?,
        codegen_binding: codegen_binding.to_owned(),
        effect_profile: effect_profile.to_owned(),
    })
}

fn bytecode_profile(
    program_schema: &str,
    ast_schema: &str,
) -> Result<(RegisteredDomainV1, &'static str, &'static str, &'static str), BytecodeError> {
    match (program_schema, ast_schema) {
        (BYTECODE_PROGRAM_SCHEMA, CanonicalProgram::LEGACY_SCHEMA) => Ok((
            RegisteredDomainV1::BytecodeProgram,
            BYTECODE_VERIFICATION_RECEIPT_SCHEMA,
            "requests-validated-never-executed",
            "canonical-ast-v0-independent-emitter-exact-match",
        )),
        (BYTECODE_PROGRAM_LINEAR_SCHEMA, CanonicalProgram::LINEAR_SCHEMA) => Ok((
            RegisteredDomainV1::BytecodeProgramLinear,
            BYTECODE_VERIFICATION_LINEAR_RECEIPT_SCHEMA,
            "linear-authority-validated-never-executed",
            "canonical-ast-v1-independent-emitter-exact-match",
        )),
        (BYTECODE_PROGRAM_INFORMATION_SCHEMA, CanonicalProgram::INFORMATION_SCHEMA) => Ok((
            RegisteredDomainV1::BytecodeProgramInformation,
            BYTECODE_VERIFICATION_INFORMATION_RECEIPT_SCHEMA,
            "tenant-purpose-flow-and-linear-authority-validated-never-executed",
            "canonical-ast-v2-independent-emitter-exact-match",
        )),
        _ => Err(BytecodeError::Invalid(format!(
            "unsupported bytecode/canonical AST schema pair {program_schema} / {ast_schema}"
        ))),
    }
}

/// Reconstruct and statically check the source-equivalent canonical AST.
pub fn check_canonical_ast(ast: &CanonicalProgram) -> Result<CheckReceipt, BytecodeError> {
    validate_canonical_shape(ast)?;
    let program = program_from_canonical(ast)?;
    check(&program).map_err(|report| {
        let reason = report.diagnostics.first().map_or_else(
            || "checker rejected without diagnostics".to_owned(),
            |item| format!("{} {}", item.code, item.message),
        );
        BytecodeError::Static(reason)
    })
}

fn validate_canonical_shape(ast: &CanonicalProgram) -> Result<(), BytecodeError> {
    if !CanonicalProgram::supports_schema(&ast.schema) {
        return Err(BytecodeError::Invalid(format!(
            "unsupported canonical AST schema {}",
            ast.schema
        )));
    }
    validate_identifier("module", &ast.module)?;
    if ast.enums.len() > MAX_ENUMS {
        return Err(BytecodeError::Invalid(format!(
            "enum count exceeds {MAX_ENUMS}"
        )));
    }
    let mut previous_enum: Option<&str> = None;
    for declaration in &ast.enums {
        validate_identifier("enum", &declaration.name)?;
        if previous_enum.is_some_and(|previous| previous >= declaration.name.as_str()) {
            return Err(BytecodeError::Invalid(
                "canonical enums must be strictly sorted by name".to_owned(),
            ));
        }
        previous_enum = Some(&declaration.name);
        if declaration.variants.is_empty() || declaration.variants.len() > MAX_VARIANTS_PER_ENUM {
            return Err(BytecodeError::Invalid(format!(
                "enum {} variant count must be 1..={MAX_VARIANTS_PER_ENUM}",
                declaration.name
            )));
        }
        let mut seen_variants = BTreeSet::new();
        for variant in &declaration.variants {
            validate_identifier("enum variant", variant.name())?;
            if variant.payload().len() > MAX_PAYLOAD_TYPES_PER_VARIANT {
                return Err(BytecodeError::Invalid(format!(
                    "enum {} variant {} payload type count exceeds {MAX_PAYLOAD_TYPES_PER_VARIANT}",
                    declaration.name,
                    variant.name()
                )));
            }
            if !seen_variants.insert(variant.name()) {
                return Err(BytecodeError::Invalid(format!(
                    "enum {} declares duplicate variant {}",
                    declaration.name,
                    variant.name()
                )));
            }
        }
    }
    validate_canonical_records(ast)?;
    if ast.functions.is_empty() || ast.functions.len() > MAX_FUNCTIONS {
        return Err(BytecodeError::Invalid(format!(
            "function count must be 1..={MAX_FUNCTIONS}"
        )));
    }
    let mut previous_name: Option<&str> = None;
    let mut statement_count = 0usize;
    let mut expression_count = 0usize;
    for function in &ast.functions {
        validate_identifier("function", &function.name)?;
        if previous_name.is_some_and(|previous| previous >= function.name.as_str()) {
            return Err(BytecodeError::Invalid(
                "canonical functions must be strictly sorted by name".to_owned(),
            ));
        }
        previous_name = Some(&function.name);
        if function.parameters.len() > MAX_PARAMETERS {
            return Err(BytecodeError::Invalid(format!(
                "parameter count exceeds {MAX_PARAMETERS}"
            )));
        }
        for parameter in &function.parameters {
            validate_identifier("parameter", &parameter.name)?;
            validate_optional_information(parameter.information.as_ref())?;
        }
        validate_optional_information(function.return_information.as_ref())?;
        validate_sorted_effects(&function.effects)?;
        validate_canonical_authorities(ast.is_linear(), function)?;
        validate_canonical_information(ast.is_information_flow(), function)?;
        statement_count = statement_count
            .checked_add(function.body.len())
            .ok_or_else(|| BytecodeError::Invalid("statement count overflow".to_owned()))?;
        if statement_count > MAX_STATEMENTS {
            return Err(BytecodeError::Invalid(format!(
                "statement count exceeds {MAX_STATEMENTS}"
            )));
        }
        for statement in &function.body {
            validate_statement(
                statement,
                ast.is_linear(),
                ast.is_information_flow(),
                &mut expression_count,
            )?;
        }
    }
    Ok(())
}

fn validate_canonical_records(ast: &CanonicalProgram) -> Result<(), BytecodeError> {
    if ast.records.len() > MAX_RECORDS {
        return Err(BytecodeError::Invalid(format!(
            "record count exceeds {MAX_RECORDS}"
        )));
    }
    let mut previous_record: Option<&str> = None;
    for declaration in &ast.records {
        validate_identifier("record", &declaration.name)?;
        if previous_record.is_some_and(|previous| previous >= declaration.name.as_str()) {
            return Err(BytecodeError::Invalid(
                "canonical records must be strictly sorted by name".to_owned(),
            ));
        }
        previous_record = Some(&declaration.name);
        if declaration.fields.is_empty() || declaration.fields.len() > MAX_FIELDS_PER_RECORD {
            return Err(BytecodeError::Invalid(format!(
                "record {} field count must be 1..={MAX_FIELDS_PER_RECORD}",
                declaration.name
            )));
        }
        let mut seen_fields = BTreeSet::new();
        for field in &declaration.fields {
            validate_identifier("record field", &field.name)?;
            if !seen_fields.insert(&field.name) {
                return Err(BytecodeError::Invalid(format!(
                    "record {} declares duplicate field {}",
                    declaration.name, field.name
                )));
            }
        }
    }
    Ok(())
}

fn validate_bytecode_authorities(
    linear: bool,
    function: &BytecodeFunction,
) -> Result<(), BytecodeError> {
    match (linear, &function.authority_slots) {
        (false, None) => Ok(()),
        (false, Some(_)) => Err(BytecodeError::Invalid(format!(
            "legacy function {} contains authority slots",
            function.name
        ))),
        (true, None) => Err(BytecodeError::Invalid(format!(
            "linear function {} has no authority slot table",
            function.name
        ))),
        (true, Some(slots)) => {
            let mut previous: Option<&str> = None;
            for slot in slots {
                validate_identifier("bytecode authority slot", &slot.name)?;
                validate_identifier("bytecode authority effect", &slot.effect)?;
                if previous.is_some_and(|item| item >= slot.name.as_str()) {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} authority slots are not strictly sorted",
                        function.name
                    )));
                }
                if function.effects.binary_search(&slot.effect).is_err() {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} authority slot {} widens undeclared effect {}",
                        function.name, slot.name, slot.effect
                    )));
                }
                previous = Some(&slot.name);
            }
            Ok(())
        }
    }
}

fn validate_bytecode_information(
    information_flow: bool,
    function: &BytecodeFunction,
) -> Result<(), BytecodeError> {
    match (
        information_flow,
        &function.parameter_information,
        &function.local_information,
        &function.return_information,
    ) {
        (false, None, None, None) => Ok(()),
        (false, _, _, _) => Err(BytecodeError::Invalid(format!(
            "non-flow function {} contains information tables",
            function.name
        ))),
        (true, Some(parameters), Some(locals), Some(return_label)) => {
            if parameters.len() != function.parameter_count
                || locals.len() != function.local_count
                || parameters != &locals[..function.parameter_count]
            {
                return Err(BytecodeError::Invalid(format!(
                    "flow function {} has inconsistent information tables",
                    function.name
                )));
            }
            for label in parameters.iter().chain(locals).chain([return_label]) {
                validate_optional_information(Some(label))?;
            }
            Ok(())
        }
        (true, _, _, _) => Err(BytecodeError::Invalid(format!(
            "flow function {} has incomplete information tables",
            function.name
        ))),
    }
}

fn validate_canonical_authorities(
    linear: bool,
    function: &CanonicalFunction,
) -> Result<(), BytecodeError> {
    match (linear, &function.authorities) {
        (false, None) => Ok(()),
        (false, Some(_)) => Err(BytecodeError::Invalid(
            "legacy canonical AST cannot contain authority slots".to_owned(),
        )),
        (true, None) => Err(BytecodeError::Invalid(format!(
            "linear function {} has no authority slot declaration",
            function.name
        ))),
        (true, Some(authorities)) => {
            let mut previous: Option<&str> = None;
            for authority in authorities {
                validate_identifier("authority slot", &authority.name)?;
                validate_identifier("authority effect", &authority.effect)?;
                if previous.is_some_and(|item| item >= authority.name.as_str()) {
                    return Err(BytecodeError::Invalid(
                        "authority slots must be strictly sorted by name".to_owned(),
                    ));
                }
                previous = Some(&authority.name);
            }
            Ok(())
        }
    }
}

fn validate_canonical_information(
    information_flow: bool,
    function: &CanonicalFunction,
) -> Result<(), BytecodeError> {
    validate_information_presence(
        information_flow,
        function.return_information.as_ref(),
        "return",
    )?;
    for parameter in &function.parameters {
        validate_information_presence(
            information_flow,
            parameter.information.as_ref(),
            "parameter",
        )?;
    }
    Ok(())
}

fn validate_information_presence(
    information_flow: bool,
    label: Option<&InformationLabel>,
    boundary: &str,
) -> Result<(), BytecodeError> {
    match (information_flow, label) {
        (true, Some(label)) => validate_optional_information(Some(label)),
        (true, None) => Err(BytecodeError::Invalid(format!(
            "flow {boundary} has no information label"
        ))),
        (false, None) => Ok(()),
        (false, Some(_)) => Err(BytecodeError::Invalid(format!(
            "non-flow {boundary} contains an information label"
        ))),
    }
}

fn validate_optional_information(label: Option<&InformationLabel>) -> Result<(), BytecodeError> {
    if let Some(InformationLabel::Secret { tenant, purpose }) = label {
        validate_identifier("information tenant", tenant)?;
        validate_identifier("information purpose", purpose)?;
    }
    Ok(())
}

fn validate_sorted_effects(effects: &[String]) -> Result<(), BytecodeError> {
    let mut previous: Option<&str> = None;
    for effect in effects {
        validate_identifier("effect", effect)?;
        if previous.is_some_and(|item| item >= effect.as_str()) {
            return Err(BytecodeError::Invalid(
                "effect rows must be strictly sorted".to_owned(),
            ));
        }
        previous = Some(effect);
    }
    Ok(())
}

fn validate_statement(
    statement: &CanonicalStatement,
    linear: bool,
    information_flow: bool,
    expression_count: &mut usize,
) -> Result<(), BytecodeError> {
    match statement {
        CanonicalStatement::Let {
            name,
            information,
            value,
            ..
        } => {
            validate_identifier("local", name)?;
            validate_information_presence(information_flow, information.as_ref(), "local")?;
            validate_expression(value, 0, expression_count)
        }
        CanonicalStatement::Return { value } => value.as_ref().map_or(Ok(()), |expression| {
            validate_expression(expression, 0, expression_count)
        }),
        CanonicalStatement::Request {
            effect,
            authority,
            information,
            arguments,
        } => {
            validate_identifier("requested effect", effect)?;
            validate_information_presence(information_flow, information.as_ref(), "request")?;
            match (linear, authority) {
                (false, None) => {}
                (true, Some(authority)) => validate_identifier("request authority", authority)?,
                (false, Some(_)) => {
                    return Err(BytecodeError::Invalid(
                        "legacy request cannot name an authority slot".to_owned(),
                    ));
                }
                (true, None) => {
                    return Err(BytecodeError::Invalid(
                        "linear request must name an authority slot".to_owned(),
                    ));
                }
            }
            for argument in arguments {
                validate_expression(argument, 0, expression_count)?;
            }
            Ok(())
        }
        CanonicalStatement::Expression { expression } => {
            validate_expression(expression, 0, expression_count)
        }
    }
}

/// Validate each operand of a compound canonical expression at the next
/// depth (call arguments, variant arguments, tuple and array elements).
fn validate_operands(
    operands: &[CanonicalExpression],
    depth: usize,
    count: &mut usize,
) -> Result<(), BytecodeError> {
    for operand in operands {
        validate_expression(operand, depth + 1, count)?;
    }
    Ok(())
}

/// The fuel bound every layer of a loop agrees on (J1 slice
/// L03-b): the checker, the canonical validator, the bytecode
/// verifier and both emitters all carry the same range.
fn validate_loop_fuel(fuel: u64) -> Result<(), BytecodeError> {
    if (MIN_LOOP_FUEL..=MAX_LOOP_FUEL).contains(&fuel) {
        Ok(())
    } else {
        Err(BytecodeError::Invalid(format!(
            "canonical while fuel budget is outside {MIN_LOOP_FUEL}..={MAX_LOOP_FUEL}"
        )))
    }
}

fn validate_while(
    condition: &CanonicalExpression,
    fuel: u64,
    body: &CanonicalExpression,
    depth: usize,
    count: &mut usize,
) -> Result<(), BytecodeError> {
    validate_loop_fuel(fuel)?;
    validate_expression(condition, depth + 1, count)?;
    validate_expression(body, depth + 1, count)
}

fn validate_for(
    variable: &str,
    collection: &CanonicalExpression,
    body: &CanonicalExpression,
    depth: usize,
    count: &mut usize,
) -> Result<(), BytecodeError> {
    validate_identifier("for variable", variable)?;
    validate_expression(collection, depth + 1, count)?;
    validate_expression(body, depth + 1, count)
}

#[allow(
    clippy::too_many_lines,
    reason = "one flat canonical-AST validator keeps every expression form's structural rule reviewable in one place"
)]
fn validate_expression(
    expression: &CanonicalExpression,
    depth: usize,
    count: &mut usize,
) -> Result<(), BytecodeError> {
    if depth > MAX_EXPRESSION_DEPTH {
        return Err(BytecodeError::Invalid(format!(
            "expression depth exceeds {MAX_EXPRESSION_DEPTH}"
        )));
    }
    *count = count
        .checked_add(1)
        .ok_or_else(|| BytecodeError::Invalid("expression count overflow".to_owned()))?;
    if *count > MAX_EXPRESSION_NODES {
        return Err(BytecodeError::Invalid(format!(
            "expression node count exceeds {MAX_EXPRESSION_NODES}"
        )));
    }
    match expression {
        CanonicalExpression::Integer { value } => validate_integer_literal(value)?,
        CanonicalExpression::Variable { name } => validate_identifier("variable", name)?,
        CanonicalExpression::Unary { operand, .. } => {
            validate_expression(operand, depth + 1, count)?;
        }
        CanonicalExpression::Binary { left, right, .. } => {
            validate_expression(left, depth + 1, count)?;
            validate_expression(right, depth + 1, count)?;
        }
        CanonicalExpression::Call {
            function,
            arguments,
        } => {
            validate_identifier("callee", function)?;
            validate_operands(arguments, depth, count)?;
        }
        CanonicalExpression::Variant {
            enum_name,
            variant,
            arguments,
        } => {
            validate_identifier("enum", enum_name)?;
            validate_identifier("enum variant", variant)?;
            validate_operands(arguments, depth, count)?;
        }
        CanonicalExpression::Match { scrutinee, arms } => {
            validate_expression(scrutinee, depth + 1, count)?;
            for arm in arms {
                validate_match_arm(arm, depth, count)?;
            }
        }
        CanonicalExpression::If {
            condition,
            then_branch,
            else_branch,
        } => {
            validate_expression(condition, depth + 1, count)?;
            validate_expression(then_branch, depth + 1, count)?;
            if let Some(else_branch) = else_branch {
                validate_expression(else_branch, depth + 1, count)?;
            }
        }
        CanonicalExpression::While {
            condition,
            fuel,
            body,
        } => {
            validate_while(condition, *fuel, body, depth, count)?;
        }
        CanonicalExpression::For {
            variable,
            collection,
            body,
        } => {
            validate_for(variable, collection, body, depth, count)?;
        }
        CanonicalExpression::Record {
            record_name,
            fields,
        } => {
            validate_record_construction(record_name, fields, depth, count)?;
        }
        CanonicalExpression::FieldAccess { base, field } => {
            validate_identifier("record field", field)?;
            validate_expression(base, depth + 1, count)?;
        }
        CanonicalExpression::Tuple { elements }
        | CanonicalExpression::ArrayLiteral { elements }
        | CanonicalExpression::SetLiteral { elements } => {
            validate_operands(elements, depth, count)?;
        }
        CanonicalExpression::TupleAccess { base, .. }
        | CanonicalExpression::SliceLength { base } => {
            validate_expression(base, depth + 1, count)?;
        }
        CanonicalExpression::IndexAccess { base, index }
        | CanonicalExpression::SliceConstruction {
            base,
            length: index,
        }
        | CanonicalExpression::MapContains { base, key: index } => {
            validate_expression(base, depth + 1, count)?;
            validate_expression(index, depth + 1, count)?;
        }
        CanonicalExpression::BytesEncode { text } => validate_expression(text, depth + 1, count)?,
        CanonicalExpression::TextDecode { bytes } => validate_expression(bytes, depth + 1, count)?,
        CanonicalExpression::MapLiteral { entries } => validate_map_entries(entries, depth, count)?,
        // The loop exits (J1 slice L03-d) join the literals: bare
        // forms with no payload to validate; where one may stand
        // is the checker's placement walk, not this structural
        // pass.
        CanonicalExpression::Boolean { .. }
        | CanonicalExpression::String { .. }
        | CanonicalExpression::BytesLiteral { .. }
        | CanonicalExpression::Break
        | CanonicalExpression::Continue => {}
    }
    Ok(())
}

/// Validate one canonical integer literal: it must parse as an
/// `i64` and print back as exactly itself.
fn validate_integer_literal(value: &str) -> Result<(), BytecodeError> {
    let parsed = value
        .parse::<i64>()
        .map_err(|_| BytecodeError::Invalid("integer literal is outside i64".to_owned()))?;
    if parsed.to_string() != value {
        return Err(BytecodeError::Invalid(
            "integer literal is not canonical decimal i64".to_owned(),
        ));
    }
    Ok(())
}

fn validate_match_arm(
    arm: &CanonicalMatchArm,
    depth: usize,
    count: &mut usize,
) -> Result<(), BytecodeError> {
    if let joan_ast::CanonicalMatchPattern::Variant {
        enum_name,
        variant,
        bindings,
    } = &arm.pattern
    {
        validate_identifier("enum", enum_name)?;
        validate_identifier("enum variant", variant)?;
        for binding in bindings {
            validate_identifier("match binding", binding)?;
        }
    }
    validate_expression(&arm.body, depth + 1, count)
}

fn validate_identifier(field: &str, value: &str) -> Result<(), BytecodeError> {
    let mut bytes = value.bytes();
    if !bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(BytecodeError::Invalid(format!(
            "{field} must use JOAN ASCII identifier syntax"
        )));
    }
    Ok(())
}

fn program_from_canonical(ast: &CanonicalProgram) -> Result<Program, BytecodeError> {
    Ok(Program {
        schema: "joan.ast.v0".to_owned(),
        module: ast.module.clone(),
        enums: ast
            .enums
            .iter()
            .map(|declaration| EnumDeclaration {
                name: declaration.name.clone(),
                variants: declaration.variants.clone(),
                span: Span::default(),
            })
            .collect(),
        records: ast
            .records
            .iter()
            .map(|declaration| RecordDeclaration {
                name: declaration.name.clone(),
                fields: declaration
                    .fields
                    .iter()
                    .map(|field| RecordField {
                        name: field.name.clone(),
                        value_type: field.value_type.clone(),
                        span: Span::default(),
                    })
                    .collect(),
                span: Span::default(),
            })
            .collect(),
        information_flow: ast.is_information_flow(),
        functions: ast
            .functions
            .iter()
            .map(function_from_canonical)
            .collect::<Result<Vec<_>, _>>()?,
        span: Span::default(),
    })
}

fn function_from_canonical(function: &CanonicalFunction) -> Result<Function, BytecodeError> {
    Ok(Function {
        name: function.name.clone(),
        parameters: function
            .parameters
            .iter()
            .map(|parameter| Parameter {
                name: parameter.name.clone(),
                value_type: parameter.value_type.clone(),
                information: parameter.information.clone(),
                span: Span::default(),
            })
            .collect(),
        return_type: function.return_type.clone(),
        return_information: function.return_information.clone(),
        effects: function.effects.clone(),
        authorities: function.authorities.as_ref().map(|authorities| {
            authorities
                .iter()
                .map(|authority| AuthorityParameter {
                    name: authority.name.clone(),
                    effect: authority.effect.clone(),
                    span: Span::default(),
                })
                .collect()
        }),
        body: function
            .body
            .iter()
            .map(statement_from_canonical)
            .collect::<Result<Vec<_>, _>>()?,
        span: Span::default(),
    })
}

fn statement_from_canonical(statement: &CanonicalStatement) -> Result<Statement, BytecodeError> {
    let span = Span::default();
    Ok(match statement {
        CanonicalStatement::Let {
            name,
            value_type,
            information,
            value,
        } => Statement::Let {
            name: name.clone(),
            value_type: value_type.clone(),
            information: information.clone(),
            value: expression_from_canonical(value)?,
            span,
        },
        CanonicalStatement::Return { value } => Statement::Return {
            value: value.as_ref().map(expression_from_canonical).transpose()?,
            span,
        },
        CanonicalStatement::Request {
            effect,
            authority,
            information,
            arguments,
        } => Statement::Request {
            effect: effect.clone(),
            authority: authority.clone(),
            information: information.clone(),
            arguments: arguments
                .iter()
                .map(expression_from_canonical)
                .collect::<Result<Vec<_>, _>>()?,
            span,
        },
        CanonicalStatement::Expression { expression } => Statement::Expression {
            expression: expression_from_canonical(expression)?,
            span,
        },
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "one flat canonical-AST reconstruction keeps every expression form's projection reviewable in one place"
)]
fn expression_from_canonical(
    expression: &CanonicalExpression,
) -> Result<Expression, BytecodeError> {
    let span = Span::default();
    Ok(match expression {
        CanonicalExpression::Integer { value } => Expression::Integer {
            value: value
                .parse::<i64>()
                .map_err(|_| BytecodeError::Invalid("integer literal is outside i64".to_owned()))?,
            span,
        },
        CanonicalExpression::Boolean { value } => Expression::Boolean {
            value: *value,
            span,
        },
        CanonicalExpression::String { value } => Expression::String {
            value: value.clone(),
            span,
        },
        CanonicalExpression::Variable { name } => Expression::Variable {
            name: name.clone(),
            span,
        },
        CanonicalExpression::Unary { operator, operand } => Expression::Unary {
            operator: operator.clone(),
            operand: Box::new(expression_from_canonical(operand)?),
            span,
        },
        CanonicalExpression::Binary {
            operator,
            left,
            right,
        } => Expression::Binary {
            operator: operator.clone(),
            left: Box::new(expression_from_canonical(left)?),
            right: Box::new(expression_from_canonical(right)?),
            span,
        },
        CanonicalExpression::Call {
            function,
            arguments,
        } => call_from_canonical(function, arguments, span)?,
        CanonicalExpression::Variant {
            enum_name,
            variant,
            arguments,
        } => variant_from_canonical(enum_name, variant, arguments, span)?,
        CanonicalExpression::Match { scrutinee, arms } => {
            match_from_canonical(scrutinee, arms, span)?
        }
        CanonicalExpression::If {
            condition,
            then_branch,
            else_branch,
        } => if_from_canonical(condition, then_branch, else_branch.as_deref(), span)?,
        CanonicalExpression::While {
            condition,
            fuel,
            body,
        } => while_from_canonical(condition, *fuel, body, span)?,
        CanonicalExpression::For {
            variable,
            collection,
            body,
        } => for_from_canonical(variable, collection, body, span)?,
        CanonicalExpression::Break => Expression::Break { span },
        CanonicalExpression::Continue => Expression::Continue { span },
        CanonicalExpression::Record {
            record_name,
            fields,
        } => record_from_canonical(record_name, fields, span)?,
        CanonicalExpression::FieldAccess { base, field } => Expression::FieldAccess {
            base: Box::new(expression_from_canonical(base)?),
            field: field.clone(),
            span,
        },
        CanonicalExpression::Tuple { elements } => Expression::Tuple {
            elements: elements
                .iter()
                .map(expression_from_canonical)
                .collect::<Result<Vec<_>, _>>()?,
            span,
        },
        CanonicalExpression::TupleAccess { base, index } => Expression::TupleAccess {
            base: Box::new(expression_from_canonical(base)?),
            index: *index,
            span,
        },
        CanonicalExpression::ArrayLiteral { elements } => {
            array_literal_from_canonical(elements, span)?
        }
        CanonicalExpression::IndexAccess { base, index } => {
            index_access_from_canonical(base, index, span)?
        }
        CanonicalExpression::SliceConstruction { base, length } => {
            slice_construction_from_canonical(base, length, span)?
        }
        CanonicalExpression::SliceLength { base } => slice_length_from_canonical(base, span)?,
        CanonicalExpression::BytesLiteral { value } => Expression::BytesLiteral {
            value: value.clone(),
            span,
        },
        CanonicalExpression::BytesEncode { text } => bytes_encode_from_canonical(text, span)?,
        CanonicalExpression::TextDecode { bytes } => text_decode_from_canonical(bytes, span)?,
        CanonicalExpression::MapLiteral { entries } => map_literal_from_canonical(entries, span)?,
        CanonicalExpression::SetLiteral { elements } => set_literal_from_canonical(elements, span)?,
        CanonicalExpression::MapContains { base, key } => {
            map_contains_from_canonical(base, key, span)?
        }
    })
}

fn record_from_canonical(
    record_name: &str,
    fields: &[joan_ast::CanonicalRecordFieldValue],
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::Record {
        record_name: record_name.to_owned(),
        fields: fields
            .iter()
            .map(|field| record_field_from_canonical(field, span))
            .collect::<Result<Vec<_>, _>>()?,
        span,
    })
}

fn validate_record_construction(
    record_name: &str,
    fields: &[joan_ast::CanonicalRecordFieldValue],
    depth: usize,
    count: &mut usize,
) -> Result<(), BytecodeError> {
    validate_identifier("record", record_name)?;
    let mut previous_field: Option<&str> = None;
    for field in fields {
        validate_identifier("record field", &field.name)?;
        if previous_field.is_some_and(|previous| previous >= field.name.as_str()) {
            return Err(BytecodeError::Invalid(
                "canonical record construction fields must be strictly sorted by name".to_owned(),
            ));
        }
        previous_field = Some(&field.name);
        validate_expression(&field.value, depth + 1, count)?;
    }
    Ok(())
}

fn validate_map_entries(
    entries: &[joan_ast::CanonicalMapEntry],
    depth: usize,
    count: &mut usize,
) -> Result<(), BytecodeError> {
    for entry in entries {
        validate_expression(&entry.key, depth + 1, count)?;
        validate_expression(&entry.value, depth + 1, count)?;
    }
    Ok(())
}

fn map_literal_from_canonical(
    entries: &[joan_ast::CanonicalMapEntry],
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::MapLiteral {
        entries: entries
            .iter()
            .map(|entry| {
                Ok(joan_ast::MapEntry {
                    key: expression_from_canonical(&entry.key)?,
                    value: expression_from_canonical(&entry.value)?,
                    span,
                })
            })
            .collect::<Result<Vec<_>, BytecodeError>>()?,
        span,
    })
}

fn set_literal_from_canonical(
    elements: &[CanonicalExpression],
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::SetLiteral {
        elements: elements
            .iter()
            .map(expression_from_canonical)
            .collect::<Result<Vec<_>, _>>()?,
        span,
    })
}

fn map_contains_from_canonical(
    base: &CanonicalExpression,
    key: &CanonicalExpression,
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::MapContains {
        base: Box::new(expression_from_canonical(base)?),
        key: Box::new(expression_from_canonical(key)?),
        span,
    })
}

/// Rebuild one call expression from its canonical form.
fn call_from_canonical(
    function: &str,
    arguments: &[CanonicalExpression],
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::Call {
        function: function.to_owned(),
        arguments: arguments
            .iter()
            .map(expression_from_canonical)
            .collect::<Result<Vec<_>, _>>()?,
        span,
    })
}

fn variant_from_canonical(
    enum_name: &str,
    variant: &str,
    arguments: &[CanonicalExpression],
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::Variant {
        enum_name: enum_name.to_owned(),
        variant: variant.to_owned(),
        arguments: arguments
            .iter()
            .map(expression_from_canonical)
            .collect::<Result<Vec<_>, _>>()?,
        span,
    })
}

fn slice_construction_from_canonical(
    base: &CanonicalExpression,
    length: &CanonicalExpression,
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::SliceConstruction {
        base: Box::new(expression_from_canonical(base)?),
        length: Box::new(expression_from_canonical(length)?),
        span,
    })
}

fn slice_length_from_canonical(
    base: &CanonicalExpression,
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::SliceLength {
        base: Box::new(expression_from_canonical(base)?),
        span,
    })
}

fn bytes_encode_from_canonical(
    text: &CanonicalExpression,
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::BytesEncode {
        text: Box::new(expression_from_canonical(text)?),
        span,
    })
}

fn text_decode_from_canonical(
    bytes: &CanonicalExpression,
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::TextDecode {
        bytes: Box::new(expression_from_canonical(bytes)?),
        span,
    })
}

fn array_literal_from_canonical(
    elements: &[CanonicalExpression],
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::ArrayLiteral {
        elements: elements
            .iter()
            .map(expression_from_canonical)
            .collect::<Result<Vec<_>, _>>()?,
        span,
    })
}

fn index_access_from_canonical(
    base: &CanonicalExpression,
    index: &CanonicalExpression,
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::IndexAccess {
        base: Box::new(expression_from_canonical(base)?),
        index: Box::new(expression_from_canonical(index)?),
        span,
    })
}

fn if_from_canonical(
    condition: &CanonicalExpression,
    then_branch: &CanonicalExpression,
    else_branch: Option<&CanonicalExpression>,
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::If {
        condition: Box::new(expression_from_canonical(condition)?),
        then_branch: Box::new(expression_from_canonical(then_branch)?),
        else_branch: else_branch
            .map(|branch| expression_from_canonical(branch).map(Box::new))
            .transpose()?,
        span,
    })
}

fn while_from_canonical(
    condition: &CanonicalExpression,
    fuel: u64,
    body: &CanonicalExpression,
    span: Span,
) -> Result<Expression, BytecodeError> {
    validate_loop_fuel(fuel)?;
    Ok(Expression::While {
        condition: Box::new(expression_from_canonical(condition)?),
        fuel,
        body: Box::new(expression_from_canonical(body)?),
        span,
    })
}

fn for_from_canonical(
    variable: &str,
    collection: &CanonicalExpression,
    body: &CanonicalExpression,
    span: Span,
) -> Result<Expression, BytecodeError> {
    validate_identifier("for variable", variable)?;
    Ok(Expression::For {
        variable: variable.to_owned(),
        collection: Box::new(expression_from_canonical(collection)?),
        body: Box::new(expression_from_canonical(body)?),
        span,
    })
}

fn match_from_canonical(
    scrutinee: &CanonicalExpression,
    arms: &[CanonicalMatchArm],
    span: Span,
) -> Result<Expression, BytecodeError> {
    Ok(Expression::Match {
        scrutinee: Box::new(expression_from_canonical(scrutinee)?),
        arms: arms
            .iter()
            .map(|arm| -> Result<joan_ast::MatchArm, BytecodeError> {
                Ok(joan_ast::MatchArm {
                    pattern: match &arm.pattern {
                        joan_ast::CanonicalMatchPattern::Variant {
                            enum_name,
                            variant,
                            bindings,
                        } => joan_ast::MatchPattern::Variant {
                            enum_name: enum_name.clone(),
                            variant: variant.clone(),
                            bindings: bindings.clone(),
                            span,
                        },
                        joan_ast::CanonicalMatchPattern::Wildcard => {
                            joan_ast::MatchPattern::Wildcard { span }
                        }
                    },
                    body: expression_from_canonical(&arm.body)?,
                    span,
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        span,
    })
}

fn record_field_from_canonical(
    field: &joan_ast::CanonicalRecordFieldValue,
    span: Span,
) -> Result<RecordFieldValue, BytecodeError> {
    Ok(RecordFieldValue {
        name: field.name.clone(),
        value: expression_from_canonical(&field.value)?,
        span,
    })
}

struct VerificationObservation {
    instruction_count: u64,
    max_stack_depth: usize,
}

fn verify_structure(program: &BytecodeProgram) -> Result<VerificationObservation, BytecodeError> {
    if program.functions.is_empty() || program.functions.len() > MAX_FUNCTIONS {
        return Err(BytecodeError::Invalid(format!(
            "function table count must be 1..={MAX_FUNCTIONS}"
        )));
    }
    let entry = program
        .functions
        .get(program.entry_function)
        .ok_or_else(|| {
            BytecodeError::Invalid("entry function is outside the function table".to_owned())
        })?;
    if entry.name != "main" || entry.parameter_count != 0 {
        return Err(BytecodeError::Invalid(
            "entry function must be zero-argument main".to_owned(),
        ));
    }

    let mut names = BTreeSet::new();
    let mut graph = vec![Vec::new(); program.functions.len()];
    let mut instruction_count = 0u64;
    let mut max_stack_depth = 0usize;
    for (function_index, function) in program.functions.iter().enumerate() {
        validate_identifier("bytecode function", &function.name)?;
        if !names.insert(function.name.as_str()) {
            return Err(BytecodeError::Invalid(
                "bytecode function names must be unique".to_owned(),
            ));
        }
        validate_sorted_effects(&function.effects)?;
        validate_bytecode_authorities(program.canonical_ast.is_linear(), function)?;
        validate_bytecode_information(program.canonical_ast.is_information_flow(), function)?;
        if function.local_count > MAX_LOCALS_PER_FUNCTION {
            return Err(BytecodeError::Invalid(format!(
                "function {} local count exceeds {MAX_LOCALS_PER_FUNCTION}",
                function.name
            )));
        }
        if function.parameter_count != function.parameter_types.len()
            || function.local_count != function.local_types.len()
            || function.parameter_count > function.local_count
        {
            return Err(BytecodeError::Invalid(format!(
                "function {} has inconsistent frame counts",
                function.name
            )));
        }
        if function.parameter_count > MAX_PARAMETERS {
            return Err(BytecodeError::Invalid(format!(
                "function {} parameter count exceeds {MAX_PARAMETERS}",
                function.name
            )));
        }
        if function.parameter_types != function.local_types[..function.parameter_count] {
            return Err(BytecodeError::Invalid(format!(
                "function {} parameter types do not match frame prefix",
                function.name
            )));
        }
        if function.local_types.contains(&Type::Unit) {
            return Err(BytecodeError::Invalid(format!(
                "function {} contains a unit parameter or local",
                function.name
            )));
        }
        if function.instructions.is_empty()
            || function.instructions.len() > MAX_INSTRUCTIONS_PER_FUNCTION
        {
            return Err(BytecodeError::Invalid(format!(
                "function {} instruction count must be 1..={MAX_INSTRUCTIONS_PER_FUNCTION}",
                function.name
            )));
        }
        let count = u64::try_from(function.instructions.len())
            .map_err(|_| BytecodeError::Invalid("instruction count exceeds u64".to_owned()))?;
        instruction_count = instruction_count
            .checked_add(count)
            .ok_or_else(|| BytecodeError::Invalid("instruction count overflow".to_owned()))?;
        if instruction_count > MAX_TOTAL_INSTRUCTIONS {
            return Err(BytecodeError::Invalid(format!(
                "total instruction count exceeds {MAX_TOTAL_INSTRUCTIONS}"
            )));
        }
        let depth = verify_function(program, function_index, &mut graph[function_index])?;
        max_stack_depth = max_stack_depth.max(depth);
    }
    verify_acyclic(&graph)?;
    Ok(VerificationObservation {
        instruction_count,
        max_stack_depth,
    })
}

/// Abstract state at one instruction index in the CFG verifier.
///
/// `initialized_all` is the definite-assignment bitset (set on every path
/// reaching the point) and `initialized_any` the possible-assignment bitset
/// (set on at least one path). In the pre-L01-c linear fragment the two
/// always agree; `match` (slice L01-c) is the first construct whose arms
/// initialize different binding slots on different paths, so a merge takes
/// the AND of the definite set and the OR of the possible set. Consumed
/// linear authorities must agree exactly across merged paths: a request is
/// a statement and can never hide inside a `match` arm, so every path
/// through a match region consumes the same slots.
#[derive(Clone)]
struct AbstractState<'a> {
    stack: Vec<AbstractValue>,
    initialized_all: Vec<bool>,
    initialized_any: Vec<bool>,
    consumed_authorities: BTreeSet<&'a str>,
}

impl AbstractState<'_> {
    /// Merge one more incoming path into this state.
    fn absorb(&mut self, incoming: Self, function_name: &str) -> Result<(), BytecodeError> {
        if self.stack.len() != incoming.stack.len() {
            return Err(BytecodeError::Invalid(format!(
                "function {function_name} merges paths with different stack depths"
            )));
        }
        for (current, next) in self.stack.iter_mut().zip(incoming.stack) {
            if current.value_type != next.value_type {
                return Err(BytecodeError::Invalid(format!(
                    "function {function_name} merges paths with different stack types"
                )));
            }
            current.information = join_information(
                &current.information,
                &next.information,
                "control-flow merge",
            )?;
        }
        for index in 0..self.initialized_all.len() {
            self.initialized_all[index] =
                self.initialized_all[index] && incoming.initialized_all[index];
            self.initialized_any[index] =
                self.initialized_any[index] || incoming.initialized_any[index];
        }
        if self.consumed_authorities != incoming.consumed_authorities {
            return Err(BytecodeError::Invalid(format!(
                "function {function_name} merges paths that consumed different authority slots"
            )));
        }
        Ok(())
    }
}

fn propagate_state<'a>(
    states: &mut [Option<AbstractState<'a>>],
    target: usize,
    state: AbstractState<'a>,
    function_name: &str,
) -> Result<(), BytecodeError> {
    match &mut states[target] {
        None => states[target] = Some(state),
        Some(existing) => existing.absorb(state, function_name)?,
    }
    Ok(())
}

/// The exact loop shape the CFG verifier admits (J1 slice L03-b).
/// `Jump` and `JumpIfFalse` stay forward-only; the single backward
/// edge in the instruction set is `JumpBack`, and it is admitted
/// only as part of this shape: every `LoopPass`/`JumpBack` names a
/// `LoopBegin`, every `LoopBegin` has exactly one of each in that
/// order and a fuel budget inside the J1 bound, the condition
/// region carries no loop instruction, no forward jump inside a
/// loop leaves its span or skips its `LoopPass`, and no forward
/// jump from outside lands inside a loop's span past its head
/// (jumping to the head itself is ordinary entry, the match-arm
/// and else-branch shape). Anything else is rejected here,
/// before the abstract interpretation runs.
///
/// The L03-d extension admits one more edge, exactly: a
/// `LoopContinue` naming a `LoopBegin`, lying strictly inside its
/// own head's body region (after the pass, before the jump back),
/// and naming the INNERMOST loop whose span contains it — never
/// an outer head from inside an inner loop's span, body or
/// condition region alike. Any number may name one head. `break`
/// needs no extension: it is the forward `Jump` this shape already
/// admits from inside a span, landing on the loop's exit.
#[allow(
    clippy::too_many_lines,
    reason = "the exact loop and iteration shapes read as one flat sequence of structural rules"
)]
fn validate_loop_shape(
    function_name: &str,
    instructions: &[Instruction],
) -> Result<(), BytecodeError> {
    let mut loops: Vec<(usize, usize, usize)> = Vec::new();
    let mut continues: Vec<(usize, usize)> = Vec::new();
    for (index, instruction) in instructions.iter().enumerate() {
        match instruction {
            Instruction::LoopBegin { fuel } => {
                if !(MIN_LOOP_FUEL..=MAX_LOOP_FUEL).contains(fuel) {
                    return Err(BytecodeError::Invalid(format!(
                        "function {function_name} has a loop at instruction {index} with a fuel budget outside {MIN_LOOP_FUEL}..={MAX_LOOP_FUEL}"
                    )));
                }
                let mut pass = None;
                let mut back = None;
                let mut iter_next = None;
                let mut iter_element = None;
                for (other_index, other) in instructions.iter().enumerate() {
                    match other {
                        Instruction::LoopPass { head } if *head == index => {
                            if pass.is_some() {
                                return Err(BytecodeError::Invalid(format!(
                                    "function {function_name} has more than one loop pass for the loop at instruction {index}"
                                )));
                            }
                            pass = Some(other_index);
                        }
                        Instruction::JumpBack { head } if *head == index => {
                            if back.is_some() {
                                return Err(BytecodeError::Invalid(format!(
                                    "function {function_name} has more than one jump back for the loop at instruction {index}"
                                )));
                            }
                            back = Some(other_index);
                        }
                        Instruction::IterHasNext { head } if *head == index => {
                            if iter_next.is_some() {
                                return Err(BytecodeError::Invalid(format!(
                                    "function {function_name} has more than one iteration condition for the loop at instruction {index}"
                                )));
                            }
                            iter_next = Some(other_index);
                        }
                        Instruction::IterElement { head } if *head == index => {
                            if iter_element.is_some() {
                                return Err(BytecodeError::Invalid(format!(
                                    "function {function_name} has more than one iteration element for the loop at instruction {index}"
                                )));
                            }
                            iter_element = Some(other_index);
                        }
                        _ => {}
                    }
                }
                let pass = pass.ok_or_else(|| {
                    BytecodeError::Invalid(format!(
                        "function {function_name} has a loop at instruction {index} with no loop pass"
                    ))
                })?;
                let back = back.ok_or_else(|| {
                    BytecodeError::Invalid(format!(
                        "function {function_name} has a loop at instruction {index} with no jump back"
                    ))
                })?;
                if !(index < pass && pass < back) {
                    return Err(BytecodeError::Invalid(format!(
                        "function {function_name} has a loop at instruction {index} whose pass and jump back are out of order"
                    )));
                }
                // An iteration head (J1 slice L03-c) pins its shape
                // exactly: the condition region is the single
                // `IterHasNext` at `index + 1` and a `JumpIfFalse`
                // at `index + 2` whose target is the instruction
                // after the `JumpBack`, the pass sits at
                // `index + 3`, and the single `IterElement` sits
                // immediately after the pass. Both iteration
                // instructions name this head, so the position
                // checks also bar them from every other loop's
                // span. A head carries both or neither.
                match (iter_next, iter_element) {
                    (Some(next), Some(element)) => {
                        if next != index + 1 || pass != index + 3 {
                            return Err(BytecodeError::Invalid(format!(
                                "function {function_name} has an iteration loop at instruction {index} whose condition or pass is out of place"
                            )));
                        }
                        if !matches!(
                            instructions.get(index + 2),
                            Some(Instruction::JumpIfFalse { target }) if *target == back + 1
                        ) {
                            return Err(BytecodeError::Invalid(format!(
                                "function {function_name} has an iteration loop at instruction {index} whose condition does not exit the loop"
                            )));
                        }
                        if element != pass + 1 {
                            return Err(BytecodeError::Invalid(format!(
                                "function {function_name} has an iteration loop at instruction {index} whose element is not after its pass"
                            )));
                        }
                    }
                    (None, None) => {}
                    _ => {
                        return Err(BytecodeError::Invalid(format!(
                            "function {function_name} has a loop at instruction {index} with an incomplete iteration shape"
                        )));
                    }
                }
                loops.push((index, pass, back));
            }
            Instruction::LoopPass { head } | Instruction::JumpBack { head } => {
                if !matches!(instructions.get(*head), Some(Instruction::LoopBegin { .. })) {
                    return Err(BytecodeError::Invalid(format!(
                        "function {function_name} has a loop edge at instruction {index} that does not name a loop head"
                    )));
                }
            }
            Instruction::IterHasNext { head } | Instruction::IterElement { head } => {
                if !matches!(instructions.get(*head), Some(Instruction::LoopBegin { .. })) {
                    return Err(BytecodeError::Invalid(format!(
                        "function {function_name} has an iteration instruction at instruction {index} that does not name a loop head"
                    )));
                }
            }
            Instruction::LoopContinue { head } => {
                if !matches!(instructions.get(*head), Some(Instruction::LoopBegin { .. })) {
                    return Err(BytecodeError::Invalid(format!(
                        "function {function_name} has a loop continue at instruction {index} that does not name a loop head"
                    )));
                }
                continues.push((index, *head));
            }
            _ => {}
        }
    }
    // Every `LoopContinue` (J1 slice L03-d) is pinned exactly: it
    // lies strictly inside its own head's body region — after the
    // pass, before the jump back, never in a condition region —
    // and its head is the innermost loop whose span contains it,
    // so a continue can never cross a nested loop boundary in
    // either direction.
    for (index, head) in continues {
        let Some(&(_, pass, back)) = loops.iter().find(|&&(candidate, _, _)| candidate == head)
        else {
            return Err(BytecodeError::Invalid(format!(
                "function {function_name} has a loop continue at instruction {index} that does not name a loop head"
            )));
        };
        if !(pass < index && index < back) {
            return Err(BytecodeError::Invalid(format!(
                "function {function_name} has a loop continue at instruction {index} outside the body of the loop at instruction {head}"
            )));
        }
        for &(other, _, other_back) in &loops {
            if other > head && other <= index && index <= other_back {
                return Err(BytecodeError::Invalid(format!(
                    "function {function_name} has a loop continue at instruction {index} that names the loop at instruction {head} from inside the loop at instruction {other}"
                )));
            }
        }
    }
    for &(head, pass, back) in &loops {
        for instruction in &instructions[head + 1..pass] {
            if matches!(
                instruction,
                Instruction::LoopBegin { .. }
                    | Instruction::LoopPass { .. }
                    | Instruction::JumpBack { .. }
                    | Instruction::LoopContinue { .. }
            ) {
                return Err(BytecodeError::Invalid(format!(
                    "function {function_name} has a loop instruction inside the condition of the loop at instruction {head}"
                )));
            }
        }
        for (index, instruction) in instructions.iter().enumerate() {
            let target = match instruction {
                Instruction::Jump { target } | Instruction::JumpIfFalse { target } => *target,
                _ => continue,
            };
            if (head..=back).contains(&index) {
                if target > back + 1 {
                    return Err(BytecodeError::Invalid(format!(
                        "function {function_name} has a jump at instruction {index} that leaves the loop at instruction {head}"
                    )));
                }
                if index < pass && target > pass && target != back + 1 {
                    return Err(BytecodeError::Invalid(format!(
                        "function {function_name} has a jump at instruction {index} that skips the pass of the loop at instruction {head}"
                    )));
                }
            } else if target != head && (head..=back + 1).contains(&target) {
                return Err(BytecodeError::Invalid(format!(
                    "function {function_name} has a jump at instruction {index} that enters the loop at instruction {head} away from its head"
                )));
            }
        }
    }
    Ok(())
}

/// The head-state restoration proof shared by the two backward
/// edges (J1 slices L03-b/L03-d): the closing `JumpBack` and the
/// interior `LoopContinue`. Both resume execution at `head + 1`
/// under the recorded head state, so the obligation is identical:
/// slots written inside the region the edge spans are per-pass
/// slots — a match binding inside the body is written on the pass
/// that reaches the edge and is invisible outside the loop — and
/// every other fact (stack shape and labels, consumed
/// authorities, assignment bits) must be exactly the head state,
/// or a second pass could observe a different frame than the one
/// this pass verified. The projection scans `head + 1..=index`
/// for both edges: a slot has exactly one write site in a
/// function, so a slot written later in the body is unwritten at
/// an interior edge on every path that reaches it, and the head
/// state agrees.
fn check_loop_edge_restores_head(
    function: &BytecodeFunction,
    head: usize,
    index: usize,
    state: &AbstractState<'_>,
    loop_heads: &BTreeMap<usize, AbstractState<'_>>,
    edge: &str,
) -> Result<(), BytecodeError> {
    let Some(head_state) = loop_heads.get(&head) else {
        return Err(BytecodeError::Invalid(format!(
            "function {} has a {edge} at index {index} whose loop head was not reached",
            function.name
        )));
    };
    let mut written = vec![false; state.initialized_all.len()];
    for inner in &function.instructions[head + 1..=index] {
        match inner {
            Instruction::StoreLocal { slot } | Instruction::BindVariantField { slot, .. } => {
                if let Some(mark) = written.get_mut(*slot) {
                    *mark = true;
                }
            }
            _ => {}
        }
    }
    let stack_restored = state.stack.len() == head_state.stack.len()
        && state
            .stack
            .iter()
            .zip(&head_state.stack)
            .all(|(current, head)| {
                current.value_type == head.value_type && current.information == head.information
            });
    let initialization_restored = (0..written.len()).all(|slot| {
        written[slot]
            || (state.initialized_all[slot] == head_state.initialized_all[slot]
                && state.initialized_any[slot] == head_state.initialized_any[slot])
    });
    if !stack_restored
        || !initialization_restored
        || state.consumed_authorities != head_state.consumed_authorities
    {
        return Err(BytecodeError::Invalid(format!(
            "function {} has a {edge} at index {index} that does not restore the state of its loop head",
            function.name
        )));
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "one flat abstract opcode dispatcher makes every stack transition reviewable"
)]
fn verify_function(
    program: &BytecodeProgram,
    function_index: usize,
    calls: &mut Vec<usize>,
) -> Result<usize, BytecodeError> {
    let function = &program.functions[function_index];
    let instruction_count = function.instructions.len();
    // Structural pre-pass: `return` stays the unique last instruction and
    // every jump target is a forward in-range index. Forward-only jumps are
    // what keeps verified bytecode loop-free, so a single pass in index
    // order meets every predecessor before its successors and each merge
    // state is complete when its instruction is checked.
    for (index, instruction) in function.instructions.iter().enumerate() {
        match instruction {
            Instruction::Return if index + 1 != instruction_count => {
                return Err(BytecodeError::Invalid(format!(
                    "function {} has instructions after return",
                    function.name
                )));
            }
            Instruction::Jump { target } | Instruction::JumpIfFalse { target } => {
                if *target <= index || *target >= instruction_count {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} has a jump target that is not a forward instruction index",
                        function.name
                    )));
                }
            }
            _ => {}
        }
    }
    if !matches!(function.instructions.last(), Some(Instruction::Return)) {
        return Err(BytecodeError::Invalid(format!(
            "function {} does not end in return",
            function.name
        )));
    }
    validate_loop_shape(&function.name, &function.instructions)?;
    let authority_slots = function
        .authority_slots
        .as_ref()
        .map(|slots| {
            slots
                .iter()
                .map(|slot| (slot.name.as_str(), slot.effect.as_str()))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    let mut initialized = vec![false; function.local_count];
    initialized[..function.parameter_count].fill(true);
    let mut states: Vec<Option<AbstractState<'_>>> = Vec::new();
    states.resize_with(instruction_count, || None);
    states[0] = Some(AbstractState {
        stack: Vec::new(),
        initialized_any: initialized.clone(),
        initialized_all: initialized,
        consumed_authorities: BTreeSet::new(),
    });
    // Abstract state recorded at each loop head (J1 slice L03-b);
    // the matching `JumpBack` must prove the state there is
    // identical, which is what makes one forward pass a complete
    // proof for the single admitted backward edge.
    let mut loop_heads: BTreeMap<usize, AbstractState<'_>> = BTreeMap::new();
    let mut max_depth = 0usize;
    for index in 0..instruction_count {
        let Some(mut state) = states[index].take() else {
            // A `JumpBack` no state reaches is a provably dead
            // closing edge (J1 slice L03-d): the pass has met every
            // predecessor in index order, so the absence of a state
            // IS the proof that no execution reaches it — a loop
            // body that exits on every path (`while c { break }`)
            // leaves exactly this edge behind. Its head-restoration
            // obligation is a claim about executions reaching it,
            // and is discharged vacuously. If any state DOES reach
            // it, the full restoration proof below runs unchanged.
            // Every other instruction without a state stays
            // rejected.
            if matches!(function.instructions[index], Instruction::JumpBack { .. }) {
                continue;
            }
            return Err(BytecodeError::Invalid(format!(
                "function {} has an unreachable instruction at index {index}",
                function.name
            )));
        };
        max_depth = max_depth.max(state.stack.len());
        let instruction = &function.instructions[index];
        // Every instruction falls through to the next one except the path
        // terminators (`jump`, `unreachable`, `return`).
        let mut falls_through = true;
        match instruction {
            Instruction::Push { value } => {
                // A payload-carrying literal is new L01-b surface the
                // emitters never produce through `Push` (payloads are built
                // by `MakeVariant`), so the verifier validates it directly.
                // Unit literals keep the L01-a rejection path: the checker
                // plus the deterministic codegen agreement below.
                if matches!(value, Value::Variant { payload, .. } if !payload.is_empty()) {
                    validate_variant_value(program, value, 0)?;
                    validate_record_value(program, value, 0)?;
                }
                if matches!(value, Value::Record { .. }) {
                    validate_record_value(program, value, 0)?;
                }
                if matches!(value, Value::Tuple { .. }) {
                    validate_tuple_value(program, value, 0)?;
                    validate_record_value(program, value, 0)?;
                }
                if matches!(value, Value::Array { .. }) {
                    validate_array_value(program, value, 0)?;
                    validate_record_value(program, value, 0)?;
                }
                if matches!(value, Value::Slice { .. }) {
                    validate_slice_value(program, value, 0)?;
                    validate_record_value(program, value, 0)?;
                }
                if matches!(value, Value::Map { .. }) {
                    validate_map_value(program, value, 0)?;
                    validate_record_value(program, value, 0)?;
                }
                if matches!(value, Value::Set { .. }) {
                    validate_set_value(program, value, 0)?;
                    validate_record_value(program, value, 0)?;
                }
                state.stack.push(AbstractValue::public(value.value_type()));
            }
            Instruction::MakeVariant {
                enum_name,
                variant,
                argument_count,
            } => {
                let declared =
                    declared_variant_payload(program, enum_name, variant).ok_or_else(|| {
                        BytecodeError::Invalid(format!(
                            "make-variant names undeclared variant {enum_name}.{variant}"
                        ))
                    })?;
                if *argument_count != declared.len() {
                    return Err(BytecodeError::Invalid(format!(
                        "make-variant {enum_name}.{variant} has inconsistent argument count"
                    )));
                }
                let mut information = InformationLabel::Public;
                for expected in declared.iter().rev() {
                    let argument = require_pop(&mut state.stack, expected, "variant payload")?;
                    information =
                        join_information(&argument.information, &information, "variant payload")?;
                }
                state.stack.push(AbstractValue {
                    value_type: Type::Named(enum_name.clone()),
                    information,
                });
            }
            Instruction::MakeRecord {
                record_name,
                fields,
            } => {
                let declared = declared_record_fields(program, record_name).ok_or_else(|| {
                    BytecodeError::Invalid(format!(
                        "make-record names undeclared record {record_name}"
                    ))
                })?;
                // The instruction names the fields in canonical (sorted)
                // order; the declaration table keeps declaration order, so
                // membership is checked by name, never positionally.
                if fields.len() != declared.len()
                    || fields.iter().enumerate().any(|(index, field)| {
                        (index > 0 && fields[index - 1] >= *field)
                            || declared
                                .iter()
                                .all(|declared_field| declared_field.name != *field)
                    })
                {
                    return Err(BytecodeError::Invalid(format!(
                        "make-record {record_name} fields are not the declared fields in canonical order"
                    )));
                }
                let mut information = InformationLabel::Public;
                for field in fields.iter().rev() {
                    let Some(declared_field) = declared
                        .iter()
                        .find(|declared_field| declared_field.name == *field)
                    else {
                        return Err(BytecodeError::Invalid(format!(
                            "make-record {record_name} fields are not the declared fields in canonical order"
                        )));
                    };
                    let value =
                        require_pop(&mut state.stack, &declared_field.value_type, "record field")?;
                    information =
                        join_information(&value.information, &information, "record field")?;
                }
                state.stack.push(AbstractValue {
                    value_type: Type::Named(record_name.clone()),
                    information,
                });
            }
            Instruction::GetField { field } => {
                let base = pop_type(&mut state.stack, "field access")?;
                let Type::Named(record_name) = &base.value_type else {
                    return Err(BytecodeError::Invalid(
                        "get-field base is not a record value".to_owned(),
                    ));
                };
                let declared = declared_record_fields(program, record_name).ok_or_else(|| {
                    BytecodeError::Invalid(format!(
                        "get-field names undeclared record {record_name}"
                    ))
                })?;
                let Some(declared_field) = declared.iter().find(|declared| declared.name == *field)
                else {
                    return Err(BytecodeError::Invalid(format!(
                        "get-field names undeclared field {record_name}.{field}"
                    )));
                };
                state.stack.push(AbstractValue {
                    value_type: declared_field.value_type.clone(),
                    information: base.information,
                });
            }
            Instruction::MakeTuple { element_count } => {
                if !(MIN_TUPLE_ELEMENTS..=MAX_TUPLE_ELEMENTS).contains(element_count) {
                    return Err(BytecodeError::Invalid(format!(
                        "make-tuple element count {element_count} is outside {MIN_TUPLE_ELEMENTS}..={MAX_TUPLE_ELEMENTS}"
                    )));
                }
                let mut element_types = vec![Type::Unit; *element_count];
                let mut information = InformationLabel::Public;
                for slot in (0..*element_count).rev() {
                    let element = pop_type(&mut state.stack, "tuple element")?;
                    information =
                        join_information(&element.information, &information, "tuple element")?;
                    element_types[slot] = element.value_type;
                }
                state.stack.push(AbstractValue {
                    value_type: Type::Tuple(element_types),
                    information,
                });
            }
            Instruction::GetIndex { index } => {
                let base = pop_type(&mut state.stack, "tuple index access")?;
                let Type::Tuple(elements) = &base.value_type else {
                    return Err(BytecodeError::Invalid(
                        "get-index base is not a tuple value".to_owned(),
                    ));
                };
                let Some(element_type) = elements.get(*index) else {
                    return Err(BytecodeError::Invalid(format!(
                        "get-index {index} is out of range for a tuple of {} elements",
                        elements.len()
                    )));
                };
                state.stack.push(AbstractValue {
                    value_type: element_type.clone(),
                    information: base.information,
                });
            }
            Instruction::MakeArray { element_count } => {
                if !(MIN_ARRAY_LENGTH..=MAX_ARRAY_LENGTH).contains(element_count) {
                    return Err(BytecodeError::Invalid(format!(
                        "make-array element count {element_count} is outside {MIN_ARRAY_LENGTH}..={MAX_ARRAY_LENGTH}"
                    )));
                }
                let mut element_type: Option<Type> = None;
                let mut information = InformationLabel::Public;
                for _ in 0..*element_count {
                    let element = pop_type(&mut state.stack, "array element")?;
                    information =
                        join_information(&element.information, &information, "array element")?;
                    match &element_type {
                        None => element_type = Some(element.value_type),
                        Some(expected) if *expected != element.value_type => {
                            return Err(BytecodeError::Invalid(format!(
                                "make-array elements do not share one type: found {} and {}",
                                expected.as_str(),
                                element.value_type.as_str()
                            )));
                        }
                        Some(_) => {}
                    }
                }
                let Some(element_type) = element_type else {
                    return Err(BytecodeError::Invalid(
                        "make-array element count is zero".to_owned(),
                    ));
                };
                state.stack.push(AbstractValue {
                    value_type: Type::Array {
                        element: Box::new(element_type),
                        length: *element_count,
                    },
                    information,
                });
            }
            Instruction::GetElement => {
                let index = pop_type(&mut state.stack, "array index")?;
                let base = pop_type(&mut state.stack, "array element access")?;
                // A bytes base (J1 slice L02-c) reads one byte as an
                // `i64`; array and slice bases read their element type;
                // a map base (J1 slice L02-d) reads the value stored
                // under a key of the map's key type.
                let element = match &base.value_type {
                    Type::Array { element, .. } | Type::Slice { element, .. } => {
                        if index.value_type != Type::I64 {
                            return Err(BytecodeError::Invalid(format!(
                                "array index expected {} but found {}",
                                Type::I64.as_str(),
                                index.value_type.as_str()
                            )));
                        }
                        (**element).clone()
                    }
                    Type::Bytes => {
                        if index.value_type != Type::I64 {
                            return Err(BytecodeError::Invalid(format!(
                                "array index expected {} but found {}",
                                Type::I64.as_str(),
                                index.value_type.as_str()
                            )));
                        }
                        Type::I64
                    }
                    Type::Map { key, value, .. } => {
                        if index.value_type != **key {
                            return Err(BytecodeError::Invalid(format!(
                                "map key expected {} but found {}",
                                key.as_str(),
                                index.value_type.as_str()
                            )));
                        }
                        (**value).clone()
                    }
                    _ => {
                        return Err(BytecodeError::Invalid(
                            "get-element base is not an array, slice, bytes or map value"
                                .to_owned(),
                        ));
                    }
                };
                let information =
                    join_information(&base.information, &index.information, "array element")?;
                state.stack.push(AbstractValue {
                    value_type: element,
                    information,
                });
            }
            Instruction::MakeMap { entry_count } => {
                if !(MIN_MAP_CAPACITY..=MAX_MAP_CAPACITY).contains(entry_count) {
                    return Err(BytecodeError::Invalid(format!(
                        "make-map entry count {entry_count} is outside {MIN_MAP_CAPACITY}..={MAX_MAP_CAPACITY}"
                    )));
                }
                // The stack holds key, value, key, value in entry
                // order; popping walks the entries in reverse.
                let mut pairs = Vec::with_capacity(*entry_count);
                for _ in 0..*entry_count {
                    let value = pop_type(&mut state.stack, "map entry value")?;
                    let key = pop_type(&mut state.stack, "map entry key")?;
                    pairs.push((key, value));
                }
                let mut key_type: Option<Type> = None;
                let mut value_type: Option<Type> = None;
                let mut information = InformationLabel::Public;
                for (key, value) in pairs.iter().rev() {
                    information =
                        join_information(&key.information, &information, "map entry key")?;
                    information =
                        join_information(&value.information, &information, "map entry value")?;
                    match &key_type {
                        None => key_type = Some(key.value_type.clone()),
                        Some(expected) if *expected != key.value_type => {
                            return Err(BytecodeError::Invalid(format!(
                                "make-map keys do not share one type: found {} and {}",
                                expected.as_str(),
                                key.value_type.as_str()
                            )));
                        }
                        Some(_) => {}
                    }
                    match &value_type {
                        None => value_type = Some(value.value_type.clone()),
                        Some(expected) if *expected != value.value_type => {
                            return Err(BytecodeError::Invalid(format!(
                                "make-map values do not share one type: found {} and {}",
                                expected.as_str(),
                                value.value_type.as_str()
                            )));
                        }
                        Some(_) => {}
                    }
                }
                let (Some(key_type), Some(value_type)) = (key_type, value_type) else {
                    return Err(BytecodeError::Invalid(
                        "make-map entry count is zero".to_owned(),
                    ));
                };
                if !is_map_key_type(&key_type) {
                    return Err(BytecodeError::Invalid(format!(
                        "make-map key type {} is not a permitted key type",
                        key_type.as_str()
                    )));
                }
                state.stack.push(AbstractValue {
                    value_type: Type::Map {
                        key: Box::new(key_type),
                        value: Box::new(value_type),
                        capacity: *entry_count,
                    },
                    information,
                });
            }
            Instruction::MapContains => {
                let key = pop_type(&mut state.stack, "map contains key")?;
                let base = pop_type(&mut state.stack, "map contains")?;
                // Membership serves maps (J1 slice L02-d) and sets
                // (J1 slice L02-e) under one operation, exactly as
                // SliceLength serves slices and bytes.
                let (expected, mismatch) = match &base.value_type {
                    Type::Map {
                        key: expected_key, ..
                    } => (
                        (**expected_key).clone(),
                        format!(
                            "map-contains key expected {} but found {}",
                            expected_key.as_str(),
                            key.value_type.as_str()
                        ),
                    ),
                    Type::Set {
                        element: expected_element,
                        ..
                    } => (
                        (**expected_element).clone(),
                        format!(
                            "map-contains element expected {} but found {}",
                            expected_element.as_str(),
                            key.value_type.as_str()
                        ),
                    ),
                    _ => {
                        return Err(BytecodeError::Invalid(
                            "map-contains base is not a map or set value".to_owned(),
                        ));
                    }
                };
                if key.value_type != expected {
                    return Err(BytecodeError::Invalid(mismatch));
                }
                let information =
                    join_information(&base.information, &key.information, "map contains")?;
                state.stack.push(AbstractValue {
                    value_type: Type::Bool,
                    information,
                });
            }
            Instruction::MakeSet { element_count } => {
                if !(MIN_SET_CAPACITY..=MAX_SET_CAPACITY).contains(element_count) {
                    return Err(BytecodeError::Invalid(format!(
                        "make-set element count {element_count} is outside {MIN_SET_CAPACITY}..={MAX_SET_CAPACITY}"
                    )));
                }
                let mut elements = Vec::with_capacity(*element_count);
                for _ in 0..*element_count {
                    elements.push(pop_type(&mut state.stack, "set element")?);
                }
                let mut element_type: Option<Type> = None;
                let mut information = InformationLabel::Public;
                for element in elements.iter().rev() {
                    information =
                        join_information(&element.information, &information, "set element")?;
                    match &element_type {
                        None => element_type = Some(element.value_type.clone()),
                        Some(expected) if *expected != element.value_type => {
                            return Err(BytecodeError::Invalid(format!(
                                "make-set elements do not share one type: found {} and {}",
                                expected.as_str(),
                                element.value_type.as_str()
                            )));
                        }
                        Some(_) => {}
                    }
                }
                let Some(element_type) = element_type else {
                    return Err(BytecodeError::Invalid(
                        "make-set element count is zero".to_owned(),
                    ));
                };
                if !is_map_key_type(&element_type) {
                    return Err(BytecodeError::Invalid(format!(
                        "make-set element type {} is not a permitted element type",
                        element_type.as_str()
                    )));
                }
                state.stack.push(AbstractValue {
                    value_type: Type::Set {
                        element: Box::new(element_type),
                        capacity: *element_count,
                    },
                    information,
                });
            }
            Instruction::MakeSlice => {
                let length = require_pop(&mut state.stack, &Type::I64, "slice length")?;
                let base = pop_type(&mut state.stack, "slice construction")?;
                let (element, bound) = match &base.value_type {
                    Type::Array {
                        element, length, ..
                    } => ((**element).clone(), *length),
                    Type::Slice {
                        element,
                        max_length,
                    } => ((**element).clone(), *max_length),
                    _ => {
                        return Err(BytecodeError::Invalid(
                            "make-slice base is not an array or slice value".to_owned(),
                        ));
                    }
                };
                let information =
                    join_information(&base.information, &length.information, "slice")?;
                state.stack.push(AbstractValue {
                    value_type: Type::Slice {
                        element: Box::new(element),
                        max_length: bound,
                    },
                    information,
                });
            }
            Instruction::SliceLength => {
                let base = pop_type(&mut state.stack, "slice length")?;
                if !matches!(base.value_type, Type::Slice { .. } | Type::Bytes) {
                    return Err(BytecodeError::Invalid(
                        "slice-length base is not a slice or bytes value".to_owned(),
                    ));
                }
                state.stack.push(AbstractValue {
                    value_type: Type::I64,
                    information: base.information,
                });
            }
            Instruction::EncodeBytes => {
                let text = require_pop(&mut state.stack, &Type::String, "bytes encoding")?;
                state.stack.push(AbstractValue {
                    value_type: Type::Bytes,
                    information: text.information,
                });
            }
            Instruction::DecodeText => {
                let data = require_pop(&mut state.stack, &Type::Bytes, "text decoding")?;
                state.stack.push(AbstractValue {
                    value_type: Type::String,
                    information: data.information,
                });
            }
            Instruction::LoadLocal { slot } => {
                let value_type = function.local_types.get(*slot).ok_or_else(|| {
                    BytecodeError::Invalid(format!(
                        "function {} loads outside its frame",
                        function.name
                    ))
                })?;
                if !state.initialized_all[*slot] {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} loads an uninitialized local",
                        function.name
                    )));
                }
                let information = function
                    .local_information
                    .as_ref()
                    .map_or(InformationLabel::Public, |labels| labels[*slot].clone());
                state.stack.push(AbstractValue {
                    value_type: value_type.clone(),
                    information,
                });
            }
            Instruction::StoreLocal { slot } => {
                let expected = function.local_types.get(*slot).ok_or_else(|| {
                    BytecodeError::Invalid(format!(
                        "function {} stores outside its frame",
                        function.name
                    ))
                })?;
                if state.initialized_any[*slot] {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} overwrites an immutable local",
                        function.name
                    )));
                }
                let actual = require_pop(&mut state.stack, expected, "local store")?;
                let destination = function
                    .local_information
                    .as_ref()
                    .map_or(&InformationLabel::Public, |labels| &labels[*slot]);
                require_information_flow(&actual.information, destination, "local store")?;
                state.initialized_all[*slot] = true;
                state.initialized_any[*slot] = true;
            }
            Instruction::Pop => {
                pop_type(&mut state.stack, "pop")?;
            }
            Instruction::Negate => unary_type(&mut state.stack, &Type::I64, &Type::I64, "negate")?,
            Instruction::Not => unary_type(&mut state.stack, &Type::Bool, &Type::Bool, "not")?,
            Instruction::Add
            | Instruction::Subtract
            | Instruction::Multiply
            | Instruction::Divide
            | Instruction::Remainder => {
                binary_type(&mut state.stack, &Type::I64, &Type::I64, "integer binary")?;
            }
            Instruction::Less
            | Instruction::LessEqual
            | Instruction::Greater
            | Instruction::GreaterEqual => {
                binary_type(
                    &mut state.stack,
                    &Type::I64,
                    &Type::Bool,
                    "integer comparison",
                )?;
            }
            Instruction::And | Instruction::Or => {
                binary_type(&mut state.stack, &Type::Bool, &Type::Bool, "boolean binary")?;
            }
            Instruction::Equal | Instruction::NotEqual => {
                let right = pop_type(&mut state.stack, "equality")?;
                let left = pop_type(&mut state.stack, "equality")?;
                if left.value_type != right.value_type {
                    return Err(BytecodeError::Invalid(
                        "equality operands have different types".to_owned(),
                    ));
                }
                let information =
                    join_information(&left.information, &right.information, "equality")?;
                state.stack.push(AbstractValue {
                    value_type: Type::Bool,
                    information,
                });
            }
            Instruction::Call {
                function: target_index,
                argument_count,
            } => {
                let target = program.functions.get(*target_index).ok_or_else(|| {
                    BytecodeError::Invalid("call target is outside the function table".to_owned())
                })?;
                if *argument_count != target.parameter_count {
                    return Err(BytecodeError::Invalid(format!(
                        "call to {} has inconsistent argument count",
                        target.name
                    )));
                }
                require_arguments(
                    &mut state.stack,
                    &target.parameter_types,
                    target.parameter_information.as_deref(),
                    "call",
                )?;
                if !target
                    .effects
                    .iter()
                    .all(|effect| function.effects.binary_search(effect).is_ok())
                {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} does not propagate callee effects",
                        function.name
                    )));
                }
                calls.push(*target_index);
                state.stack.push(AbstractValue {
                    value_type: target.return_type.clone(),
                    information: target.return_information.clone().unwrap_or_default(),
                });
            }
            Instruction::Request {
                effect,
                authority,
                information,
                argument_count,
            } => {
                validate_identifier("bytecode requested effect", effect)?;
                if function.effects.binary_search(effect).is_err() {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} requests undeclared effect {}",
                        function.name, effect
                    )));
                }
                if state.stack.len() < *argument_count {
                    return Err(BytecodeError::Invalid(
                        "effect argument stack underflow".to_owned(),
                    ));
                }
                validate_information_presence(
                    program.canonical_ast.is_information_flow(),
                    information.as_ref(),
                    "bytecode request",
                )?;
                let sink = information.as_ref().unwrap_or(&InformationLabel::Public);
                for argument in &state.stack[state.stack.len() - argument_count..] {
                    require_information_flow(&argument.information, sink, "effect request")?;
                }
                match (program.canonical_ast.is_linear(), authority) {
                    (false, None) => {}
                    (true, Some(authority)) => {
                        let allowed_effect =
                            authority_slots.get(authority.as_str()).ok_or_else(|| {
                                BytecodeError::Invalid(format!(
                                    "function {} requests unknown authority slot {}",
                                    function.name, authority
                                ))
                            })?;
                        if *allowed_effect != effect {
                            return Err(BytecodeError::Invalid(format!(
                                "function {} authority slot {} permits {}, not {}",
                                function.name, authority, allowed_effect, effect
                            )));
                        }
                        if !state.consumed_authorities.insert(authority.as_str()) {
                            return Err(BytecodeError::Invalid(format!(
                                "function {} reuses linear authority slot {}",
                                function.name, authority
                            )));
                        }
                    }
                    (false, Some(_)) => {
                        return Err(BytecodeError::Invalid(
                            "legacy bytecode request contains authority".to_owned(),
                        ));
                    }
                    (true, None) => {
                        return Err(BytecodeError::Invalid(
                            "linear bytecode request has no authority".to_owned(),
                        ));
                    }
                }
                state.stack.truncate(state.stack.len() - argument_count);
            }
            Instruction::TestVariant { enum_name, variant } => {
                if declared_variant_payload(program, enum_name, variant).is_none() {
                    return Err(BytecodeError::Invalid(format!(
                        "test-variant names undeclared variant {enum_name}.{variant}"
                    )));
                }
                let top = state.stack.last().ok_or_else(|| {
                    BytecodeError::Invalid("match test stack underflow".to_owned())
                })?;
                if top.value_type != Type::Named(enum_name.clone()) {
                    return Err(BytecodeError::Invalid(format!(
                        "match test expects a {enum_name} value but found {}",
                        top.value_type.as_str()
                    )));
                }
                // Learning which variant a value holds reveals the value's
                // own information, so the boolean carries its label.
                let information = top.information.clone();
                state.stack.push(AbstractValue {
                    value_type: Type::Bool,
                    information,
                });
            }
            Instruction::JumpIfFalse { target } => {
                let condition = pop_type(&mut state.stack, "match branch")?;
                if condition.value_type != Type::Bool {
                    return Err(BytecodeError::Invalid(
                        "match branch condition is not a bool".to_owned(),
                    ));
                }
                propagate_state(&mut states, *target, state.clone(), &function.name)?;
            }
            Instruction::Jump { target } => {
                propagate_state(&mut states, *target, state.clone(), &function.name)?;
                falls_through = false;
            }
            Instruction::LoopBegin { .. } => {
                loop_heads.insert(index, state.clone());
            }
            Instruction::LoopPass { .. } => {}
            Instruction::IterHasNext { .. } => {
                let top = state.stack.last().ok_or_else(|| {
                    BytecodeError::Invalid("iteration condition stack underflow".to_owned())
                })?;
                if !matches!(
                    top.value_type,
                    Type::Array { .. }
                        | Type::Slice { .. }
                        | Type::Bytes
                        | Type::Map { .. }
                        | Type::Set { .. }
                ) {
                    return Err(BytecodeError::Invalid(format!(
                        "iteration condition expects a collection value but found {}",
                        top.value_type.as_str()
                    )));
                }
                // Learning whether a collection has a next element
                // reveals the collection's own information, so the
                // boolean carries its label.
                let information = top.information.clone();
                state.stack.push(AbstractValue {
                    value_type: Type::Bool,
                    information,
                });
            }
            Instruction::IterElement { .. } => {
                let top = state.stack.last().ok_or_else(|| {
                    BytecodeError::Invalid("iteration element stack underflow".to_owned())
                })?;
                // The element type of the iterated collection (J1
                // slice L03-c): arrays, slices and sets yield their
                // element type, bytes yield one byte as an `i64`
                // (the L02-c indexing rule), and a map yields its
                // (key, value) pair as a tuple value.
                let element = match &top.value_type {
                    Type::Array { element, .. }
                    | Type::Slice { element, .. }
                    | Type::Set { element, .. } => (**element).clone(),
                    Type::Bytes => Type::I64,
                    Type::Map { key, value, .. } => {
                        Type::Tuple(vec![(**key).clone(), (**value).clone()])
                    }
                    _ => {
                        return Err(BytecodeError::Invalid(format!(
                            "iteration element expects a collection value but found {}",
                            top.value_type.as_str()
                        )));
                    }
                };
                let information = top.information.clone();
                state.stack.push(AbstractValue {
                    value_type: element,
                    information,
                });
            }
            Instruction::JumpBack { head } => {
                check_loop_edge_restores_head(
                    function,
                    *head,
                    index,
                    &state,
                    &loop_heads,
                    "jump back",
                )?;
                falls_through = false;
            }
            Instruction::LoopContinue { head } => {
                // The interior backward edge (J1 slice L03-d) is
                // discharged with exactly the closing edge's proof:
                // execution resumes at `head + 1` under the head
                // state, so the state here must restore it, with
                // the same per-pass projection over the region the
                // edge spans. It propagates nothing and does not
                // fall through.
                check_loop_edge_restores_head(
                    function,
                    *head,
                    index,
                    &state,
                    &loop_heads,
                    "loop continue",
                )?;
                falls_through = false;
            }
            Instruction::BindVariantField {
                enum_name,
                variant,
                field_index,
                slot,
            } => {
                let declared =
                    declared_variant_payload(program, enum_name, variant).ok_or_else(|| {
                        BytecodeError::Invalid(format!(
                            "bind-variant-field names undeclared variant {enum_name}.{variant}"
                        ))
                    })?;
                let expected = declared.get(*field_index).ok_or_else(|| {
                    BytecodeError::Invalid(format!(
                        "bind-variant-field {enum_name}.{variant} field index is out of range"
                    ))
                })?;
                let top = state.stack.last().ok_or_else(|| {
                    BytecodeError::Invalid("match binding stack underflow".to_owned())
                })?;
                if top.value_type != Type::Named(enum_name.clone()) {
                    return Err(BytecodeError::Invalid(format!(
                        "match binding expects a {enum_name} value but found {}",
                        top.value_type.as_str()
                    )));
                }
                let top_information = top.information.clone();
                let actual = function.local_types.get(*slot).ok_or_else(|| {
                    BytecodeError::Invalid(format!(
                        "function {} binds outside its frame",
                        function.name
                    ))
                })?;
                if actual != expected {
                    return Err(BytecodeError::Invalid(format!(
                        "match binding slot has type {} but the {enum_name}.{variant} payload field is {}",
                        actual.as_str(),
                        expected.as_str()
                    )));
                }
                if state.initialized_any[*slot] {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} overwrites an immutable local",
                        function.name
                    )));
                }
                let destination = function
                    .local_information
                    .as_ref()
                    .map_or(&InformationLabel::Public, |labels| &labels[*slot]);
                require_information_flow(&top_information, destination, "match binding")?;
                state.initialized_all[*slot] = true;
                state.initialized_any[*slot] = true;
            }
            Instruction::PopSecond => {
                if state.stack.len() < 2 {
                    return Err(BytecodeError::Invalid(
                        "pop-second stack underflow".to_owned(),
                    ));
                }
                let second = state.stack.len() - 2;
                state.stack.remove(second);
            }
            Instruction::Unreachable => {
                // A trap ends the path with no stack obligation: the static
                // checker already proved the path impossible, so any state
                // may flow into it and nothing flows out.
                falls_through = false;
            }
            Instruction::Return => {
                let expected_information = function
                    .return_information
                    .as_ref()
                    .unwrap_or(&InformationLabel::Public);
                if state.stack.len() != 1 || state.stack[0].value_type != function.return_type {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} returns the wrong stack shape or type",
                        function.name
                    )));
                }
                require_information_flow(
                    &state.stack[0].information,
                    expected_information,
                    "function return",
                )?;
                if state.consumed_authorities.len() != authority_slots.len() {
                    return Err(BytecodeError::Invalid(format!(
                        "function {} does not consume every linear authority slot",
                        function.name
                    )));
                }
                falls_through = false;
            }
        }
        if state.stack.len() > MAX_STACK_DEPTH {
            return Err(BytecodeError::Invalid(format!(
                "abstract stack depth exceeds {MAX_STACK_DEPTH}"
            )));
        }
        if falls_through && index + 1 < instruction_count {
            max_depth = max_depth.max(state.stack.len());
            propagate_state(&mut states, index + 1, state, &function.name)?;
        }
    }
    Ok(max_depth)
}

/// Declared payload types for one variant of one enum in the program's own
/// canonical AST; the table travels inside the program and is bound by its
/// identity and the codegen agreement check, so no second copy exists.
fn declared_variant_payload<'a>(
    program: &'a BytecodeProgram,
    enum_name: &str,
    variant: &str,
) -> Option<&'a [Type]> {
    program
        .canonical_ast
        .enums
        .iter()
        .find(|declaration| declaration.name == enum_name)
        .and_then(|declaration| {
            declaration
                .variants
                .iter()
                .find(|declared| declared.name() == variant)
        })
        .map(joan_ast::EnumVariant::payload)
}

/// Declared fields of one record in the program's own canonical AST, in
/// declaration order; like the enum table, it travels inside the program
/// and is bound by its identity and the codegen agreement check.
fn declared_record_fields<'a>(
    program: &'a BytecodeProgram,
    record_name: &str,
) -> Option<&'a [CanonicalRecordField]> {
    program
        .canonical_ast
        .records
        .iter()
        .find(|declaration| declaration.name == record_name)
        .map(|declaration| declaration.fields.as_slice())
}

const MAX_VARIANT_PAYLOAD_DEPTH: usize = 256;

/// A pushed variant literal must name a declared variant and carry payload
/// values whose types equal the declared payload types, recursively.
fn validate_variant_value(
    program: &BytecodeProgram,
    value: &Value,
    depth: usize,
) -> Result<(), BytecodeError> {
    let Value::Variant {
        enum_name,
        variant,
        payload,
    } = value
    else {
        return Ok(());
    };
    if depth > MAX_VARIANT_PAYLOAD_DEPTH {
        return Err(BytecodeError::Invalid(
            "variant payload nesting exceeds the bound".to_owned(),
        ));
    }
    let declared = declared_variant_payload(program, enum_name, variant).ok_or_else(|| {
        BytecodeError::Invalid(format!(
            "bytecode value names undeclared variant {enum_name}.{variant}"
        ))
    })?;
    if payload.len() != declared.len() {
        return Err(BytecodeError::Invalid(format!(
            "variant value {enum_name}.{variant} payload length does not match its declaration"
        )));
    }
    for (element, expected) in payload.iter().zip(declared.iter()) {
        if element.value_type() != *expected {
            return Err(BytecodeError::Invalid(format!(
                "variant value {enum_name}.{variant} payload type does not match its declaration"
            )));
        }
        validate_variant_value(program, element, depth + 1)?;
    }
    Ok(())
}

/// A pushed record literal must name a declared record and carry exactly
/// its declared fields, in canonical sorted order, with values whose
/// types equal the declared field types, recursively (J1 slice L01-d).
/// The recursion descends through record fields and variant payloads
/// alike, so a composite literal is validated as one tree.
fn validate_record_value(
    program: &BytecodeProgram,
    value: &Value,
    depth: usize,
) -> Result<(), BytecodeError> {
    if depth > MAX_VARIANT_PAYLOAD_DEPTH {
        return Err(BytecodeError::Invalid(
            "record value nesting exceeds the bound".to_owned(),
        ));
    }
    match value {
        Value::Record {
            record_name,
            fields,
        } => {
            let declared = declared_record_fields(program, record_name).ok_or_else(|| {
                BytecodeError::Invalid(format!(
                    "bytecode value names undeclared record {record_name}"
                ))
            })?;
            if fields.len() != declared.len() {
                return Err(BytecodeError::Invalid(format!(
                    "record value {record_name} field count does not match its declaration"
                )));
            }
            // Literal fields are stored in canonical (sorted) order; the
            // declaration table keeps declaration order, so membership is
            // checked by name, never positionally.
            for (index, (field_name, field_value)) in fields.iter().enumerate() {
                if index > 0 && fields[index - 1].0 >= *field_name {
                    return Err(BytecodeError::Invalid(format!(
                        "record value {record_name} fields are not the declared fields in canonical order"
                    )));
                }
                let Some(declared_field) = declared
                    .iter()
                    .find(|declared| declared.name == *field_name)
                else {
                    return Err(BytecodeError::Invalid(format!(
                        "record value {record_name} fields are not the declared fields in canonical order"
                    )));
                };
                if field_value.value_type() != declared_field.value_type {
                    return Err(BytecodeError::Invalid(format!(
                        "record value {record_name} field {field_name} type does not match its declaration"
                    )));
                }
                validate_record_value(program, field_value, depth + 1)?;
            }
            Ok(())
        }
        Value::Variant { payload, .. } => {
            for element in payload {
                validate_record_value(program, element, depth + 1)?;
            }
            Ok(())
        }
        Value::Tuple(elements)
        | Value::Array(elements)
        | Value::Slice(elements)
        | Value::Set(elements) => {
            for element in elements {
                validate_record_value(program, element, depth + 1)?;
            }
            Ok(())
        }
        Value::Map(entries) => {
            for (key, entry_value) in entries {
                validate_record_value(program, key, depth + 1)?;
                validate_record_value(program, entry_value, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// A pushed tuple literal must hold 2..=64 elements (J1 slice L01-e),
/// and every composite element is validated as one tree: variant
/// payloads against their declarations, records against theirs, and
/// nested tuples by this same rule, recursively.
fn validate_tuple_value(
    program: &BytecodeProgram,
    value: &Value,
    depth: usize,
) -> Result<(), BytecodeError> {
    let Value::Tuple(elements) = value else {
        return Ok(());
    };
    if depth > MAX_VARIANT_PAYLOAD_DEPTH {
        return Err(BytecodeError::Invalid(
            "tuple element nesting exceeds the bound".to_owned(),
        ));
    }
    if !(MIN_TUPLE_ELEMENTS..=MAX_TUPLE_ELEMENTS).contains(&elements.len()) {
        return Err(BytecodeError::Invalid(format!(
            "tuple value has {} elements but a tuple requires {MIN_TUPLE_ELEMENTS}..={MAX_TUPLE_ELEMENTS} elements",
            elements.len()
        )));
    }
    for element in elements {
        match element {
            Value::Variant { payload, .. } if !payload.is_empty() => {
                validate_variant_value(program, element, depth + 1)?;
            }
            Value::Tuple(_) => validate_tuple_value(program, element, depth + 1)?,
            Value::Array(_) => validate_array_value(program, element, depth + 1)?,
            Value::Slice(_) => validate_slice_value(program, element, depth + 1)?,
            Value::Map(_) => validate_map_value(program, element, depth + 1)?,
            Value::Set(_) => validate_set_value(program, element, depth + 1)?,
            _ => {}
        }
    }
    Ok(())
}

/// A pushed array literal must hold 1..=64 elements, all of one type
/// (J1 slice L02-a), and every composite element is validated as one
/// tree: variant payloads against their declarations, records against
/// theirs, tuples by their rule, and nested arrays by this same rule,
/// recursively.
fn validate_array_value(
    program: &BytecodeProgram,
    value: &Value,
    depth: usize,
) -> Result<(), BytecodeError> {
    let Value::Array(elements) = value else {
        return Ok(());
    };
    if depth > MAX_VARIANT_PAYLOAD_DEPTH {
        return Err(BytecodeError::Invalid(
            "array element nesting exceeds the bound".to_owned(),
        ));
    }
    if !(MIN_ARRAY_LENGTH..=MAX_ARRAY_LENGTH).contains(&elements.len()) {
        return Err(BytecodeError::Invalid(format!(
            "array value has {} elements but an array requires {MIN_ARRAY_LENGTH}..={MAX_ARRAY_LENGTH} elements",
            elements.len()
        )));
    }
    let mut element_type: Option<Type> = None;
    for element in elements {
        match &element_type {
            None => element_type = Some(element.value_type()),
            Some(expected) if *expected != element.value_type() => {
                return Err(BytecodeError::Invalid(
                    "array value elements do not share one type".to_owned(),
                ));
            }
            Some(_) => {}
        }
        match element {
            Value::Variant { payload, .. } if !payload.is_empty() => {
                validate_variant_value(program, element, depth + 1)?;
            }
            Value::Tuple(_) => validate_tuple_value(program, element, depth + 1)?,
            Value::Array(_) => validate_array_value(program, element, depth + 1)?,
            Value::Slice(_) => validate_slice_value(program, element, depth + 1)?,
            Value::Map(_) => validate_map_value(program, element, depth + 1)?,
            Value::Set(_) => validate_set_value(program, element, depth + 1)?,
            _ => {}
        }
    }
    Ok(())
}

/// A pushed slice literal must hold at most 64 elements, all of one
/// type (J1 slice L02-b) — a slice may be empty, unlike an array —
/// and every composite element is validated as one tree: variant
/// payloads against their declarations, records against theirs,
/// tuples and arrays by their rules, and nested slices by this same
/// rule, recursively.
fn validate_slice_value(
    program: &BytecodeProgram,
    value: &Value,
    depth: usize,
) -> Result<(), BytecodeError> {
    let Value::Slice(elements) = value else {
        return Ok(());
    };
    if depth > MAX_VARIANT_PAYLOAD_DEPTH {
        return Err(BytecodeError::Invalid(
            "slice element nesting exceeds the bound".to_owned(),
        ));
    }
    if elements.len() > MAX_SLICE_LENGTH {
        return Err(BytecodeError::Invalid(format!(
            "slice value has {} elements but a slice holds at most {MAX_SLICE_LENGTH} elements",
            elements.len()
        )));
    }
    let mut element_type: Option<Type> = None;
    for element in elements {
        match &element_type {
            None => element_type = Some(element.value_type()),
            Some(expected) if *expected != element.value_type() => {
                return Err(BytecodeError::Invalid(
                    "slice value elements do not share one type".to_owned(),
                ));
            }
            Some(_) => {}
        }
        match element {
            Value::Variant { payload, .. } if !payload.is_empty() => {
                validate_variant_value(program, element, depth + 1)?;
            }
            Value::Tuple(_) => validate_tuple_value(program, element, depth + 1)?,
            Value::Array(_) => validate_array_value(program, element, depth + 1)?,
            Value::Slice(_) => validate_slice_value(program, element, depth + 1)?,
            Value::Map(_) => validate_map_value(program, element, depth + 1)?,
            Value::Set(_) => validate_set_value(program, element, depth + 1)?,
            _ => {}
        }
    }
    Ok(())
}

/// A pushed map literal must hold at most 64 entries (J1 slice
/// L02-d) — a map may be empty in a pushed literal, like a slice —
/// with keys of one permitted key type in strictly ascending
/// canonical order and values of one type, and every key and value
/// is validated as one tree: variant payloads against their
/// declarations, records against theirs, tuples, arrays and slices
/// by their rules, and nested maps by this same rule, recursively.
fn validate_map_value(
    program: &BytecodeProgram,
    value: &Value,
    depth: usize,
) -> Result<(), BytecodeError> {
    let Value::Map(entries) = value else {
        return Ok(());
    };
    if depth > MAX_VARIANT_PAYLOAD_DEPTH {
        return Err(BytecodeError::Invalid(
            "map entry nesting exceeds the bound".to_owned(),
        ));
    }
    if entries.len() > MAX_MAP_CAPACITY {
        return Err(BytecodeError::Invalid(format!(
            "map value has {} entries but a map holds at most {MAX_MAP_CAPACITY} entries",
            entries.len()
        )));
    }
    let mut key_type: Option<Type> = None;
    let mut value_type: Option<Type> = None;
    let mut previous_key: Option<&Value> = None;
    for (key, entry_value) in entries {
        if !is_map_key_value(key) {
            return Err(BytecodeError::Invalid(
                "map value key is not a permitted key value".to_owned(),
            ));
        }
        match &key_type {
            None => key_type = Some(key.value_type()),
            Some(expected) if *expected != key.value_type() => {
                return Err(BytecodeError::Invalid(
                    "map value keys do not share one type".to_owned(),
                ));
            }
            Some(_) => {}
        }
        if let Some(previous) = previous_key
            && map_key_order(previous, key) != Some(std::cmp::Ordering::Less)
        {
            return Err(BytecodeError::Invalid(
                "map value entries are not in strictly ascending canonical key order".to_owned(),
            ));
        }
        previous_key = Some(key);
        match &value_type {
            None => value_type = Some(entry_value.value_type()),
            Some(expected) if *expected != entry_value.value_type() => {
                return Err(BytecodeError::Invalid(
                    "map value values do not share one type".to_owned(),
                ));
            }
            Some(_) => {}
        }
        for element in [key, entry_value] {
            match element {
                Value::Variant { payload, .. } if !payload.is_empty() => {
                    validate_variant_value(program, element, depth + 1)?;
                }
                Value::Tuple(_) => validate_tuple_value(program, element, depth + 1)?,
                Value::Array(_) => validate_array_value(program, element, depth + 1)?,
                Value::Slice(_) => validate_slice_value(program, element, depth + 1)?,
                Value::Map(_) => validate_map_value(program, element, depth + 1)?,
                Value::Set(_) => validate_set_value(program, element, depth + 1)?,
                _ => {}
            }
        }
    }
    Ok(())
}

/// A pushed set literal must hold at most 64 elements (J1 slice
/// L02-e) — a set may be empty in a pushed literal, like a map —
/// of one permitted element type in strictly ascending canonical
/// order, and every element is validated as one tree: variant
/// payloads against their declarations, records against theirs,
/// tuples, arrays, slices and maps by their rules, and nested sets
/// by this same rule, recursively.
fn validate_set_value(
    program: &BytecodeProgram,
    value: &Value,
    depth: usize,
) -> Result<(), BytecodeError> {
    let Value::Set(elements) = value else {
        return Ok(());
    };
    if depth > MAX_VARIANT_PAYLOAD_DEPTH {
        return Err(BytecodeError::Invalid(
            "set element nesting exceeds the bound".to_owned(),
        ));
    }
    if elements.len() > MAX_SET_CAPACITY {
        return Err(BytecodeError::Invalid(format!(
            "set value has {} elements but a set holds at most {MAX_SET_CAPACITY} elements",
            elements.len()
        )));
    }
    let mut element_type: Option<Type> = None;
    let mut previous: Option<&Value> = None;
    for element in elements {
        if !is_map_key_value(element) {
            return Err(BytecodeError::Invalid(
                "set value element is not a permitted element value".to_owned(),
            ));
        }
        match &element_type {
            None => element_type = Some(element.value_type()),
            Some(expected) if *expected != element.value_type() => {
                return Err(BytecodeError::Invalid(
                    "set value elements do not share one type".to_owned(),
                ));
            }
            Some(_) => {}
        }
        if let Some(previous_element) = previous
            && map_key_order(previous_element, element) != Some(std::cmp::Ordering::Less)
        {
            return Err(BytecodeError::Invalid(
                "set value elements are not in strictly ascending canonical order".to_owned(),
            ));
        }
        previous = Some(element);
        match element {
            Value::Variant { payload, .. } if !payload.is_empty() => {
                validate_variant_value(program, element, depth + 1)?;
            }
            Value::Tuple(_) => validate_tuple_value(program, element, depth + 1)?,
            Value::Array(_) => validate_array_value(program, element, depth + 1)?,
            Value::Slice(_) => validate_slice_value(program, element, depth + 1)?,
            Value::Map(_) => validate_map_value(program, element, depth + 1)?,
            Value::Set(_) => validate_set_value(program, element, depth + 1)?,
            _ => {}
        }
    }
    Ok(())
}

fn pop_type(stack: &mut Vec<AbstractValue>, context: &str) -> Result<AbstractValue, BytecodeError> {
    stack
        .pop()
        .ok_or_else(|| BytecodeError::Invalid(format!("{context} stack underflow")))
}

fn require_pop(
    stack: &mut Vec<AbstractValue>,
    expected: &Type,
    context: &str,
) -> Result<AbstractValue, BytecodeError> {
    let actual = pop_type(stack, context)?;
    if actual.value_type != *expected {
        return Err(BytecodeError::Invalid(format!(
            "{context} expected {} but found {}",
            expected.as_str(),
            actual.value_type.as_str()
        )));
    }
    Ok(actual)
}

fn unary_type(
    stack: &mut Vec<AbstractValue>,
    input: &Type,
    output: &Type,
    context: &str,
) -> Result<(), BytecodeError> {
    let value = require_pop(stack, input, context)?;
    stack.push(AbstractValue {
        value_type: output.clone(),
        information: value.information,
    });
    Ok(())
}

fn binary_type(
    stack: &mut Vec<AbstractValue>,
    input: &Type,
    output: &Type,
    context: &str,
) -> Result<(), BytecodeError> {
    let right = require_pop(stack, input, context)?;
    let left = require_pop(stack, input, context)?;
    stack.push(AbstractValue {
        value_type: output.clone(),
        information: join_information(&left.information, &right.information, context)?,
    });
    Ok(())
}

fn require_arguments(
    stack: &mut Vec<AbstractValue>,
    expected: &[Type],
    expected_information: Option<&[InformationLabel]>,
    context: &str,
) -> Result<(), BytecodeError> {
    if stack.len() < expected.len() {
        return Err(BytecodeError::Invalid(format!(
            "{context} argument stack underflow"
        )));
    }
    let start = stack.len() - expected.len();
    if stack[start..]
        .iter()
        .map(|value| &value.value_type)
        .ne(expected.iter())
    {
        return Err(BytecodeError::Invalid(format!(
            "{context} argument types do not match target signature"
        )));
    }
    if let Some(labels) = expected_information {
        for (actual, destination) in stack[start..].iter().zip(labels) {
            require_information_flow(&actual.information, destination, context)?;
        }
    }
    stack.truncate(start);
    Ok(())
}

fn require_information_flow(
    source: &InformationLabel,
    destination: &InformationLabel,
    context: &str,
) -> Result<(), BytecodeError> {
    if source.can_flow_to(destination) {
        Ok(())
    } else {
        Err(BytecodeError::Invalid(format!(
            "{context} violates tenant-purpose information flow"
        )))
    }
}

fn join_information(
    left: &InformationLabel,
    right: &InformationLabel,
    context: &str,
) -> Result<InformationLabel, BytecodeError> {
    left.join(right).ok_or_else(|| {
        BytecodeError::Invalid(format!(
            "{context} combines incompatible tenant-purpose labels"
        ))
    })
}

fn verify_acyclic(graph: &[Vec<usize>]) -> Result<(), BytecodeError> {
    let mut state = vec![0u8; graph.len()];
    for index in 0..graph.len() {
        visit_graph(index, graph, &mut state)?;
    }
    Ok(())
}

fn visit_graph(index: usize, graph: &[Vec<usize>], state: &mut [u8]) -> Result<(), BytecodeError> {
    match state[index] {
        1 => {
            return Err(BytecodeError::Invalid(
                "bytecode call graph contains a cycle".to_owned(),
            ));
        }
        2 => return Ok(()),
        _ => {}
    }
    state[index] = 1;
    for target in &graph[index] {
        visit_graph(*target, graph, state)?;
    }
    state[index] = 2;
    Ok(())
}

/// Tables every function emitter shares, derived once from the canonical
/// AST: the function index table, each callee's return label, and the enum
/// payload declarations (J1 slices L01-b/L01-c). L03-c adds each callee's
/// return type and the record field declarations, which the `for`
/// emitter's type derivation reads.
struct EmitTables<'a> {
    function_indexes: &'a BTreeMap<String, usize>,
    return_labels: BTreeMap<String, InformationLabel>,
    return_types: BTreeMap<String, Type>,
    enums: BTreeMap<String, Vec<(String, Vec<Type>)>>,
    records: BTreeMap<String, Vec<(String, Type)>>,
}

/// Per-function emission state. `local_types` only ever grows — a `match`
/// binding keeps its frame slot after its arm ends — so the next free slot
/// is always `local_types.len()`, never the live name count.
struct FunctionEmitter<'a> {
    tables: &'a EmitTables<'a>,
    locals: BTreeMap<String, usize>,
    local_types: Vec<Type>,
    local_information: Option<Vec<InformationLabel>>,
    local_labels: BTreeMap<String, InformationLabel>,
    instructions: Vec<Instruction>,
    /// One entry per enclosing loop whose body is being emitted,
    /// innermost last (J1 slice L03-d). A `break`/`continue` binds
    /// the innermost entry, exactly as the checker binds it.
    loop_contexts: Vec<LoopContext>,
    /// How many `match` scrutinees currently sit on the operand
    /// stack (J1 slice L03-d): incremented while a match's arms are
    /// emitted. Between a loop body root and an exit position the
    /// only values above the loop's frame are scrutinees, so the
    /// unwinding an exit owes is the difference from the depth
    /// recorded when the loop body began.
    match_depth: usize,
}

/// Emission state of one loop whose body is being emitted
/// (J1 slice L03-d).
struct LoopContext {
    /// Instruction index of the loop's `LoopBegin`.
    head: usize,
    /// Positions of this loop's `break` jumps, patched to the
    /// loop's exit once the body and its closing edge are emitted.
    breaks: Vec<usize>,
    /// The `match_depth` at which the loop body began; an exit
    /// inside the body unwinds the scrutinees above this depth.
    match_base: usize,
}

fn independently_emit(
    ast: &CanonicalProgram,
    identity: CanonicalAstIdentity,
) -> Result<BytecodeProgram, BytecodeError> {
    let indexes = ast
        .functions
        .iter()
        .enumerate()
        .map(|(index, function)| (function.name.clone(), index))
        .collect::<BTreeMap<_, _>>();
    let tables = EmitTables {
        function_indexes: &indexes,
        return_labels: ast
            .functions
            .iter()
            .map(|function| {
                (
                    function.name.clone(),
                    function.return_information.clone().unwrap_or_default(),
                )
            })
            .collect(),
        enums: ast
            .enums
            .iter()
            .map(|declaration| {
                (
                    declaration.name.clone(),
                    declaration
                        .variants
                        .iter()
                        .map(|variant| (variant.name().to_owned(), variant.payload().to_vec()))
                        .collect(),
                )
            })
            .collect(),
        return_types: ast
            .functions
            .iter()
            .map(|function| (function.name.clone(), function.return_type.clone()))
            .collect(),
        records: ast
            .records
            .iter()
            .map(|declaration| {
                (
                    declaration.name.clone(),
                    declaration
                        .fields
                        .iter()
                        .map(|field| (field.name.clone(), field.value_type.clone()))
                        .collect(),
                )
            })
            .collect(),
    };
    let entry_function = indexes
        .get("main")
        .copied()
        .ok_or_else(|| BytecodeError::Invalid("canonical AST has no main".to_owned()))?;
    let functions = ast
        .functions
        .iter()
        .map(|function| independently_emit_function(function, &tables))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(BytecodeProgram {
        schema: if ast.is_information_flow() {
            BYTECODE_PROGRAM_INFORMATION_SCHEMA
        } else if ast.is_linear() {
            BYTECODE_PROGRAM_LINEAR_SCHEMA
        } else {
            BYTECODE_PROGRAM_SCHEMA
        }
        .to_owned(),
        module: ast.module.clone(),
        semantic_digest: identity.digest.clone(),
        semantic_identity: identity,
        canonical_ast: ast.clone(),
        entry_function,
        functions,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "one flat independent emitter keeps exact AST-to-bytecode binding reviewable"
)]
fn independently_emit_function(
    function: &CanonicalFunction,
    tables: &EmitTables<'_>,
) -> Result<BytecodeFunction, BytecodeError> {
    let locals = function
        .parameters
        .iter()
        .enumerate()
        .map(|(index, parameter)| (parameter.name.clone(), index))
        .collect::<BTreeMap<_, _>>();
    let local_labels = function
        .parameters
        .iter()
        .map(|parameter| {
            (
                parameter.name.clone(),
                parameter.information.clone().unwrap_or_default(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let parameter_types = function
        .parameters
        .iter()
        .map(|parameter| parameter.value_type.clone())
        .collect::<Vec<_>>();
    let parameter_information = function
        .return_information
        .as_ref()
        .map(|_| {
            function
                .parameters
                .iter()
                .map(|parameter| {
                    parameter.information.clone().ok_or_else(|| {
                        BytecodeError::Invalid("flow parameter has no information label".to_owned())
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let mut emitter = FunctionEmitter {
        tables,
        locals,
        local_types: parameter_types.clone(),
        local_information: parameter_information.clone(),
        local_labels,
        instructions: Vec::new(),
        loop_contexts: Vec::new(),
        match_depth: 0,
    };
    for statement in &function.body {
        match statement {
            CanonicalStatement::Let {
                name,
                value_type,
                information,
                value,
            } => {
                emitter.emit_expression(value)?;
                let slot = emitter.local_types.len();
                emitter.locals.insert(name.clone(), slot);
                emitter.local_types.push(value_type.clone());
                emitter
                    .local_labels
                    .insert(name.clone(), information.clone().unwrap_or_default());
                if let Some(labels) = &mut emitter.local_information {
                    labels.push(information.clone().ok_or_else(|| {
                        BytecodeError::Invalid("flow local has no information label".to_owned())
                    })?);
                }
                emitter.instructions.push(Instruction::StoreLocal { slot });
            }
            CanonicalStatement::Return { value } => {
                if let Some(value) = value {
                    emitter.emit_expression(value)?;
                } else {
                    emitter
                        .instructions
                        .push(Instruction::Push { value: Value::Unit });
                }
                emitter.instructions.push(Instruction::Return);
            }
            CanonicalStatement::Request {
                effect,
                authority,
                information,
                arguments,
            } => {
                for argument in arguments {
                    emitter.emit_expression(argument)?;
                }
                emitter.instructions.push(Instruction::Request {
                    effect: effect.clone(),
                    authority: authority.clone(),
                    information: information.clone(),
                    argument_count: arguments.len(),
                });
            }
            CanonicalStatement::Expression { expression } => {
                emitter.emit_expression(expression)?;
                emitter.instructions.push(Instruction::Pop);
            }
        }
    }
    Ok(BytecodeFunction {
        name: function.name.clone(),
        parameter_count: parameter_types.len(),
        parameter_types,
        parameter_information,
        local_count: emitter.local_types.len(),
        local_types: emitter.local_types,
        local_information: emitter.local_information,
        return_type: function.return_type.clone(),
        return_information: function.return_information.clone(),
        effects: function.effects.clone(),
        authority_slots: function.authorities.as_ref().map(|authorities| {
            authorities
                .iter()
                .map(|authority| BytecodeAuthoritySlot {
                    name: authority.name.clone(),
                    effect: authority.effect.clone(),
                })
                .collect()
        }),
        instructions: emitter.instructions,
    })
}

/// The static type the checker assigns to one expression, recomputed
/// from the canonical AST (J1 slice L03-c). The `for` emitter needs
/// the collection's type — the derived fuel bound and the iteration
/// variable's slot type — and emission works from the canonical AST
/// alone, so the type is re-derived here exactly as the checker
/// derives it (a map or set literal's capacity is its entry count,
/// the checker's own inference; a match's type is its arms' shared
/// body type, derived per arm with that arm's bindings in scope).
/// Mirrored in joan-compiler; the emitter cross-check rejects any
/// program where the two derivations disagree. Only
/// checker-approved programs reach emission, so an underivable
/// shape is a hard error, never a guess.
#[allow(
    clippy::too_many_lines,
    reason = "one flat type derivation keeps every expression form's typing rule reviewable in one place"
)]
fn expression_type(
    expression: &CanonicalExpression,
    locals: &BTreeMap<String, Type>,
    tables: &EmitTables<'_>,
) -> Result<Type, BytecodeError> {
    fn underivable(what: &str) -> BytecodeError {
        BytecodeError::Invalid(format!("cannot derive the type of a checked {what}"))
    }
    Ok(match expression {
        CanonicalExpression::Integer { .. } | CanonicalExpression::SliceLength { .. } => Type::I64,
        CanonicalExpression::Boolean { .. } | CanonicalExpression::MapContains { .. } => Type::Bool,
        CanonicalExpression::String { .. } | CanonicalExpression::TextDecode { .. } => Type::String,
        CanonicalExpression::BytesLiteral { .. } | CanonicalExpression::BytesEncode { .. } => {
            Type::Bytes
        }
        CanonicalExpression::Variable { name } => locals
            .get(name)
            .cloned()
            .ok_or_else(|| underivable("variable"))?,
        CanonicalExpression::Unary { operator, .. } => match operator {
            UnaryOperator::Negate => Type::I64,
            UnaryOperator::Not => Type::Bool,
        },
        CanonicalExpression::Binary { operator, .. } => match operator {
            BinaryOperator::Add
            | BinaryOperator::Subtract
            | BinaryOperator::Multiply
            | BinaryOperator::Divide
            | BinaryOperator::Remainder => Type::I64,
            BinaryOperator::Equal
            | BinaryOperator::NotEqual
            | BinaryOperator::Less
            | BinaryOperator::LessEqual
            | BinaryOperator::Greater
            | BinaryOperator::GreaterEqual
            | BinaryOperator::And
            | BinaryOperator::Or => Type::Bool,
        },
        CanonicalExpression::Call { function, .. } => tables
            .return_types
            .get(function)
            .cloned()
            .ok_or_else(|| underivable("call"))?,
        CanonicalExpression::Variant { enum_name, .. } => Type::Named(enum_name.clone()),
        CanonicalExpression::Match { arms, .. } => {
            let first = arms.first().ok_or_else(|| underivable("match"))?;
            let mut scoped = locals.clone();
            if let CanonicalMatchPattern::Variant {
                enum_name,
                variant,
                bindings,
            } = &first.pattern
            {
                let payload = tables
                    .enums
                    .get(enum_name)
                    .and_then(|variants| {
                        variants
                            .iter()
                            .find(|(name, _)| name == variant)
                            .map(|(_, payload)| payload.clone())
                    })
                    .unwrap_or_default();
                for (binding, field_type) in bindings.iter().zip(payload.iter()) {
                    scoped.insert(binding.clone(), field_type.clone());
                }
            }
            expression_type(&first.body, &scoped, tables)?
        }
        CanonicalExpression::If {
            then_branch,
            else_branch,
            ..
        } => {
            if else_branch.is_some() {
                expression_type(then_branch, locals, tables)?
            } else {
                Type::Unit
            }
        }
        CanonicalExpression::While { .. }
        | CanonicalExpression::For { .. }
        | CanonicalExpression::Break
        | CanonicalExpression::Continue => Type::Unit,
        CanonicalExpression::Record { record_name, .. } => Type::Named(record_name.clone()),
        CanonicalExpression::FieldAccess { base, field } => {
            let Type::Named(record_name) = expression_type(base, locals, tables)? else {
                return Err(underivable("field access"));
            };
            tables
                .records
                .get(&record_name)
                .and_then(|fields| fields.iter().find(|(name, _)| name == field))
                .map(|(_, field_type)| field_type.clone())
                .ok_or_else(|| underivable("field access"))?
        }
        CanonicalExpression::Tuple { elements } => Type::Tuple(
            elements
                .iter()
                .map(|element| expression_type(element, locals, tables))
                .collect::<Result<Vec<_>, _>>()?,
        ),
        CanonicalExpression::TupleAccess { base, index } => {
            let Type::Tuple(elements) = expression_type(base, locals, tables)? else {
                return Err(underivable("tuple access"));
            };
            elements
                .get(*index)
                .cloned()
                .ok_or_else(|| underivable("tuple access"))?
        }
        CanonicalExpression::ArrayLiteral { elements } => {
            let first = elements
                .first()
                .ok_or_else(|| underivable("array literal"))?;
            Type::Array {
                element: Box::new(expression_type(first, locals, tables)?),
                length: elements.len(),
            }
        }
        CanonicalExpression::IndexAccess { base, .. } => {
            match expression_type(base, locals, tables)? {
                Type::Array { element, .. } | Type::Slice { element, .. } => *element,
                Type::Bytes => Type::I64,
                Type::Map { value, .. } => *value,
                _ => return Err(underivable("index access")),
            }
        }
        CanonicalExpression::SliceConstruction { base, .. } => {
            match expression_type(base, locals, tables)? {
                Type::Array { element, length } => Type::Slice {
                    element,
                    max_length: length,
                },
                Type::Slice {
                    element,
                    max_length,
                } => Type::Slice {
                    element,
                    max_length,
                },
                _ => return Err(underivable("slice construction")),
            }
        }
        CanonicalExpression::MapLiteral { entries } => {
            let first = entries.first().ok_or_else(|| underivable("map literal"))?;
            Type::Map {
                key: Box::new(expression_type(&first.key, locals, tables)?),
                value: Box::new(expression_type(&first.value, locals, tables)?),
                capacity: entries.len(),
            }
        }
        CanonicalExpression::SetLiteral { elements } => {
            let first = elements.first().ok_or_else(|| underivable("set literal"))?;
            Type::Set {
                element: Box::new(expression_type(first, locals, tables)?),
                capacity: elements.len(),
            }
        }
    })
}

/// The element type and derived fuel bound of one iterated
/// collection type (J1 slice L03-c): arrays iterate their static
/// length, slices their static maximum, maps and sets their
/// capacity — all within 1..=64 — and bytes, whose static shape
/// carries no bound, iterate under the global loop-fuel maximum.
fn iteration_shape(collection_type: &Type) -> Option<(Type, u64)> {
    match collection_type {
        Type::Array { element, length } => Some(((**element).clone(), *length as u64)),
        Type::Slice {
            element,
            max_length,
        } => Some(((**element).clone(), *max_length as u64)),
        Type::Bytes => Some((Type::I64, MAX_LOOP_FUEL)),
        Type::Map {
            key,
            value,
            capacity,
        } => Some((
            Type::Tuple(vec![(**key).clone(), (**value).clone()]),
            *capacity as u64,
        )),
        Type::Set { element, capacity } => Some(((**element).clone(), *capacity as u64)),
        _ => None,
    }
}

/// The information label the static checker assigns to one expression,
/// recomputed from the canonical AST so a `match` binding slot can carry
/// the scrutinee's label. Mirrors the checker's joins exactly; where the
/// checker would reject an incompatible join (J2063) the label falls back
/// to public, and such a program never reaches emission.
#[allow(
    clippy::too_many_lines,
    reason = "one flat label derivation keeps every expression form's information rule reviewable in one place"
)]
fn expression_information(
    expression: &CanonicalExpression,
    local_labels: &BTreeMap<String, InformationLabel>,
    tables: &EmitTables<'_>,
) -> InformationLabel {
    match expression {
        // The literals and the loop exits (J1 slice L03-d) carry
        // no data, so they are public.
        CanonicalExpression::Integer { .. }
        | CanonicalExpression::Boolean { .. }
        | CanonicalExpression::String { .. }
        | CanonicalExpression::BytesLiteral { .. }
        | CanonicalExpression::Break
        | CanonicalExpression::Continue => InformationLabel::Public,
        CanonicalExpression::Variable { name } => {
            local_labels.get(name).cloned().unwrap_or_default()
        }
        CanonicalExpression::Unary { operand, .. } => {
            expression_information(operand, local_labels, tables)
        }
        CanonicalExpression::Binary { left, right, .. } => join_labels(
            &expression_information(left, local_labels, tables),
            &expression_information(right, local_labels, tables),
        ),
        CanonicalExpression::Call { function, .. } => tables
            .return_labels
            .get(function)
            .cloned()
            .unwrap_or_default(),
        CanonicalExpression::Variant { arguments, .. } => {
            operands_information(arguments, local_labels, tables)
        }
        CanonicalExpression::If {
            condition,
            then_branch,
            else_branch,
        } => {
            let mut information = expression_information(condition, local_labels, tables);
            information = join_labels(
                &information,
                &expression_information(then_branch, local_labels, tables),
            );
            if let Some(else_branch) = else_branch {
                information = join_labels(
                    &information,
                    &expression_information(else_branch, local_labels, tables),
                );
            }
            information
        }
        CanonicalExpression::While {
            condition, body, ..
        } => join_labels(
            &expression_information(condition, local_labels, tables),
            &expression_information(body, local_labels, tables),
        ),
        CanonicalExpression::For {
            variable,
            collection,
            body,
        } => {
            let collection_label = expression_information(collection, local_labels, tables);
            let mut scoped = local_labels.clone();
            scoped.insert(variable.clone(), collection_label.clone());
            join_labels(
                &collection_label,
                &expression_information(body, &scoped, tables),
            )
        }
        CanonicalExpression::Match { scrutinee, arms } => {
            match_information(scrutinee, arms, local_labels, tables)
        }
        CanonicalExpression::Record { fields, .. } => {
            fields
                .iter()
                .fold(InformationLabel::Public, |information, field| {
                    join_labels(
                        &information,
                        &expression_information(&field.value, local_labels, tables),
                    )
                })
        }
        CanonicalExpression::FieldAccess { base, .. }
        | CanonicalExpression::TupleAccess { base, .. }
        | CanonicalExpression::SliceLength { base } => {
            expression_information(base, local_labels, tables)
        }
        CanonicalExpression::BytesEncode { text } => {
            expression_information(text, local_labels, tables)
        }
        CanonicalExpression::TextDecode { bytes } => {
            expression_information(bytes, local_labels, tables)
        }
        CanonicalExpression::ArrayLiteral { elements } => {
            elements
                .iter()
                .fold(InformationLabel::Public, |information, element| {
                    join_labels(
                        &information,
                        &expression_information(element, local_labels, tables),
                    )
                })
        }
        CanonicalExpression::IndexAccess { base, index }
        | CanonicalExpression::SliceConstruction {
            base,
            length: index,
        }
        | CanonicalExpression::MapContains { base, key: index } => join_labels(
            &expression_information(base, local_labels, tables),
            &expression_information(index, local_labels, tables),
        ),
        CanonicalExpression::MapLiteral { entries } => {
            map_literal_information(entries, local_labels, tables)
        }
        CanonicalExpression::Tuple { elements } | CanonicalExpression::SetLiteral { elements } => {
            operands_information(elements, local_labels, tables)
        }
    }
}

/// The information of one operand list (J1 base): the join of every
/// operand's label, in order.
fn operands_information(
    operands: &[CanonicalExpression],
    local_labels: &BTreeMap<String, InformationLabel>,
    tables: &EmitTables<'_>,
) -> InformationLabel {
    operands
        .iter()
        .fold(InformationLabel::Public, |information, operand| {
            join_labels(
                &information,
                &expression_information(operand, local_labels, tables),
            )
        })
}

fn join_labels(left: &InformationLabel, right: &InformationLabel) -> InformationLabel {
    left.join(right).unwrap_or_default()
}

/// The information of one match expression: the join of the
/// scrutinee label and every arm body, with pattern bindings
/// carrying the scrutinee's label.
fn match_information(
    scrutinee: &CanonicalExpression,
    arms: &[joan_ast::CanonicalMatchArm],
    local_labels: &BTreeMap<String, InformationLabel>,
    tables: &EmitTables<'_>,
) -> InformationLabel {
    let scrutinee_label = expression_information(scrutinee, local_labels, tables);
    let mut information = scrutinee_label.clone();
    for arm in arms {
        let mut scoped = local_labels.clone();
        if let CanonicalMatchPattern::Variant { bindings, .. } = &arm.pattern {
            for binding in bindings {
                scoped.insert(binding.clone(), scrutinee_label.clone());
            }
        }
        information = join_labels(
            &information,
            &expression_information(&arm.body, &scoped, tables),
        );
    }
    information
}

/// The information of one map literal (J1 slice L02-d): the join of
/// every key and value label.
fn map_literal_information(
    entries: &[joan_ast::CanonicalMapEntry],
    local_labels: &BTreeMap<String, InformationLabel>,
    tables: &EmitTables<'_>,
) -> InformationLabel {
    entries
        .iter()
        .fold(InformationLabel::Public, |information, entry| {
            join_labels(
                &join_labels(
                    &information,
                    &expression_information(&entry.key, local_labels, tables),
                ),
                &expression_information(&entry.value, local_labels, tables),
            )
        })
}

impl FunctionEmitter<'_> {
    #[allow(
        clippy::too_many_lines,
        reason = "one flat emitter dispatcher keeps the two emitters' layouts comparable arm by arm"
    )]
    /// Emit one expression. The result reports whether control
    /// can fall through to the instruction after the expression
    /// (J1 slice L03-d): every form falls through except a
    /// `break`/`continue` and an `if`/`match` whose branches all
    /// exit. The constructs that append a closing sequence after a
    /// subexpression — an `if`'s end jump, a `match` arm's end
    /// jump and exit pop, a loop's body pop — consult it to leave
    /// no dead instruction behind a diverging branch.
    fn emit_expression(&mut self, expression: &CanonicalExpression) -> Result<bool, BytecodeError> {
        let mut falls_through = true;
        match expression {
            CanonicalExpression::Integer { value } => self.instructions.push(Instruction::Push {
                value: Value::I64(value.parse::<i64>().map_err(|_| {
                    BytecodeError::Invalid("integer literal is outside i64".to_owned())
                })?),
            }),
            CanonicalExpression::Boolean { value } => self.instructions.push(Instruction::Push {
                value: Value::Bool(*value),
            }),
            CanonicalExpression::String { value } => self.instructions.push(Instruction::Push {
                value: Value::String(value.clone()),
            }),
            CanonicalExpression::Variable { name } => {
                let slot = self.locals.get(name).copied().ok_or_else(|| {
                    BytecodeError::Invalid(format!("canonical local {name} is missing"))
                })?;
                self.instructions.push(Instruction::LoadLocal { slot });
            }
            CanonicalExpression::Unary { operator, operand } => {
                self.emit_expression(operand)?;
                self.instructions.push(match operator {
                    UnaryOperator::Negate => Instruction::Negate,
                    UnaryOperator::Not => Instruction::Not,
                });
            }
            CanonicalExpression::Binary {
                operator,
                left,
                right,
            } => {
                self.emit_expression(left)?;
                self.emit_expression(right)?;
                self.instructions.push(binary_instruction(operator));
            }
            CanonicalExpression::Call {
                function,
                arguments,
            } => {
                self.emit_call(function, arguments)?;
            }
            CanonicalExpression::Variant {
                enum_name,
                variant,
                arguments,
            } => {
                self.emit_variant_construction(enum_name, variant, arguments)?;
            }
            CanonicalExpression::Match { scrutinee, arms } => {
                falls_through = self.emit_match(scrutinee, arms)?;
            }
            CanonicalExpression::If {
                condition,
                then_branch,
                else_branch,
            } => {
                falls_through = self.emit_if(condition, then_branch, else_branch.as_deref())?;
            }
            CanonicalExpression::Break => {
                self.emit_break()?;
                falls_through = false;
            }
            CanonicalExpression::Continue => {
                self.emit_continue()?;
                falls_through = false;
            }
            CanonicalExpression::While {
                condition,
                fuel,
                body,
            } => {
                self.emit_while(condition, *fuel, body)?;
            }
            CanonicalExpression::For {
                variable,
                collection,
                body,
            } => {
                self.emit_for(variable, collection, body)?;
            }
            CanonicalExpression::Record {
                record_name,
                fields,
            } => {
                self.emit_record_construction(record_name, fields)?;
            }
            CanonicalExpression::FieldAccess { base, field } => {
                self.emit_field_access(base, field)?;
            }
            CanonicalExpression::Tuple { elements } => {
                self.emit_tuple_construction(elements)?;
            }
            CanonicalExpression::TupleAccess { base, index } => {
                self.emit_expression(base)?;
                self.instructions
                    .push(Instruction::GetIndex { index: *index });
            }
            CanonicalExpression::ArrayLiteral { elements } => {
                self.emit_array_construction(elements)?;
            }
            CanonicalExpression::IndexAccess { base, index } => {
                self.emit_pair_then(base, index, Instruction::GetElement)?;
            }
            CanonicalExpression::SliceConstruction { base, length } => {
                self.emit_pair_then(base, length, Instruction::MakeSlice)?;
            }
            CanonicalExpression::MapLiteral { entries } => {
                self.emit_map_construction(entries)?;
            }
            CanonicalExpression::SetLiteral { elements } => {
                self.emit_set_construction(elements)?;
            }
            CanonicalExpression::MapContains { base, key } => {
                self.emit_pair_then(base, key, Instruction::MapContains)?;
            }
            CanonicalExpression::SliceLength { .. }
            | CanonicalExpression::BytesLiteral { .. }
            | CanonicalExpression::BytesEncode { .. }
            | CanonicalExpression::TextDecode { .. } => self.emit_simple_expression(expression)?,
        }
        Ok(falls_through)
    }

    /// Emit one single-operand operation (J1 slices L02-b/L02-c): the
    /// length operation and the bytes forms — a pushed byte literal,
    /// or an operand followed by its conversion instruction.
    fn emit_simple_expression(
        &mut self,
        expression: &CanonicalExpression,
    ) -> Result<(), BytecodeError> {
        match expression {
            CanonicalExpression::SliceLength { base } => {
                self.emit_expression(base)?;
                self.instructions.push(Instruction::SliceLength);
            }
            CanonicalExpression::BytesLiteral { value } => {
                self.instructions.push(Instruction::Push {
                    value: Value::Bytes(value.clone()),
                });
            }
            CanonicalExpression::BytesEncode { text } => {
                self.emit_expression(text)?;
                self.instructions.push(Instruction::EncodeBytes);
            }
            CanonicalExpression::TextDecode { bytes } => {
                self.emit_expression(bytes)?;
                self.instructions.push(Instruction::DecodeText);
            }
            _ => {}
        }
        Ok(())
    }

    /// Emit a two-operand form ending in one instruction: index access
    /// (`get-element`) and slice construction (`make-slice`) share this
    /// shape — the base first, then the second operand, then the
    /// instruction.
    fn emit_pair_then(
        &mut self,
        base: &CanonicalExpression,
        second: &CanonicalExpression,
        instruction: Instruction,
    ) -> Result<(), BytecodeError> {
        self.emit_expression(base)?;
        self.emit_expression(second)?;
        self.instructions.push(instruction);
        Ok(())
    }

    /// Emit one call (J1 base): the arguments in order, then one
    /// `call` naming the resolved function and the argument count.
    fn emit_call(
        &mut self,
        function: &str,
        arguments: &[CanonicalExpression],
    ) -> Result<(), BytecodeError> {
        for argument in arguments {
            self.emit_expression(argument)?;
        }
        let target = self
            .tables
            .function_indexes
            .get(function)
            .copied()
            .ok_or_else(|| {
                BytecodeError::Invalid(format!("canonical function {function} is missing"))
            })?;
        self.instructions.push(Instruction::Call {
            function: target,
            argument_count: arguments.len(),
        });
        Ok(())
    }

    /// Emit one map construction (J1 slice L02-d): each entry's key
    /// and then its value, in source order, then one `make-map`
    /// naming the entry count.
    fn emit_map_construction(
        &mut self,
        entries: &[joan_ast::CanonicalMapEntry],
    ) -> Result<(), BytecodeError> {
        for entry in entries {
            self.emit_expression(&entry.key)?;
            self.emit_expression(&entry.value)?;
        }
        self.instructions.push(Instruction::MakeMap {
            entry_count: entries.len(),
        });
        Ok(())
    }

    /// Emit one set construction (J1 slice L02-e): the element values
    /// in source order, then one `make-set` naming the element count.
    fn emit_set_construction(
        &mut self,
        elements: &[CanonicalExpression],
    ) -> Result<(), BytecodeError> {
        for element in elements {
            self.emit_expression(element)?;
        }
        self.instructions.push(Instruction::MakeSet {
            element_count: elements.len(),
        });
        Ok(())
    }

    /// Emit one array construction (J1 slice L02-a): the element values
    /// in order, then one `make-array` naming their count.
    fn emit_array_construction(
        &mut self,
        elements: &[CanonicalExpression],
    ) -> Result<(), BytecodeError> {
        for element in elements {
            self.emit_expression(element)?;
        }
        self.instructions.push(Instruction::MakeArray {
            element_count: elements.len(),
        });
        Ok(())
    }

    /// Emit one variant construction (J1 slices L01-a/L01-b): a unit
    /// variant is a single `push` of its value; a payload construction
    /// emits its arguments then one `make-variant`.
    fn emit_variant_construction(
        &mut self,
        enum_name: &str,
        variant: &str,
        arguments: &[CanonicalExpression],
    ) -> Result<(), BytecodeError> {
        if arguments.is_empty() {
            self.instructions.push(Instruction::Push {
                value: Value::Variant {
                    enum_name: enum_name.to_owned(),
                    variant: variant.to_owned(),
                    payload: Vec::new(),
                },
            });
        } else {
            for argument in arguments {
                self.emit_expression(argument)?;
            }
            self.instructions.push(Instruction::MakeVariant {
                enum_name: enum_name.to_owned(),
                variant: variant.to_owned(),
                argument_count: arguments.len(),
            });
        }
        Ok(())
    }

    /// Emit one record field access: the base value, then one
    /// `get-field` naming the field.
    fn emit_field_access(
        &mut self,
        base: &CanonicalExpression,
        field: &str,
    ) -> Result<(), BytecodeError> {
        self.emit_expression(base)?;
        self.instructions.push(Instruction::GetField {
            field: field.to_owned(),
        });
        Ok(())
    }

    /// Emit one tuple construction (J1 slice L01-e): the element values
    /// in order, then one `make-tuple` naming their count.
    fn emit_tuple_construction(
        &mut self,
        elements: &[CanonicalExpression],
    ) -> Result<(), BytecodeError> {
        for element in elements {
            self.emit_expression(element)?;
        }
        self.instructions.push(Instruction::MakeTuple {
            element_count: elements.len(),
        });
        Ok(())
    }

    /// Emit one record construction (J1 slice L01-d): the field values in
    /// canonical (sorted) order, then one `make-record` naming them.
    fn emit_record_construction(
        &mut self,
        record_name: &str,
        fields: &[joan_ast::CanonicalRecordFieldValue],
    ) -> Result<(), BytecodeError> {
        for field in fields {
            self.emit_expression(&field.value)?;
        }
        self.instructions.push(Instruction::MakeRecord {
            record_name: record_name.to_owned(),
            fields: fields.iter().map(|field| field.name.clone()).collect(),
        });
        Ok(())
    }

    /// Whether the named arms cover every declared variant of the enum the
    /// first named arm patterns on, so the final arm needs no test.
    fn match_coverage_complete(&self, arms: &[CanonicalMatchArm]) -> bool {
        let Some((enum_name, declared)) = arms.iter().find_map(|arm| match &arm.pattern {
            CanonicalMatchPattern::Variant { enum_name, .. } => self
                .tables
                .enums
                .get(enum_name)
                .map(|declared| (enum_name, declared)),
            CanonicalMatchPattern::Wildcard => None,
        }) else {
            return false;
        };
        declared.iter().all(|(variant, _)| {
            arms.iter().any(|arm| {
                matches!(
                    &arm.pattern,
                    CanonicalMatchPattern::Variant {
                        enum_name: candidate_enum,
                        variant: candidate_variant,
                        ..
                    } if candidate_enum == enum_name && candidate_variant == variant
                )
            })
        })
    }

    /// Emit one loop exit (J1 slice L03-d): the unwinding pops —
    /// one per `match` scrutinee between the innermost loop's body
    /// root and this exit position, the only values that can sit
    /// above the loop's frame there — then the edge itself. `break`
    /// is a forward `jump` to the loop's exit, patched once the
    /// body and its closing edge are emitted; `continue` is a
    /// `loop-continue` naming the loop's head. An exit with no
    /// enclosing loop context is an emitter error: the checker
    /// admits the forms only inside a loop body (J2128/J2129), so
    /// reaching this without a context means the canonical program
    /// was never checked, and emission fails closed.
    fn emit_break(&mut self) -> Result<(), BytecodeError> {
        let Some(context) = self.loop_contexts.last() else {
            return Err(BytecodeError::Invalid(
                "canonical break outside a loop".to_owned(),
            ));
        };
        let pops = self.match_depth - context.match_base;
        for _ in 0..pops {
            self.instructions.push(Instruction::Pop);
        }
        let position = self.instructions.len();
        self.instructions
            .push(Instruction::Jump { target: usize::MAX });
        if let Some(context) = self.loop_contexts.last_mut() {
            context.breaks.push(position);
        }
        Ok(())
    }

    /// Emit one loop continuation (J1 slice L03-d): the unwinding
    /// pops, then a `loop-continue` naming the innermost loop's
    /// head. The edge re-tests the condition or the cursor without
    /// re-arming fuel, touching the cursor, or consuming a pass;
    /// the pass it begins is consumed by the loop's own
    /// `loop-pass`.
    fn emit_continue(&mut self) -> Result<(), BytecodeError> {
        let Some(context) = self.loop_contexts.last() else {
            return Err(BytecodeError::Invalid(
                "canonical continue outside a loop".to_owned(),
            ));
        };
        let pops = self.match_depth - context.match_base;
        let head = context.head;
        for _ in 0..pops {
            self.instructions.push(Instruction::Pop);
        }
        self.instructions.push(Instruction::LoopContinue { head });
        Ok(())
    }

    /// Emit one conditional (J1 slice L03-a): the condition, a
    /// `jump-if-false` over the then branch to the else branch — or
    /// to a unit push for the else-less form — the then branch, a
    /// `jump` to the shared exit, then the else branch. Every target
    /// is a forward index, so the CFG verifier proves the shape
    /// with its existing analysis, and at the merge both paths have
    /// left exactly one value of the branch type. A branch that
    /// exits its loop (J1 slice L03-d) never reaches the shared
    /// exit, so its end jump is emitted only when the branch falls
    /// through; the conditional falls through when either branch
    /// does (the else-less form always does, through its unit
    /// push).
    fn emit_if(
        &mut self,
        condition: &CanonicalExpression,
        then_branch: &CanonicalExpression,
        else_branch: Option<&CanonicalExpression>,
    ) -> Result<bool, BytecodeError> {
        self.emit_expression(condition)?;
        let false_jump = self.instructions.len();
        self.instructions
            .push(Instruction::JumpIfFalse { target: usize::MAX });
        let then_falls = self.emit_expression(then_branch)?;
        let end_jump = if then_falls {
            let position = self.instructions.len();
            self.instructions
                .push(Instruction::Jump { target: usize::MAX });
            Some(position)
        } else {
            None
        };
        self.instructions[false_jump] = Instruction::JumpIfFalse {
            target: self.instructions.len(),
        };
        let else_falls = if let Some(else_branch) = else_branch {
            self.emit_expression(else_branch)?
        } else {
            self.instructions
                .push(Instruction::Push { value: Value::Unit });
            true
        };
        if let Some(end_jump) = end_jump {
            let end = self.instructions.len();
            self.instructions[end_jump] = Instruction::Jump { target: end };
        }
        Ok(then_falls || else_falls)
    }

    /// Emit one fuel-bounded loop (J1 slice L03-b): a `loop-begin`
    /// at the head declaring the budget, the condition, a
    /// `jump-if-false` to the shared exit, a `loop-pass` consuming
    /// one pass of the budget, the body, a `pop` of its unit, and
    /// the single backward edge (`jump-back`) to the head. The
    /// exit pushes the loop's unit value. The pass consumption
    /// sits on the backward path itself, after the exit test, so
    /// the body executes at most the declared budget of times.
    fn emit_while(
        &mut self,
        condition: &CanonicalExpression,
        fuel: u64,
        body: &CanonicalExpression,
    ) -> Result<bool, BytecodeError> {
        let head = self.instructions.len();
        self.instructions.push(Instruction::LoopBegin { fuel });
        self.emit_expression(condition)?;
        let exit_jump = self.instructions.len();
        self.instructions
            .push(Instruction::JumpIfFalse { target: usize::MAX });
        self.instructions.push(Instruction::LoopPass { head });
        // The body's exits (J1 slice L03-d) bind this loop: its
        // context is on the stack while the body is emitted, and
        // its `break` jumps are patched to the exit below. A body
        // that exits on every path never reaches the closing edge,
        // so its unit pop is emitted only when the body falls
        // through; the `jump-back` itself is always emitted —
        // the shape admits exactly one — and the verifier
        // discharges a provably dead closing edge vacuously.
        self.loop_contexts.push(LoopContext {
            head,
            breaks: Vec::new(),
            match_base: self.match_depth,
        });
        let body_result = self.emit_expression(body);
        let context = self.loop_contexts.pop();
        let body_falls = body_result?;
        if body_falls {
            self.instructions.push(Instruction::Pop);
        }
        self.instructions.push(Instruction::JumpBack { head });
        let exit = self.instructions.len();
        self.instructions
            .push(Instruction::Push { value: Value::Unit });
        self.instructions[exit_jump] = Instruction::JumpIfFalse { target: exit };
        if let Some(context) = context {
            for position in context.breaks {
                self.instructions[position] = Instruction::Jump { target: exit };
            }
        }
        Ok(true)
    }

    /// Emit one `for` iteration (J1 slice L03-c).
    ///
    /// Layout, with the collection left on the stack throughout
    /// (the match-scrutinee discipline): the collection, a
    /// `loop-begin` at the head declaring the derived budget, the
    /// pinned condition (`iter-has-next` + `jump-if-false` to the
    /// exit), a `loop-pass` consuming one pass of the budget, an
    /// `iter-element` pushing the current element, a `store-local`
    /// binding it to the iteration variable's fresh slot, the
    /// body, a `pop` of its unit, and the single backward edge
    /// (`jump-back`) to the head. The exit pushes the loop's unit
    /// and a `pop-second` drops the collection below it. The
    /// variable's slot is allocated before the body is emitted
    /// and its name leaves scope when the body ends, the
    /// match-binding discipline; the slot stays in the frame.
    fn emit_for(
        &mut self,
        variable: &str,
        collection: &CanonicalExpression,
        body: &CanonicalExpression,
    ) -> Result<bool, BytecodeError> {
        let type_locals: BTreeMap<String, Type> = self
            .locals
            .iter()
            .map(|(name, slot)| (name.clone(), self.local_types[*slot].clone()))
            .collect();
        let collection_type = expression_type(collection, &type_locals, self.tables)?;
        let (element_type, fuel) = iteration_shape(&collection_type).ok_or_else(|| {
            BytecodeError::Invalid(format!(
                "for collection has type {} but an array, slice, bytes, map or set value was required",
                collection_type.as_str()
            ))
        })?;
        let collection_label = expression_information(collection, &self.local_labels, self.tables);
        self.emit_expression(collection)?;
        let head = self.instructions.len();
        self.instructions.push(Instruction::LoopBegin { fuel });
        self.instructions.push(Instruction::IterHasNext { head });
        let exit_jump = self.instructions.len();
        self.instructions
            .push(Instruction::JumpIfFalse { target: usize::MAX });
        self.instructions.push(Instruction::LoopPass { head });
        self.instructions.push(Instruction::IterElement { head });
        let slot = self.local_types.len();
        let saved_local = self.locals.insert(variable.to_owned(), slot);
        let saved_label = self
            .local_labels
            .insert(variable.to_owned(), collection_label.clone());
        self.local_types.push(element_type);
        if let Some(labels) = &mut self.local_information {
            labels.push(collection_label);
        }
        self.instructions.push(Instruction::StoreLocal { slot });
        // The body's exits (J1 slice L03-d) bind this loop, as in
        // `emit_while`: the context is on the stack while the body
        // is emitted and its `break` jumps are patched to the exit
        // below; a `continue` here re-tests the cursor, which
        // `iter-element` already advanced past the current
        // element. The unit pop is emitted only when the body
        // falls through; the `jump-back` always is.
        self.loop_contexts.push(LoopContext {
            head,
            breaks: Vec::new(),
            match_base: self.match_depth,
        });
        let body_result = self.emit_expression(body);
        let context = self.loop_contexts.pop();
        match saved_local {
            Some(previous) => {
                self.locals.insert(variable.to_owned(), previous);
            }
            None => {
                self.locals.remove(variable);
            }
        }
        match saved_label {
            Some(previous) => {
                self.local_labels.insert(variable.to_owned(), previous);
            }
            None => {
                self.local_labels.remove(variable);
            }
        }
        let body_falls = body_result?;
        if body_falls {
            self.instructions.push(Instruction::Pop);
        }
        self.instructions.push(Instruction::JumpBack { head });
        let exit = self.instructions.len();
        self.instructions
            .push(Instruction::Push { value: Value::Unit });
        self.instructions.push(Instruction::PopSecond);
        self.instructions[exit_jump] = Instruction::JumpIfFalse { target: exit };
        if let Some(context) = context {
            for position in context.breaks {
                self.instructions[position] = Instruction::Jump { target: exit };
            }
        }
        Ok(true)
    }

    /// Emit one `match` (J1 slice L01-c).
    ///
    /// Layout, with the scrutinee left on the stack throughout: each tested
    /// arm is `test-variant` + `jump-if-false` to the next arm, then one
    /// `bind-variant-field` per binding, then the body, then a `jump` to
    /// the shared exit. A wildcard arm, and a final arm whose variants are
    /// already fully covered, need no test: reaching them proves the
    /// scrutinee. If the final arm is tested anyway (a shape the checker
    /// rejects as non-exhaustive), its failed test lands on an
    /// `unreachable` trap between the body and the exit. The exit is one
    /// `pop-second`, which drops the scrutinee below the arm result.
    /// Binding slots are allocated fresh per binding and their names leave
    /// scope when the arm ends; the slots themselves stay in the frame.
    #[allow(
        clippy::too_many_lines,
        reason = "the match layout (tests, bindings, jumps, trap, exit) reads as one flat sequence"
    )]
    fn emit_match(
        &mut self,
        scrutinee: &CanonicalExpression,
        arms: &[CanonicalMatchArm],
    ) -> Result<bool, BytecodeError> {
        if arms.is_empty() {
            return Err(BytecodeError::Invalid(
                "canonical match has no arms".to_owned(),
            ));
        }
        let scrutinee_label = expression_information(scrutinee, &self.local_labels, self.tables);
        self.emit_expression(scrutinee)?;
        // The scrutinee rides the stack under every arm (J1 slice
        // L03-d counts it for the exits' unwinding).
        self.match_depth += 1;
        let coverage_complete = self.match_coverage_complete(arms);
        let mut end_jumps = Vec::new();
        let mut any_falls = false;
        for (index, arm) in arms.iter().enumerate() {
            let is_last = index + 1 == arms.len();
            let tested = match &arm.pattern {
                CanonicalMatchPattern::Wildcard => false,
                CanonicalMatchPattern::Variant { .. } => !(is_last && coverage_complete),
            };
            let mut false_jump = None;
            if tested {
                let CanonicalMatchPattern::Variant {
                    enum_name, variant, ..
                } = &arm.pattern
                else {
                    return Err(BytecodeError::Invalid(
                        "canonical match test has no variant pattern".to_owned(),
                    ));
                };
                self.instructions.push(Instruction::TestVariant {
                    enum_name: enum_name.clone(),
                    variant: variant.clone(),
                });
                false_jump = Some(self.instructions.len());
                self.instructions
                    .push(Instruction::JumpIfFalse { target: usize::MAX });
            }
            let mut saved: Vec<(String, Option<usize>, Option<InformationLabel>)> = Vec::new();
            if let CanonicalMatchPattern::Variant {
                enum_name,
                variant,
                bindings,
            } = &arm.pattern
            {
                let payload = self
                    .tables
                    .enums
                    .get(enum_name)
                    .and_then(|variants| {
                        variants
                            .iter()
                            .find(|(name, _)| name == variant)
                            .map(|(_, payload)| payload.clone())
                    })
                    .unwrap_or_default();
                for (field_index, binding) in bindings.iter().enumerate() {
                    let Some(field_type) = payload.get(field_index) else {
                        return Err(BytecodeError::Invalid(format!(
                            "canonical pattern {enum_name}.{variant} binds more names than the declared payload"
                        )));
                    };
                    let slot = self.local_types.len();
                    saved.push((
                        binding.clone(),
                        self.locals.insert(binding.clone(), slot),
                        self.local_labels
                            .insert(binding.clone(), scrutinee_label.clone()),
                    ));
                    self.local_types.push(field_type.clone());
                    if let Some(labels) = &mut self.local_information {
                        labels.push(scrutinee_label.clone());
                    }
                    self.instructions.push(Instruction::BindVariantField {
                        enum_name: enum_name.clone(),
                        variant: variant.clone(),
                        field_index,
                        slot,
                    });
                }
            }
            let arm_falls = self.emit_expression(&arm.body)?;
            any_falls = any_falls || arm_falls;
            for (name, slot, label) in saved.into_iter().rev() {
                match slot {
                    Some(previous) => {
                        self.locals.insert(name.clone(), previous);
                    }
                    None => {
                        self.locals.remove(&name);
                    }
                }
                match label {
                    Some(previous) => {
                        self.local_labels.insert(name, previous);
                    }
                    None => {
                        self.local_labels.remove(&name);
                    }
                }
            }
            // An arm that exits its loop (J1 slice L03-d) never
            // reaches the shared exit, so its end jump is emitted
            // only when the arm falls through; the tested last
            // arm's trap is reached by its failed test either way.
            if !is_last {
                if arm_falls {
                    end_jumps.push(self.instructions.len());
                    self.instructions
                        .push(Instruction::Jump { target: usize::MAX });
                }
                if let Some(position) = false_jump {
                    self.instructions[position] = Instruction::JumpIfFalse {
                        target: self.instructions.len(),
                    };
                }
            } else if tested {
                if arm_falls {
                    end_jumps.push(self.instructions.len());
                    self.instructions
                        .push(Instruction::Jump { target: usize::MAX });
                }
                if let Some(position) = false_jump {
                    self.instructions[position] = Instruction::JumpIfFalse {
                        target: self.instructions.len(),
                    };
                }
                self.instructions.push(Instruction::Unreachable);
            }
        }
        self.match_depth -= 1;
        let end = self.instructions.len();
        // The exit pop is owed only by the paths that reach it:
        // when every arm exits its loop, no end jump names it and
        // no path falls into it, so it is not emitted.
        if any_falls {
            self.instructions.push(Instruction::PopSecond);
        }
        for position in end_jumps {
            self.instructions[position] = Instruction::Jump { target: end };
        }
        Ok(any_falls)
    }
}

const fn binary_instruction(operator: &BinaryOperator) -> Instruction {
    match operator {
        BinaryOperator::Add => Instruction::Add,
        BinaryOperator::Subtract => Instruction::Subtract,
        BinaryOperator::Multiply => Instruction::Multiply,
        BinaryOperator::Divide => Instruction::Divide,
        BinaryOperator::Remainder => Instruction::Remainder,
        BinaryOperator::Equal => Instruction::Equal,
        BinaryOperator::NotEqual => Instruction::NotEqual,
        BinaryOperator::Less => Instruction::Less,
        BinaryOperator::LessEqual => Instruction::LessEqual,
        BinaryOperator::Greater => Instruction::Greater,
        BinaryOperator::GreaterEqual => Instruction::GreaterEqual,
        BinaryOperator::And => Instruction::And,
        BinaryOperator::Or => Instruction::Or,
    }
}
