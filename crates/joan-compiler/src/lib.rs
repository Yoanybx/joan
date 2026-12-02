//! Deterministic bytecode compiler and bounded virtual machine for JOAN v0.

use joan_ast::{
    BinaryOperator, CanonicalExpression, CanonicalFunction, CanonicalMatchArm,
    CanonicalMatchPattern, CanonicalStatement, DiagnosticReport, InformationLabel, Program, Type,
    UnaryOperator,
};
use joan_bytecode::{
    BYTECODE_PROGRAM_INFORMATION_SCHEMA, BYTECODE_PROGRAM_LINEAR_SCHEMA, BYTECODE_PROGRAM_SCHEMA,
    BytecodeVerificationReceipt, is_map_key_value, map_key_order, verify_bytecode,
};
pub use joan_bytecode::{
    BytecodeAuthoritySlot, BytecodeFunction, BytecodeProgram, Instruction, Value,
};
use joan_canonical::{
    CanonicalError, Digest, Jce1Error, RegisteredDomainV1, digest_serializable_v1,
};
use joan_check::{CheckReceipt, check};
use joan_identity::{
    CanonicalAstIdentity, EncodedCanonicalAst, IdentityError, encode_canonical_ast,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

const DEFAULT_INSTRUCTION_BUDGET: u64 = 1_000_000;
const MAX_CALL_DEPTH: usize = 1_024;

/// Successful compilation receipt and artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileArtifact {
    /// Artifact schema.
    pub schema: String,
    /// Always `compiled`.
    pub status: String,
    /// Static-check evidence.
    pub check: CheckReceipt,
    /// Standalone non-executing bytecode verification receipt.
    pub verification: BytecodeVerificationReceipt,
    /// Executable bytecode.
    pub bytecode: BytecodeProgram,
}

/// One requested host effect. The VM never performs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectRequest {
    /// Zero-based deterministic request sequence.
    pub request_index: u64,
    /// Program-bound one-use request identity.
    pub request_id: String,
    /// Function that requested the effect.
    pub function: String,
    /// Effect identifier.
    pub effect: String,
    /// Linear authority slot moved into this request, when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_slot: Option<String>,
    /// Exact request sink label in the information-flow profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub information: Option<InformationLabel>,
    /// Evaluated request arguments.
    pub arguments: Vec<Value>,
}

#[derive(Serialize)]
struct LinearEffectRequestCore<'a> {
    semantic_digest: &'a Digest,
    request_index: u64,
    function: &'a str,
    effect: &'a str,
    authority_slot: &'a str,
    arguments: &'a [Value],
}

#[derive(Serialize)]
struct InformationEffectRequestCore<'a> {
    semantic_digest: &'a Digest,
    request_index: u64,
    function: &'a str,
    effect: &'a str,
    authority_slot: &'a str,
    information: &'a InformationLabel,
    arguments: &'a [Value],
}

/// Deterministic execution receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceipt {
    /// Receipt schema.
    pub schema: String,
    /// Always `completed`.
    pub status: String,
    /// Semantic program identity.
    pub semantic_digest: Digest,
    /// Versioned JCE1 AST identity accepted by the VM.
    pub semantic_identity: CanonicalAstIdentity,
    /// Typed identity of the exact verified bytecode artifact.
    pub bytecode_digest: Digest,
    /// Entrypoint result.
    pub result: Value,
    /// Host effects requested but not executed.
    pub effect_requests: Vec<EffectRequest>,
    /// Exact number of bytecode instructions evaluated.
    pub instructions_executed: u64,
}

/// Deterministic execution receipt for one explicitly selected pure or effectful function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionExecutionReceipt {
    /// Receipt schema.
    pub schema: String,
    /// Always `completed`.
    pub status: String,
    /// Semantic program identity.
    pub semantic_digest: Digest,
    /// Versioned JCE1 AST identity accepted by the VM.
    pub semantic_identity: CanonicalAstIdentity,
    /// Typed identity of the exact verified bytecode artifact.
    pub bytecode_digest: Digest,
    /// Exact function selected by name.
    pub function: String,
    /// Function result.
    pub result: Value,
    /// Host effects requested but not executed.
    pub effect_requests: Vec<EffectRequest>,
    /// Exact number of bytecode instructions evaluated.
    pub instructions_executed: u64,
}

/// Language pipeline failure.
#[derive(Debug, Error)]
pub enum LanguageError {
    /// Lexing, parsing, or static-check diagnostics.
    #[error("source rejected during {phase}", phase = .0.phase)]
    Diagnostics(DiagnosticReport),
    /// Canonical semantic identity failed.
    #[error("semantic identity failed: {0}")]
    Canonical(#[from] CanonicalError),
    /// Typed JCE1 request identity failed.
    #[error("typed identity failed: {0}")]
    Jce1(#[from] Jce1Error),
    /// Canonical AST identity construction failed.
    #[error("semantic identity failed: {0}")]
    Identity(#[from] IdentityError),
    /// Standalone bytecode verification failed before execution.
    #[error("bytecode verification failed: {0}")]
    Bytecode(#[from] joan_bytecode::BytecodeError),
    /// Internal compiler invariant failed.
    #[error("compiler invariant failed: {0}")]
    Compiler(String),
    /// Bounded VM rejected execution.
    #[error("runtime rejected execution: {0}")]
    Runtime(String),
}

impl From<DiagnosticReport> for LanguageError {
    fn from(value: DiagnosticReport) -> Self {
        Self::Diagnostics(value)
    }
}

/// Parse and statically check source without compiling it.
pub fn check_source(source: &str) -> Result<CheckReceipt, LanguageError> {
    let program = joan_syntax::parse(source)?;
    Ok(check(&program)?)
}

/// Parse, check, and encode the canonical semantic AST for one source module.
pub fn canonicalize_source_ast(source: &str) -> Result<EncodedCanonicalAst, LanguageError> {
    let program = joan_syntax::parse(source)?;
    check(&program)?;
    encode_program_ast(&program)
}

/// Parse, validate, and compile source to deterministic JOAN bytecode.
pub fn compile_source(source: &str) -> Result<CompileArtifact, LanguageError> {
    let program = joan_syntax::parse(source)?;
    let receipt = check(&program)?;
    let bytecode = compile_program(&program)?;
    let verification = verify_bytecode(&bytecode)?;
    Ok(CompileArtifact {
        schema: if bytecode.schema == BYTECODE_PROGRAM_INFORMATION_SCHEMA {
            "joan.compile-artifact.v3"
        } else if bytecode.schema == BYTECODE_PROGRAM_LINEAR_SCHEMA {
            "joan.compile-artifact.v2"
        } else {
            "joan.compile-artifact.v1"
        }
        .to_owned(),
        status: "compiled".to_owned(),
        check: receipt,
        verification,
        bytecode,
    })
}

/// Compile and run source under the default deterministic resource budget.
pub fn execute_source(source: &str) -> Result<ExecutionReceipt, LanguageError> {
    let artifact = compile_source(source)?;
    execute_bytecode(&artifact.bytecode, DEFAULT_INSTRUCTION_BUDGET)
}

/// Execute validated bytecode under an explicit instruction budget.
pub fn execute_bytecode(
    program: &BytecodeProgram,
    instruction_budget: u64,
) -> Result<ExecutionReceipt, LanguageError> {
    let verification = verify_bytecode(program)?;
    if instruction_budget == 0 {
        return Err(LanguageError::Runtime(
            "instruction budget must be greater than zero".to_owned(),
        ));
    }
    let mut machine = Machine {
        program,
        remaining: instruction_budget,
        executed: 0,
        requests: Vec::new(),
    };
    let result = machine.call(program.entry_function, Vec::new(), 0)?;
    Ok(ExecutionReceipt {
        schema: if program.schema == BYTECODE_PROGRAM_INFORMATION_SCHEMA {
            "joan.execution-receipt.v3"
        } else if program.schema == BYTECODE_PROGRAM_LINEAR_SCHEMA {
            "joan.execution-receipt.v2"
        } else {
            "joan.execution-receipt.v1"
        }
        .to_owned(),
        status: "completed".to_owned(),
        semantic_digest: program.semantic_digest.clone(),
        semantic_identity: program.semantic_identity.clone(),
        bytecode_digest: verification.bytecode_digest,
        result,
        effect_requests: machine.requests,
        instructions_executed: machine.executed,
    })
}

/// Execute one named function from verified bytecode with explicit typed arguments.
///
/// This entrypoint supplies dynamic benchmark and conformance inputs without changing
/// JOAN's zero-argument `main` language contract. Host effects remain inert requests.
pub fn execute_bytecode_function(
    program: &BytecodeProgram,
    function_name: &str,
    arguments: Vec<Value>,
    instruction_budget: u64,
) -> Result<FunctionExecutionReceipt, LanguageError> {
    let verification = verify_bytecode(program)?;
    if instruction_budget == 0 {
        return Err(LanguageError::Runtime(
            "instruction budget must be greater than zero".to_owned(),
        ));
    }
    let function_index = program
        .functions
        .iter()
        .position(|function| function.name == function_name)
        .ok_or_else(|| {
            LanguageError::Runtime(format!("function `{function_name}` was not found"))
        })?;
    let function = &program.functions[function_index];
    validate_arguments(function, &arguments)?;
    for argument in &arguments {
        validate_dynamic_argument(program, argument, 0)?;
    }

    let mut machine = Machine {
        program,
        remaining: instruction_budget,
        executed: 0,
        requests: Vec::new(),
    };
    let result = machine.call(function_index, arguments, 0)?;
    Ok(FunctionExecutionReceipt {
        schema: "joan.function-execution-receipt.v0".to_owned(),
        status: "completed".to_owned(),
        semantic_digest: program.semantic_digest.clone(),
        semantic_identity: program.semantic_identity.clone(),
        bytecode_digest: verification.bytecode_digest,
        function: function_name.to_owned(),
        result,
        effect_requests: machine.requests,
        instructions_executed: machine.executed,
    })
}

fn validate_arguments(
    function: &BytecodeFunction,
    arguments: &[Value],
) -> Result<(), LanguageError> {
    if arguments.len() != function.parameter_count {
        return Err(LanguageError::Runtime(format!(
            "function `{}` expected {} arguments but received {}",
            function.name,
            function.parameter_count,
            arguments.len()
        )));
    }
    for (index, (expected, actual)) in function.parameter_types.iter().zip(arguments).enumerate() {
        if !value_matches_type(actual, expected) {
            return Err(LanguageError::Runtime(format!(
                "function `{}` argument {index} expected {} but received {}",
                function.name,
                expected.as_str(),
                value_type_name(actual)
            )));
        }
    }
    Ok(())
}

const MAX_VARIANT_ARGUMENT_DEPTH: usize = 256;

/// Dynamic arguments entering through `execute_bytecode_function` must carry
/// payloads and fields conforming to the enum and record declarations inside
/// the program itself; `validate_arguments` alone matches only the type name.
/// The recursion descends through variant payloads and record fields alike,
/// so a composite argument is validated as one tree (J1 slices L01-b/L01-d).
fn validate_dynamic_argument(
    program: &BytecodeProgram,
    value: &Value,
    depth: usize,
) -> Result<(), LanguageError> {
    match value {
        Value::Variant {
            enum_name,
            variant,
            payload,
        } => {
            if depth > MAX_VARIANT_ARGUMENT_DEPTH {
                return Err(LanguageError::Runtime(
                    "variant payload nesting exceeds the bound".to_owned(),
                ));
            }
            let declared = program
                .canonical_ast
                .enums
                .iter()
                .find(|declaration| declaration.name == *enum_name)
                .and_then(|declaration| {
                    declaration
                        .variants
                        .iter()
                        .find(|declared| declared.name() == variant)
                })
                .map(|declared| declared.payload().to_vec())
                .ok_or_else(|| {
                    LanguageError::Runtime(format!(
                        "argument names undeclared variant {enum_name}.{variant}"
                    ))
                })?;
            if payload.len() != declared.len() {
                return Err(LanguageError::Runtime(format!(
                    "argument variant {enum_name}.{variant} payload length does not match its declaration"
                )));
            }
            for (element, expected) in payload.iter().zip(declared.iter()) {
                if !value_matches_type(element, expected) {
                    return Err(LanguageError::Runtime(format!(
                        "argument variant {enum_name}.{variant} payload type does not match its declaration"
                    )));
                }
                validate_dynamic_argument(program, element, depth + 1)?;
            }
            Ok(())
        }
        Value::Record {
            record_name,
            fields,
        } => {
            if depth > MAX_VARIANT_ARGUMENT_DEPTH {
                return Err(LanguageError::Runtime(
                    "record field nesting exceeds the bound".to_owned(),
                ));
            }
            let declared = program
                .canonical_ast
                .records
                .iter()
                .find(|declaration| declaration.name == *record_name)
                .map(|declaration| declaration.fields.clone())
                .ok_or_else(|| {
                    LanguageError::Runtime(format!(
                        "argument names undeclared record {record_name}"
                    ))
                })?;
            if fields.len() != declared.len() {
                return Err(LanguageError::Runtime(format!(
                    "argument record {record_name} field count does not match its declaration"
                )));
            }
            // Argument fields are stored in canonical (sorted) order; the
            // declaration table keeps declaration order, so membership is
            // checked by name, never positionally.
            for (index, (field_name, field_value)) in fields.iter().enumerate() {
                if index > 0 && fields[index - 1].0 >= *field_name {
                    return Err(LanguageError::Runtime(format!(
                        "argument record {record_name} fields are not the declared fields in canonical order"
                    )));
                }
                let Some(declared_field) = declared
                    .iter()
                    .find(|declared| declared.name == *field_name)
                else {
                    return Err(LanguageError::Runtime(format!(
                        "argument record {record_name} fields are not the declared fields in canonical order"
                    )));
                };
                if !value_matches_type(field_value, &declared_field.value_type) {
                    return Err(LanguageError::Runtime(format!(
                        "argument record {record_name} field {field_name} type does not match its declaration"
                    )));
                }
                validate_dynamic_argument(program, field_value, depth + 1)?;
            }
            Ok(())
        }
        Value::Tuple(elements) => validate_dynamic_tuple(program, elements, depth),
        Value::Array(elements) => validate_dynamic_array(program, elements, depth),
        Value::Slice(elements) => validate_dynamic_slice(program, elements, depth),
        Value::Map(entries) => validate_dynamic_map(program, entries, depth),
        Value::Set(elements) => validate_dynamic_set(program, elements, depth),
        _ => Ok(()),
    }
}

/// A map argument has no declaration table (J1 slice L02-d): its key
/// and value types and its entry count are matched structurally by
/// `value_matches_type` against the parameter's declared map type.
/// What remains is the recursion, so composite keys and values inside
/// the map are validated against their own declarations.
fn validate_dynamic_map(
    program: &BytecodeProgram,
    entries: &[(Value, Value)],
    depth: usize,
) -> Result<(), LanguageError> {
    if depth > MAX_VARIANT_ARGUMENT_DEPTH {
        return Err(LanguageError::Runtime(
            "map entry nesting exceeds the bound".to_owned(),
        ));
    }
    for (key, value) in entries {
        validate_dynamic_argument(program, key, depth + 1)?;
        validate_dynamic_argument(program, value, depth + 1)?;
    }
    Ok(())
}

/// A set argument has no declaration table (J1 slice L02-e): its
/// element type and its element count are matched structurally by
/// `value_matches_type` against the parameter's declared set type.
/// What remains is the recursion, so composite elements inside the
/// set are validated against their own declarations.
fn validate_dynamic_set(
    program: &BytecodeProgram,
    elements: &[Value],
    depth: usize,
) -> Result<(), LanguageError> {
    if depth > MAX_VARIANT_ARGUMENT_DEPTH {
        return Err(LanguageError::Runtime(
            "set element nesting exceeds the bound".to_owned(),
        ));
    }
    for element in elements {
        validate_dynamic_argument(program, element, depth + 1)?;
    }
    Ok(())
}

/// A slice argument has no declaration table (J1 slice L02-b): its
/// element types and its run-time length are matched structurally by
/// `value_matches_type` against the parameter's declared slice type.
/// What remains is the recursion, so composite elements inside the
/// slice are validated against their own declarations.
fn validate_dynamic_slice(
    program: &BytecodeProgram,
    elements: &[Value],
    depth: usize,
) -> Result<(), LanguageError> {
    if depth > MAX_VARIANT_ARGUMENT_DEPTH {
        return Err(LanguageError::Runtime(
            "slice element nesting exceeds the bound".to_owned(),
        ));
    }
    for element in elements {
        validate_dynamic_argument(program, element, depth + 1)?;
    }
    Ok(())
}

/// An array argument has no declaration table (J1 slice L02-a): its
/// element types are matched structurally by `value_matches_type`
/// against the parameter's declared array type. What remains is the
/// recursion, so composite elements inside the array are validated
/// against their own declarations.
fn validate_dynamic_array(
    program: &BytecodeProgram,
    elements: &[Value],
    depth: usize,
) -> Result<(), LanguageError> {
    if depth > MAX_VARIANT_ARGUMENT_DEPTH {
        return Err(LanguageError::Runtime(
            "array element nesting exceeds the bound".to_owned(),
        ));
    }
    for element in elements {
        validate_dynamic_argument(program, element, depth + 1)?;
    }
    Ok(())
}

/// A tuple argument has no declaration table (J1 slice L01-e): its
/// element types are matched structurally by `value_matches_type`
/// against the parameter's declared tuple type. What remains is the
/// recursion, so composite elements inside the tuple are validated
/// against their own declarations.
fn validate_dynamic_tuple(
    program: &BytecodeProgram,
    elements: &[Value],
    depth: usize,
) -> Result<(), LanguageError> {
    if depth > MAX_VARIANT_ARGUMENT_DEPTH {
        return Err(LanguageError::Runtime(
            "tuple element nesting exceeds the bound".to_owned(),
        ));
    }
    for element in elements {
        validate_dynamic_argument(program, element, depth + 1)?;
    }
    Ok(())
}

fn value_matches_type(value: &Value, expected: &Type) -> bool {
    match (value, expected) {
        (Value::I64(_), Type::I64)
        | (Value::Bool(_), Type::Bool)
        | (Value::String(_), Type::String)
        | (Value::Bytes(_), Type::Bytes)
        | (Value::Unit, Type::Unit) => true,
        (Value::Variant { enum_name, .. }, Type::Named(name)) => enum_name == name,
        (Value::Record { record_name, .. }, Type::Named(name)) => record_name == name,
        // Tuples are structural (J1 slice L01-e): element types must
        // match element by element, recursively.
        (Value::Tuple(elements), Type::Tuple(expected_elements)) => {
            elements.len() == expected_elements.len()
                && elements
                    .iter()
                    .zip(expected_elements.iter())
                    .all(|(element, expected)| value_matches_type(element, expected))
        }
        // Arrays are structural (J1 slice L02-a): the length must equal
        // the declared length and every element must match the declared
        // element type, recursively.
        (
            Value::Array(elements),
            Type::Array {
                element: expected_element,
                length,
            },
        ) => {
            elements.len() == *length
                && elements
                    .iter()
                    .all(|element| value_matches_type(element, expected_element))
        }
        // Slices are structural (J1 slice L02-b): the run-time length
        // must not exceed the declared maximum and every element must
        // match the declared element type, recursively.
        (
            Value::Slice(elements),
            Type::Slice {
                element: expected_element,
                max_length,
            },
        ) => {
            elements.len() <= *max_length
                && elements
                    .iter()
                    .all(|element| value_matches_type(element, expected_element))
        }
        // Maps are structural (J1 slice L02-d): the entry count must
        // not exceed the declared capacity and every key and value
        // must match the declared key and value types, recursively.
        (
            Value::Map(entries),
            Type::Map {
                key: expected_key,
                value: expected_value,
                capacity,
            },
        ) => {
            entries.len() <= *capacity
                && entries.iter().all(|(key, value)| {
                    value_matches_type(key, expected_key)
                        && value_matches_type(value, expected_value)
                })
        }
        // Sets are structural (J1 slice L02-e): the element count
        // must not exceed the declared capacity and every element
        // must match the declared element type, recursively.
        (
            Value::Set(elements),
            Type::Set {
                element: expected_element,
                capacity,
            },
        ) => {
            elements.len() <= *capacity
                && elements
                    .iter()
                    .all(|element| value_matches_type(element, expected_element))
        }
        _ => false,
    }
}

fn value_type_name(value: &Value) -> String {
    match value {
        Value::I64(_) => "i64".to_owned(),
        Value::Bool(_) => "bool".to_owned(),
        Value::String(_) => "string".to_owned(),
        Value::Bytes(_) => "bytes".to_owned(),
        Value::Unit => "unit".to_owned(),
        Value::Variant { enum_name, .. } => enum_name.clone(),
        Value::Record { record_name, .. } => record_name.clone(),
        Value::Tuple(elements) => {
            let spellings = elements
                .iter()
                .map(value_type_name)
                .collect::<Vec<_>>()
                .join(", ");
            format!("({spellings})")
        }
        Value::Array(elements) => {
            let element = elements
                .first()
                .map_or_else(|| "unit".to_owned(), value_type_name);
            format!("[{element}; {}]", elements.len())
        }
        Value::Slice(elements) => {
            let element = elements
                .first()
                .map_or_else(|| "unit".to_owned(), value_type_name);
            format!("slice[{element}; {}]", elements.len())
        }
        Value::Map(entries) => {
            let key = entries
                .first()
                .map_or_else(|| "unit".to_owned(), |(key, _)| value_type_name(key));
            let value = entries
                .first()
                .map_or_else(|| "unit".to_owned(), |(_, value)| value_type_name(value));
            format!("map[{key}; {value}; {}]", entries.len())
        }
        Value::Set(elements) => {
            let element = elements
                .first()
                .map_or_else(|| "unit".to_owned(), value_type_name);
            format!("set[{element}; {}]", elements.len())
        }
    }
}

fn compile_program(program: &Program) -> Result<BytecodeProgram, LanguageError> {
    let canonical_ast = program.canonical();
    let function_indexes = canonical_ast
        .functions
        .iter()
        .enumerate()
        .map(|(index, function)| (function.name.clone(), index))
        .collect::<BTreeMap<_, _>>();
    let tables = EmitTables {
        function_indexes: &function_indexes,
        return_labels: canonical_ast
            .functions
            .iter()
            .map(|function| {
                (
                    function.name.clone(),
                    function.return_information.clone().unwrap_or_default(),
                )
            })
            .collect(),
        enums: canonical_ast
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
        return_types: canonical_ast
            .functions
            .iter()
            .map(|function| (function.name.clone(), function.return_type.clone()))
            .collect(),
        records: canonical_ast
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
    let entry_function = function_indexes.get("main").copied().ok_or_else(|| {
        LanguageError::Compiler("checked program has no main function".to_owned())
    })?;
    let functions = canonical_ast
        .functions
        .iter()
        .map(|function| compile_function(function, &tables))
        .collect::<Result<Vec<_>, _>>()?;
    let semantic_ast = encode_canonical_ast(&canonical_ast)?;
    Ok(BytecodeProgram {
        schema: if canonical_ast.is_information_flow() {
            BYTECODE_PROGRAM_INFORMATION_SCHEMA
        } else if canonical_ast.is_linear() {
            BYTECODE_PROGRAM_LINEAR_SCHEMA
        } else {
            BYTECODE_PROGRAM_SCHEMA
        }
        .to_owned(),
        module: canonical_ast.module.clone(),
        semantic_digest: semantic_ast.identity.digest.clone(),
        semantic_identity: semantic_ast.identity,
        canonical_ast,
        entry_function,
        functions,
    })
}

fn encode_program_ast(program: &Program) -> Result<EncodedCanonicalAst, LanguageError> {
    Ok(encode_canonical_ast(&program.canonical())?)
}

/// Tables every function emitter shares, derived once from the canonical
/// AST: the function index table, each callee's return label, and the enum
/// payload declarations (J1 slices L01-b/L01-c).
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
    /// innermost last (J1 slice L03-d); kept identical to the
    /// independent emitter in `joan-bytecode`, whose output this
    /// emitter must match instruction for instruction.
    loop_contexts: Vec<LoopContext>,
    /// How many `match` scrutinees currently sit on the operand
    /// stack (J1 slice L03-d): the unwinding an exit owes is the
    /// difference from the depth at which its loop body began.
    match_depth: usize,
}

/// Emission state of one loop whose body is being emitted
/// (J1 slice L03-d); identical to `joan-bytecode`'s.
struct LoopContext {
    /// Instruction index of the loop's `LoopBegin`.
    head: usize,
    /// Positions of this loop's `break` jumps, patched to the
    /// loop's exit once the body and its closing edge are emitted.
    breaks: Vec<usize>,
    /// The `match_depth` at which the loop body began.
    match_base: usize,
}

#[allow(
    clippy::too_many_lines,
    reason = "one flat compiler emitter remains directly comparable to the independent verifier"
)]
fn compile_function(
    function: &CanonicalFunction,
    tables: &EmitTables<'_>,
) -> Result<BytecodeFunction, LanguageError> {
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
                        LanguageError::Compiler(
                            "checked flow parameter has no information label".to_owned(),
                        )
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
                        LanguageError::Compiler(
                            "checked flow local has no information label".to_owned(),
                        )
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

/// The information label the static checker assigns to one expression,
/// recomputed from the canonical AST so a `match` binding slot can carry
/// the scrutinee's label. Mirrors the checker's joins exactly; where the
/// checker would reject an incompatible join (J2063) the label falls back
/// to public, and such a program never reaches emission.
#[allow(
    clippy::too_many_lines,
    reason = "one flat information dispatcher keeps every label rule comparable arm by arm"
)]
/// The global loop-fuel maximum (J1 slices L03-b/L03-c); the
/// derived budget of a `for` over bytes, whose static shape
/// carries no bound.
const MAX_LOOP_FUEL: u64 = 1_024;

/// The static type the checker assigns to one expression, recomputed
/// from the canonical AST (J1 slice L03-c). The `for` emitter needs
/// the collection's type — the derived fuel bound and the iteration
/// variable's slot type — and emission works from the canonical AST
/// alone, so the type is re-derived here exactly as the checker
/// derives it (a map or set literal's capacity is its entry count,
/// the checker's own inference; a match's type is its arms' shared
/// body type, derived per arm with that arm's bindings in scope).
/// Mirrored in joan-bytecode; the emitter cross-check rejects any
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
) -> Result<Type, LanguageError> {
    fn underivable(what: &str) -> LanguageError {
        LanguageError::Compiler(format!("cannot derive the type of a checked {what}"))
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
        CanonicalExpression::While { .. } | CanonicalExpression::For { .. } => Type::Unit,
        CanonicalExpression::Break | CanonicalExpression::Continue => Type::Unit,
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
        CanonicalExpression::Integer { .. }
        | CanonicalExpression::Boolean { .. }
        | CanonicalExpression::String { .. }
        | CanonicalExpression::BytesLiteral { .. } => InformationLabel::Public,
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
        // The loop exits carry no data, so they are public.
        CanonicalExpression::Break | CanonicalExpression::Continue => InformationLabel::Public,
        CanonicalExpression::Match { scrutinee, arms } => {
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
        CanonicalExpression::Tuple { elements }
        | CanonicalExpression::ArrayLiteral { elements }
        | CanonicalExpression::SetLiteral { elements } => {
            operands_information(elements, local_labels, tables)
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

fn join_labels(left: &InformationLabel, right: &InformationLabel) -> InformationLabel {
    left.join(right).unwrap_or_default()
}

impl FunctionEmitter<'_> {
    #[allow(
        clippy::too_many_lines,
        reason = "one flat emitter dispatcher keeps the two emitters' layouts comparable arm by arm"
    )]
    /// Emit one expression; the result reports whether control
    /// can fall through to the instruction after it (J1 slice
    /// L03-d), identically to the independent emitter in
    /// `joan-bytecode`.
    fn emit_expression(&mut self, expression: &CanonicalExpression) -> Result<bool, LanguageError> {
        let mut falls_through = true;
        match expression {
            CanonicalExpression::Integer { value } => self.instructions.push(Instruction::Push {
                value: Value::I64(value.parse::<i64>().map_err(|_| {
                    LanguageError::Compiler("canonical integer is outside i64".to_owned())
                })?),
            }),
            CanonicalExpression::Boolean { value } => self.instructions.push(Instruction::Push {
                value: Value::Bool(*value),
            }),
            CanonicalExpression::String { value } => self.instructions.push(Instruction::Push {
                value: Value::String(value.clone()),
            }),
            CanonicalExpression::Variable { name } => {
                self.emit_variable(name)?;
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
                self.emit_expression(base)?;
                self.instructions.push(Instruction::GetField {
                    field: field.clone(),
                });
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
    ) -> Result<(), LanguageError> {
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

    /// Emit one local load: the slot the checker assigned the name,
    /// then one `load-local`.
    fn emit_variable(&mut self, name: &str) -> Result<(), LanguageError> {
        let slot =
            self.locals.get(name).copied().ok_or_else(|| {
                LanguageError::Compiler(format!("checked local `{name}` is missing"))
            })?;
        self.instructions.push(Instruction::LoadLocal { slot });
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
    ) -> Result<(), LanguageError> {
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
    ) -> Result<(), LanguageError> {
        for argument in arguments {
            self.emit_expression(argument)?;
        }
        let index = self
            .tables
            .function_indexes
            .get(function)
            .copied()
            .ok_or_else(|| {
                LanguageError::Compiler(format!("checked function `{function}` is missing"))
            })?;
        self.instructions.push(Instruction::Call {
            function: index,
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
    ) -> Result<(), LanguageError> {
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
    ) -> Result<(), LanguageError> {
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
    ) -> Result<(), LanguageError> {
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
    ) -> Result<(), LanguageError> {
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

    /// Emit one tuple construction (J1 slice L01-e): the element values
    /// in order, then one `make-tuple` naming their count.
    fn emit_tuple_construction(
        &mut self,
        elements: &[CanonicalExpression],
    ) -> Result<(), LanguageError> {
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
    ) -> Result<(), LanguageError> {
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

    /// Emit one `match` (J1 slice L01-c).
    ///
    /// Emit one conditional (J1 slice L03-a): the condition, a
    /// `jump-if-false` over the then branch to the else branch — or
    /// to a unit push for the else-less form — the then branch, a
    /// `jump` to the shared exit, then the else branch. Every target
    /// is a forward index, so the CFG verifier proves the shape
    /// with its existing analysis, and at the merge both paths have
    /// left exactly one value of the branch type.
    fn emit_if(
        &mut self,
        condition: &CanonicalExpression,
        then_branch: &CanonicalExpression,
        else_branch: Option<&CanonicalExpression>,
    ) -> Result<bool, LanguageError> {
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
        let else_falls = match else_branch {
            Some(else_branch) => self.emit_expression(else_branch)?,
            None => {
                self.instructions
                    .push(Instruction::Push { value: Value::Unit });
                true
            }
        };
        if let Some(end_jump) = end_jump {
            let end = self.instructions.len();
            self.instructions[end_jump] = Instruction::Jump { target: end };
        }
        Ok(then_falls || else_falls)
    }

    /// Emit one loop exit (J1 slice L03-d), identical to the
    /// independent emitter in `joan-bytecode`: the unwinding pops
    /// (one per `match` scrutinee between the innermost loop's
    /// body root and this exit position), then the edge — a
    /// forward `jump` to the loop's exit for `break`, patched once
    /// the body is emitted, or a `loop-continue` naming the head
    /// for `continue`. An exit with no enclosing loop context
    /// fails closed: the checker admits the forms only inside a
    /// loop body (J2128/J2129).
    fn emit_break(&mut self) -> Result<(), LanguageError> {
        let Some(context) = self.loop_contexts.last() else {
            return Err(LanguageError::Compiler(
                "checked break outside a loop".to_owned(),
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

    /// Emit one loop continuation (J1 slice L03-d), identical to
    /// the independent emitter: the unwinding pops, then a
    /// `loop-continue` naming the innermost loop's head.
    fn emit_continue(&mut self) -> Result<(), LanguageError> {
        let Some(context) = self.loop_contexts.last() else {
            return Err(LanguageError::Compiler(
                "checked continue outside a loop".to_owned(),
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

    /// Emit one fuel-bounded loop (J1 slice L03-b): a `loop-begin`
    /// at the head declaring the budget, the condition, a
    /// `jump-if-false` to the shared exit, a `loop-pass` consuming
    /// one pass of the budget, the body, a `pop` of its unit, and
    /// the single backward edge (`jump-back`) to the head. The
    /// exit pushes the loop's unit value. Byte-identical to the
    /// independent emitter in joan-bytecode.
    fn emit_while(
        &mut self,
        condition: &CanonicalExpression,
        fuel: u64,
        body: &CanonicalExpression,
    ) -> Result<bool, LanguageError> {
        let head = self.instructions.len();
        self.instructions.push(Instruction::LoopBegin { fuel });
        self.emit_expression(condition)?;
        let exit_jump = self.instructions.len();
        self.instructions
            .push(Instruction::JumpIfFalse { target: usize::MAX });
        self.instructions.push(Instruction::LoopPass { head });
        // The body's exits (J1 slice L03-d) bind this loop, as in
        // the independent emitter: the context is on the stack
        // while the body is emitted and its `break` jumps are
        // patched to the exit below. The unit pop is emitted only
        // when the body falls through; the `jump-back` always is.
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
    ) -> Result<bool, LanguageError> {
        let type_locals: BTreeMap<String, Type> = self
            .locals
            .iter()
            .map(|(name, slot)| (name.clone(), self.local_types[*slot].clone()))
            .collect();
        let collection_type = expression_type(collection, &type_locals, self.tables)?;
        let (element_type, fuel) = iteration_shape(&collection_type).ok_or_else(|| {
            LanguageError::Compiler(format!(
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
        // the independent emitter: the context is on the stack
        // while the body is emitted and its `break` jumps are
        // patched to the exit below; a `continue` here re-tests
        // the cursor, which `iter-element` already advanced past
        // the current element. The unit pop is emitted only when
        // the body falls through; the `jump-back` always is.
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
    ) -> Result<bool, LanguageError> {
        if arms.is_empty() {
            return Err(LanguageError::Compiler(
                "checked match has no arms".to_owned(),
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
                    return Err(LanguageError::Compiler(
                        "checked match test has no variant pattern".to_owned(),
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
                        return Err(LanguageError::Compiler(format!(
                            "checked pattern {enum_name}.{variant} binds more names than the declared payload"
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

struct Machine<'a> {
    program: &'a BytecodeProgram,
    remaining: u64,
    executed: u64,
    requests: Vec<EffectRequest>,
}

impl Machine<'_> {
    #[allow(
        clippy::too_many_lines,
        reason = "a flat opcode dispatcher keeps all VM semantics visible at one boundary"
    )]
    fn call(
        &mut self,
        function_index: usize,
        arguments: Vec<Value>,
        depth: usize,
    ) -> Result<Value, LanguageError> {
        if depth >= MAX_CALL_DEPTH {
            return Err(LanguageError::Runtime(
                "call-depth limit exceeded".to_owned(),
            ));
        }
        let function = self.program.functions.get(function_index).ok_or_else(|| {
            LanguageError::Runtime("call target is outside the function table".to_owned())
        })?;
        if arguments.len() != function.parameter_count {
            return Err(LanguageError::Runtime(format!(
                "function `{}` expected {} arguments but received {}",
                function.name,
                function.parameter_count,
                arguments.len()
            )));
        }
        let mut locals = vec![Value::Unit; function.local_count];
        for (slot, value) in arguments.into_iter().enumerate() {
            locals[slot] = value;
        }
        let mut stack = Vec::new();
        // Remaining fuel per loop head for this frame (J1 slice
        // L03-b), keyed by the head's instruction index; a fresh
        // map per call keeps recursive frames from mixing budgets.
        let mut loop_fuel: BTreeMap<usize, u64> = BTreeMap::new();
        // Iteration cursor per loop head for this frame (J1 slice
        // L03-c), keyed by the head's instruction index and armed
        // beside the fuel budget: executing the head resets the
        // cursor to the first element, so every entry to an
        // iteration loop starts at the beginning of its value.
        let mut loop_cursors: BTreeMap<usize, usize> = BTreeMap::new();
        let mut program_counter = 0usize;
        while program_counter < function.instructions.len() {
            let instruction = &function.instructions[program_counter];
            program_counter += 1;
            self.consume_instruction()?;
            match instruction {
                Instruction::Push { value } => stack.push(value.clone()),
                Instruction::LoadLocal { slot } => {
                    let value = locals.get(*slot).cloned().ok_or_else(|| {
                        LanguageError::Runtime("local load is outside the frame".to_owned())
                    })?;
                    stack.push(value);
                }
                Instruction::StoreLocal { slot } => {
                    let value = pop(&mut stack)?;
                    let target = locals.get_mut(*slot).ok_or_else(|| {
                        LanguageError::Runtime("local store is outside the frame".to_owned())
                    })?;
                    *target = value;
                }
                Instruction::Pop => {
                    pop(&mut stack)?;
                }
                Instruction::Negate => {
                    let value = pop_i64(&mut stack)?;
                    stack.push(Value::I64(value.checked_neg().ok_or_else(|| {
                        LanguageError::Runtime("integer negation overflow".to_owned())
                    })?));
                }
                Instruction::Not => {
                    let value = pop_bool(&mut stack)?;
                    stack.push(Value::Bool(!value));
                }
                Instruction::Add => integer_binary(&mut stack, i64::checked_add, "addition")?,
                Instruction::Subtract => {
                    integer_binary(&mut stack, i64::checked_sub, "subtraction")?;
                }
                Instruction::Multiply => {
                    integer_binary(&mut stack, i64::checked_mul, "multiplication")?;
                }
                Instruction::Divide => {
                    integer_binary(&mut stack, i64::checked_div, "division")?;
                }
                Instruction::Remainder => {
                    integer_binary(&mut stack, i64::checked_rem, "remainder")?;
                }
                Instruction::Equal => compare_equal(&mut stack, false)?,
                Instruction::NotEqual => compare_equal(&mut stack, true)?,
                Instruction::Less => compare_i64(&mut stack, |left, right| left < right)?,
                Instruction::LessEqual => compare_i64(&mut stack, |left, right| left <= right)?,
                Instruction::Greater => compare_i64(&mut stack, |left, right| left > right)?,
                Instruction::GreaterEqual => {
                    compare_i64(&mut stack, |left, right| left >= right)?;
                }
                Instruction::And => boolean_binary(&mut stack, |left, right| left && right)?,
                Instruction::Or => boolean_binary(&mut stack, |left, right| left || right)?,
                Instruction::Call {
                    function,
                    argument_count,
                } => {
                    let arguments = pop_arguments(&mut stack, *argument_count)?;
                    let result = self.call(*function, arguments, depth + 1)?;
                    stack.push(result);
                }
                Instruction::MakeVariant {
                    enum_name,
                    variant,
                    argument_count,
                } => {
                    let payload = pop_arguments(&mut stack, *argument_count)?;
                    stack.push(Value::Variant {
                        enum_name: enum_name.clone(),
                        variant: variant.clone(),
                        payload,
                    });
                }
                Instruction::MakeRecord {
                    record_name,
                    fields,
                } => {
                    let values = pop_arguments(&mut stack, fields.len())?;
                    let record_fields = fields.iter().cloned().zip(values).collect::<Vec<_>>();
                    stack.push(Value::Record {
                        record_name: record_name.clone(),
                        fields: record_fields,
                    });
                }
                Instruction::GetField { field } => {
                    let top = pop(&mut stack)?;
                    let Value::Record { fields, .. } = top else {
                        return Err(LanguageError::Runtime(
                            "field access on a non-record value".to_owned(),
                        ));
                    };
                    let value = fields
                        .into_iter()
                        .find(|(name, _)| name == field)
                        .map(|(_, value)| value)
                        .ok_or_else(|| {
                            LanguageError::Runtime(format!("record value has no field `{field}`"))
                        })?;
                    stack.push(value);
                }
                Instruction::MakeTuple { element_count } => {
                    let elements = pop_arguments(&mut stack, *element_count)?;
                    stack.push(Value::Tuple(elements));
                }
                Instruction::GetIndex { index } => {
                    let top = pop(&mut stack)?;
                    let Value::Tuple(elements) = top else {
                        return Err(LanguageError::Runtime(
                            "tuple index access on a non-tuple value".to_owned(),
                        ));
                    };
                    let value = elements.into_iter().nth(*index).ok_or_else(|| {
                        LanguageError::Runtime(format!("tuple index {index} is out of range"))
                    })?;
                    stack.push(value);
                }
                Instruction::MakeArray { element_count } => {
                    let elements = pop_arguments(&mut stack, *element_count)?;
                    stack.push(Value::Array(elements));
                }
                Instruction::GetElement => {
                    // The popped value is an `i64` index for array,
                    // slice and bytes bases and a key for a map base
                    // (J1 slice L02-d), so it is popped generically and
                    // each base arm reads it in its own shape.
                    let index = pop(&mut stack)?;
                    let top = pop(&mut stack)?;
                    // A bytes base (J1 slice L02-c) reads one byte as
                    // an `i64` in the range 0..=255; array and slice
                    // bases read their element value; a map base reads
                    // the value stored under the key, fail-closed when
                    // the key is absent.
                    let value = match top {
                        Value::Array(elements) | Value::Slice(elements) => {
                            let Value::I64(index) = index else {
                                return Err(LanguageError::Runtime(
                                    "bytecode expected an i64 value".to_owned(),
                                ));
                            };
                            let position = usize::try_from(index).map_err(|_| {
                                LanguageError::Runtime(format!(
                                    "array index {index} is out of range"
                                ))
                            })?;
                            elements.into_iter().nth(position).ok_or_else(|| {
                                LanguageError::Runtime(format!(
                                    "array index {index} is out of range"
                                ))
                            })?
                        }
                        Value::Bytes(data) => {
                            let Value::I64(index) = index else {
                                return Err(LanguageError::Runtime(
                                    "bytecode expected an i64 value".to_owned(),
                                ));
                            };
                            let position = usize::try_from(index).map_err(|_| {
                                LanguageError::Runtime(format!(
                                    "bytes index {index} is out of range"
                                ))
                            })?;
                            let byte = data.get(position).copied().ok_or_else(|| {
                                LanguageError::Runtime(format!(
                                    "bytes index {index} is out of range"
                                ))
                            })?;
                            Value::I64(i64::from(byte))
                        }
                        Value::Map(entries) => {
                            if !is_map_key_value(&index) {
                                return Err(LanguageError::Runtime(
                                    "map lookup with a value that is not a permitted key"
                                        .to_owned(),
                                ));
                            }
                            entries
                                .into_iter()
                                .find(|(key, _)| *key == index)
                                .map(|(_, value)| value)
                                .ok_or_else(|| {
                                    LanguageError::Runtime(
                                        "map lookup key is not present in the map".to_owned(),
                                    )
                                })?
                        }
                        _ => {
                            return Err(LanguageError::Runtime(
                                "element access on a non-array, slice, bytes or map value"
                                    .to_owned(),
                            ));
                        }
                    };
                    stack.push(value);
                }
                Instruction::MakeMap { entry_count } => {
                    let flat = pop_arguments(&mut stack, entry_count * 2)?;
                    let mut entries: Vec<(Value, Value)> = Vec::with_capacity(*entry_count);
                    for pair in flat.chunks_exact(2) {
                        let (key, value) = (&pair[0], &pair[1]);
                        if !is_map_key_value(key) {
                            return Err(LanguageError::Runtime(
                                "map construction with a value that is not a permitted key"
                                    .to_owned(),
                            ));
                        }
                        if entries.iter().any(|(existing, _)| existing == key) {
                            return Err(LanguageError::Runtime(
                                "map construction with a duplicate key".to_owned(),
                            ));
                        }
                        entries.push((key.clone(), value.clone()));
                    }
                    entries.sort_by(|(left, _), (right, _)| {
                        map_key_order(left, right).unwrap_or(std::cmp::Ordering::Equal)
                    });
                    stack.push(Value::Map(entries));
                }
                Instruction::MakeSet { element_count } => {
                    let flat = pop_arguments(&mut stack, *element_count)?;
                    let mut elements: Vec<Value> = Vec::with_capacity(*element_count);
                    for element in &flat {
                        if !is_map_key_value(element) {
                            return Err(LanguageError::Runtime(
                                "set construction with a value that is not a permitted element"
                                    .to_owned(),
                            ));
                        }
                        if elements.iter().any(|existing| existing == element) {
                            return Err(LanguageError::Runtime(
                                "set construction with a duplicate element".to_owned(),
                            ));
                        }
                        elements.push(element.clone());
                    }
                    elements.sort_by(|left, right| {
                        map_key_order(left, right).unwrap_or(std::cmp::Ordering::Equal)
                    });
                    stack.push(Value::Set(elements));
                }
                Instruction::MapContains => {
                    let key = pop(&mut stack)?;
                    let top = pop(&mut stack)?;
                    // Membership serves maps (J1 slice L02-d) and sets
                    // (J1 slice L02-e) under one operation.
                    let present = match top {
                        Value::Map(entries) => entries.iter().any(|(existing, _)| *existing == key),
                        Value::Set(elements) => elements.contains(&key),
                        _ => {
                            return Err(LanguageError::Runtime(
                                "membership of a non-map or set value".to_owned(),
                            ));
                        }
                    };
                    stack.push(Value::Bool(present));
                }
                Instruction::MakeSlice => {
                    let length = pop_i64(&mut stack)?;
                    let top = pop(&mut stack)?;
                    let (Value::Array(elements) | Value::Slice(elements)) = top else {
                        return Err(LanguageError::Runtime(
                            "slice construction on a non-array or slice value".to_owned(),
                        ));
                    };
                    let count = usize::try_from(length).map_err(|_| {
                        LanguageError::Runtime(format!("slice length {length} is out of range"))
                    })?;
                    if count > elements.len() {
                        return Err(LanguageError::Runtime(format!(
                            "slice length {length} exceeds the base length {}",
                            elements.len()
                        )));
                    }
                    stack.push(Value::Slice(elements.into_iter().take(count).collect()));
                }
                Instruction::SliceLength => {
                    let top = pop(&mut stack)?;
                    // Bytes values (J1 slice L02-c) carry their length
                    // in the value exactly as slices do.
                    let length = match top {
                        Value::Slice(elements) => elements.len(),
                        Value::Bytes(data) => data.len(),
                        _ => {
                            return Err(LanguageError::Runtime(
                                "slice length of a non-slice or bytes value".to_owned(),
                            ));
                        }
                    };
                    let length = i64::try_from(length).map_err(|_| {
                        LanguageError::Runtime("slice length exceeds i64".to_owned())
                    })?;
                    stack.push(Value::I64(length));
                }
                Instruction::EncodeBytes => {
                    let top = pop(&mut stack)?;
                    let Value::String(text) = top else {
                        return Err(LanguageError::Runtime(
                            "bytes encoding of a non-string value".to_owned(),
                        ));
                    };
                    stack.push(Value::Bytes(text.into_bytes()));
                }
                Instruction::DecodeText => {
                    let top = pop(&mut stack)?;
                    let Value::Bytes(data) = top else {
                        return Err(LanguageError::Runtime(
                            "text decoding of a non-bytes value".to_owned(),
                        ));
                    };
                    // UTF-8 validation is the checked bytes/text
                    // boundary (J1 slice L02-c): invalid bytes fail
                    // closed, never a lossy string, never a panic.
                    let text = String::from_utf8(data).map_err(|_| {
                        LanguageError::Runtime("bytes are not valid UTF-8".to_owned())
                    })?;
                    stack.push(Value::String(text));
                }
                Instruction::Request {
                    effect,
                    authority,
                    information,
                    argument_count,
                } => {
                    let arguments = pop_arguments(&mut stack, *argument_count)?;
                    let request_index = u64::try_from(self.requests.len()).map_err(|_| {
                        LanguageError::Runtime("effect request count exceeds u64".to_owned())
                    })?;
                    let request_id = if self.program.schema == BYTECODE_PROGRAM_INFORMATION_SCHEMA {
                        let authority_slot = authority.as_deref().ok_or_else(|| {
                            LanguageError::Runtime(
                                "verified flow request has no authority slot".to_owned(),
                            )
                        })?;
                        let information = information.as_ref().ok_or_else(|| {
                            LanguageError::Runtime(
                                "verified flow request has no information label".to_owned(),
                            )
                        })?;
                        digest_serializable_v1(
                            RegisteredDomainV1::EffectApplication,
                            &InformationEffectRequestCore {
                                semantic_digest: &self.program.semantic_digest,
                                request_index,
                                function: &function.name,
                                effect,
                                authority_slot,
                                information,
                                arguments: &arguments,
                            },
                        )?
                        .value
                    } else if self.program.schema == BYTECODE_PROGRAM_LINEAR_SCHEMA {
                        let authority_slot = authority.as_deref().ok_or_else(|| {
                            LanguageError::Runtime(
                                "verified linear request has no authority slot".to_owned(),
                            )
                        })?;
                        digest_serializable_v1(
                            RegisteredDomainV1::EffectApplication,
                            &LinearEffectRequestCore {
                                semantic_digest: &self.program.semantic_digest,
                                request_index,
                                function: &function.name,
                                effect,
                                authority_slot,
                                arguments: &arguments,
                            },
                        )?
                        .value
                    } else {
                        format!(
                            "{}:{request_index:016x}",
                            self.program.semantic_digest.value
                        )
                    };
                    self.requests.push(EffectRequest {
                        request_index,
                        request_id,
                        function: function.name.clone(),
                        effect: effect.clone(),
                        authority_slot: authority.clone(),
                        information: information.clone(),
                        arguments,
                    });
                }
                Instruction::TestVariant { enum_name, variant } => {
                    let top = stack.last().cloned().ok_or_else(|| {
                        LanguageError::Runtime("value stack underflow".to_owned())
                    })?;
                    let Value::Variant {
                        enum_name: actual_enum,
                        variant: actual_variant,
                        ..
                    } = &top
                    else {
                        return Err(LanguageError::Runtime(
                            "match test on a non-variant value".to_owned(),
                        ));
                    };
                    if actual_enum != enum_name {
                        return Err(LanguageError::Runtime(
                            "match test on a value of a different enum".to_owned(),
                        ));
                    }
                    let is = actual_variant == variant;
                    stack.push(Value::Bool(is));
                }
                Instruction::JumpIfFalse { target } => {
                    if !pop_bool(&mut stack)? {
                        program_counter = *target;
                    }
                }
                Instruction::Jump { target } => {
                    program_counter = *target;
                }
                Instruction::LoopBegin { fuel } => {
                    loop_fuel.insert(program_counter - 1, *fuel);
                    loop_cursors.insert(program_counter - 1, 0);
                }
                Instruction::LoopPass { head } => match loop_fuel.get_mut(head) {
                    Some(remaining) if *remaining > 0 => {
                        *remaining -= 1;
                    }
                    Some(_) => {
                        return Err(LanguageError::Runtime("loop fuel exhausted".to_owned()));
                    }
                    None => {
                        return Err(LanguageError::Runtime(
                            "loop pass without an armed fuel budget".to_owned(),
                        ));
                    }
                },
                Instruction::JumpBack { head } => {
                    program_counter = head + 1;
                }
                Instruction::LoopContinue { head } => {
                    // The interior backward edge (J1 slice L03-d)
                    // executes exactly as the closing edge does —
                    // resume after the head — and deliberately does
                    // nothing else: the fuel budget is not re-armed
                    // (that is `LoopBegin`'s act, on entry), the
                    // cursor is not touched (it advanced when the
                    // element was bound), and no pass is consumed
                    // here (the pass this begins is consumed by the
                    // loop's own `LoopPass` after the re-test).
                    program_counter = head + 1;
                }
                Instruction::IterHasNext { head } => {
                    let cursor = loop_cursors.get(head).copied().ok_or_else(|| {
                        LanguageError::Runtime("iteration without an armed loop cursor".to_owned())
                    })?;
                    let top = stack.last().ok_or_else(|| {
                        LanguageError::Runtime("value stack underflow".to_owned())
                    })?;
                    let count = match top {
                        Value::Array(elements) | Value::Slice(elements) | Value::Set(elements) => {
                            elements.len()
                        }
                        Value::Bytes(data) => data.len(),
                        Value::Map(entries) => entries.len(),
                        _ => {
                            return Err(LanguageError::Runtime(
                                "iteration over a non-collection value".to_owned(),
                            ));
                        }
                    };
                    stack.push(Value::Bool(cursor < count));
                }
                Instruction::IterElement { head } => {
                    let cursor = loop_cursors.get_mut(head).ok_or_else(|| {
                        LanguageError::Runtime("iteration without an armed loop cursor".to_owned())
                    })?;
                    let position = *cursor;
                    *cursor += 1;
                    let top = stack.last().cloned().ok_or_else(|| {
                        LanguageError::Runtime("value stack underflow".to_owned())
                    })?;
                    // The element at the cursor, in the value's
                    // canonical order (J1 slice L03-c): arrays,
                    // slices and sets by position, bytes as one
                    // byte read as an `i64` (the L02-c indexing
                    // rule), and a map entry as its (key, value)
                    // pair tuple. Past the end is fail-closed,
                    // the element-access precedent.
                    let element = match &top {
                        Value::Array(elements) | Value::Slice(elements) | Value::Set(elements) => {
                            elements.get(position).cloned()
                        }
                        Value::Bytes(data) => {
                            data.get(position).map(|byte| Value::I64(i64::from(*byte)))
                        }
                        Value::Map(entries) => entries
                            .get(position)
                            .map(|(key, value)| Value::Tuple(vec![key.clone(), value.clone()])),
                        _ => {
                            return Err(LanguageError::Runtime(
                                "iteration over a non-collection value".to_owned(),
                            ));
                        }
                    };
                    let element = element.ok_or_else(|| {
                        LanguageError::Runtime("iteration cursor is out of range".to_owned())
                    })?;
                    stack.push(element);
                }
                Instruction::BindVariantField {
                    enum_name,
                    variant,
                    field_index,
                    slot,
                } => {
                    let top = stack.last().cloned().ok_or_else(|| {
                        LanguageError::Runtime("value stack underflow".to_owned())
                    })?;
                    let Value::Variant {
                        enum_name: actual_enum,
                        variant: actual_variant,
                        payload,
                    } = top
                    else {
                        return Err(LanguageError::Runtime(
                            "match binding on a non-variant value".to_owned(),
                        ));
                    };
                    if actual_enum != *enum_name || actual_variant != *variant {
                        return Err(LanguageError::Runtime(format!(
                            "match binding expected {enum_name}.{variant}"
                        )));
                    }
                    let value = payload.get(*field_index).cloned().ok_or_else(|| {
                        LanguageError::Runtime("match binding field is out of range".to_owned())
                    })?;
                    let target = locals.get_mut(*slot).ok_or_else(|| {
                        LanguageError::Runtime("local store is outside the frame".to_owned())
                    })?;
                    *target = value;
                }
                Instruction::PopSecond => {
                    if stack.len() < 2 {
                        return Err(LanguageError::Runtime("value stack underflow".to_owned()));
                    }
                    let second = stack.len() - 2;
                    stack.remove(second);
                }
                Instruction::Unreachable => {
                    return Err(LanguageError::Runtime(
                        "execution reached a match path the checker proved impossible".to_owned(),
                    ));
                }
                Instruction::Return => return pop(&mut stack),
            }
        }
        Err(LanguageError::Runtime(format!(
            "function `{}` ended without return bytecode",
            function.name
        )))
    }

    fn consume_instruction(&mut self) -> Result<(), LanguageError> {
        if self.remaining == 0 {
            return Err(LanguageError::Runtime(
                "instruction budget exhausted".to_owned(),
            ));
        }
        self.remaining -= 1;
        self.executed += 1;
        Ok(())
    }
}

fn pop(stack: &mut Vec<Value>) -> Result<Value, LanguageError> {
    stack
        .pop()
        .ok_or_else(|| LanguageError::Runtime("value stack underflow".to_owned()))
}

fn pop_i64(stack: &mut Vec<Value>) -> Result<i64, LanguageError> {
    match pop(stack)? {
        Value::I64(value) => Ok(value),
        _ => Err(LanguageError::Runtime(
            "bytecode expected an i64 value".to_owned(),
        )),
    }
}

fn pop_bool(stack: &mut Vec<Value>) -> Result<bool, LanguageError> {
    match pop(stack)? {
        Value::Bool(value) => Ok(value),
        _ => Err(LanguageError::Runtime(
            "bytecode expected a bool value".to_owned(),
        )),
    }
}

fn pop_arguments(stack: &mut Vec<Value>, count: usize) -> Result<Vec<Value>, LanguageError> {
    if stack.len() < count {
        return Err(LanguageError::Runtime(
            "argument stack underflow".to_owned(),
        ));
    }
    Ok(stack.split_off(stack.len() - count))
}

fn integer_binary(
    stack: &mut Vec<Value>,
    operation: fn(i64, i64) -> Option<i64>,
    name: &'static str,
) -> Result<(), LanguageError> {
    let right = pop_i64(stack)?;
    let left = pop_i64(stack)?;
    let value = operation(left, right)
        .ok_or_else(|| LanguageError::Runtime(format!("integer {name} failed")))?;
    stack.push(Value::I64(value));
    Ok(())
}

fn boolean_binary(
    stack: &mut Vec<Value>,
    operation: fn(bool, bool) -> bool,
) -> Result<(), LanguageError> {
    let right = pop_bool(stack)?;
    let left = pop_bool(stack)?;
    stack.push(Value::Bool(operation(left, right)));
    Ok(())
}

fn compare_i64(
    stack: &mut Vec<Value>,
    operation: fn(i64, i64) -> bool,
) -> Result<(), LanguageError> {
    let right = pop_i64(stack)?;
    let left = pop_i64(stack)?;
    stack.push(Value::Bool(operation(left, right)));
    Ok(())
}

fn compare_equal(stack: &mut Vec<Value>, invert: bool) -> Result<(), LanguageError> {
    let right = pop(stack)?;
    let left = pop(stack)?;
    stack.push(Value::Bool((left == right) != invert));
    Ok(())
}
