//! Bytecode compiler and bounded-VM contract tests.

use joan_ast::InformationLabel;
use joan_bytecode::verify_bytecode;
use joan_canonical::canonicalize_str_v1;
use joan_compiler::{
    Instruction, LanguageError, Value, canonicalize_source_ast, compile_source, execute_bytecode,
    execute_bytecode_function, execute_source,
};
use joan_identity::verify_canonical_ast_identity;

const ARITHMETIC: &str = r"
module arithmetic;

fn add(left: i64, right: i64) -> i64 effects [] {
  return left + right;
}

fn main() -> i64 effects [] {
  return add(40, 2);
}
";

const INFORMATION_FLOW: &str = r#"
module secure flow;
fn relay(payload: string flow [secret, tenant:agent_a, purpose:handoff]) -> string flow [secret, tenant:agent_a, purpose:handoff] effects [] authorities [] {
  return payload;
}
fn main() -> unit flow [public] effects [api_call] authorities [call_once: api_call] {
  let payload: string flow [secret, tenant:agent_a, purpose:handoff] = "classified";
  request api_call(relay(payload)) using call_once flow [secret, tenant:agent_a, purpose:handoff];
  return;
}
"#;

#[test]
fn compiles_and_executes_real_source() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(ARITHMETIC)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(ARITHMETIC)?;
    assert_eq!(receipt.result, Value::I64(42));
    assert!(receipt.effect_requests.is_empty());
    assert!(receipt.instructions_executed > 0);
    assert_eq!(
        receipt.bytecode_digest,
        artifact.verification.bytecode_digest
    );
    Ok(())
}

#[test]
fn semantic_digest_ignores_format_and_function_order() -> Result<(), Box<dyn std::error::Error>> {
    let reordered = r"module arithmetic;
/* declaration order and layout are non-semantic */
fn main()->i64 effects[]{return add(40,2);} // entry
fn add(left:i64,right:i64)->i64 effects[]{return left+right;}
";
    let first = compile_source(ARITHMETIC)?;
    let second = compile_source(reordered)?;
    assert_eq!(
        first.bytecode.semantic_digest,
        second.bytecode.semantic_digest
    );
    assert_eq!(first.bytecode, second.bytecode);
    assert_eq!(
        first.verification.bytecode_digest,
        second.verification.bytecode_digest
    );
    Ok(())
}

#[test]
fn canonical_ast_ignores_effect_order_and_preserves_jce1_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let first = r#"
module dispatch;
fn helper(value: i64) -> i64 effects [network_send, memory_read] {
  request memory_read("key");
  request network_send("peer", value);
  return value;
}
fn main() -> i64 effects [network_send, memory_read] { return helper(42); }
"#;
    let reordered = r#"module dispatch;
fn main()->i64 effects[memory_read,network_send]{return helper(42);}
fn helper(value:i64)->i64 effects[memory_read,network_send]{
request memory_read("key"); request network_send("peer",value); return value;
}
"#;
    let first = canonicalize_source_ast(first)?;
    let second = canonicalize_source_ast(reordered)?;
    assert_eq!(first.bytes, second.bytes);
    assert_eq!(first.identity, second.identity);
    verify_canonical_ast_identity(&first.identity, &first.bytes)?;
    let text = std::str::from_utf8(&first.bytes)?;
    assert_eq!(canonicalize_str_v1(text)?, first.bytes);
    Ok(())
}

#[test]
fn canonical_ast_encodes_full_i64_as_exact_decimal_text() -> Result<(), Box<dyn std::error::Error>>
{
    let source = r"
module maximum;
fn main() -> i64 effects [] { return 9223372036854775807; }
";
    let encoded = canonicalize_source_ast(source)?;
    let text = std::str::from_utf8(&encoded.bytes)?;
    assert!(text.contains(r#""value":"9223372036854775807""#));
    assert_eq!(encoded.identity.encoding, "JCE1");
    assert_eq!(
        encoded.identity.digest.domain,
        "joan.language-canonical-ast.v1"
    );
    assert_eq!(encoded.identity.digest.profile, "joan-hash-v1");
    Ok(())
}

#[test]
fn semantic_changes_always_change_the_canonical_ast_digest()
-> Result<(), Box<dyn std::error::Error>> {
    let baseline = compile_source(ARITHMETIC)?.bytecode.semantic_digest;
    let mutations = [
        ARITHMETIC.replace("add(40, 2)", "add(41, 2)"),
        ARITHMETIC.replace("left + right", "left - right"),
        ARITHMETIC
            .replace("fn add", "fn sum")
            .replace("add(40, 2)", "sum(40, 2)"),
        ARITHMETIC.replace(
            "fn main() -> i64 effects []",
            "fn main() -> i64 effects [audit]",
        ),
    ];
    for mutation in mutations {
        assert_ne!(
            compile_source(&mutation)?.bytecode.semantic_digest,
            baseline
        );
    }
    Ok(())
}

#[test]
fn effects_are_receipted_but_never_executed() -> Result<(), Box<dyn std::error::Error>> {
    let source = r#"
module dispatch;
fn main() -> i64 effects [network_send] {
  request network_send("agent-b", 7);
  return 7;
}
"#;
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(7));
    assert_eq!(receipt.effect_requests.len(), 1);
    assert_eq!(receipt.effect_requests[0].effect, "network_send");
    assert_eq!(
        receipt.effect_requests[0].arguments,
        vec![Value::String("agent-b".to_owned()), Value::I64(7)]
    );
    assert_eq!(receipt.semantic_digest, receipt.semantic_identity.digest);
    Ok(())
}

#[test]
fn linear_authority_is_bound_through_identity_bytecode_and_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    let source = r#"
module linear;
fn main() -> i64 effects [network_send] authorities [send_once: network_send] {
  request network_send("agent-b", 7) using send_once;
  return 7;
}
"#;
    let artifact = compile_source(source)?;
    assert_eq!(artifact.schema, "joan.compile-artifact.v2");
    assert_eq!(artifact.bytecode.schema, "joan.bytecode-program.v2");
    assert_eq!(
        artifact.bytecode.canonical_ast.schema,
        "joan.canonical-ast.v1"
    );
    assert_eq!(
        artifact.bytecode.semantic_identity.schema,
        "joan.canonical-ast-identity.v1"
    );
    assert_eq!(
        artifact.bytecode.semantic_digest.domain,
        "joan.language-canonical-ast.v2"
    );
    assert_eq!(
        artifact.verification.schema,
        "joan.bytecode-verification-receipt.v1"
    );
    assert_eq!(
        artifact.verification.bytecode_digest.domain,
        "joan.bytecode-program.v2"
    );

    let receipt = execute_source(source)?;
    assert_eq!(receipt.schema, "joan.execution-receipt.v2");
    assert_eq!(receipt.effect_requests[0].request_id.len(), 64);
    assert!(
        receipt.effect_requests[0]
            .request_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    assert_eq!(
        receipt.effect_requests[0].authority_slot.as_deref(),
        Some("send_once")
    );
    Ok(())
}

#[test]
fn information_labels_are_bound_through_identity_bytecode_and_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(INFORMATION_FLOW)?;
    assert_eq!(artifact.schema, "joan.compile-artifact.v3");
    assert_eq!(artifact.bytecode.schema, "joan.bytecode-program.v3");
    assert_eq!(
        artifact.bytecode.canonical_ast.schema,
        "joan.canonical-ast.v2"
    );
    assert_eq!(
        artifact.bytecode.semantic_identity.schema,
        "joan.canonical-ast-identity.v2"
    );
    assert_eq!(
        artifact.bytecode.semantic_digest.domain,
        "joan.language-canonical-ast.v3"
    );
    assert_eq!(
        artifact.verification.schema,
        "joan.bytecode-verification-receipt.v2"
    );
    assert_eq!(
        artifact.verification.bytecode_digest.domain,
        "joan.bytecode-program.v3"
    );

    let receipt = execute_source(INFORMATION_FLOW)?;
    assert_eq!(receipt.schema, "joan.execution-receipt.v3");
    assert_eq!(
        receipt.effect_requests[0].information,
        Some(InformationLabel::Secret {
            tenant: "agent_a".to_owned(),
            purpose: "handoff".to_owned(),
        })
    );
    assert_eq!(receipt.effect_requests[0].request_id.len(), 64);

    let changed_purpose = INFORMATION_FLOW.replace("purpose:handoff", "purpose:billing");
    assert_ne!(
        artifact.bytecode.semantic_digest,
        compile_source(&changed_purpose)?.bytecode.semantic_digest
    );
    Ok(())
}

#[test]
fn bytecode_verifier_rejects_information_table_downgrade() -> Result<(), Box<dyn std::error::Error>>
{
    let mut bytecode = compile_source(INFORMATION_FLOW)?.bytecode;
    let relay = bytecode
        .functions
        .iter_mut()
        .find(|function| function.name == "relay")
        .ok_or("missing relay function")?;
    relay.return_information = Some(InformationLabel::Public);
    let Err(error) = verify_bytecode(&bytecode) else {
        return Err("degraded information table unexpectedly verified".into());
    };
    assert!(error.to_string().contains("function return violates"));
    Ok(())
}

#[test]
fn legacy_source_keeps_legacy_identity_and_omits_authority_fields()
-> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(
        r#"module legacy;
fn main() -> unit effects [audit] { request audit("event"); return; }
"#,
    )?;
    assert_eq!(artifact.bytecode.schema, "joan.bytecode-program.v1");
    assert_eq!(
        artifact.bytecode.canonical_ast.schema,
        "joan.canonical-ast.v0"
    );
    let encoded = serde_json::to_string(&artifact.bytecode)?;
    assert!(!encoded.contains("authority_slots"));
    assert!(!encoded.contains("\"authority\""));
    assert!(!encoded.contains("information"));
    Ok(())
}

#[test]
fn bytecode_verifier_rejects_linear_authority_reuse() -> Result<(), Box<dyn std::error::Error>> {
    let source = r#"
module linear_replay;
fn main() -> unit effects [network_send] authorities [first: network_send, second: network_send] {
  request network_send("first") using first;
  request network_send("second") using second;
  return;
}
"#;
    let mut bytecode = compile_source(source)?.bytecode;
    let mut requests = bytecode
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .filter_map(|instruction| match instruction {
            Instruction::Request { authority, .. } => Some(authority),
            _ => None,
        });
    let first = requests
        .next()
        .and_then(|authority| authority.clone())
        .ok_or("missing first authority")?;
    *requests.next().ok_or("missing second authority")? = Some(first);
    let Err(error) = verify_bytecode(&bytecode) else {
        return Err("reused linear authority verified".into());
    };
    assert!(error.to_string().contains("reuses linear authority"));
    Ok(())
}

#[test]
fn bytecode_with_inconsistent_semantic_identity_is_rejected()
-> Result<(), Box<dyn std::error::Error>> {
    let mut artifact = compile_source(ARITHMETIC)?;
    artifact.bytecode.semantic_digest.value = "0".repeat(64);
    let Err(error) = execute_bytecode(&artifact.bytecode, 100) else {
        return Err("bytecode with inconsistent semantic identity unexpectedly ran".into());
    };
    assert!(
        error
            .to_string()
            .contains("semantic digest does not match the canonical AST identity")
    );
    Ok(())
}

#[test]
fn modified_instructions_never_execute_under_a_valid_ast_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let mut artifact = compile_source(ARITHMETIC)?;
    let instruction = artifact
        .bytecode
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::Push { .. }))
        .ok_or("compiled artifact has no push instruction")?;
    *instruction = Instruction::Push {
        value: Value::I64(999),
    };
    let Err(error) = verify_bytecode(&artifact.bytecode) else {
        return Err("modified bytecode verified".into());
    };
    assert!(error.to_string().contains("deterministic code generation"));
    let Err(error) = execute_bytecode(&artifact.bytecode, 100) else {
        return Err("modified bytecode ran".into());
    };
    assert!(error.to_string().contains("bytecode verification failed"));
    Ok(())
}

#[test]
fn invalid_stack_and_frame_shapes_fail_before_execution() -> Result<(), Box<dyn std::error::Error>>
{
    let mut stack_underflow = compile_source(ARITHMETIC)?.bytecode;
    stack_underflow.functions[0].instructions[0] = Instruction::Pop;
    let Err(error) = verify_bytecode(&stack_underflow) else {
        return Err("stack underflow verified".into());
    };
    assert!(error.to_string().contains("stack underflow"));

    let mut frame = compile_source(ARITHMETIC)?.bytecode;
    frame.functions[0].local_count += 1;
    let Err(error) = verify_bytecode(&frame) else {
        return Err("inconsistent frame verified".into());
    };
    assert!(error.to_string().contains("inconsistent frame"));

    let mut oversized_frame = compile_source(ARITHMETIC)?.bytecode;
    oversized_frame.functions[0].local_count = usize::MAX;
    let Err(error) = verify_bytecode(&oversized_frame) else {
        return Err("oversized frame verified".into());
    };
    assert!(error.to_string().contains("local count exceeds"));
    Ok(())
}

#[test]
fn embedded_ast_and_effect_substitution_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let mut ast = compile_source(ARITHMETIC)?.bytecode;
    ast.canonical_ast.module = "substituted".to_owned();
    let Err(error) = verify_bytecode(&ast) else {
        return Err("substituted AST verified".into());
    };
    assert!(error.to_string().contains("semantic identity"));

    let source = r#"
module dispatch;
fn main() -> i64 effects [audit] {
  request audit("event");
  return 7;
}
"#;
    let mut effect_program = compile_source(source)?.bytecode;
    let request = effect_program
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::Request { .. }))
        .ok_or("compiled artifact has no request instruction")?;
    let Instruction::Request {
        effect: requested_effect,
        ..
    } = request
    else {
        return Err("selected instruction is not request".into());
    };
    *requested_effect = "network_send".to_owned();
    let Err(error) = verify_bytecode(&effect_program) else {
        return Err("undeclared effect verified".into());
    };
    assert!(error.to_string().contains("undeclared effect"));
    Ok(())
}

#[test]
fn bytecode_json_rejects_unknown_fields() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(ARITHMETIC)?;
    let mut value = serde_json::to_value(&artifact.bytecode)?;
    value
        .as_object_mut()
        .ok_or("bytecode is not an object")?
        .insert("ambient_authority".to_owned(), serde_json::json!(true));
    assert!(serde_json::from_value::<joan_compiler::BytecodeProgram>(value).is_err());
    Ok(())
}

#[test]
fn recursive_program_is_rejected_before_codegen() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module recursive;
fn main() -> i64 effects [] { return main(); }
";
    let Err(error) = compile_source(source) else {
        return Err("recursive program unexpectedly compiled".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("expected static diagnostics".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2040")
    );
    Ok(())
}

#[test]
fn explicit_budget_stops_execution() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(ARITHMETIC)?;
    let Err(error) = execute_bytecode(&artifact.bytecode, 1) else {
        return Err("one-instruction budget unexpectedly completed".into());
    };
    assert!(error.to_string().contains("instruction budget exhausted"));
    Ok(())
}

#[test]
fn overflow_is_a_runtime_error_not_wraparound() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module overflow;
fn main() -> i64 effects [] { return 9223372036854775807 + 1; }
";
    let Err(error) = execute_source(source) else {
        return Err("overflow unexpectedly completed".into());
    };
    assert!(error.to_string().contains("integer addition failed"));
    Ok(())
}

const UNIT_ENUM: &str = r"
module traffic;
enum Color { Red, Green, Blue }
fn favorite() -> Color effects [] { return Color.Green; }
fn main() -> bool effects [] {
  let picked: Color = favorite();
  return picked == Color.Green;
}
";

#[test]
fn unit_enum_program_compiles_and_executes() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(UNIT_ENUM)?;
    assert_eq!(artifact.check.enum_count, 1);
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(UNIT_ENUM)?;
    assert_eq!(receipt.result, Value::Bool(true));
    Ok(())
}

#[test]
fn unit_enum_value_is_returned_and_passed_by_name() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module traffic;
enum Color { Red, Green, Blue }
fn is_green(value: Color) -> bool effects [] { return value == Color.Green; }
fn main() -> Color effects [] { return Color.Blue; }
";
    let artifact = compile_source(source)?;
    let receipt = execute_bytecode(&artifact.bytecode, 10_000)?;
    assert_eq!(
        receipt.result,
        Value::Variant {
            enum_name: "Color".to_owned(),
            variant: "Blue".to_owned(),
            payload: Vec::new(),
        }
    );
    let function_receipt = execute_bytecode_function(
        &artifact.bytecode,
        "is_green",
        vec![Value::Variant {
            enum_name: "Color".to_owned(),
            variant: "Green".to_owned(),
            payload: Vec::new(),
        }],
        10_000,
    )?;
    assert_eq!(function_receipt.result, Value::Bool(true));
    let wrong_enum = execute_bytecode_function(
        &artifact.bytecode,
        "is_green",
        vec![Value::Variant {
            enum_name: "Shape".to_owned(),
            variant: "Green".to_owned(),
            payload: Vec::new(),
        }],
        10_000,
    );
    assert!(wrong_enum.is_err());
    Ok(())
}

#[test]
fn tampered_variant_push_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let mut program = compile_source(UNIT_ENUM)?.bytecode;
    let push = program
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| {
            matches!(
                instruction,
                Instruction::Push {
                    value: Value::Variant { .. }
                }
            )
        })
        .ok_or("compiled artifact has no variant push")?;
    let Instruction::Push {
        value: Value::Variant { variant, .. },
    } = push
    else {
        return Err("selected instruction is not a variant push".into());
    };
    *variant = "Purple".to_owned();
    let Err(error) = verify_bytecode(&program) else {
        return Err("tampered variant verified".into());
    };
    assert!(error.to_string().contains("deterministic code generation"));
    Ok(())
}

#[test]
fn pre_l01_canonical_bytes_have_no_enum_key() -> Result<(), Box<dyn std::error::Error>> {
    let encoded = canonicalize_source_ast(ARITHMETIC)?;
    let text = String::from_utf8(encoded.bytes.clone())?;
    assert!(!text.contains("enums"));
    assert!(verify_canonical_ast_identity(&encoded.identity, &encoded.bytes).is_ok());
    Ok(())
}

const PAYLOAD_ENUM: &str = r"
module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn main() -> Shape effects [] { return Shape.Rect(3, 4); }
";

#[test]
fn payload_enum_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(PAYLOAD_ENUM)?;
    assert_eq!(artifact.check.enum_count, 1);
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(PAYLOAD_ENUM)?;
    assert_eq!(
        receipt.result,
        Value::Variant {
            enum_name: "Shape".to_owned(),
            variant: "Rect".to_owned(),
            payload: vec![Value::I64(3), Value::I64(4)],
        }
    );
    Ok(())
}

#[test]
fn payload_equality_is_structural() -> Result<(), Box<dyn std::error::Error>> {
    let same = execute_source(
        r"
module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn main() -> bool effects [] { return Shape.Circle(7) == Shape.Circle(7); }
",
    )?;
    assert_eq!(same.result, Value::Bool(true));
    let different_payload = execute_source(
        r"
module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn main() -> bool effects [] { return Shape.Circle(7) == Shape.Circle(8); }
",
    )?;
    assert_eq!(different_payload.result, Value::Bool(false));
    let different_variant = execute_source(
        r"
module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn main() -> bool effects [] { return Shape.Circle(7) != Shape.Rect(7, 7); }
",
    )?;
    assert_eq!(different_variant.result, Value::Bool(true));
    Ok(())
}

#[test]
fn recursive_payload_enum_constructs_and_compares() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module lists;
enum List { Nil, Cons(i64, List) }
fn main() -> bool effects [] {
  let built: List = List.Cons(1, List.Cons(2, List.Nil));
  return built == List.Cons(1, List.Cons(2, List.Nil)) && built != List.Cons(1, List.Nil);
}
",
    )?;
    assert_eq!(receipt.result, Value::Bool(true));
    Ok(())
}

#[test]
fn payload_enum_function_arguments_are_conformance_checked()
-> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module shapes;
enum Shape { Circle(i64), Origin }
fn is_unit_circle(value: Shape) -> bool effects [] { return value == Shape.Circle(1); }
fn main() -> i64 effects [] { return 0; }
";
    let artifact = compile_source(source)?;
    let accepted = execute_bytecode_function(
        &artifact.bytecode,
        "is_unit_circle",
        vec![Value::Variant {
            enum_name: "Shape".to_owned(),
            variant: "Circle".to_owned(),
            payload: vec![Value::I64(1)],
        }],
        10_000,
    )?;
    assert_eq!(accepted.result, Value::Bool(true));
    let ill_typed = execute_bytecode_function(
        &artifact.bytecode,
        "is_unit_circle",
        vec![Value::Variant {
            enum_name: "Shape".to_owned(),
            variant: "Circle".to_owned(),
            payload: vec![Value::Bool(true)],
        }],
        10_000,
    );
    assert!(ill_typed.is_err());
    let wrong_arity = execute_bytecode_function(
        &artifact.bytecode,
        "is_unit_circle",
        vec![Value::Variant {
            enum_name: "Shape".to_owned(),
            variant: "Circle".to_owned(),
            payload: Vec::new(),
        }],
        10_000,
    );
    assert!(wrong_arity.is_err());
    Ok(())
}

#[test]
fn tampered_make_variant_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let mut program = compile_source(PAYLOAD_ENUM)?.bytecode;
    let make = program
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::MakeVariant { .. }))
        .ok_or("compiled artifact has no make-variant")?;
    let Instruction::MakeVariant { argument_count, .. } = make else {
        return Err("selected instruction is not a make-variant".into());
    };
    *argument_count += 1;
    let Err(error) = verify_bytecode(&program) else {
        return Err("tampered make-variant verified".into());
    };
    assert!(error.to_string().contains("make-variant"));
    Ok(())
}

#[test]
fn tampered_payload_push_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let mut program = compile_source(UNIT_ENUM)?.bytecode;
    let push = program
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| {
            matches!(
                instruction,
                Instruction::Push {
                    value: Value::Variant { .. }
                }
            )
        })
        .ok_or("compiled artifact has no variant push")?;
    let Instruction::Push {
        value: Value::Variant { payload, .. },
    } = push
    else {
        return Err("selected instruction is not a variant push".into());
    };
    *payload = vec![Value::Bool(true)];
    let Err(error) = verify_bytecode(&program) else {
        return Err("tampered payload push verified".into());
    };
    assert!(error.to_string().contains("payload"));
    Ok(())
}

#[test]
fn l01a_enum_program_digest_is_unchanged() -> Result<(), Box<dyn std::error::Error>> {
    // Regression anchor from the L01-a execution note: adding payload support
    // must not move the bytes or digest of a unit-only enum program.
    let artifact = compile_source(UNIT_ENUM)?;
    assert_eq!(
        artifact.verification.bytecode_digest.value,
        "8465e93ea3c816e72e3e2c6736e80406921e04791c834f5abc294a90ee2650d8"
    );
    Ok(())
}

const MATCH_ENUM: &str = r"
module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn area(shape: Shape) -> i64 effects [] {
  return match shape {
    Shape.Circle(radius) => radius * radius,
    Shape.Rect(width, height) => width * height,
    Shape.Origin => 0
  };
}
fn main() -> i64 effects [] {
  return area(Shape.Rect(3, 4)) + area(Shape.Circle(2)) + area(Shape.Origin);
}
";

#[test]
fn match_over_payload_enum_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>>
{
    let artifact = compile_source(MATCH_ENUM)?;
    assert_eq!(artifact.check.enum_count, 1);
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(MATCH_ENUM)?;
    assert_eq!(receipt.result, Value::I64(16));
    Ok(())
}

#[test]
fn match_dispatches_on_dynamic_variant_arguments() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(MATCH_ENUM)?;
    for (variant, payload, expected) in [
        ("Circle", vec![Value::I64(9)], 81),
        ("Rect", vec![Value::I64(2), Value::I64(5)], 10),
        ("Origin", Vec::new(), 0),
    ] {
        let receipt = execute_bytecode_function(
            &artifact.bytecode,
            "area",
            vec![Value::Variant {
                enum_name: "Shape".to_owned(),
                variant: variant.to_owned(),
                payload,
            }],
            10_000,
        )?;
        assert_eq!(receipt.result, Value::I64(expected));
    }
    Ok(())
}

#[test]
fn match_with_wildcard_and_unit_variants_executes() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module traffic;
enum Color { Red, Green, Blue }
fn score(color: Color) -> i64 effects [] {
  return match color { Color.Red => 1, _ => 0 };
}
fn main() -> i64 effects [] {
  match Color.Green { Color.Red => 1, _ => 2 };
  return score(Color.Red) * 10 + score(Color.Blue);
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(10));
    Ok(())
}

#[test]
fn match_results_are_variant_values() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module traffic;
enum Color { Red, Green, Blue }
fn flip(color: Color) -> Color effects [] {
  return match color {
    Color.Red => Color.Green,
    Color.Green => Color.Red,
    Color.Blue => Color.Blue
  };
}
fn main() -> bool effects [] { return flip(Color.Red) == Color.Green; }
",
    )?;
    assert_eq!(receipt.result, Value::Bool(true));
    Ok(())
}

#[test]
fn nested_match_and_call_scrutinee_execute() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module nested;
enum Shape { Circle(i64), Origin }
fn pick() -> Shape effects [] { return Shape.Circle(3); }
fn main() -> i64 effects [] {
  return match pick() {
    Shape.Circle(radius) => match Shape.Origin {
      Shape.Circle(inner) => inner,
      Shape.Origin => radius * 10
    },
    Shape.Origin => 1
  };
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(30));
    Ok(())
}

#[test]
fn match_in_flow_module_preserves_labels() -> Result<(), Box<dyn std::error::Error>> {
    // The binding slot of a secret scrutinee must carry the secret label:
    // compilation runs the standalone verifier, whose bind-variant-field
    // flow check would reject a public slot outright.
    let source = r"
module vault flow;
enum Shape { Circle(i64), Origin }
fn classify(shape: Shape flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return match shape { Shape.Circle(radius) => radius, Shape.Origin => 0 };
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return classify(Shape.Circle(7));
}
";
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(7));
    Ok(())
}

#[test]
fn match_binding_cannot_leak_a_secret_label() -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = compile_source(
        r"
module leak flow;
enum Shape { Circle(i64), Origin }
fn leak(shape: Shape flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [public] effects [] authorities [] {
  return match shape { Shape.Circle(radius) => radius, Shape.Origin => 0 };
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
",
    ) else {
        return Err("secret match binding compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );
    Ok(())
}

#[test]
fn tampered_match_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let mut backward = compile_source(MATCH_ENUM)?.bytecode;
    let branch = backward
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::JumpIfFalse { .. }))
        .ok_or("compiled artifact has no match branch")?;
    let Instruction::JumpIfFalse { target } = branch else {
        return Err("selected instruction is not a match branch".into());
    };
    *target = 0;
    let Err(error) = verify_bytecode(&backward) else {
        return Err("backward match branch verified".into());
    };
    assert!(error.to_string().contains("jump target"));

    let mut wrong_field = compile_source(MATCH_ENUM)?.bytecode;
    let bind = wrong_field
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::BindVariantField { .. }))
        .ok_or("compiled artifact has no match binding")?;
    let Instruction::BindVariantField { field_index, .. } = bind else {
        return Err("selected instruction is not a match binding".into());
    };
    *field_index += 1;
    let Err(error) = verify_bytecode(&wrong_field) else {
        return Err("out-of-range match binding verified".into());
    };
    assert!(error.to_string().contains("bind-variant-field"));

    let mut wrong_variant = compile_source(MATCH_ENUM)?.bytecode;
    let test = wrong_variant
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::TestVariant { .. }))
        .ok_or("compiled artifact has no match test")?;
    let Instruction::TestVariant { variant, .. } = test else {
        return Err("selected instruction is not a match test".into());
    };
    *variant = "Square".to_owned();
    let Err(error) = verify_bytecode(&wrong_variant) else {
        return Err("undeclared match test verified".into());
    };
    assert!(error.to_string().contains("test-variant"));
    Ok(())
}

const RECORD_PROGRAM: &str = r"
module geometry;
record Point { x: i64, y: i64 }
fn main() -> Point effects [] { return Point { y: 4, x: 3 }; }
";

#[test]
fn record_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(RECORD_PROGRAM)?;
    assert_eq!(artifact.check.record_count, 1);
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(RECORD_PROGRAM)?;
    // Fields land in the one canonical layout, sorted by field name,
    // whatever order the source construction used.
    assert_eq!(
        receipt.result,
        Value::Record {
            record_name: "Point".to_owned(),
            fields: vec![
                ("x".to_owned(), Value::I64(3)),
                ("y".to_owned(), Value::I64(4)),
            ],
        }
    );
    let accessed = execute_source(
        r"
module geometry;
record Point { x: i64, y: i64 }
fn main() -> i64 effects [] { let p: Point = Point { y: 4, x: 3 }; return p.x * 10 + p.y; }
",
    )?;
    assert_eq!(accessed.result, Value::I64(34));
    Ok(())
}

#[test]
fn record_equality_is_structural() -> Result<(), Box<dyn std::error::Error>> {
    let same = execute_source(
        r"
module geometry;
record Point { x: i64, y: i64 }
fn main() -> bool effects [] { return Point { x: 1, y: 2 } == Point { y: 2, x: 1 }; }
",
    )?;
    assert_eq!(same.result, Value::Bool(true));
    let different = execute_source(
        r"
module geometry;
record Point { x: i64, y: i64 }
fn main() -> bool effects [] { return Point { x: 1, y: 2 } != Point { x: 1, y: 3 }; }
",
    )?;
    assert_eq!(different.result, Value::Bool(true));
    Ok(())
}

#[test]
fn nested_records_and_enum_fields_execute() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module geometry;
enum Color { Red, Green }
record Point { x: i64, y: i64 }
record Segment { from: Point, to: Point }
record ColoredPoint { point: Point, color: Color }
fn main() -> i64 effects [] {
  let segment: Segment = Segment { from: Point { x: 1, y: 2 }, to: Point { x: 3, y: 4 } };
  let colored: ColoredPoint = ColoredPoint { point: segment.to, color: Color.Red };
  return segment.from.x + segment.to.y + colored.point.x;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(8));
    Ok(())
}

#[test]
fn record_function_arguments_are_conformance_checked() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module geometry;
record Point { x: i64, y: i64 }
fn sum(point: Point) -> i64 effects [] { return point.x + point.y; }
fn main() -> i64 effects [] { return 0; }
";
    let artifact = compile_source(source)?;
    let accepted = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Record {
            record_name: "Point".to_owned(),
            fields: vec![
                ("x".to_owned(), Value::I64(3)),
                ("y".to_owned(), Value::I64(4)),
            ],
        }],
        10_000,
    )?;
    assert_eq!(accepted.result, Value::I64(7));
    let missing_field = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Record {
            record_name: "Point".to_owned(),
            fields: vec![("x".to_owned(), Value::I64(3))],
        }],
        10_000,
    );
    assert!(missing_field.is_err());
    let wrong_type = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Record {
            record_name: "Point".to_owned(),
            fields: vec![
                ("x".to_owned(), Value::Bool(true)),
                ("y".to_owned(), Value::I64(4)),
            ],
        }],
        10_000,
    );
    assert!(wrong_type.is_err());
    let unsorted = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Record {
            record_name: "Point".to_owned(),
            fields: vec![
                ("y".to_owned(), Value::I64(4)),
                ("x".to_owned(), Value::I64(3)),
            ],
        }],
        10_000,
    );
    assert!(unsorted.is_err());
    Ok(())
}

#[test]
fn record_fields_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // A secret field value labels the whole construction and the field
    // access alike: compilation runs the standalone verifier, whose
    // make-record / get-field flow checks would reject a public slot.
    let source = r"
module vault flow;
record Secret { value: i64 }
fn reveal(secret: Secret flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return secret.value;
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return reveal(Secret { value: 7 });
}
";
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(7));
    Ok(())
}

#[test]
fn record_field_access_cannot_leak_a_secret_label() -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = compile_source(
        r"
module leak flow;
record Secret { value: i64 }
fn leak(secret: Secret flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [public] effects [] authorities [] {
  return secret.value;
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
",
    ) else {
        return Err("secret record field compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );
    Ok(())
}

#[test]
fn tampered_record_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let mut wrong_fields = compile_source(RECORD_PROGRAM)?.bytecode;
    let make = wrong_fields
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::MakeRecord { .. }))
        .ok_or("compiled artifact has no make-record")?;
    let Instruction::MakeRecord { fields, .. } = make else {
        return Err("selected instruction is not a make-record".into());
    };
    fields.reverse();
    let Err(error) = verify_bytecode(&wrong_fields) else {
        return Err("tampered make-record verified".into());
    };
    assert!(error.to_string().contains("make-record"));

    let accessed = compile_source(
        r"
module geometry;
record Point { x: i64, y: i64 }
fn main() -> i64 effects [] { let p: Point = Point { x: 3, y: 4 }; return p.x; }
",
    )?;
    let mut wrong_field = accessed.bytecode.clone();
    let get = wrong_field
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::GetField { .. }))
        .ok_or("compiled artifact has no get-field")?;
    let Instruction::GetField { field } = get else {
        return Err("selected instruction is not a get-field".into());
    };
    *field = "z".to_owned();
    let Err(error) = verify_bytecode(&wrong_field) else {
        return Err("tampered get-field verified".into());
    };
    assert!(error.to_string().contains("get-field"));

    // A pushed record literal is validated directly: replacing the field
    // construction with a literal whose fields are out of canonical
    // order fails verification even though no checker ever sees it.
    let mut literal = accessed.bytecode;
    let function = literal
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeRecord { .. }))
        .ok_or("compiled main has no make-record")?;
    function.instructions.drain(make_index - 2..make_index);
    function.instructions[make_index - 2] = Instruction::Push {
        value: Value::Record {
            record_name: "Point".to_owned(),
            fields: vec![
                ("y".to_owned(), Value::I64(4)),
                ("x".to_owned(), Value::I64(3)),
            ],
        },
    };
    let Err(error) = verify_bytecode(&literal) else {
        return Err("tampered record literal verified".into());
    };
    assert!(error.to_string().contains("record value"));
    Ok(())
}

#[test]
fn record_arguments_accept_declaration_order_independent_of_sorted_order()
-> Result<(), Box<dyn std::error::Error>> {
    // The declaration lists `b` before `a`; values always store fields in
    // canonical sorted order, and conformance must compare by name.
    let source = r"
module geometry;
record Pair { b: i64, a: i64 }
fn sum(pair: Pair) -> i64 effects [] { return pair.a + pair.b; }
fn main() -> i64 effects [] { return sum(Pair { b: 2, a: 1 }); }
";
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(3));
    let artifact = compile_source(source)?;
    let accepted = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Record {
            record_name: "Pair".to_owned(),
            fields: vec![
                ("a".to_owned(), Value::I64(1)),
                ("b".to_owned(), Value::I64(2)),
            ],
        }],
        10_000,
    )?;
    assert_eq!(accepted.result, Value::I64(3));
    Ok(())
}

const TUPLE_PROGRAM: &str = r"
module pairs;
fn main() -> (i64, bool) effects [] { return (40 + 2, true); }
";

#[test]
fn tuple_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(TUPLE_PROGRAM)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(TUPLE_PROGRAM)?;
    assert_eq!(
        receipt.result,
        Value::Tuple(vec![Value::I64(42), Value::Bool(true)])
    );
    let accessed = execute_source(
        r"
module pairs;
fn swap(pair: (i64, bool)) -> (bool, i64) effects [] { return (pair.1, pair.0); }
fn main() -> i64 effects [] {
  let flipped: (bool, i64) = swap((7, false));
  return flipped.1 * 10 + 1;
}
",
    )?;
    assert_eq!(accessed.result, Value::I64(71));
    Ok(())
}

#[test]
fn tuple_equality_is_structural() -> Result<(), Box<dyn std::error::Error>> {
    let same = execute_source(
        r"
module pairs;
fn main() -> bool effects [] { return (1, (2, 3)) == (1, (2, 3)); }
",
    )?;
    assert_eq!(same.result, Value::Bool(true));
    let different = execute_source(
        r"
module pairs;
fn main() -> bool effects [] { return (1, true) != (1, false); }
",
    )?;
    assert_eq!(different.result, Value::Bool(true));
    Ok(())
}

#[test]
fn tuples_compose_with_records_enums_and_match() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r#"
module mixed;
enum Shape { Circle(i64), Origin }
record Point { x: i64, y: i64 }
record NamedPair { name: string, values: (i64, i64) }
fn describe(shape: Shape) -> (i64, bool) effects [] {
  return match shape { Shape.Circle(radius) => (radius, true), Shape.Origin => (0, false) };
}
fn main() -> i64 effects [] {
  let named: NamedPair = NamedPair { name: "p", values: (3, 4) };
  let cell: (Point, (i64, bool)) = (Point { x: 1, y: 2 }, describe(Shape.Circle(5)));
  return named.values.0 + named.values.1 + cell.0.y + cell.1.0;
}
"#,
    )?;
    assert_eq!(receipt.result, Value::I64(14));
    Ok(())
}

#[test]
fn tuple_function_arguments_are_conformance_checked() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module pairs;
fn sum(pair: (i64, i64)) -> i64 effects [] { return pair.0 + pair.1; }
fn main() -> i64 effects [] { return 0; }
";
    let artifact = compile_source(source)?;
    let accepted = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Tuple(vec![Value::I64(3), Value::I64(4)])],
        10_000,
    )?;
    assert_eq!(accepted.result, Value::I64(7));
    let wrong_element = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Tuple(vec![Value::I64(3), Value::Bool(true)])],
        10_000,
    );
    assert!(wrong_element.is_err());
    let wrong_arity = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Tuple(vec![Value::I64(3)])],
        10_000,
    );
    assert!(wrong_arity.is_err());
    // A composite element inside a tuple argument is validated against
    // its own declaration, recursively.
    let nested_source = r"
module nested;
enum Shape { Circle(i64), Origin }
fn first(pair: (Shape, i64)) -> i64 effects [] { return pair.1; }
fn main() -> i64 effects [] { return 0; }
";
    let nested = compile_source(nested_source)?;
    let bad_payload = execute_bytecode_function(
        &nested.bytecode,
        "first",
        vec![Value::Tuple(vec![
            Value::Variant {
                enum_name: "Shape".to_owned(),
                variant: "Circle".to_owned(),
                payload: vec![Value::Bool(true)],
            },
            Value::I64(9),
        ])],
        10_000,
    );
    assert!(bad_payload.is_err());
    Ok(())
}

#[test]
fn tuple_elements_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // A secret element labels the whole literal and the access alike:
    // compilation runs the standalone verifier, whose make-tuple /
    // get-index flow checks would reject a public slot.
    let source = r"
module vault flow;
fn reveal(pair: (i64, i64) flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return pair.0 + pair.1;
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return reveal((7, 8));
}
";
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(15));
    Ok(())
}

#[test]
fn tuple_access_cannot_leak_a_secret_label() -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = compile_source(
        r"
module leak flow;
fn leak(pair: (i64, i64) flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [public] effects [] authorities [] {
  return pair.0;
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
",
    ) else {
        return Err("secret tuple element compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );
    Ok(())
}

#[test]
fn tampered_tuple_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let mut wrong_count = compile_source(TUPLE_PROGRAM)?.bytecode;
    let make = wrong_count
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::MakeTuple { .. }))
        .ok_or("compiled artifact has no make-tuple")?;
    let Instruction::MakeTuple { element_count } = make else {
        return Err("selected instruction is not a make-tuple".into());
    };
    *element_count = 65;
    let Err(error) = verify_bytecode(&wrong_count) else {
        return Err("tampered make-tuple verified".into());
    };
    assert!(error.to_string().contains("make-tuple"));

    let accessed = compile_source(
        r"
module pairs;
fn main() -> i64 effects [] { let picked: (i64, bool) = (7, true); return picked.0; }
",
    )?;
    let mut wrong_index = accessed.bytecode.clone();
    let get = wrong_index
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::GetIndex { .. }))
        .ok_or("compiled artifact has no get-index")?;
    let Instruction::GetIndex { index } = get else {
        return Err("selected instruction is not a get-index".into());
    };
    *index = 5;
    let Err(error) = verify_bytecode(&wrong_index) else {
        return Err("tampered get-index verified".into());
    };
    assert!(error.to_string().contains("get-index"));

    // A pushed tuple literal is validated directly: replacing the
    // construction with a one-element literal fails verification even
    // though no checker ever sees it.
    let mut literal = accessed.bytecode;
    let function = literal
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeTuple { .. }))
        .ok_or("compiled main has no make-tuple")?;
    function.instructions.drain(make_index - 2..make_index);
    function.instructions[make_index - 2] = Instruction::Push {
        value: Value::Tuple(vec![Value::I64(7)]),
    };
    let Err(error) = verify_bytecode(&literal) else {
        return Err("tampered tuple literal verified".into());
    };
    assert!(error.to_string().contains("tuple value"));
    Ok(())
}

const ARRAY_PROGRAM: &str = r"
module cells;
fn main() -> [i64; 3] effects [] { return [40, 2, 7]; }
";

#[test]
fn array_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(ARRAY_PROGRAM)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(ARRAY_PROGRAM)?;
    assert_eq!(
        receipt.result,
        Value::Array(vec![Value::I64(40), Value::I64(2), Value::I64(7)])
    );
    let accessed = execute_source(
        r"
module cells;
fn pick(cells: [i64; 3], index: i64) -> i64 effects [] { return cells[index]; }
fn main() -> i64 effects [] {
  let values: [i64; 3] = [7, 8, 9];
  let i: i64 = 1 + 1;
  return values[0] + pick(values, 1) * 10 + values[i] * 100;
}
",
    )?;
    assert_eq!(accessed.result, Value::I64(987));
    Ok(())
}

#[test]
fn array_equality_is_structural() -> Result<(), Box<dyn std::error::Error>> {
    let same = execute_source(
        r"
module cells;
fn main() -> bool effects [] { return [[1, 2], [3, 4]] == [[1, 2], [3, 4]]; }
",
    )?;
    assert_eq!(same.result, Value::Bool(true));
    let different = execute_source(
        r"
module cells;
fn main() -> bool effects [] { return [1, 2] != [1, 3]; }
",
    )?;
    assert_eq!(different.result, Value::Bool(true));
    Ok(())
}

#[test]
fn arrays_compose_with_records_tuples_enums_and_match() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module mixed;
enum Bag { Cells([i64; 2]), Empty }
record Board { cells: [i64; 2] }
fn total(bag: Bag) -> i64 effects [] {
  return match bag { Bag.Cells(cells) => cells[0] + cells[1], Bag.Empty => 0 };
}
fn main() -> i64 effects [] {
  let board: Board = Board { cells: [3, 4] };
  let pair: ([i64; 2], i64) = ([5, 6], total(Bag.Cells([7, 8])));
  return board.cells[0] + board.cells[1] + pair.0[1] + pair.1;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(28));
    Ok(())
}

#[test]
fn array_function_arguments_are_conformance_checked() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module cells;
fn sum(cells: [i64; 3]) -> i64 effects [] { return cells[0] + cells[1] + cells[2]; }
fn main() -> i64 effects [] { return 0; }
";
    let artifact = compile_source(source)?;
    let accepted = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Array(vec![
            Value::I64(3),
            Value::I64(4),
            Value::I64(5),
        ])],
        10_000,
    )?;
    assert_eq!(accepted.result, Value::I64(12));
    let wrong_element = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Array(vec![
            Value::I64(3),
            Value::Bool(true),
            Value::I64(5),
        ])],
        10_000,
    );
    assert!(wrong_element.is_err());
    let wrong_length = execute_bytecode_function(
        &artifact.bytecode,
        "sum",
        vec![Value::Array(vec![Value::I64(3), Value::I64(4)])],
        10_000,
    );
    assert!(wrong_length.is_err());
    // A composite element inside an array argument is validated against
    // its own declaration, recursively.
    let nested_source = r"
module nested;
enum Shape { Circle(i64), Origin }
fn first(cells: [Shape; 1]) -> i64 effects [] { return 9; }
fn main() -> i64 effects [] { return 0; }
";
    let nested = compile_source(nested_source)?;
    let bad_payload = execute_bytecode_function(
        &nested.bytecode,
        "first",
        vec![Value::Array(vec![Value::Variant {
            enum_name: "Shape".to_owned(),
            variant: "Circle".to_owned(),
            payload: vec![Value::Bool(true)],
        }])],
        10_000,
    );
    assert!(bad_payload.is_err());
    Ok(())
}

#[test]
fn array_elements_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // A secret element labels the whole literal and the access alike:
    // compilation runs the standalone verifier, whose make-array /
    // get-element flow checks would reject a public slot.
    let source = r"
module vault flow;
fn reveal(cells: [i64; 2] flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return cells[0] + cells[1];
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return reveal([7, 8]);
}
";
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(15));
    Ok(())
}

#[test]
fn array_access_cannot_leak_a_secret_label() -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = compile_source(
        r"
module leak flow;
fn leak(cells: [i64; 2] flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [public] effects [] authorities [] {
  return cells[0];
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
",
    ) else {
        return Err("secret array element compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );
    Ok(())
}

#[test]
fn array_index_out_of_range_fails_closed() {
    let too_far = execute_source(
        r"
module cells;
fn main() -> i64 effects [] { let values: [i64; 3] = [7, 8, 9]; return values[3]; }
",
    );
    assert!(too_far.is_err());
    let negative = execute_source(
        r"
module cells;
fn main() -> i64 effects [] { let values: [i64; 3] = [7, 8, 9]; return values[0 - 1]; }
",
    );
    assert!(negative.is_err());
}

const SLICE_PROGRAM: &str = r"
module slices;
fn head_sum(view: slice[i64; 4], count: i64) -> i64 effects [] { return view[0] * 100 + view[1] * 10 + view[count - 1]; }
fn main() -> i64 effects [] {
  let values: [i64; 4] = [7, 8, 9, 10];
  let view: slice[i64; 4] = slice(values, 3);
  let shorter: slice[i64; 4] = slice(view, 2);
  let empty: slice[i64; 4] = slice(values, 0);
  return len(view) * 1000 + head_sum(view, len(view)) + len(shorter) * 10 + len(empty) + shorter[1];
}
";

#[test]
fn slice_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(SLICE_PROGRAM)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(SLICE_PROGRAM)?;
    assert_eq!(receipt.result, Value::I64(3817));
    let returned = execute_source(
        r"
module slices;
fn main() -> slice[i64; 3] effects [] { return slice([40, 2, 7], 2); }
",
    )?;
    assert_eq!(
        returned.result,
        Value::Slice(vec![Value::I64(40), Value::I64(2)])
    );
    Ok(())
}

#[test]
fn slice_equality_is_structural() -> Result<(), Box<dyn std::error::Error>> {
    let same = execute_source(
        r"
module slices;
fn main() -> bool effects [] { return slice([1, 2, 3], 2) == slice([1, 2, 9], 2); }
",
    )?;
    assert_eq!(same.result, Value::Bool(true));
    let different = execute_source(
        r"
module slices;
fn main() -> bool effects [] { return slice([1, 2, 3], 2) != slice([1, 2, 3], 3); }
",
    )?;
    assert_eq!(different.result, Value::Bool(true));
    Ok(())
}

#[test]
fn slices_compose_with_records_tuples_enums_and_match() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module mixed;
enum Bag { View(slice[i64; 2]), Empty }
record Board { view: slice[i64; 2] }
fn total(bag: Bag) -> i64 effects [] {
  return match bag { Bag.View(part) => part[0] + part[1], Bag.Empty => 0 };
}
fn main() -> i64 effects [] {
  let board: Board = Board { view: slice([3, 4], 2) };
  let pair: (slice[i64; 2], i64) = (slice([5, 6], 1), total(Bag.View(slice([7, 8], 2))));
  return board.view[0] + board.view[1] + pair.0[0] + pair.1 + len(pair.0);
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(28));
    Ok(())
}

#[test]
fn slice_function_arguments_are_conformance_checked() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module slices;
fn head(view: slice[i64; 3]) -> i64 effects [] { return len(view) * 10 + view[0]; }
fn main() -> i64 effects [] { return 0; }
";
    let artifact = compile_source(source)?;
    let accepted = execute_bytecode_function(
        &artifact.bytecode,
        "head",
        vec![Value::Slice(vec![Value::I64(3), Value::I64(4)])],
        10_000,
    )?;
    assert_eq!(accepted.result, Value::I64(23));
    let wrong_element = execute_bytecode_function(
        &artifact.bytecode,
        "head",
        vec![Value::Slice(vec![Value::I64(3), Value::Bool(true)])],
        10_000,
    );
    assert!(wrong_element.is_err());
    // A run-time length past the declared maximum is rejected, even
    // though every element matches.
    let too_long = execute_bytecode_function(
        &artifact.bytecode,
        "head",
        vec![Value::Slice(vec![
            Value::I64(3),
            Value::I64(4),
            Value::I64(5),
            Value::I64(6),
        ])],
        10_000,
    );
    assert!(too_long.is_err());
    // A composite element inside a slice argument is validated
    // against its own declaration, recursively.
    let nested_source = r"
module nested;
enum Shape { Circle(i64), Origin }
fn first(view: slice[Shape; 1]) -> i64 effects [] { return 9; }
fn main() -> i64 effects [] { return 0; }
";
    let nested = compile_source(nested_source)?;
    let bad_payload = execute_bytecode_function(
        &nested.bytecode,
        "first",
        vec![Value::Slice(vec![Value::Variant {
            enum_name: "Shape".to_owned(),
            variant: "Circle".to_owned(),
            payload: vec![Value::Bool(true)],
        }])],
        10_000,
    );
    assert!(bad_payload.is_err());
    Ok(())
}

#[test]
fn slice_elements_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // A secret slice labels its elements and its length alike:
    // compilation runs the standalone verifier, whose make-slice /
    // slice-length / get-element flow checks would reject a public
    // slot.
    let source = r"
module vault flow;
fn reveal(view: slice[i64; 2] flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return view[0] + len(view);
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return reveal(slice([7, 8], 2));
}
";
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(9));
    Ok(())
}

#[test]
fn slice_length_cannot_leak_a_secret_label() -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = compile_source(
        r"
module leak flow;
fn leak(view: slice[i64; 2] flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [public] effects [] authorities [] {
  return len(view);
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
",
    ) else {
        return Err("secret slice length compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );
    Ok(())
}

#[test]
fn slice_bounds_fail_closed() {
    // An index at the run-time length is out of range, even though
    // the base array is longer.
    let at_length = execute_source(
        r"
module slices;
fn main() -> i64 effects [] { let view: slice[i64; 3] = slice([7, 8, 9], 2); return view[2]; }
",
    );
    assert!(at_length.is_err());
    let negative_index = execute_source(
        r"
module slices;
fn main() -> i64 effects [] { let view: slice[i64; 3] = slice([7, 8, 9], 2); return view[0 - 1]; }
",
    );
    assert!(negative_index.is_err());
    // A construction length past the base's run-time length fails.
    let too_long = execute_source(
        r"
module slices;
fn main() -> i64 effects [] { let view: slice[i64; 2] = slice([7, 8], 3); return view[0]; }
",
    );
    assert!(too_long.is_err());
    let negative_length = execute_source(
        r"
module slices;
fn main() -> i64 effects [] { let view: slice[i64; 2] = slice([7, 8], 0 - 1); return view[0]; }
",
    );
    assert!(negative_length.is_err());
}

#[test]
fn tampered_slice_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    // A non-integer construction length: the verifier rejects
    // make-slice by its length operand.
    let mut bad_length = compile_source(
        r"
module slices;
fn main() -> i64 effects [] { let view: slice[i64; 2] = slice([7, 8], 2); return view[0]; }
",
    )?
    .bytecode;
    let function = bad_length
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeSlice))
        .ok_or("compiled main has no make-slice")?;
    function.instructions[make_index - 1] = Instruction::Push {
        value: Value::Bool(true),
    };
    let Err(error) = verify_bytecode(&bad_length) else {
        return Err("make-slice over a boolean length verified".into());
    };
    assert!(error.to_string().contains("slice length"));

    // A pushed slice literal is validated directly: replacing the
    // whole construction with a heterogeneous literal fails
    // verification even though no checker ever sees it.
    let mut literal = compile_source(
        r"
module slices;
fn main() -> i64 effects [] { let view: slice[i64; 2] = slice([7, 8], 2); return view[0]; }
",
    )?
    .bytecode;
    let function = literal
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeSlice))
        .ok_or("compiled main has no make-slice")?;
    function.instructions.splice(
        make_index - 4..=make_index,
        [Instruction::Push {
            value: Value::Slice(vec![Value::I64(7), Value::Bool(true)]),
        }],
    );
    let Err(error) = verify_bytecode(&literal) else {
        return Err("tampered slice literal verified".into());
    };
    assert!(error.to_string().contains("slice value"));

    // Dropping the construction leaves `slice-length` over an array:
    // the verifier rejects it by name.
    let mut no_slice = compile_source(
        r"
module slices;
fn main() -> i64 effects [] { return len(slice([7, 8], 2)); }
",
    )?
    .bytecode;
    let function = no_slice
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeSlice))
        .ok_or("compiled main has no make-slice")?;
    function.instructions[make_index] = Instruction::Pop;
    let Err(error) = verify_bytecode(&no_slice) else {
        return Err("slice-length over an array verified".into());
    };
    assert!(error.to_string().contains("slice-length"));
    Ok(())
}

#[test]
fn tampered_slice_operands_fail_verification() -> Result<(), Box<dyn std::error::Error>> {
    // Dropping the array construction leaves `make-slice` over an
    // integer element: the verifier rejects it by name.
    let mut no_array = compile_source(
        r"
module slices;
fn main() -> i64 effects [] { return len(slice([7, 8], 2)); }
",
    )?
    .bytecode;
    let function = no_array
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let array_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeArray { .. }))
        .ok_or("compiled main has no make-array")?;
    function.instructions[array_index] = Instruction::Pop;
    let Err(error) = verify_bytecode(&no_array) else {
        return Err("make-slice over an integer verified".into());
    };
    assert!(error.to_string().contains("make-slice"));

    // Replacing the whole construction and access base with the
    // length integer leaves `get-element` over an integer: the
    // verifier rejects it by name.
    let mut no_base = compile_source(
        r"
module slices;
fn main() -> i64 effects [] { return slice([7, 8], 2)[0]; }
",
    )?
    .bytecode;
    let function = no_base
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeSlice))
        .ok_or("compiled main has no make-slice")?;
    function.instructions.splice(
        make_index - 4..=make_index,
        [Instruction::Push {
            value: Value::I64(2),
        }],
    );
    let Err(error) = verify_bytecode(&no_base) else {
        return Err("get-element over an integer verified".into());
    };
    assert!(error.to_string().contains("get-element"));
    Ok(())
}

#[test]
fn tampered_array_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let mut wrong_count = compile_source(ARRAY_PROGRAM)?.bytecode;
    let make = wrong_count
        .functions
        .iter_mut()
        .flat_map(|function| function.instructions.iter_mut())
        .find(|instruction| matches!(instruction, Instruction::MakeArray { .. }))
        .ok_or("compiled artifact has no make-array")?;
    let Instruction::MakeArray { element_count } = make else {
        return Err("selected instruction is not a make-array".into());
    };
    *element_count = 65;
    let Err(error) = verify_bytecode(&wrong_count) else {
        return Err("tampered make-array verified".into());
    };
    assert!(error.to_string().contains("make-array"));

    // A pushed array literal is validated directly: replacing the
    // construction with a heterogeneous literal fails verification even
    // though no checker ever sees it.
    let accessed = compile_source(
        r"
module cells;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8]; return values[0]; }
",
    )?;
    let mut literal = accessed.bytecode.clone();
    let function = literal
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeArray { .. }))
        .ok_or("compiled main has no make-array")?;
    function.instructions.drain(make_index - 2..make_index);
    function.instructions[make_index - 2] = Instruction::Push {
        value: Value::Array(vec![Value::I64(7), Value::Bool(true)]),
    };
    let Err(error) = verify_bytecode(&literal) else {
        return Err("tampered array literal verified".into());
    };
    assert!(error.to_string().contains("array value"));

    // Dropping the construction leaves `get-element` over an integer:
    // the verifier rejects it by name.
    let mut no_array = compile_source(
        r"
module cells;
fn main() -> i64 effects [] { return [7, 8][0]; }
",
    )?
    .bytecode;
    let function = no_array
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeArray { .. }))
        .ok_or("compiled main has no make-array")?;
    function.instructions[make_index] = Instruction::Pop;
    let Err(error) = verify_bytecode(&no_array) else {
        return Err("get-element over a non-array verified".into());
    };
    assert!(error.to_string().contains("get-element"));
    Ok(())
}

const BYTES_PROGRAM: &str = r#"
module blobs;
fn weigh(data: bytes, count: i64) -> i64 effects [] { return data[0] * 100 + data[1] * 10 + data[count - 1]; }
fn main() -> i64 effects [] {
  let data: bytes = bytes("hola");
  let raw: bytes = b"\xff\x00A";
  return len(data) * 1000 + weigh(data, len(data)) + raw[0] + raw[2];
}
"#;

#[test]
fn bytes_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(BYTES_PROGRAM)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(BYTES_PROGRAM)?;
    assert_eq!(receipt.result, Value::I64(15927));
    let returned_bytes = execute_source(
        r#"
module blobs;
fn main() -> bytes effects [] { return bytes("hi"); }
"#,
    )?;
    assert_eq!(returned_bytes.result, Value::Bytes(vec![104, 105]));
    // A multi-byte UTF-8 sequence decodes to its scalar text.
    let returned_text = execute_source(
        r#"
module blobs;
fn main() -> string effects [] { return string(b"\xc3\xa9"); }
"#,
    )?;
    assert_eq!(returned_text.result, Value::String("é".to_owned()));
    Ok(())
}

#[test]
fn bytes_equality_is_structural() -> Result<(), Box<dyn std::error::Error>> {
    let same = execute_source(
        r#"
module blobs;
fn main() -> bool effects [] { return bytes("ab") == b"ab"; }
"#,
    )?;
    assert_eq!(same.result, Value::Bool(true));
    let different = execute_source(
        r#"
module blobs;
fn main() -> bool effects [] { return b"ab" != b"ac" && bytes("á") == b"\xc3\xa1"; }
"#,
    )?;
    assert_eq!(different.result, Value::Bool(true));
    Ok(())
}

#[test]
fn bytes_compose_with_records_tuples_enums_and_match() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r#"
module mixed;
enum Wrap { Raw(bytes), Empty }
record Packet { data: bytes }
fn total(wrap: Wrap) -> i64 effects [] {
  return match wrap { Wrap.Raw(part) => part[0] + len(part), Wrap.Empty => 0 };
}
fn main() -> i64 effects [] {
  let packet: Packet = Packet { data: b"\x05\x06" };
  let pair: (bytes, i64) = (bytes("ab"), total(Wrap.Raw(b"\x07")));
  return packet.data[0] + packet.data[1] + pair.1 + len(pair.0) + pair.0[1];
}
"#,
    )?;
    assert_eq!(receipt.result, Value::I64(119));
    Ok(())
}

#[test]
fn bytes_function_arguments_are_conformance_checked() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module blobs;
fn first(data: bytes) -> i64 effects [] { return len(data) * 10 + data[0]; }
fn main() -> i64 effects [] { return 0; }
";
    let artifact = compile_source(source)?;
    let accepted = execute_bytecode_function(
        &artifact.bytecode,
        "first",
        vec![Value::Bytes(vec![3, 4])],
        10_000,
    )?;
    assert_eq!(accepted.result, Value::I64(23));
    // A string is not bytes at the dynamic boundary either.
    let wrong_type = execute_bytecode_function(
        &artifact.bytecode,
        "first",
        vec![Value::String("ab".to_owned())],
        10_000,
    );
    assert!(wrong_type.is_err());
    // Bytes nested inside a record argument are matched against the
    // declared field type.
    let nested_source = r"
module nested;
record Packet { data: bytes }
fn size(packet: Packet) -> i64 effects [] { return len(packet.data); }
fn main() -> i64 effects [] { return 0; }
";
    let nested = compile_source(nested_source)?;
    let accepted_nested = execute_bytecode_function(
        &nested.bytecode,
        "size",
        vec![Value::Record {
            record_name: "Packet".to_owned(),
            fields: vec![("data".to_owned(), Value::Bytes(vec![1, 2, 3]))],
        }],
        10_000,
    )?;
    assert_eq!(accepted_nested.result, Value::I64(3));
    let bad_field = execute_bytecode_function(
        &nested.bytecode,
        "size",
        vec![Value::Record {
            record_name: "Packet".to_owned(),
            fields: vec![("data".to_owned(), Value::I64(3))],
        }],
        10_000,
    );
    assert!(bad_field.is_err());
    Ok(())
}

#[test]
fn bytes_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // Secret bytes label their elements and their length alike:
    // compilation runs the standalone verifier, whose get-element /
    // slice-length flow checks would reject a public slot.
    let source = r#"
module vault flow;
fn reveal(data: bytes flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return data[0] + len(data);
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return reveal(b"\x07\x08");
}
"#;
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(9));
    Ok(())
}

#[test]
fn bytes_conversions_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // The label crosses the bytes/text boundary with the value: a
    // secret string stays secret as bytes and as decoded text.
    let source = r#"
module vault flow;
fn roundtrip(text: string flow [secret, tenant:agent_a, purpose:geo]) -> string flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return string(bytes(text));
}
fn main() -> string flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return roundtrip("classified");
}
"#;
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::String("classified".to_owned()));
    Ok(())
}

#[test]
fn bytes_cannot_leak_a_secret_label() -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = compile_source(
        r"
module leak flow;
fn leak(data: bytes flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [public] effects [] authorities [] {
  return len(data);
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
",
    ) else {
        return Err("secret bytes length compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );

    let Err(error) = compile_source(
        r"
module leak flow;
fn leak(data: bytes flow [secret, tenant:agent_a, purpose:geo]) -> string flow [public] effects [] authorities [] {
  return string(data);
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
",
    ) else {
        return Err("secret bytes decoded into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("decode leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );
    Ok(())
}

#[test]
fn bytes_bounds_fail_closed() {
    let at_length = execute_source(
        r#"
module blobs;
fn main() -> i64 effects [] { let data: bytes = b"ab"; return data[2]; }
"#,
    );
    assert!(at_length.is_err());
    let negative_index = execute_source(
        r#"
module blobs;
fn main() -> i64 effects [] { let data: bytes = b"ab"; return data[0 - 1]; }
"#,
    );
    assert!(negative_index.is_err());
}

#[test]
fn invalid_utf8_decode_fails_closed() {
    // A lone 0xFF byte is never valid UTF-8.
    let lone = execute_source(
        r#"
module blobs;
fn main() -> string effects [] { return string(b"\xff"); }
"#,
    );
    assert!(lone.is_err());
    // A truncated two-byte sequence fails too: no lossy replacement.
    let truncated = execute_source(
        r#"
module blobs;
fn main() -> string effects [] { return string(b"\xc3"); }
"#,
    );
    assert!(truncated.is_err());
    // An overlong encoding of an ASCII character is invalid UTF-8.
    let overlong = execute_source(
        r#"
module blobs;
fn main() -> string effects [] { return string(b"\xc0\xaf"); }
"#,
    );
    assert!(overlong.is_err());
}

#[test]
fn tampered_bytes_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    // An integer where the string belongs: the verifier rejects
    // encode-bytes by its operand.
    let mut bad_encode = compile_source(
        r#"
module blobs;
fn main() -> bytes effects [] { return bytes("a"); }
"#,
    )?
    .bytecode;
    let function = bad_encode
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let encode_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::EncodeBytes))
        .ok_or("compiled main has no encode-bytes")?;
    function.instructions[encode_index - 1] = Instruction::Push {
        value: Value::I64(7),
    };
    let Err(error) = verify_bytecode(&bad_encode) else {
        return Err("encode-bytes over an integer verified".into());
    };
    assert!(error.to_string().contains("bytes encoding"));

    // A string where the bytes belong: the verifier rejects
    // decode-text by its operand.
    let mut bad_decode = compile_source(
        r#"
module blobs;
fn main() -> string effects [] { return string(b"a"); }
"#,
    )?
    .bytecode;
    let function = bad_decode
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let decode_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::DecodeText))
        .ok_or("compiled main has no decode-text")?;
    function.instructions[decode_index - 1] = Instruction::Push {
        value: Value::String("a".to_owned()),
    };
    let Err(error) = verify_bytecode(&bad_decode) else {
        return Err("decode-text over a string verified".into());
    };
    assert!(error.to_string().contains("text decoding"));
    Ok(())
}

#[test]
fn tampered_bytes_operands_fail_verification() -> Result<(), Box<dyn std::error::Error>> {
    // A boolean index over a bytes base: the verifier rejects
    // get-element by its index operand.
    let mut bad_index = compile_source(
        r#"
module blobs;
fn main() -> i64 effects [] { return b"ab"[1]; }
"#,
    )?
    .bytecode;
    let function = bad_index
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let element_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::GetElement))
        .ok_or("compiled main has no get-element")?;
    function.instructions[element_index - 1] = Instruction::Push {
        value: Value::Bool(true),
    };
    let Err(error) = verify_bytecode(&bad_index) else {
        return Err("get-element over bytes with a boolean index verified".into());
    };
    assert!(error.to_string().contains("array index"));

    // Replacing the bytes base with an integer leaves slice-length
    // over an integer: the verifier rejects it by name.
    let mut no_bytes = compile_source(
        r#"
module blobs;
fn main() -> i64 effects [] { return len(b"abc"); }
"#,
    )?
    .bytecode;
    let function = no_bytes
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let length_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::SliceLength))
        .ok_or("compiled main has no slice-length")?;
    function.instructions[length_index - 1] = Instruction::Push {
        value: Value::I64(3),
    };
    let Err(error) = verify_bytecode(&no_bytes) else {
        return Err("slice-length over an integer verified".into());
    };
    assert!(error.to_string().contains("slice-length"));
    Ok(())
}

const MAP_PROGRAM: &str = r#"
module scores;
fn main() -> i64 effects [] {
  let table: map[string; i64; 4] = { "luis" => 5, "ana" => 3, "zoe" => 8, "max" => 1 };
  let bonus: map[i64; i64; 3] = { 30 => 1, 10 => 2, 20 => 3 };
  let by_flag: map[bool; i64; 2] = { true => 100, false => 7 };
  let total: i64 = table["ana"] * 1000 + table["luis"] * 100 + table["zoe"] * 10 + table["max"];
  let picked: i64 = bonus[10] * 100 + bonus[20] * 10 + bonus[30];
  let member: i64 = by_flag[contains(table, "ana")] + by_flag[contains(table, "rex")] * 10;
  return total + picked + member;
}
"#;

#[test]
fn map_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(MAP_PROGRAM)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(MAP_PROGRAM)?;
    assert_eq!(receipt.result, Value::I64(3982));
    // A returned map stores its entries in canonical key order,
    // whatever order the literal wrote them in.
    let returned_map = execute_source(
        r#"
module scores;
fn main() -> map[string; i64; 2] effects [] { return { "b" => 2, "a" => 1 }; }
"#,
    )?;
    assert_eq!(
        returned_map.result,
        Value::Map(vec![
            (Value::String("a".to_owned()), Value::I64(1)),
            (Value::String("b".to_owned()), Value::I64(2)),
        ])
    );
    Ok(())
}

#[test]
fn map_equality_is_structural() -> Result<(), Box<dyn std::error::Error>> {
    // Source order does not matter: the canonical entry order does.
    let same = execute_source(
        r#"
module scores;
fn main() -> bool effects [] { return { "b" => 2, "a" => 1 } == { "a" => 1, "b" => 2 }; }
"#,
    )?;
    assert_eq!(same.result, Value::Bool(true));
    let different = execute_source(
        r#"
module scores;
fn main() -> bool effects [] { return { "a" => 1, "b" => 2 } != { "a" => 1, "b" => 3 }; }
"#,
    )?;
    assert_eq!(different.result, Value::Bool(true));
    Ok(())
}

#[test]
fn maps_compose_with_records_tuples_enums_and_match() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r#"
module mixed;
enum Wrap { Scores(map[string; i64; 2]), Empty }
record Board { table: map[string; i64; 2] }
fn total(wrap: Wrap) -> i64 effects [] {
  return match wrap { Wrap.Scores(part) => part["a"] + part["b"], Wrap.Empty => 0 };
}
fn main() -> i64 effects [] {
  let board: Board = Board { table: { "x" => 4, "y" => 5 } };
  let pair: (map[i64; string; 2], i64) = ({ 1 => "one", 2 => "two" }, total(Wrap.Scores({ "a" => 10, "b" => 20 })));
  return board.table["x"] * 100 + board.table["y"] * 10 + pair.1 + len(bytes(pair.0[2]));
}
"#,
    )?;
    assert_eq!(receipt.result, Value::I64(483));
    Ok(())
}

#[test]
fn map_function_arguments_are_conformance_checked() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module scores;
fn lookup(table: map[string; i64; 4], name: string) -> i64 effects [] { return table[name]; }
fn main() -> i64 effects [] { return 0; }
";
    let artifact = compile_source(source)?;
    let accepted = execute_bytecode_function(
        &artifact.bytecode,
        "lookup",
        vec![
            Value::Map(vec![
                (Value::String("ana".to_owned()), Value::I64(3)),
                (Value::String("luis".to_owned()), Value::I64(5)),
            ]),
            Value::String("luis".to_owned()),
        ],
        10_000,
    )?;
    assert_eq!(accepted.result, Value::I64(5));
    // A map over the declared capacity is rejected at the boundary.
    let over_capacity = execute_bytecode_function(
        &artifact.bytecode,
        "lookup",
        vec![
            Value::Map(vec![
                (Value::String("a".to_owned()), Value::I64(1)),
                (Value::String("b".to_owned()), Value::I64(2)),
                (Value::String("c".to_owned()), Value::I64(3)),
                (Value::String("d".to_owned()), Value::I64(4)),
                (Value::String("e".to_owned()), Value::I64(5)),
            ]),
            Value::String("a".to_owned()),
        ],
        10_000,
    );
    assert!(over_capacity.is_err());
    // Keys of the wrong type are rejected at the boundary.
    let wrong_keys = execute_bytecode_function(
        &artifact.bytecode,
        "lookup",
        vec![
            Value::Map(vec![(Value::I64(1), Value::I64(1))]),
            Value::String("a".to_owned()),
        ],
        10_000,
    );
    assert!(wrong_keys.is_err());
    // A map nested inside a record argument is matched against the
    // declared field type.
    let nested_source = r#"
module nested;
record Board { table: map[string; i64; 2] }
fn pick(board: Board) -> i64 effects [] { return board.table["x"]; }
fn main() -> i64 effects [] { return 0; }
"#;
    let nested = compile_source(nested_source)?;
    let accepted_nested = execute_bytecode_function(
        &nested.bytecode,
        "pick",
        vec![Value::Record {
            record_name: "Board".to_owned(),
            fields: vec![(
                "table".to_owned(),
                Value::Map(vec![(Value::String("x".to_owned()), Value::I64(9))]),
            )],
        }],
        10_000,
    )?;
    assert_eq!(accepted_nested.result, Value::I64(9));
    let bad_field = execute_bytecode_function(
        &nested.bytecode,
        "pick",
        vec![Value::Record {
            record_name: "Board".to_owned(),
            fields: vec![("table".to_owned(), Value::I64(3))],
        }],
        10_000,
    );
    assert!(bad_field.is_err());
    Ok(())
}

#[test]
fn maps_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // A secret map labels its lookups and its membership alike:
    // compilation runs the standalone verifier, whose get-element /
    // map-contains flow checks would reject a public slot.
    let source = r#"
module vault flow;
fn reveal(table: map[string; i64; 2] flow [secret, tenant:agent_a, purpose:geo], name: string flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return table[name];
}
fn probe(table: map[string; i64; 2] flow [secret, tenant:agent_a, purpose:geo], name: string flow [secret, tenant:agent_a, purpose:geo]) -> bool flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return contains(table, name);
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return reveal({ "ana" => 3, "luis" => 5 }, "ana");
}
"#;
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(3));
    Ok(())
}

#[test]
fn maps_cannot_leak_a_secret_label() -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = compile_source(
        r#"
module leak flow;
fn leak(table: map[string; i64; 2] flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [public] effects [] authorities [] {
  return table["ana"];
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
"#,
    ) else {
        return Err("secret map lookup compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );

    let Err(error) = compile_source(
        r#"
module leak flow;
fn leak(table: map[string; i64; 2] flow [secret, tenant:agent_a, purpose:geo]) -> bool flow [public] effects [] authorities [] {
  return contains(table, "ana");
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
"#,
    ) else {
        return Err("secret map membership compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("membership leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );
    Ok(())
}

#[test]
fn map_failures_fail_closed() {
    // An absent key is a run-time error, never a silent default.
    let absent = execute_source(
        r#"
module scores;
fn main() -> i64 effects [] { let table: map[string; i64; 2] = { "a" => 1, "b" => 2 }; return table["rex"]; }
"#,
    );
    assert!(absent.is_err());
    // Two entries whose dynamic keys collide fail closed at
    // construction: no silent last-wins overwrite.
    let duplicate = execute_source(
        r#"
module scores;
fn key() -> string effects [] { return "a"; }
fn main() -> i64 effects [] { let table: map[string; i64; 2] = { key() => 1, key() => 2 }; return table["a"]; }
"#,
    );
    assert!(duplicate.is_err());
}

#[test]
fn tampered_map_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    // A boolean where the second string key belongs: the verifier
    // rejects make-map by its key operands.
    let mut bad_keys = compile_source(
        r#"
module scores;
fn main() -> map[string; i64; 2] effects [] { return { "a" => 1, "b" => 2 }; }
"#,
    )?
    .bytecode;
    let function = bad_keys
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeMap { .. }))
        .ok_or("compiled main has no make-map")?;
    function.instructions[make_index - 2] = Instruction::Push {
        value: Value::Bool(true),
    };
    let Err(error) = verify_bytecode(&bad_keys) else {
        return Err("make-map over mixed key types verified".into());
    };
    assert!(error.to_string().contains("make-map"));

    // An entry count outside the bound: the verifier rejects
    // make-map by its operand.
    let mut bad_count = compile_source(
        r#"
module scores;
fn main() -> map[string; i64; 1] effects [] { return { "a" => 1 }; }
"#,
    )?
    .bytecode;
    let function = bad_count
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeMap { .. }))
        .ok_or("compiled main has no make-map")?;
    function.instructions[make_index] = Instruction::MakeMap { entry_count: 65 };
    let Err(error) = verify_bytecode(&bad_count) else {
        return Err("make-map with an entry count of 65 verified".into());
    };
    assert!(error.to_string().contains("make-map entry count"));

    // Membership over an integer base: the verifier rejects
    // map-contains by its base operand.
    let mut bad_contains = compile_source(
        r#"
module scores;
fn main() -> bool effects [] { return contains({ "a" => 1 }, "a"); }
"#,
    )?
    .bytecode;
    let function = bad_contains
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let contains_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MapContains))
        .ok_or("compiled main has no map-contains")?;
    // Replace the whole literal construction (push key, push value,
    // make-map) with a single integer push.
    function.instructions.drain(..contains_index - 1);
    function.instructions.insert(
        0,
        Instruction::Push {
            value: Value::I64(7),
        },
    );
    let Err(error) = verify_bytecode(&bad_contains) else {
        return Err("map-contains over an integer verified".into());
    };
    assert!(error.to_string().contains("map-contains"));
    Ok(())
}

#[test]
fn tampered_map_operands_fail_verification() -> Result<(), Box<dyn std::error::Error>> {
    // A wrong key over a map base: the verifier rejects get-element
    // by its key operand.
    let mut bad_lookup = compile_source(
        r#"
module scores;
fn main() -> i64 effects [] { return { "a" => 1 }["a"]; }
"#,
    )?
    .bytecode;
    let function = bad_lookup
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let element_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::GetElement))
        .ok_or("compiled main has no get-element")?;
    function.instructions[element_index - 1] = Instruction::Push {
        value: Value::Bool(true),
    };
    let Err(error) = verify_bytecode(&bad_lookup) else {
        return Err("get-element over a map with a boolean key verified".into());
    };
    assert!(error.to_string().contains("map key"));

    // A pushed map literal out of canonical key order: the verifier
    // rejects the literal as one tree.
    let mut bad_push = compile_source(
        r"
module scores;
fn main() -> i64 effects [] { return 0; }
",
    )?
    .bytecode;
    let function = bad_push
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    function.instructions[0] = Instruction::Push {
        value: Value::Map(vec![
            (Value::String("b".to_owned()), Value::I64(2)),
            (Value::String("a".to_owned()), Value::I64(1)),
        ]),
    };
    let Err(error) = verify_bytecode(&bad_push) else {
        return Err("pushed map literal out of canonical order verified".into());
    };
    assert!(error.to_string().contains("canonical key order"));
    Ok(())
}

const SET_PROGRAM: &str = r#"
module numbers;
fn main() -> i64 effects [] {
  let values: set[i64; 4] = { 30, 10, 40, 20 };
  let names: set[string; 3] = { "zoe", "ana", "max" };
  let flags: set[bool; 2] = { true, false };
  let by_flag: map[bool; i64; 2] = { true => 100, false => 7 };
  let a: i64 = by_flag[contains(values, 10)] * 1000;
  let b: i64 = by_flag[contains(names, "rex")] * 100;
  let c: i64 = by_flag[contains(flags, true)] * 10;
  let d: i64 = by_flag[contains(values, 99)];
  return a + b + c + d;
}
"#;

#[test]
fn set_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(SET_PROGRAM)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(SET_PROGRAM)?;
    assert_eq!(receipt.result, Value::I64(101_707));
    // A returned set stores its elements in canonical order,
    // whatever order the literal wrote them in.
    let returned_set = execute_source(
        r#"
module numbers;
fn main() -> set[string; 3] effects [] { return { "b", "a", "c" }; }
"#,
    )?;
    assert_eq!(
        returned_set.result,
        Value::Set(vec![
            Value::String("a".to_owned()),
            Value::String("b".to_owned()),
            Value::String("c".to_owned()),
        ])
    );
    Ok(())
}

#[test]
fn set_equality_is_structural() -> Result<(), Box<dyn std::error::Error>> {
    // Source order does not matter: the canonical element order does.
    let same = execute_source(
        r"
module numbers;
fn main() -> bool effects [] { return { 2, 1 } == { 1, 2 }; }
",
    )?;
    assert_eq!(same.result, Value::Bool(true));
    let different = execute_source(
        r"
module numbers;
fn main() -> bool effects [] { return { 1, 2 } != { 1, 3 }; }
",
    )?;
    assert_eq!(different.result, Value::Bool(true));
    Ok(())
}

#[test]
fn sets_compose_with_records_tuples_enums_and_match() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r#"
module mixed;
enum Wrap { Values(set[i64; 2]), Empty }
record Bag { values: set[i64; 2] }
fn total(wrap: Wrap) -> i64 effects [] {
  let by_flag: map[bool; i64; 2] = { true => 30, false => 0 };
  return match wrap { Wrap.Values(part) => by_flag[contains(part, 4)] + by_flag[contains(part, 9)], Wrap.Empty => 0 };
}
fn main() -> i64 effects [] {
  let bag: Bag = Bag { values: { 4, 5 } };
  let pair: (set[string; 2], i64) = ({ "one", "two" }, total(Wrap.Values({ 4, 9 })));
  let by_flag: map[bool; i64; 2] = { true => 100, false => 0 };
  return by_flag[contains(bag.values, 4)] * 4 + by_flag[contains(pair.0, "two")] + pair.1;
}
"#,
    )?;
    assert_eq!(receipt.result, Value::I64(560));
    Ok(())
}

#[test]
fn set_function_arguments_are_conformance_checked() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module numbers;
fn has(values: set[i64; 4], needle: i64) -> bool effects [] { return contains(values, needle); }
fn main() -> i64 effects [] { return 0; }
";
    let artifact = compile_source(source)?;
    let accepted = execute_bytecode_function(
        &artifact.bytecode,
        "has",
        vec![
            Value::Set(vec![Value::I64(3), Value::I64(5)]),
            Value::I64(5),
        ],
        10_000,
    )?;
    assert_eq!(accepted.result, Value::Bool(true));
    // A set over the declared capacity is rejected at the boundary.
    let over_capacity = execute_bytecode_function(
        &artifact.bytecode,
        "has",
        vec![
            Value::Set(vec![
                Value::I64(1),
                Value::I64(2),
                Value::I64(3),
                Value::I64(4),
                Value::I64(5),
            ]),
            Value::I64(1),
        ],
        10_000,
    );
    assert!(over_capacity.is_err());
    // Elements of the wrong type are rejected at the boundary.
    let wrong_elements = execute_bytecode_function(
        &artifact.bytecode,
        "has",
        vec![
            Value::Set(vec![Value::String("a".to_owned())]),
            Value::I64(1),
        ],
        10_000,
    );
    assert!(wrong_elements.is_err());
    // A set nested inside a record argument is matched against the
    // declared field type.
    let nested_source = r"
module nested;
record Bag { values: set[i64; 2] }
fn pick(bag: Bag) -> bool effects [] { return contains(bag.values, 9); }
fn main() -> i64 effects [] { return 0; }
";
    let nested = compile_source(nested_source)?;
    let accepted_nested = execute_bytecode_function(
        &nested.bytecode,
        "pick",
        vec![Value::Record {
            record_name: "Bag".to_owned(),
            fields: vec![("values".to_owned(), Value::Set(vec![Value::I64(9)]))],
        }],
        10_000,
    )?;
    assert_eq!(accepted_nested.result, Value::Bool(true));
    let bad_field = execute_bytecode_function(
        &nested.bytecode,
        "pick",
        vec![Value::Record {
            record_name: "Bag".to_owned(),
            fields: vec![("values".to_owned(), Value::I64(3))],
        }],
        10_000,
    );
    assert!(bad_field.is_err());
    Ok(())
}

#[test]
fn sets_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // A secret set labels its membership: compilation runs the
    // standalone verifier, whose map-contains flow check would
    // reject a public slot.
    let source = r"
module vault flow;
fn probe(values: set[i64; 2] flow [secret, tenant:agent_a, purpose:geo], needle: i64 flow [secret, tenant:agent_a, purpose:geo]) -> bool flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return contains(values, needle);
}
fn score(flag: bool flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return { true => 1, false => 0 }[flag];
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return score(probe({ 3, 5 }, 3));
}
";
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(1));
    Ok(())
}

#[test]
fn sets_cannot_leak_a_secret_label() -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = compile_source(
        r"
module leak flow;
fn leak(values: set[i64; 2] flow [secret, tenant:agent_a, purpose:geo]) -> bool flow [public] effects [] authorities [] {
  return contains(values, 3);
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
",
    ) else {
        return Err("secret set membership compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("membership leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );
    Ok(())
}

#[test]
fn set_failures_fail_closed() {
    // Two elements that turn out equal at run time fail closed at
    // construction: no silent deduplication.
    let duplicate = execute_source(
        r"
module numbers;
fn next() -> i64 effects [] { return 7; }
fn main() -> bool effects [] { let values: set[i64; 2] = { next(), next() }; return contains(values, 7); }
",
    );
    assert!(duplicate.is_err());
}

#[test]
fn tampered_set_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    // A boolean among integer elements: the verifier rejects
    // make-set by its element operands.
    let mut bad_elements = compile_source(
        r"
module numbers;
fn main() -> set[i64; 2] effects [] { return { 1, 2 }; }
",
    )?
    .bytecode;
    let function = bad_elements
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeSet { .. }))
        .ok_or("compiled main has no make-set")?;
    function.instructions[make_index - 1] = Instruction::Push {
        value: Value::Bool(true),
    };
    let Err(error) = verify_bytecode(&bad_elements) else {
        return Err("make-set over mixed element types verified".into());
    };
    assert!(error.to_string().contains("make-set"));

    // An element count outside the bound: the verifier rejects
    // make-set by its operand.
    let mut bad_count = compile_source(
        r"
module numbers;
fn main() -> set[i64; 1] effects [] { return { 1 }; }
",
    )?
    .bytecode;
    let function = bad_count
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let make_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MakeSet { .. }))
        .ok_or("compiled main has no make-set")?;
    function.instructions[make_index] = Instruction::MakeSet { element_count: 65 };
    let Err(error) = verify_bytecode(&bad_count) else {
        return Err("make-set with an element count of 65 verified".into());
    };
    assert!(error.to_string().contains("make-set element count"));

    // Membership over an integer base: the verifier rejects
    // map-contains by its base operand.
    let mut bad_contains = compile_source(
        r"
module numbers;
fn main() -> bool effects [] { return contains({ 1, 2 }, 1); }
",
    )?
    .bytecode;
    let function = bad_contains
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let contains_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MapContains))
        .ok_or("compiled main has no map-contains")?;
    // Replace the whole literal construction (push, push, make-set)
    // with a single integer push.
    function.instructions.drain(..contains_index - 1);
    function.instructions.insert(
        0,
        Instruction::Push {
            value: Value::I64(7),
        },
    );
    let Err(error) = verify_bytecode(&bad_contains) else {
        return Err("map-contains over an integer verified".into());
    };
    assert!(error.to_string().contains("map-contains"));

    // A wrong element over a set base: the verifier rejects
    // map-contains by its element operand.
    let mut bad_element = compile_source(
        r"
module numbers;
fn main() -> bool effects [] { return contains({ 1, 2 }, 1); }
",
    )?
    .bytecode;
    let function = bad_element
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let contains_index = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::MapContains))
        .ok_or("compiled main has no map-contains")?;
    function.instructions[contains_index - 1] = Instruction::Push {
        value: Value::Bool(true),
    };
    let Err(error) = verify_bytecode(&bad_element) else {
        return Err("map-contains over a set with a boolean element verified".into());
    };
    assert!(error.to_string().contains("map-contains element"));
    Ok(())
}

#[test]
fn tampered_set_operands_fail_verification() -> Result<(), Box<dyn std::error::Error>> {
    // A pushed set literal out of canonical order: the verifier
    // rejects the literal as one tree.
    let mut bad_push = compile_source(
        r"
module numbers;
fn main() -> i64 effects [] { return 0; }
",
    )?
    .bytecode;
    let function = bad_push
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    function.instructions[0] = Instruction::Push {
        value: Value::Set(vec![Value::I64(2), Value::I64(1)]),
    };
    let Err(error) = verify_bytecode(&bad_push) else {
        return Err("pushed set literal out of canonical order verified".into());
    };
    assert!(error.to_string().contains("canonical order"));

    // A pushed set literal with a duplicate element fails the same
    // strictly-ascending rule.
    let mut duplicate_push = compile_source(
        r"
module numbers;
fn main() -> i64 effects [] { return 0; }
",
    )?
    .bytecode;
    let function = duplicate_push
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    function.instructions[0] = Instruction::Push {
        value: Value::Set(vec![Value::I64(1), Value::I64(1)]),
    };
    let Err(error) = verify_bytecode(&duplicate_push) else {
        return Err("pushed set literal with a duplicate element verified".into());
    };
    assert!(error.to_string().contains("canonical order"));
    Ok(())
}

const IF_PROGRAM: &str = r"
module grades;
fn classify(score: i64) -> i64 effects [] {
  return if score >= 90 { 4 } else if score >= 60 { 2 } else { 1 };
}
fn shout(flag: bool) -> i64 effects [] {
  return if flag { 7 } else { 3 };
}
fn main() -> i64 effects [] {
  let a: i64 = classify(95);
  let b: i64 = classify(60);
  let c: i64 = classify(12);
  let d: i64 = shout(a == 4);
  let e: i64 = if b == 2 && c == 1 { 1000 } else { 0 };
  return a * 10000 + b * 1000 + c * 100 + d * 10 + e / 100;
}
";

#[test]
fn if_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(IF_PROGRAM)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(IF_PROGRAM)?;
    assert_eq!(receipt.result, Value::I64(42_180));
    // Both branch directions, over several value types.
    let picked = execute_source(
        r"
module picks;
fn main() -> bool effects [] { return if 3 < 4 { true } else { false }; }
",
    )?;
    assert_eq!(picked.result, Value::Bool(true));
    let text = execute_source(
        r#"
module picks;
fn main() -> string effects [] { return if 3 > 4 { "big" } else { "small" }; }
"#,
    )?;
    assert_eq!(text.result, Value::String("small".to_owned()));
    Ok(())
}

#[test]
fn ifs_compose_with_match_records_and_calls() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module compose;
enum Shape { Circle(i64), Origin }
record Point { x: i64, y: i64 }
fn area(shape: Shape) -> i64 effects [] {
  return match shape {
    Shape.Circle(radius) => if radius > 2 { radius * radius } else { 1 },
    Shape.Origin => 0
  };
}
fn pick(flag: bool) -> Point effects [] { return if flag { Point { x: 1, y: 2 } } else { Point { x: 3, y: 4 } }; }
fn main() -> i64 effects [] {
  let p: Point = pick(false);
  let from_match: i64 = area(Shape.Circle(3));
  let small: i64 = area(Shape.Circle(1));
  let via_arg: i64 = area(if p.x == 3 { Shape.Circle(2) } else { Shape.Origin });
  return p.x * 1000 + p.y * 100 + from_match * 10 + small + via_arg;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(3492));
    Ok(())
}

#[test]
fn else_less_if_is_the_unit_statement_form() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module pings;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  if 1 < 2 { ping() };
  if 1 > 2 { ping() };
  return 5;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(5));
    Ok(())
}

#[test]
fn ifs_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // A secret condition labels the result of both branches: the
    // standalone verifier's jump flow check would reject a public
    // merge slot.
    let source = r"
module vault flow;
fn pick(flag: bool flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return if flag { 1 } else { 0 };
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return pick(true);
}
";
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(1));
    Ok(())
}

#[test]
fn ifs_cannot_leak_a_secret_label() -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = compile_source(
        r"
module leak flow;
fn leak(flag: bool flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [public] effects [] authorities [] {
  return if flag { 1 } else { 0 };
}
fn main() -> i64 flow [public] effects [] authorities [] { return 0; }
",
    ) else {
        return Err("secret-conditioned branch compiled into a public return".into());
    };
    let LanguageError::Diagnostics(report) = error else {
        return Err("conditional leak was not a diagnostic rejection".into());
    };
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "J2062")
    );
    Ok(())
}

#[test]
fn tampered_if_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    // A backward jump target breaks the forward-only discipline the
    // CFG verifier proves: verified bytecode cannot loop.
    let mut program = compile_source(IF_PROGRAM)?.bytecode;
    let function = program
        .functions
        .iter_mut()
        .find(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let position = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::JumpIfFalse { .. }))
        .ok_or("compiled main has no conditional jump")?;
    assert!(position > 0);
    function.instructions[position] = Instruction::JumpIfFalse { target: 0 };
    let Err(error) = verify_bytecode(&program) else {
        return Err("backward conditional jump verified".into());
    };
    assert!(error.to_string().contains("forward"));
    Ok(())
}

const WHILE_PROGRAM: &str = r"
module loops;
enum Gate { Open, Shut }
fn ping() -> unit effects [] { return; }
fn cycle(flag: bool) -> i64 effects [] {
  while flag fuel 3 { ping() };
  return if flag { 1 } else { 2 };
}
fn main() -> i64 effects [] {
  let gate: Gate = Gate.Shut;
  let a: i64 = cycle(false);
  let b: i64 = match gate {
    Gate.Open => 10,
    Gate.Shut => if 2 < 3 { cycle(false) * 100 } else { 0 }
  };
  while a == 99 fuel 2 { ping() };
  return a * 1000 + b + 5;
}
";

#[test]
fn while_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(WHILE_PROGRAM)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    // The check receipt of a loop program declares the fuel-bounded
    // termination profile seated by L03-b.
    assert_eq!(
        artifact.check.termination_profile,
        "fuel-bounded-loops-acyclic-call-graph-bounded-vm"
    );
    let receipt = execute_source(WHILE_PROGRAM)?;
    assert_eq!(receipt.result, Value::I64(2205));
    // A loop whose condition holds for zero passes still yields
    // its unit and lets the program continue.
    let skipped = execute_source(
        r"
module loops;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  while 1 > 2 fuel 5 { ping() };
  return 9;
}
",
    )?;
    assert_eq!(skipped.result, Value::I64(9));
    Ok(())
}

#[test]
fn whiles_compose_with_if_match_and_nesting() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module compose;
enum Gate { Open, Shut }
fn ping() -> unit effects [] { return; }
fn spin(flag: bool) -> i64 effects [] {
  if flag { while 1 > 2 fuel 2 { ping() } };
  return 3;
}
fn main() -> i64 effects [] {
  let gate: Gate = Gate.Shut;
  match gate {
    Gate.Open => ping(),
    Gate.Shut => while 1 > 2 fuel 2 { while 2 > 3 fuel 2 { ping() } }
  };
  while 1 > 2 fuel 2 { ping() };
  return spin(true) * 10 + spin(false);
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(33));
    Ok(())
}

#[test]
fn while_fuel_exhaustion_is_exact_and_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // A condition that never changes repeats until the declared
    // fuel is spent, then execution fails closed: never an
    // infinite loop, never a silent truncation.
    let burn = |fuel: u64| -> String {
        format!(
            "\nmodule burn;\nfn ping() -> unit effects [] {{ return; }}\nfn main() -> i64 effects [] {{\n  while true fuel {fuel} {{ ping() }};\n  return 0;\n}}\n"
        )
    };
    let Err(error) = execute_source(&burn(3)) else {
        return Err("fuel-exhausted loop executed to completion".into());
    };
    assert!(error.to_string().contains("loop fuel exhausted"));

    // Exactness, measured against the global instruction budget:
    // the smallest budget at which the failure becomes the fuel
    // error (instead of the budget error) is the exact number of
    // instructions executed up to and including the failing
    // loop-pass. One pass of this loop costs one condition push,
    // one exit test, one loop-pass, one call of `ping`, one pop
    // and one jump back; the call cost is measured independently
    // from a terminating program that calls `ping` once.
    let call_receipt = execute_source(
        r"
module measure;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { ping(); return 0; }
",
    )?;
    // The call statement costs its call plus the callee's two
    // instructions; the statement's own pop and the return tail
    // (push + return) are the other three executed instructions.
    let pass_cost = call_receipt.instructions_executed - 3 + 5;
    let flip = |fuel: u64| -> Result<u64, Box<dyn std::error::Error>> {
        let artifact = compile_source(&burn(fuel))?;
        for budget in 1..10_000u64 {
            match execute_bytecode(&artifact.bytecode, budget) {
                Err(error) if error.to_string().contains("loop fuel exhausted") => {
                    return Ok(budget);
                }
                Err(_) => {}
                Ok(_) => return Err("loop program completed under a finite budget".into()),
            }
        }
        Err("fuel error never became the binding failure".into())
    };
    // Flip point = loop-begin (1) + fuel full passes + the failing
    // pass's condition push, exit test and loop-pass (3).
    for fuel in [1u64, 2, 3, 4, 17] {
        assert_eq!(flip(fuel)?, 1 + fuel * pass_cost + 3);
    }
    Ok(())
}

#[test]
fn nested_loop_fuel_is_armed_per_entry() -> Result<(), Box<dyn std::error::Error>> {
    // The inner loop is re-entered on every outer pass and its
    // budget re-arms each time; exhaustion of the inner budget is
    // still the binding failure, and one extra inner pass costs
    // exactly one pass of the inner body.
    let nested = |inner_fuel: u64| -> String {
        format!(
            "\nmodule nests;\nfn ping() -> unit effects [] {{ return; }}\nfn main() -> i64 effects [] {{\n  while true fuel 2 {{ while true fuel {inner_fuel} {{ ping() }} }};\n  return 0;\n}}\n"
        )
    };
    let Err(error) = execute_source(&nested(2)) else {
        return Err("nested fuel-exhausted loop executed to completion".into());
    };
    assert!(error.to_string().contains("loop fuel exhausted"));
    let call_receipt = execute_source(
        r"
module measure;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { ping(); return 0; }
",
    )?;
    let pass_cost = call_receipt.instructions_executed - 3 + 5;
    let flip = |inner_fuel: u64| -> Result<u64, Box<dyn std::error::Error>> {
        let artifact = compile_source(&nested(inner_fuel))?;
        for budget in 1..10_000u64 {
            match execute_bytecode(&artifact.bytecode, budget) {
                Err(error) if error.to_string().contains("loop fuel exhausted") => {
                    return Ok(budget);
                }
                Err(_) => {}
                Ok(_) => return Err("nested loop program completed".into()),
            }
        }
        Err("fuel error never became the binding failure".into())
    };
    assert_eq!(flip(2)? - flip(1)?, pass_cost);
    Ok(())
}

#[test]
fn whiles_carry_information_labels() -> Result<(), Box<dyn std::error::Error>> {
    // A secret condition labels the loop exactly as it labels a
    // conditional: the program compiles and verifies when the
    // enclosing function carries the same secret label.
    let source = r"
module vault flow;
fn ping() -> unit flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] { return; }
fn spin(flag: bool flow [secret, tenant:agent_a, purpose:geo]) -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  while flag fuel 2 { ping() };
  return 7;
}
fn main() -> i64 flow [secret, tenant:agent_a, purpose:geo] effects [] authorities [] {
  return spin(false);
}
";
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(7));
    Ok(())
}

#[test]
fn tampered_loop_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let compiled = compile_source(WHILE_PROGRAM)?.bytecode;
    let main_index = compiled
        .functions
        .iter()
        .position(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let head = compiled.functions[main_index]
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::LoopBegin { .. }))
        .ok_or("compiled main has no loop head")?;

    // Removing the loop pass leaves a back edge the shape check
    // refuses before any other analysis runs.
    let mut no_pass = compiled.clone();
    let pass = no_pass.functions[main_index]
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::LoopPass { .. }))
        .ok_or("compiled main has no loop pass")?;
    no_pass.functions[main_index].instructions[pass] = Instruction::Pop;
    let Err(error) = verify_bytecode(&no_pass) else {
        return Err("loop without its pass verified".into());
    };
    assert!(error.to_string().contains("no loop pass"));

    // A back edge naming an index that is not a loop head: with
    // the head replaced by a plain push, the surviving loop edges
    // name an instruction that begins no loop.
    let mut headless = compiled.clone();
    headless.functions[main_index].instructions[head] = Instruction::Push { value: Value::Unit };
    let Err(error) = verify_bytecode(&headless) else {
        return Err("loop edges naming a non-head index verified".into());
    };
    assert!(error.to_string().contains("does not name a loop head"));

    // A back edge retargeted away from its head leaves the head
    // without its closing edge.
    let mut stray_back = compiled.clone();
    let back = stray_back.functions[main_index]
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::JumpBack { .. }))
        .ok_or("compiled main has no jump back")?;
    stray_back.functions[main_index].instructions[back] = Instruction::JumpBack { head: head + 1 };
    let Err(error) = verify_bytecode(&stray_back) else {
        return Err("back edge retargeted away from its head verified".into());
    };
    assert!(error.to_string().contains("no jump back"));

    // A loop head declaring fuel outside the J1 bound.
    let mut zero_fuel = compiled.clone();
    zero_fuel.functions[main_index].instructions[head] = Instruction::LoopBegin { fuel: 0 };
    let Err(error) = verify_bytecode(&zero_fuel) else {
        return Err("loop head with zero fuel verified".into());
    };
    assert!(error.to_string().contains("fuel budget"));

    // The loop's own exit jump retargeted past the loop exit:
    // a jump inside the loop may not leave its span.
    let mut escaping = compiled.clone();
    let exit_jump = escaping.functions[main_index]
        .instructions
        .iter()
        .enumerate()
        .skip(head + 1)
        .find(|(_, instruction)| matches!(instruction, Instruction::JumpIfFalse { .. }))
        .map(|(index, _)| index)
        .ok_or("compiled main has no loop exit jump")?;
    let beyond = escaping.functions[main_index].instructions.len() - 1;
    escaping.functions[main_index].instructions[exit_jump] =
        Instruction::JumpIfFalse { target: beyond };
    let Err(error) = verify_bytecode(&escaping) else {
        return Err("jump out of a loop verified".into());
    };
    assert!(error.to_string().contains("leaves the loop"));

    // The back edge rewritten as a plain backward jump keeps the
    // forward-only rejection.
    let mut plain_back = compiled.clone();
    plain_back.functions[main_index].instructions[back] = Instruction::Jump { target: head };
    let Err(error) = verify_bytecode(&plain_back) else {
        return Err("plain backward jump verified".into());
    };
    assert!(error.to_string().contains("forward"));
    Ok(())
}

const FOR_PROGRAM: &str = r#"
module walk;
fn note_i(value: i64) -> unit effects [trace] { request trace(value); return; }
fn note_s(value: string) -> unit effects [trace] { request trace(value); return; }
fn main() -> i64 effects [trace] {
  let values: [i64; 4] = [7, 8, 9, 10];
  let view: slice[i64; 4] = slice(values, 3);
  let data: bytes = b"\xff\x00A";
  let table: map[string; i64; 3] = { "zoe" => 8, "ana" => 3, "max" => 1 };
  let numbers: set[i64; 4] = { 30, 10, 40, 20 };
  for item in values { note_i(item) };
  for item in view { note_i(item) };
  for byte in data { note_i(byte) };
  for entry in table { note_s(entry.0) };
  for entry in table { note_i(entry.1) };
  for item in numbers { note_i(item) };
  return 42;
}
"#;

#[test]
fn for_program_compiles_executes_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let artifact = compile_source(FOR_PROGRAM)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    // The check receipt of an iteration program declares the
    // fuel-bounded termination profile seated by L03-b.
    assert_eq!(
        artifact.check.termination_profile,
        "fuel-bounded-loops-acyclic-call-graph-bounded-vm"
    );
    let receipt = execute_source(FOR_PROGRAM)?;
    assert_eq!(receipt.result, Value::I64(42));
    // Canonical order per collection, observed through the
    // receipted per-element effect: arrays and slices by index,
    // bytes by byte, map entries ascending by key (the literal
    // writes zoe, ana, max), set elements ascending (the literal
    // writes 30, 10, 40, 20).
    let observed: Vec<Value> = receipt
        .effect_requests
        .iter()
        .flat_map(|request| request.arguments.iter().cloned())
        .collect();
    let text = |value: &str| Value::String(value.to_owned());
    assert_eq!(
        observed,
        vec![
            Value::I64(7),
            Value::I64(8),
            Value::I64(9),
            Value::I64(10),
            Value::I64(7),
            Value::I64(8),
            Value::I64(9),
            Value::I64(255),
            Value::I64(0),
            Value::I64(65),
            text("ana"),
            text("max"),
            text("zoe"),
            Value::I64(3),
            Value::I64(1),
            Value::I64(8),
            Value::I64(10),
            Value::I64(20),
            Value::I64(30),
            Value::I64(40),
        ]
    );
    Ok(())
}

#[test]
fn for_pass_counts_are_exact() -> Result<(), Box<dyn std::error::Error>> {
    // An empty collection runs zero passes and the program
    // continues past the loop.
    let empty = execute_source(
        r"
module empty;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let values: [i64; 3] = [1, 2, 3];
  let view: slice[i64; 3] = slice(values, 0);
  for item in view { ping() };
  return 9;
}
",
    )?;
    assert_eq!(empty.result, Value::I64(9));
    assert!(empty.effect_requests.is_empty());

    // A full 64-element array runs exactly 64 passes: the
    // derived budget is the static length, so the largest
    // admitted collection completes exactly.
    let elements: Vec<String> = (1..=64).map(|value| value.to_string()).collect();
    let full_source = format!(
        "\nmodule full;\nfn note(value: i64) -> unit effects [trace] {{ request trace(value); return; }}\nfn main() -> i64 effects [trace] {{\n  let values: [i64; 64] = [{}];\n  for item in values {{ note(item) }};\n  return 64;\n}}\n",
        elements.join(", ")
    );
    let full = execute_source(&full_source)?;
    assert_eq!(full.result, Value::I64(64));
    assert_eq!(full.effect_requests.len(), 64);
    assert_eq!(full.effect_requests[63].arguments, vec![Value::I64(64)]);
    Ok(())
}

#[test]
fn for_over_bytes_derived_budget_boundary() -> Result<(), Box<dyn std::error::Error>> {
    // Bytes carries no static bound, so its derived budget is
    // the global loop-fuel maximum: exactly 1024 elements
    // complete, and 1025 fail closed with the fuel error —
    // never a silent truncation (spec section L03-c).
    let program = |count: usize| -> String {
        format!(
            "\nmodule burn;\nfn ping() -> unit effects [] {{ return; }}\nfn main() -> i64 effects [] {{\n  let data: bytes = bytes(\"{}\");\n  for byte in data {{ ping() }};\n  return 1;\n}}\n",
            "a".repeat(count)
        )
    };
    let complete = execute_source(&program(1024))?;
    assert_eq!(complete.result, Value::I64(1));
    let Err(error) = execute_source(&program(1025)) else {
        return Err("over-budget bytes iteration executed to completion".into());
    };
    assert!(error.to_string().contains("loop fuel exhausted"));
    Ok(())
}

#[test]
fn fors_compose_with_if_match_while_and_nesting() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module compose;
enum Gate { Open, Shut }
fn note(value: i64) -> unit effects [trace] { request trace(value); return; }
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [trace] {
  let grid: [[i64; 2]; 2] = [[1, 2], [3, 4]];
  let gate: Gate = Gate.Shut;
  for row in grid { for cell in row { note(cell) } };
  if gate == Gate.Shut { for cell in grid[1] { note(cell + 10) } };
  match gate {
    Gate.Open => ping(),
    Gate.Shut => for cell in grid[0] { note(cell + 20) }
  };
  while 1 > 2 fuel 2 { for cell in grid[0] { note(cell + 30) } };
  for cell in grid[0] { while 1 > 2 fuel 2 { ping() } };
  return 7;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(7));
    let observed: Vec<Value> = receipt
        .effect_requests
        .iter()
        .flat_map(|request| request.arguments.iter().cloned())
        .collect();
    assert_eq!(
        observed,
        vec![
            Value::I64(1),
            Value::I64(2),
            Value::I64(3),
            Value::I64(4),
            Value::I64(13),
            Value::I64(14),
            Value::I64(21),
            Value::I64(22),
        ]
    );
    Ok(())
}

#[test]
fn for_variable_shadows_and_restores_the_outer_local() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = execute_source(
        r"
module shadow;
fn note(value: i64) -> unit effects [trace] { request trace(value); return; }
fn main() -> i64 effects [trace] {
  let item: i64 = 100;
  let values: [i64; 2] = [5, 6];
  for item in values { note(item) };
  return item;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(100));
    let observed: Vec<Value> = receipt
        .effect_requests
        .iter()
        .flat_map(|request| request.arguments.iter().cloned())
        .collect();
    assert_eq!(observed, vec![Value::I64(5), Value::I64(6)]);
    Ok(())
}

#[test]
fn tampered_for_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    let baseline = compile_source(FOR_PROGRAM)?.bytecode;
    let main_index = baseline
        .functions
        .iter()
        .position(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;

    // The iteration element moved away from its pinned position
    // immediately after the loop pass.
    let mut moved = baseline.clone();
    let instructions = &mut moved.functions[main_index].instructions;
    let element = instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::IterElement { .. }))
        .ok_or("compiled main has no iteration element")?;
    instructions.swap(element, element + 1);
    assert!(verify_bytecode(&moved).is_err());

    // The iteration condition's exit jump retargeted away from
    // the instruction after the jump back.
    let mut retargeted = baseline.clone();
    let instructions = &mut retargeted.functions[main_index].instructions;
    let head = instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::IterHasNext { .. }))
        .ok_or("compiled main has no iteration condition")?
        - 1;
    let back = instructions
        .iter()
        .position(
            |instruction| matches!(instruction, Instruction::JumpBack { head: named } if *named == head),
        )
        .ok_or("compiled main has no jump back")?;
    instructions[head + 2] = Instruction::JumpIfFalse { target: back + 2 };
    assert!(verify_bytecode(&retargeted).is_err());

    // The iteration condition removed: the head keeps its
    // element but loses its has-next, an incomplete shape.
    let mut decapitated = baseline.clone();
    let instructions = &mut decapitated.functions[main_index].instructions;
    let next = instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::IterHasNext { .. }))
        .ok_or("compiled main has no iteration condition")?;
    instructions[next] = Instruction::Push {
        value: Value::Bool(true),
    };
    assert!(verify_bytecode(&decapitated).is_err());

    // The iteration element removed: the head keeps its
    // condition but loses its element, an incomplete shape.
    let mut gutted = baseline.clone();
    let instructions = &mut gutted.functions[main_index].instructions;
    let element = instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::IterElement { .. }))
        .ok_or("compiled main has no iteration element")?;
    instructions[element] = Instruction::Pop;
    assert!(verify_bytecode(&gutted).is_err());
    Ok(())
}

#[test]
fn tampered_for_element_naming_another_head_fails() -> Result<(), Box<dyn std::error::Error>> {
    // Two iteration loops: retargeting the second loop's element
    // at the first loop's head gives that head two elements.
    let program = compile_source(
        r"
module two;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let a: [i64; 2] = [1, 2];
  let b: [i64; 2] = [3, 4];
  for x in a { ping() };
  for y in b { ping() };
  return 0;
}
",
    )?
    .bytecode;
    let main_index = program
        .functions
        .iter()
        .position(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let mut tampered = program.clone();
    let instructions = &mut tampered.functions[main_index].instructions;
    let heads: Vec<usize> = instructions
        .iter()
        .enumerate()
        .filter_map(|(index, instruction)| match instruction {
            Instruction::LoopBegin { .. } => Some(index),
            _ => None,
        })
        .collect();
    assert_eq!(heads.len(), 2);
    let second_element = instructions
        .iter()
        .position(
            |instruction| matches!(instruction, Instruction::IterElement { head } if *head == heads[1]),
        )
        .ok_or("compiled main has no second iteration element")?;
    instructions[second_element] = Instruction::IterElement { head: heads[0] };
    assert!(verify_bytecode(&tampered).is_err());
    Ok(())
}

// ---------------------------------------------------------------------
// J1 slice L03-d: `break` and `continue` — the second exit form
// inside the loop span. End-to-end runs observed through the
// per-element effect, the dead closing edge, the pre-L03-d
// digest anchor, and the tampered-bytecode rejections of the
// verifier's exact extension.
// ---------------------------------------------------------------------

#[test]
fn break_stops_a_for_at_the_named_element() -> Result<(), Box<dyn std::error::Error>> {
    // The per-element effect observes the stop: the named
    // element and everything after it are never visited, and the
    // program continues after the loop.
    let receipt = execute_source(
        r"
module exits;
fn note(value: i64) -> unit effects [trace] { request trace(value); return; }
fn main() -> i64 effects [trace] {
  let values: [i64; 4] = [7, 8, 9, 10];
  for item in values { if item == 9 { break } else { note(item) } };
  return 1;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(1));
    let observed: Vec<Value> = receipt
        .effect_requests
        .iter()
        .flat_map(|request| request.arguments.iter().cloned())
        .collect();
    assert_eq!(observed, vec![Value::I64(7), Value::I64(8)]);
    Ok(())
}

#[test]
fn continue_skips_exactly_one_for_element() -> Result<(), Box<dyn std::error::Error>> {
    // Exactly the named element loses its per-element effect;
    // every other element is visited, in order.
    let receipt = execute_source(
        r"
module exits;
fn note(value: i64) -> unit effects [trace] { request trace(value); return; }
fn main() -> i64 effects [trace] {
  let values: [i64; 4] = [7, 8, 9, 10];
  for item in values { if item == 8 { continue } else { note(item) } };
  return 1;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(1));
    let observed: Vec<Value> = receipt
        .effect_requests
        .iter()
        .flat_map(|request| request.arguments.iter().cloned())
        .collect();
    assert_eq!(observed, vec![Value::I64(7), Value::I64(9), Value::I64(10)]);
    Ok(())
}

#[test]
fn break_and_continue_in_while_loops() -> Result<(), Box<dyn std::error::Error>> {
    // A break leaves a while whose condition never changes:
    // without it the same loop could only end by exhausting its
    // fuel (shown below), so completion is the break's
    // observable effect — in the body root and in an if branch.
    let receipt = execute_source(
        r"
module wexits;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  while 1 < 2 fuel 3 { break };
  while 1 < 2 fuel 3 { if 1 < 2 { break } else { ping() } };
  return 5;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(5));

    // A continue still consumes its next pass: a loop that
    // continues on every pass exhausts its declared fuel exactly
    // as a fall-through loop does, fail-closed — the continue
    // skips the body, never the consumption.
    let Err(error) = execute_source(
        r"
module wexits;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  while 1 < 2 fuel 3 { if 1 < 2 { continue } else { ping() } };
  return 5;
}
",
    ) else {
        return Err("always-continue loop executed to completion".into());
    };
    assert!(error.to_string().contains("loop fuel exhausted"));
    let Err(error) = execute_source(
        r"
module wexits;
fn main() -> i64 effects [] {
  while 1 < 2 fuel 3 { continue };
  return 5;
}
",
    ) else {
        return Err("body-root continue loop executed to completion".into());
    };
    assert!(error.to_string().contains("loop fuel exhausted"));
    Ok(())
}

#[test]
fn inner_loop_exits_leave_the_outer_loop_running() -> Result<(), Box<dyn std::error::Error>> {
    // Exits bind the innermost loop only: the inner break ends
    // each row's walk at the named cell, the inner continue
    // skips exactly that cell, and the outer loop visits every
    // row either way.
    let receipt = execute_source(
        r"
module nests;
fn note(value: i64) -> unit effects [trace] { request trace(value); return; }
fn main() -> i64 effects [trace] {
  let grid: [[i64; 2]; 2] = [[1, 2], [3, 4]];
  for row in grid { for cell in row { if cell == 2 { break } else { note(cell) } } };
  for row in grid { for cell in row { if cell == 2 { continue } else { note(cell) } } };
  return 2;
}
",
    )?;
    assert_eq!(receipt.result, Value::I64(2));
    let observed: Vec<Value> = receipt
        .effect_requests
        .iter()
        .flat_map(|request| request.arguments.iter().cloned())
        .collect();
    assert_eq!(
        observed,
        vec![
            Value::I64(1),
            Value::I64(3),
            Value::I64(4),
            Value::I64(1),
            Value::I64(3),
            Value::I64(4),
        ]
    );
    Ok(())
}

#[test]
fn match_arm_exits_unwind_the_scrutinee() -> Result<(), Box<dyn std::error::Error>> {
    // The exit sits in a match arm, so the scrutinee is on the
    // operand stack when the exit fires: the emitter's counted
    // discard is what lets the edge restore the loop head state,
    // and verification plus the observed effects prove it.
    let breaking = execute_source(
        r"
module arms;
enum Gate { Open, Shut }
fn note(value: i64) -> unit effects [trace] { request trace(value); return; }
fn classify(value: i64) -> Gate effects [] {
  return if value == 8 { Gate.Open } else { Gate.Shut };
}
fn main() -> i64 effects [trace] {
  let values: [i64; 4] = [7, 8, 9, 10];
  for item in values {
    match classify(item) { Gate.Open => break, Gate.Shut => note(item) }
  };
  return 3;
}
",
    )?;
    assert_eq!(breaking.result, Value::I64(3));
    let observed: Vec<Value> = breaking
        .effect_requests
        .iter()
        .flat_map(|request| request.arguments.iter().cloned())
        .collect();
    assert_eq!(observed, vec![Value::I64(7)]);

    let skipping = execute_source(
        r"
module arms;
enum Gate { Open, Shut }
fn note(value: i64) -> unit effects [trace] { request trace(value); return; }
fn classify(value: i64) -> Gate effects [] {
  return if value == 8 { Gate.Open } else { Gate.Shut };
}
fn main() -> i64 effects [trace] {
  let values: [i64; 4] = [7, 8, 9, 10];
  for item in values {
    match classify(item) { Gate.Open => continue, Gate.Shut => note(item) }
  };
  return 3;
}
",
    )?;
    assert_eq!(skipping.result, Value::I64(3));
    let observed: Vec<Value> = skipping
        .effect_requests
        .iter()
        .flat_map(|request| request.arguments.iter().cloned())
        .collect();
    assert_eq!(observed, vec![Value::I64(7), Value::I64(9), Value::I64(10)]);
    Ok(())
}

#[test]
fn a_body_that_exits_on_every_path_verifies_and_executes() -> Result<(), Box<dyn std::error::Error>>
{
    // The closing jump back of these loops is provably dead: no
    // execution falls through to it. The verifier discharges it
    // vacuously (L03-d) instead of rejecting the shape, and
    // execution never takes the edge.
    let source = r"
module exits;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  while 1 < 2 fuel 2 { break };
  while 1 < 2 fuel 2 { if 1 < 2 { break } else { break } };
  return 7;
}
";
    let artifact = compile_source(source)?;
    assert_eq!(artifact.verification, verify_bytecode(&artifact.bytecode)?);
    let receipt = execute_source(source)?;
    assert_eq!(receipt.result, Value::I64(7));
    Ok(())
}

#[test]
fn pre_l03d_hello_digest_is_unchanged() -> Result<(), Box<dyn std::error::Error>> {
    // Regression anchor from the L01-a execution note, carried
    // through every later slice: the pre-L01 hello program's
    // bytecode digest is bit-identical after L03-d.
    let artifact = compile_source(include_str!("../../../examples/hello.joan"))?;
    assert_eq!(
        artifact.verification.bytecode_digest.value,
        "4e7f0fa67cedf46674e3a7e25669da4dae890cd131472f316f2b7016e34c0e40"
    );
    Ok(())
}

#[test]
fn tampered_loop_continue_bytecode_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
    // A for loop whose body continues past one element: the
    // compiled shape carries exactly one loop continue naming
    // the iteration head, pinned inside its body region.
    let compiled = compile_source(
        r"
module exits;
fn note(value: i64) -> unit effects [trace] { request trace(value); return; }
fn main() -> i64 effects [trace] {
  let values: [i64; 4] = [7, 8, 9, 10];
  for item in values { if item == 8 { continue } else { note(item) } };
  return 0;
}
",
    )?
    .bytecode;
    let main_index = compiled
        .functions
        .iter()
        .position(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let head = compiled.functions[main_index]
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::LoopBegin { .. }))
        .ok_or("compiled main has no loop head")?;
    let back = compiled.functions[main_index]
        .instructions
        .iter()
        .position(
            |instruction| matches!(instruction, Instruction::JumpBack { head: named } if *named == head),
        )
        .ok_or("compiled main has no jump back")?;
    let cont = compiled.functions[main_index]
        .instructions
        .iter()
        .position(
            |instruction| matches!(instruction, Instruction::LoopContinue { head: named } if *named == head),
        )
        .ok_or("compiled main has no loop continue")?;

    // A loop continue outside its span: swapped with the first
    // instruction after the closing edge, it no longer lies
    // strictly inside its head's body region.
    let mut outside = compiled.clone();
    outside.functions[main_index]
        .instructions
        .swap(cont, back + 1);
    let Err(error) = verify_bytecode(&outside) else {
        return Err("loop continue outside its span verified".into());
    };
    assert!(error.to_string().contains("outside the body"));

    // A loop continue naming an index that holds no loop begin.
    let mut non_head = compiled.clone();
    non_head.functions[main_index].instructions[cont] =
        Instruction::LoopContinue { head: head + 1 };
    let Err(error) = verify_bytecode(&non_head) else {
        return Err("loop continue naming a non-head verified".into());
    };
    assert!(error.to_string().contains("does not name a loop head"));

    Ok(())
}

#[test]
fn tampered_loop_continue_in_condition_or_naming_outer_head_fails()
-> Result<(), Box<dyn std::error::Error>> {
    // A loop continue inside a condition region: a while's
    // condition is not its body, so a continue placed there lies
    // outside the body of the head it names.
    let while_compiled = compile_source(
        r"
module wexits;
fn ping() -> unit effects [] { return; }
fn cycle(flag: bool) -> i64 effects [] {
  while flag fuel 3 { if flag { continue } else { ping() } };
  return 1;
}
fn main() -> i64 effects [] { return cycle(true); }
",
    )?
    .bytecode;
    let cycle_index = while_compiled
        .functions
        .iter()
        .position(|function| function.name == "cycle")
        .ok_or("compiled artifact has no cycle")?;
    let while_head = while_compiled.functions[cycle_index]
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::LoopBegin { .. }))
        .ok_or("compiled cycle has no loop head")?;
    let mut in_condition = while_compiled.clone();
    in_condition.functions[cycle_index].instructions[while_head + 1] =
        Instruction::LoopContinue { head: while_head };
    let Err(error) = verify_bytecode(&in_condition) else {
        return Err("loop continue inside a condition region verified".into());
    };
    assert!(error.to_string().contains("outside the body"));

    // A loop continue naming an outer head from inside an inner
    // loop's body: exits bind the innermost loop only.
    let nested = compile_source(
        r"
module nests;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let grid: [[i64; 2]; 2] = [[1, 2], [3, 4]];
  for row in grid { for cell in row { if cell == 2 { continue } else { ping() } } };
  return 0;
}
",
    )?
    .bytecode;
    let nested_main = nested
        .functions
        .iter()
        .position(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let heads: Vec<usize> = nested.functions[nested_main]
        .instructions
        .iter()
        .enumerate()
        .filter_map(|(index, instruction)| match instruction {
            Instruction::LoopBegin { .. } => Some(index),
            _ => None,
        })
        .collect();
    assert_eq!(heads.len(), 2);
    let inner_cont = nested.functions[nested_main]
        .instructions
        .iter()
        .position(
            |instruction| matches!(instruction, Instruction::LoopContinue { head: named } if *named == heads[1]),
        )
        .ok_or("compiled main has no inner loop continue")?;
    let mut outer_named = nested.clone();
    outer_named.functions[nested_main].instructions[inner_cont] =
        Instruction::LoopContinue { head: heads[0] };
    let Err(error) = verify_bytecode(&outer_named) else {
        return Err("loop continue naming an outer head verified".into());
    };
    assert!(error.to_string().contains("from inside the loop"));

    Ok(())
}

#[test]
fn tampered_loop_continue_without_restoration_fails_verification()
-> Result<(), Box<dyn std::error::Error>> {
    // A restoration violation at the continue: in a match arm
    // the emitter discards the scrutinee with one pop before the
    // loop continue; swapping the two leaves the scrutinee on
    // the stack at the edge, which no longer restores the state
    // of its loop head.
    let armed = compile_source(
        r"
module arms;
enum Gate { Open, Shut }
fn note(value: i64) -> unit effects [trace] { request trace(value); return; }
fn classify(value: i64) -> Gate effects [] {
  return if value == 8 { Gate.Open } else { Gate.Shut };
}
fn main() -> i64 effects [trace] {
  let values: [i64; 3] = [7, 8, 9];
  for item in values {
    match classify(item) { Gate.Open => continue, Gate.Shut => note(item) }
  };
  return 0;
}
",
    )?
    .bytecode;
    let armed_main = armed
        .functions
        .iter()
        .position(|function| function.name == "main")
        .ok_or("compiled artifact has no main")?;
    let armed_cont = armed.functions[armed_main]
        .instructions
        .iter()
        .position(|instruction| matches!(instruction, Instruction::LoopContinue { .. }))
        .ok_or("compiled main has no loop continue")?;
    if !matches!(
        armed.functions[armed_main].instructions[armed_cont - 1],
        Instruction::Pop
    ) {
        return Err("match arm continue is not preceded by its unwinding pop".into());
    }
    let mut unrestored = armed.clone();
    unrestored.functions[armed_main]
        .instructions
        .swap(armed_cont - 1, armed_cont);
    let Err(error) = verify_bytecode(&unrestored) else {
        return Err("loop continue with an unrestored head state verified".into());
    };
    assert!(
        error
            .to_string()
            .contains("does not restore the state of its loop head")
    );
    Ok(())
}
