//! Static type, effect, and termination contract tests.

use joan_check::check;
use joan_syntax::parse;

fn diagnostic_codes(source: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let program = parse(source)?;
    let Err(report) = check(&program) else {
        return Err("fixture unexpectedly passed static checking".into());
    };
    Ok(report
        .diagnostics
        .into_iter()
        .map(|diagnostic| diagnostic.code)
        .collect())
}

#[test]
fn undeclared_effect_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let codes = diagnostic_codes(
        r#"
module effect_test;
fn main() -> unit effects [] {
  request network_send("payload");
  return;
}
"#,
    )?;
    assert!(codes.iter().any(|code| code == "J2028"));
    Ok(())
}

#[test]
fn caller_must_propagate_callee_effects() -> Result<(), Box<dyn std::error::Error>> {
    let codes = diagnostic_codes(
        r#"
module attenuation;
fn send() -> unit effects [network_send] {
  request network_send("payload");
  return;
}
fn main() -> unit effects [] {
  send();
  return;
}
"#,
    )?;
    assert!(codes.iter().any(|code| code == "J2034"));
    Ok(())
}

#[test]
fn type_mismatch_fails_before_execution() -> Result<(), Box<dyn std::error::Error>> {
    let codes = diagnostic_codes(
        r"
module types;
fn main() -> i64 effects [] { return false; }
",
    )?;
    assert!(codes.iter().any(|code| code == "J2035"));
    Ok(())
}

#[test]
fn exact_linear_authority_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r#"
module linear;
fn main() -> unit effects [network_send] authorities [send_once: network_send] {
  request network_send("payload") using send_once;
  return;
}
"#,
    )?;
    let receipt = check(&program)?;
    assert_eq!(receipt.authority_profile, "linear-one-shot-per-invocation");
    assert_eq!(receipt.authority_slot_count, 1);
    Ok(())
}

#[test]
fn linear_authority_reuse_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let codes = diagnostic_codes(
        r#"
module replay;
fn main() -> unit effects [network_send] authorities [send_once: network_send] {
  request network_send("first") using send_once;
  request network_send("second") using send_once;
  return;
}
"#,
    )?;
    assert!(codes.iter().any(|code| code == "J2056"));
    Ok(())
}

#[test]
fn missing_wrong_and_dropped_authority_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let missing = diagnostic_codes(
        r#"
module missing;
fn main() -> unit effects [network_send] authorities [send_once: network_send] {
  request network_send("payload");
  return;
}
"#,
    )?;
    assert!(missing.iter().any(|code| code == "J2053"));
    assert!(missing.iter().any(|code| code == "J2057"));

    let wrong = diagnostic_codes(
        r#"
module wrong;
fn main() -> unit effects [network_send, secret_read] authorities [read_once: secret_read] {
  request network_send("payload") using read_once;
  return;
}
"#,
    )?;
    assert!(wrong.iter().any(|code| code == "J2055"));
    Ok(())
}

#[test]
fn authority_profiles_cannot_mix_in_one_module() -> Result<(), Box<dyn std::error::Error>> {
    let codes = diagnostic_codes(
        r"
module mixed;
fn legacy() -> unit effects [] { return; }
fn main() -> unit effects [] authorities [] { legacy(); return; }
",
    )?;
    assert!(codes.iter().any(|code| code == "J2050"));
    Ok(())
}

#[test]
fn tenant_purpose_information_flow_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r#"
module secure flow;
fn relay(payload: string flow [secret, tenant:agent_a, purpose:handoff]) -> string flow [secret, tenant:agent_a, purpose:handoff] effects [] authorities [] {
  let copy: string flow [secret, tenant:agent_a, purpose:handoff] = payload;
  return copy;
}
fn main() -> unit flow [public] effects [network_send] authorities [send_once: network_send] {
  let payload: string flow [secret, tenant:agent_a, purpose:handoff] = "classified";
  request network_send(relay(payload)) using send_once flow [secret, tenant:agent_a, purpose:handoff];
  return;
}
"#,
    )?;
    let receipt = check(&program)?;
    assert_eq!(receipt.schema, "joan.check-receipt.v1");
    assert_eq!(
        receipt.information_flow_profile.as_deref(),
        Some("explicit-tenant-purpose-no-declassification")
    );
    assert_eq!(receipt.protected_boundary_count, Some(5));
    Ok(())
}

#[test]
fn secret_cannot_flow_to_public_or_cross_tenants() -> Result<(), Box<dyn std::error::Error>> {
    let public_leak = diagnostic_codes(
        r"
module leak flow;
fn leak(value: string flow [secret, tenant:agent_a, purpose:handoff]) -> string flow [public] effects [] authorities [] { return value; }
fn main() -> unit flow [public] effects [] authorities [] { return; }
",
    )?;
    assert!(public_leak.iter().any(|code| code == "J2062"));

    let tenant_crossing = diagnostic_codes(
        r"
module crossing flow;
fn cross(value: string flow [secret, tenant:agent_a, purpose:handoff]) -> string flow [secret, tenant:agent_b, purpose:handoff] effects [] authorities [] { return value; }
fn main() -> unit flow [public] effects [] authorities [] { return; }
",
    )?;
    assert!(tenant_crossing.iter().any(|code| code == "J2062"));
    Ok(())
}

#[test]
fn incompatible_protected_values_cannot_be_combined() -> Result<(), Box<dyn std::error::Error>> {
    let codes = diagnostic_codes(
        r"
module purpose_mix flow;
fn mix(left: i64 flow [secret, tenant:agent_a, purpose:handoff], right: i64 flow [secret, tenant:agent_a, purpose:billing]) -> i64 flow [secret, tenant:agent_a, purpose:handoff] effects [] authorities [] { return left + right; }
fn main() -> unit flow [public] effects [] authorities [] { return; }
",
    )?;
    assert!(codes.iter().any(|code| code == "J2063"));
    Ok(())
}

#[test]
fn flow_profile_requires_complete_annotations_and_explicit_module_marker()
-> Result<(), Box<dyn std::error::Error>> {
    let missing = diagnostic_codes(
        r"
module incomplete flow;
fn main() -> unit effects [] authorities [] { return; }
",
    )?;
    assert!(missing.iter().any(|code| code == "J2060"));

    let undeclared = diagnostic_codes(
        r"
module undeclared;
fn main() -> unit flow [public] effects [] { return; }
",
    )?;
    assert!(undeclared.iter().any(|code| code == "J2061"));
    Ok(())
}

#[test]
fn unit_enum_program_is_accepted_and_counted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"
module traffic;
enum Color { Red, Green, Blue }
fn favorite() -> Color effects [] { return Color.Green; }
fn main() -> bool effects [] {
  let picked: Color = favorite();
  return picked == Color.Green;
}
",
    )?;
    let receipt = check(&program)?;
    assert_eq!(receipt.enum_count, 1);
    assert_eq!(receipt.function_count, 2);
    Ok(())
}

#[test]
fn enum_declaration_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let duplicate_enum = diagnostic_codes(
        r"
module dup_enum;
enum Color { Red }
enum Color { Blue }
fn main() -> i64 effects [] { return 1; }
",
    )?;
    assert!(duplicate_enum.iter().any(|code| code == "J2070"));

    let empty_enum = diagnostic_codes(
        r"
module empty_enum;
enum Color { }
fn main() -> i64 effects [] { return 1; }
",
    )?;
    assert!(empty_enum.iter().any(|code| code == "J2071"));

    let duplicate_variant = diagnostic_codes(
        r"
module dup_variant;
enum Color { Red, Green, Red }
fn main() -> i64 effects [] { return 1; }
",
    )?;
    assert!(duplicate_variant.iter().any(|code| code == "J2072"));
    Ok(())
}

#[test]
fn unknown_enum_names_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let unknown_type = diagnostic_codes(
        r"
module unknown_type;
fn main() -> Shade effects [] { return Shade.Dark; }
",
    )?;
    assert!(unknown_type.iter().any(|code| code == "J2074"));

    let unknown_enum = diagnostic_codes(
        r"
module unknown_enum;
enum Color { Red }
fn main() -> i64 effects [] {
  let picked: Color = Shade.Dark;
  return 1;
}
",
    )?;
    assert!(unknown_enum.iter().any(|code| code == "J2075"));

    let unknown_variant = diagnostic_codes(
        r"
module unknown_variant;
enum Color { Red, Green }
fn main() -> Color effects [] { return Color.Blue; }
",
    )?;
    assert!(unknown_variant.iter().any(|code| code == "J2076"));
    Ok(())
}

#[test]
fn enum_types_are_nominal_across_declarations() -> Result<(), Box<dyn std::error::Error>> {
    let codes = diagnostic_codes(
        r"
module nominal;
enum Color { Red, Green }
enum Shape { Red, Green }
fn main() -> bool effects [] { return Color.Red == Shape.Red; }
",
    )?;
    assert!(codes.iter().any(|code| code == "J2031"));
    Ok(())
}

#[test]
fn payload_enum_program_is_accepted_and_counted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"
module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
enum List { Nil, Cons(i64, List) }
fn area(shape: Shape) -> Shape effects [] { return shape; }
fn main() -> bool effects [] {
  let picked: Shape = area(Shape.Rect(3, 4));
  let tail: List = List.Cons(1, List.Nil);
  return picked == Shape.Rect(3, 4) && tail == List.Cons(1, List.Nil);
}
",
    )?;
    let receipt = check(&program)?;
    assert_eq!(receipt.enum_count, 2);
    Ok(())
}

#[test]
fn payload_construction_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let too_few = diagnostic_codes(
        r"
module too_few;
enum Shape { Circle(i64), Origin }
fn main() -> Shape effects [] { return Shape.Circle(); }
",
    )?;
    assert!(too_few.iter().any(|code| code == "J2077"));

    let too_many = diagnostic_codes(
        r"
module too_many;
enum Shape { Circle(i64), Origin }
fn main() -> Shape effects [] { return Shape.Circle(1, 2); }
",
    )?;
    assert!(too_many.iter().any(|code| code == "J2077"));

    let unit_with_arguments = diagnostic_codes(
        r"
module unit_with_arguments;
enum Color { Red, Green }
fn main() -> Color effects [] { return Color.Red(1); }
",
    )?;
    assert!(unit_with_arguments.iter().any(|code| code == "J2077"));

    let unknown_payload_type = diagnostic_codes(
        r"
module unknown_payload_type;
enum Shape { Circle(Shade) }
fn main() -> i64 effects [] { return 1; }
",
    )?;
    assert!(unknown_payload_type.iter().any(|code| code == "J2074"));

    let payload_type_mismatch = diagnostic_codes(
        r"
module payload_type_mismatch;
enum Shape { Circle(i64), Origin }
fn main() -> Shape effects [] { return Shape.Circle(true); }
",
    )?;
    assert!(payload_type_mismatch.iter().any(|code| code == "J2035"));

    let nominal_payload = diagnostic_codes(
        r"
module nominal_payload;
enum Color { Red, Green }
enum Shape { Circle(i64), Origin }
fn main() -> Color effects [] { return Shape.Circle(1); }
",
    )?;
    assert!(nominal_payload.iter().any(|code| code == "J2035"));
    Ok(())
}

#[test]
fn payload_type_count_is_bounded() -> Result<(), Box<dyn std::error::Error>> {
    let payload = vec!["i64"; 65].join(", ");
    let source = format!(
        "module payload_bound;\nenum Wide {{ Only({payload}) }}\nfn main() -> i64 effects [] {{ return 1; }}\n"
    );
    let codes = diagnostic_codes(&source)?;
    assert!(codes.iter().any(|code| code == "J2078"));
    Ok(())
}

#[test]
fn match_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"
module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn area(shape: Shape) -> i64 effects [] {
  return match shape {
    Shape.Circle(radius) => radius * radius,
    Shape.Rect(width, height) => width * height,
    Shape.Origin => 0
  };
}
fn describe(shape: Shape) -> i64 effects [] {
  return match shape { Shape.Circle(_) => 1, _ => 2 };
}
fn main() -> i64 effects [] { return area(Shape.Origin) + describe(Shape.Circle(1)); }
",
    )?;
    let receipt = check(&program)?;
    assert_eq!(receipt.enum_count, 1);
    Ok(())
}

#[test]
fn match_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let non_enum_scrutinee = diagnostic_codes(
        r"
module bad_scrutinee;
fn main() -> i64 effects [] { return match 42 { _ => 1 }; }
",
    )?;
    assert!(non_enum_scrutinee.iter().any(|code| code == "J2079"));

    let non_exhaustive = diagnostic_codes(
        r"
module non_exhaustive;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn main() -> i64 effects [] {
  return match Shape.Origin { Shape.Circle(radius) => radius, Shape.Rect(w, h) => w };
}
",
    )?;
    assert!(non_exhaustive.iter().any(|code| code == "J2080"));

    let duplicate_arm = diagnostic_codes(
        r"
module duplicate_arm;
enum Color { Red, Green }
fn main() -> i64 effects [] {
  return match Color.Red { Color.Red => 1, Color.Red => 2, Color.Green => 3 };
}
",
    )?;
    assert!(duplicate_arm.iter().any(|code| code == "J2081"));

    let after_wildcard = diagnostic_codes(
        r"
module after_wildcard;
enum Color { Red, Green }
fn main() -> i64 effects [] {
  return match Color.Red { _ => 1, Color.Green => 2 };
}
",
    )?;
    assert!(after_wildcard.iter().any(|code| code == "J2081"));

    let unknown_variant = diagnostic_codes(
        r"
module unknown_variant;
enum Shape { Circle(i64), Origin }
fn main() -> i64 effects [] {
  return match Shape.Origin { Shape.Square(side) => side, Shape.Origin => 0 };
}
",
    )?;
    assert!(unknown_variant.iter().any(|code| code == "J2082"));

    let foreign_enum = diagnostic_codes(
        r"
module foreign_enum;
enum Color { Red, Green }
enum Shape { Circle(i64), Origin }
fn main() -> i64 effects [] {
  return match Shape.Origin { Color.Red => 1, Shape.Origin => 0 };
}
",
    )?;
    assert!(foreign_enum.iter().any(|code| code == "J2082"));

    let binding_arity = diagnostic_codes(
        r"
module binding_arity;
enum Shape { Circle(i64), Origin }
fn main() -> i64 effects [] {
  return match Shape.Origin { Shape.Circle(a, b) => a, Shape.Origin => 0 };
}
",
    )?;
    assert!(binding_arity.iter().any(|code| code == "J2083"));

    let duplicate_binding = diagnostic_codes(
        r"
module duplicate_binding;
enum Shape { Rect(i64, i64), Origin }
fn main() -> i64 effects [] {
  return match Shape.Origin { Shape.Rect(w, w) => w, Shape.Origin => 0 };
}
",
    )?;
    assert!(duplicate_binding.iter().any(|code| code == "J2084"));

    let arm_type_mismatch = diagnostic_codes(
        r"
module arm_type_mismatch;
enum Shape { Circle(i64), Origin }
fn main() -> i64 effects [] {
  return match Shape.Origin { Shape.Circle(radius) => radius, Shape.Origin => true };
}
",
    )?;
    assert!(arm_type_mismatch.iter().any(|code| code == "J2035"));
    Ok(())
}

#[test]
fn match_bindings_are_scoped_per_arm() -> Result<(), Box<dyn std::error::Error>> {
    // The same binding name in two arms is two scopes, and a binding may
    // shadow an outer local inside its arm only.
    let program = parse(
        r"
module scoped;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn main() -> i64 effects [] {
  let value: i64 = 100;
  let picked: i64 = match Shape.Rect(3, 4) {
    Shape.Circle(value) => value,
    Shape.Rect(value, height) => value + height,
    Shape.Origin => 0
  };
  return picked + value;
}
",
    )?;
    check(&program)?;

    let leaked = diagnostic_codes(
        r"
module leaked;
enum Shape { Circle(i64), Origin }
fn main() -> i64 effects [] {
  let picked: i64 = match Shape.Circle(5) { Shape.Circle(radius) => radius, Shape.Origin => 0 };
  return radius;
}
",
    )?;
    assert!(leaked.iter().any(|code| code == "J2030"));
    Ok(())
}

#[test]
fn record_program_is_accepted_and_counted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"
module geometry;
record Point { x: i64, y: i64 }
record Segment { from: Point, to: Point }
enum Color { Red, Green }
record ColoredPoint { point: Point, color: Color }
fn main() -> i64 effects [] {
  let segment: Segment = Segment { to: Point { x: 3, y: 4 }, from: Point { x: 0, y: 0 } };
  let colored: ColoredPoint = ColoredPoint { color: Color.Red, point: segment.from };
  return segment.to.x + colored.point.y;
}
",
    )?;
    let receipt = check(&program)?;
    assert_eq!(receipt.record_count, 3);
    assert_eq!(receipt.enum_count, 1);
    Ok(())
}

#[test]
fn record_declaration_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let duplicate_record = diagnostic_codes(
        r"
module duplicate_record;
record Point { x: i64 }
record Point { y: i64 }
fn main() -> i64 effects [] { return 1; }
",
    )?;
    assert!(duplicate_record.iter().any(|code| code == "J2085"));

    let name_collision = diagnostic_codes(
        r"
module name_collision;
enum Point { Only }
record Point { x: i64 }
fn main() -> i64 effects [] { return 1; }
",
    )?;
    assert!(name_collision.iter().any(|code| code == "J2085"));

    let empty_record = diagnostic_codes(
        r"
module empty_record;
record Empty { }
fn main() -> i64 effects [] { return 1; }
",
    )?;
    assert!(empty_record.iter().any(|code| code == "J2086"));

    let duplicate_field = diagnostic_codes(
        r"
module duplicate_field;
record Point { x: i64, x: i64 }
fn main() -> i64 effects [] { return 1; }
",
    )?;
    assert!(duplicate_field.iter().any(|code| code == "J2087"));

    let too_many_fields = {
        let fields = vec!["i64"; 65]
            .iter()
            .enumerate()
            .map(|(index, _)| format!("f{index}: i64"))
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!(
            "module too_many_fields;\nrecord Wide {{ {fields} }}\nfn main() -> i64 effects [] {{ return 1; }}\n"
        );
        diagnostic_codes(&source)?
    };
    assert!(too_many_fields.iter().any(|code| code == "J2088"));

    let unknown_field_type = diagnostic_codes(
        r"
module unknown_field_type;
record Point { x: Shade }
fn main() -> i64 effects [] { return 1; }
",
    )?;
    assert!(unknown_field_type.iter().any(|code| code == "J2074"));
    Ok(())
}

#[test]
fn record_construction_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let unknown_record = diagnostic_codes(
        r"
module unknown_record;
fn main() -> i64 effects [] { let p: i64 = Point { x: 1 }; return 1; }
",
    )?;
    assert!(unknown_record.iter().any(|code| code == "J2089"));

    let enum_constructed_as_record = diagnostic_codes(
        r"
module enum_constructed_as_record;
enum Color { Red, Green }
fn main() -> Color effects [] { return Color { x: 1 }; }
",
    )?;
    assert!(
        enum_constructed_as_record
            .iter()
            .any(|code| code == "J2089")
    );

    let omitted_field = diagnostic_codes(
        r"
module omitted_field;
record Point { x: i64, y: i64 }
fn main() -> Point effects [] { return Point { x: 1 }; }
",
    )?;
    assert!(omitted_field.iter().any(|code| code == "J2090"));

    let undeclared_field = diagnostic_codes(
        r"
module undeclared_field;
record Point { x: i64, y: i64 }
fn main() -> Point effects [] { return Point { x: 1, y: 2, z: 3 }; }
",
    )?;
    assert!(undeclared_field.iter().any(|code| code == "J2091"));

    let supplied_twice = diagnostic_codes(
        r"
module supplied_twice;
record Point { x: i64, y: i64 }
fn main() -> Point effects [] { return Point { x: 1, y: 2, x: 3 }; }
",
    )?;
    assert!(supplied_twice.iter().any(|code| code == "J2092"));

    let field_type_mismatch = diagnostic_codes(
        r"
module field_type_mismatch;
record Point { x: i64, y: i64 }
fn main() -> Point effects [] { return Point { x: true, y: 2 }; }
",
    )?;
    assert!(field_type_mismatch.iter().any(|code| code == "J2035"));

    // Records are nominal: an identical field list is not the same type.
    let nominal_records = diagnostic_codes(
        r"
module nominal_records;
record Point { x: i64, y: i64 }
record Size { x: i64, y: i64 }
fn main() -> Point effects [] { return Size { x: 1, y: 2 }; }
",
    )?;
    assert!(nominal_records.iter().any(|code| code == "J2035"));

    // A record is not a `match` scrutinee: match stays enum-only.
    let record_scrutinee = diagnostic_codes(
        r"
module record_scrutinee;
record Point { x: i64, y: i64 }
fn main() -> i64 effects [] {
  let p: Point = Point { x: 1, y: 2 };
  return match p { _ => 1 };
}
",
    )?;
    assert!(record_scrutinee.iter().any(|code| code == "J2079"));
    Ok(())
}

#[test]
fn record_field_access_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let access_on_primitive = diagnostic_codes(
        r"
module access_on_primitive;
fn main() -> i64 effects [] { let value: i64 = 42; return value.x; }
",
    )?;
    assert!(access_on_primitive.iter().any(|code| code == "J2093"));

    let access_on_enum = diagnostic_codes(
        r"
module access_on_enum;
enum Color { Red, Green }
fn main() -> i64 effects [] { let color: Color = Color.Red; return color.x; }
",
    )?;
    assert!(access_on_enum.iter().any(|code| code == "J2093"));

    let undeclared_access = diagnostic_codes(
        r"
module undeclared_access;
record Point { x: i64, y: i64 }
fn main() -> i64 effects [] { let p: Point = Point { x: 1, y: 2 }; return p.z; }
",
    )?;
    assert!(undeclared_access.iter().any(|code| code == "J2094"));
    Ok(())
}

#[test]
fn tuple_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"
module pairs;
record Point { x: i64, y: i64 }
enum Color { Red, Green }
fn swap(pair: (i64, bool)) -> (bool, i64) effects [] { return (pair.1, pair.0); }
fn main() -> i64 effects [] {
  let picked: (i64, bool) = (7, true);
  let flipped: (bool, i64) = swap(picked);
  let nested: ((i64, Point), Color) = ((picked.0, Point { x: 1, y: 2 }), Color.Red);
  return nested.0.1.y + flipped.1;
}
",
    )?;
    check(&program)?;
    Ok(())
}

#[test]
fn tuple_type_and_literal_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // Tuples are structural: a different element order is a different
    // type, and the mismatch is the ordinary J2035.
    let wrong_order = diagnostic_codes(
        r"
module wrong_order;
fn main() -> (i64, bool) effects [] { return (true, 7); }
",
    )?;
    assert!(wrong_order.iter().any(|code| code == "J2035"));

    let wrong_arity = diagnostic_codes(
        r"
module wrong_arity;
fn main() -> i64 effects [] { let picked: (i64, bool) = (7, true, 9); return picked.0; }
",
    )?;
    assert!(wrong_arity.iter().any(|code| code == "J2035"));

    // An unknown named type inside a tuple type is J2074, as at the top
    // level.
    let unknown_inside = diagnostic_codes(
        r"
module unknown_inside;
fn main() -> i64 effects [] { let picked: (i64, Shade) = (7, 8); return picked.0; }
",
    )?;
    assert!(unknown_inside.iter().any(|code| code == "J2074"));

    // A tuple literal past the arity bound is J2095.
    let too_many_elements = {
        let elements = vec!["1"; 65].join(", ");
        let source = format!(
            "module too_many_elements;\nfn main() -> i64 effects [] {{ let picked: i64 = ({elements}).0; return picked; }}\n"
        );
        diagnostic_codes(&source)?
    };
    assert!(too_many_elements.iter().any(|code| code == "J2095"));

    // A tuple is not a `match` scrutinee: match stays enum-only.
    let tuple_scrutinee = diagnostic_codes(
        r"
module tuple_scrutinee;
fn main() -> i64 effects [] {
  let picked: (i64, bool) = (7, true);
  return match picked { _ => 1 };
}
",
    )?;
    assert!(tuple_scrutinee.iter().any(|code| code == "J2079"));
    Ok(())
}

#[test]
fn array_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"
module cells;
record Board { cells: [i64; 2] }
enum Bag { Cells([i64; 2]), Empty }
fn pick(cells: [i64; 3], index: i64) -> i64 effects [] { return cells[index]; }
fn main() -> i64 effects [] {
  let values: [i64; 3] = [7, 8, 9];
  let grid: [[i64; 2]; 2] = [[1, 2], [3, 4]];
  let board: Board = Board { cells: [5, 6] };
  let bag: Bag = Bag.Cells([10, 20]);
  let from_bag: i64 = match bag { Bag.Cells(cells) => cells[0] + cells[1], Bag.Empty => 0 };
  return pick(values, 1) + grid[1][0] + board.cells[1] + from_bag;
}
",
    )?;
    check(&program)?;
    Ok(())
}

#[test]
fn array_type_and_literal_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // Arrays are structural: a different length is a different type,
    // and the mismatch is the ordinary J2035.
    let wrong_length = diagnostic_codes(
        r"
module wrong_length;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8, 9]; return values[0]; }
",
    )?;
    assert!(wrong_length.iter().any(|code| code == "J2035"));

    // A homogeneous literal of the wrong element type is J2035 too.
    let wrong_element_type = diagnostic_codes(
        r"
module wrong_element_type;
fn main() -> i64 effects [] { let values: [i64; 2] = [true, false]; return values[0]; }
",
    )?;
    assert!(wrong_element_type.iter().any(|code| code == "J2035"));

    // A heterogeneous literal is J2099: its elements do not share the
    // first element's type.
    let heterogeneous = diagnostic_codes(
        r"
module heterogeneous;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, true]; return values[0]; }
",
    )?;
    assert!(heterogeneous.iter().any(|code| code == "J2099"));

    // An empty literal has no element type to infer: J2098.
    let empty = diagnostic_codes(
        r"
module empty;
fn main() -> i64 effects [] { let values: [i64; 1] = []; return values[0]; }
",
    )?;
    assert!(empty.iter().any(|code| code == "J2098"));

    // A literal past the length bound is J2098.
    let too_many_elements = {
        let elements = vec!["1"; 65].join(", ");
        let source = format!(
            "module too_many_elements;\nfn main() -> i64 effects [] {{ let values: [i64; 65] = [{elements}]; return values[0]; }}\n"
        );
        diagnostic_codes(&source)?
    };
    assert!(too_many_elements.iter().any(|code| code == "J2098"));

    // Array types outside 1..=64 are J2098 in type positions too.
    let zero_length_type = diagnostic_codes(
        r"
module zero_length_type;
fn main() -> i64 effects [] { let values: [i64; 0] = [7]; return values[0]; }
",
    )?;
    assert!(zero_length_type.iter().any(|code| code == "J2098"));

    // An unknown named type inside an array type is J2074, as at the
    // top level.
    let unknown_inside = diagnostic_codes(
        r"
module unknown_inside;
fn main() -> i64 effects [] { let values: [Shade; 2] = [7, 8]; return values[0]; }
",
    )?;
    assert!(unknown_inside.iter().any(|code| code == "J2074"));

    // An array is not a `match` scrutinee: match stays enum-only.
    let array_scrutinee = diagnostic_codes(
        r"
module array_scrutinee;
fn main() -> i64 effects [] {
  let values: [i64; 2] = [7, 8];
  return match values { _ => 1 };
}
",
    )?;
    assert!(array_scrutinee.iter().any(|code| code == "J2079"));
    Ok(())
}

#[test]
fn array_access_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let index_on_primitive = diagnostic_codes(
        r"
module index_on_primitive;
fn main() -> i64 effects [] { let value: i64 = 42; return value[0]; }
",
    )?;
    assert!(index_on_primitive.iter().any(|code| code == "J2100"));

    let index_on_tuple = diagnostic_codes(
        r"
module index_on_tuple;
fn main() -> i64 effects [] { let pair: (i64, i64) = (1, 2); return pair[0]; }
",
    )?;
    assert!(index_on_tuple.iter().any(|code| code == "J2100"));

    let non_integer_index = diagnostic_codes(
        r"
module non_integer_index;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8]; return values[true]; }
",
    )?;
    assert!(non_integer_index.iter().any(|code| code == "J2101"));
    Ok(())
}

#[test]
fn slice_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"
module views;
record Board { view: slice[i64; 2] }
enum Bag { View(slice[i64; 2]), Empty }
fn head(view: slice[i64; 4]) -> i64 effects [] { return view[0] + len(view); }
fn main() -> i64 effects [] {
  let values: [i64; 4] = [7, 8, 9, 10];
  let view: slice[i64; 4] = slice(values, 3);
  let board: Board = Board { view: slice([5, 6], 2) };
  let bag: Bag = Bag.View(slice([10, 20], 1));
  let from_bag: i64 = match bag { Bag.View(part) => part[0], Bag.Empty => 0 };
  let pair: (slice[i64; 4], i64) = (view, len(view));
  return head(view) + board.view[1] + from_bag + pair.1 + pair.0[2];
}
",
    )?;
    check(&program)?;
    Ok(())
}

#[test]
fn slice_type_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // A slice maximum outside 1..=64 is J2102 in type positions.
    let zero_maximum = diagnostic_codes(
        r"
module zero_maximum;
fn main() -> i64 effects [] { let view: slice[i64; 0] = slice([7, 8], 1); return view[0]; }
",
    )?;
    assert!(zero_maximum.iter().any(|code| code == "J2102"));

    let over_maximum = diagnostic_codes(
        r"
module over_maximum;
fn main() -> i64 effects [] { let view: slice[i64; 65] = slice([7, 8], 1); return view[0]; }
",
    )?;
    assert!(over_maximum.iter().any(|code| code == "J2102"));

    // An unknown named type inside a slice type is J2074, as at the
    // top level.
    let unknown_inside = diagnostic_codes(
        r"
module unknown_inside;
fn main() -> i64 effects [] { let view: slice[Shade; 2] = slice([7, 8], 1); return view[0]; }
",
    )?;
    assert!(unknown_inside.iter().any(|code| code == "J2074"));

    // Slices are structural: a construction over a longer base has a
    // larger bound, and the mismatch with a smaller annotation is
    // the ordinary J2035.
    let bound_mismatch = diagnostic_codes(
        r"
module bound_mismatch;
fn main() -> i64 effects [] { let values: [i64; 4] = [7, 8, 9, 10]; let view: slice[i64; 2] = slice(values, 2); return view[0]; }
",
    )?;
    assert!(bound_mismatch.iter().any(|code| code == "J2035"));

    // A slice is not a `match` scrutinee: match stays enum-only.
    let slice_scrutinee = diagnostic_codes(
        r"
module slice_scrutinee;
fn main() -> i64 effects [] {
  let view: slice[i64; 2] = slice([7, 8], 1);
  return match view { _ => 1 };
}
",
    )?;
    assert!(slice_scrutinee.iter().any(|code| code == "J2079"));
    Ok(())
}

#[test]
fn slice_construction_and_access_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // The construction base must be an array or a slice: J2103.
    let base_not_collection = diagnostic_codes(
        r"
module base_not_collection;
fn main() -> i64 effects [] { let view: slice[i64; 2] = slice(42, 1); return view[0]; }
",
    )?;
    assert!(base_not_collection.iter().any(|code| code == "J2103"));

    // The construction length must be an `i64`: J2104.
    let length_not_integer = diagnostic_codes(
        r"
module length_not_integer;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8]; let view: slice[i64; 2] = slice(values, true); return view[0]; }
",
    )?;
    assert!(length_not_integer.iter().any(|code| code == "J2104"));

    // A slice index must be an `i64`: J2105.
    let slice_index_not_integer = diagnostic_codes(
        r"
module slice_index_not_integer;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8]; let view: slice[i64; 2] = slice(values, 1); return view[true]; }
",
    )?;
    assert!(slice_index_not_integer.iter().any(|code| code == "J2105"));

    // `len` applies to slices alone: an array argument is J2106.
    let len_of_array = diagnostic_codes(
        r"
module len_of_array;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8]; return len(values); }
",
    )?;
    assert!(len_of_array.iter().any(|code| code == "J2106"));

    // A primitive argument is J2106 too.
    let len_of_integer = diagnostic_codes(
        r"
module len_of_integer;
fn main() -> i64 effects [] { return len(42); }
",
    )?;
    assert!(len_of_integer.iter().any(|code| code == "J2106"));
    Ok(())
}

#[test]
fn bytes_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r#"
module blobs;
record Packet { data: bytes, size: i64 }
enum Wrap { Raw(bytes), Empty }
fn weigh(data: bytes) -> i64 effects [] { return data[0] + len(data); }
fn main() -> i64 effects [] {
  let raw: bytes = b"\xff\x00A";
  let text: string = string(b"hola");
  let encoded: bytes = bytes(text);
  let packet: Packet = Packet { data: raw, size: len(raw) };
  let wrap: Wrap = Wrap.Raw(encoded);
  let from_wrap: i64 = match wrap { Wrap.Raw(part) => part[1], Wrap.Empty => 0 };
  let pair: (bytes, i64) = (encoded, weigh(encoded));
  let many: [bytes; 2] = [raw, encoded];
  return packet.data[2] + packet.size + from_wrap + pair.1 + len(many[0]) + pair.0[0];
}
"#,
    )?;
    check(&program)?;
    Ok(())
}

#[test]
fn bytes_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // A bytes index must be an `i64`: J2107.
    let bytes_index_not_integer = diagnostic_codes(
        r#"
module bytes_index_not_integer;
fn main() -> i64 effects [] { let data: bytes = b"ab"; return data[true]; }
"#,
    )?;
    assert!(bytes_index_not_integer.iter().any(|code| code == "J2107"));

    // The encode conversion takes a string: J2108.
    let encode_of_integer = diagnostic_codes(
        r"
module encode_of_integer;
fn main() -> i64 effects [] { let data: bytes = bytes(42); return len(data); }
",
    )?;
    assert!(encode_of_integer.iter().any(|code| code == "J2108"));

    // The decode conversion takes bytes: J2109.
    let decode_of_string = diagnostic_codes(
        r#"
module decode_of_string;
fn main() -> i64 effects [] { let text: string = string("text"); return len(bytes(text)); }
"#,
    )?;
    assert!(decode_of_string.iter().any(|code| code == "J2109"));

    // `len` does not apply to strings: text stays opaque, J2106.
    let len_of_string = diagnostic_codes(
        r#"
module len_of_string;
fn main() -> i64 effects [] { return len("text"); }
"#,
    )?;
    assert!(len_of_string.iter().any(|code| code == "J2106"));

    // A string is never indexable: J2100.
    let index_on_string = diagnostic_codes(
        r#"
module index_on_string;
fn main() -> i64 effects [] { return "text"[0]; }
"#,
    )?;
    assert!(index_on_string.iter().any(|code| code == "J2100"));

    // No implicit coercion crosses the bytes/text boundary in
    // either direction: both annotation mismatches are J2035.
    let bytes_as_string = diagnostic_codes(
        r#"
module bytes_as_string;
fn main() -> i64 effects [] { let text: string = b"a"; return len(bytes(text)); }
"#,
    )?;
    assert!(bytes_as_string.iter().any(|code| code == "J2035"));

    let string_as_bytes = diagnostic_codes(
        r#"
module string_as_bytes;
fn main() -> i64 effects [] { let data: bytes = "a"; return len(data); }
"#,
    )?;
    assert!(string_as_bytes.iter().any(|code| code == "J2035"));

    // Bytes are not a `match` scrutinee: match stays enum-only.
    let bytes_scrutinee = diagnostic_codes(
        r#"
module bytes_scrutinee;
fn main() -> i64 effects [] {
  let data: bytes = b"a";
  return match data { _ => 1 };
}
"#,
    )?;
    assert!(bytes_scrutinee.iter().any(|code| code == "J2079"));
    Ok(())
}

#[test]
fn tuple_access_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let index_on_primitive = diagnostic_codes(
        r"
module index_on_primitive;
fn main() -> i64 effects [] { let value: i64 = 42; return value.0; }
",
    )?;
    assert!(index_on_primitive.iter().any(|code| code == "J2096"));

    let index_on_record = diagnostic_codes(
        r"
module index_on_record;
record Point { x: i64, y: i64 }
fn main() -> i64 effects [] { let p: Point = Point { x: 1, y: 2 }; return p.0; }
",
    )?;
    assert!(index_on_record.iter().any(|code| code == "J2096"));

    let index_out_of_range = diagnostic_codes(
        r"
module index_out_of_range;
fn main() -> i64 effects [] { let picked: (i64, bool) = (7, true); return picked.2; }
",
    )?;
    assert!(index_out_of_range.iter().any(|code| code == "J2097"));
    Ok(())
}

#[test]
fn map_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r#"
module scores;
record Board { table: map[string; i64; 4] }
enum Wrap { Scores(map[string; i64; 2]), Empty }
fn lookup(table: map[string; i64; 4], name: string) -> i64 effects [] { return table[name]; }
fn main() -> i64 effects [] {
  let table: map[string; i64; 4] = { "luis" => 5, "ana" => 3, "zoe" => 8, "max" => 1 };
  let board: Board = Board { table: table };
  let wrap: Wrap = Wrap.Scores({ "a" => 1, "b" => 2 });
  let from_wrap: i64 = match wrap { Wrap.Scores(part) => part["b"], Wrap.Empty => 0 };
  let pair: (map[i64; bool; 2], i64) = ({ 1 => true, 2 => false }, lookup(board.table, "ana"));
  let many: [map[string; i64; 1]; 2] = [{ "x" => 9 }, { "y" => 10 }];
  let dynamic: string = "zoe";
  return pair.1 + from_wrap + many[1]["y"] + board.table[dynamic];
}
"#,
    )?;
    check(&program)?;
    Ok(())
}

#[test]
fn map_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // A map type capacity of zero is outside 1..=64: J2110.
    let zero_capacity = diagnostic_codes(
        r#"
module zero_capacity;
fn main() -> i64 effects [] { let table: map[string; i64; 0] = { "a" => 1 }; return table["a"]; }
"#,
    )?;
    assert!(zero_capacity.iter().any(|code| code == "J2110"));

    // A map type capacity of 65 is outside 1..=64: J2110.
    let over_capacity = diagnostic_codes(
        r#"
module over_capacity;
fn main() -> i64 effects [] { let table: map[string; i64; 65] = { "a" => 1 }; return table["a"]; }
"#,
    )?;
    assert!(over_capacity.iter().any(|code| code == "J2110"));

    // The empty literal has no entry count inside the bound: J2110.
    let empty_literal = diagnostic_codes(
        r#"
module empty_literal;
fn main() -> i64 effects [] { let table: map[string; i64; 2] = {}; return table["a"]; }
"#,
    )?;
    assert!(empty_literal.iter().any(|code| code == "J2110"));

    // A literal with 65 entries exceeds the bound: J2110.
    let mut entries = String::new();
    for index in 0..65 {
        if index > 0 {
            entries.push_str(", ");
        }
        entries.push_str(&index.to_string());
        entries.push_str(" => ");
        entries.push_str(&index.to_string());
    }
    let big_literal = diagnostic_codes(&format!(
        "\nmodule big_literal;\nfn main() -> i64 effects [] {{ let table: map[i64; i64; 64] = {{ {entries} }}; return table[0]; }}\n"
    ))?;
    assert!(big_literal.iter().any(|code| code == "J2110"));

    // Literal keys must share one type: J2111.
    let mixed_keys = diagnostic_codes(
        r#"
module mixed_keys;
fn main() -> i64 effects [] { let table: map[string; i64; 2] = { "a" => 1, 2 => 3 }; return table["a"]; }
"#,
    )?;
    assert!(mixed_keys.iter().any(|code| code == "J2111"));

    // Literal values must share one type: J2112.
    let mixed_values = diagnostic_codes(
        r#"
module mixed_values;
fn main() -> i64 effects [] { let table: map[string; i64; 2] = { "a" => 1, "b" => true }; return table["a"]; }
"#,
    )?;
    assert!(mixed_values.iter().any(|code| code == "J2112"));

    // A tuple is not a permitted key type: J2113.
    let tuple_key = diagnostic_codes(
        r"
module tuple_key;
fn main() -> i64 effects [] { let table: map[(i64, i64); i64; 2] = { (1, 2) => 3 }; return table[(1, 2)]; }
",
    )?;
    assert!(tuple_key.iter().any(|code| code == "J2113"));

    // A declared record is not a permitted key type either: J2113.
    let record_key = diagnostic_codes(
        r"
module record_key;
record Point { x: i64 }
fn main() -> i64 effects [] { let table: map[Point; i64; 1] = { Point { x: 1 } => 3 }; return 0; }
",
    )?;
    assert!(record_key.iter().any(|code| code == "J2113"));
    Ok(())
}

#[test]
fn map_access_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // A lookup key must have the map's key type: J2114.
    let wrong_lookup_key = diagnostic_codes(
        r#"
module wrong_lookup_key;
fn main() -> i64 effects [] { let table: map[string; i64; 1] = { "a" => 1 }; return table[7]; }
"#,
    )?;
    assert!(wrong_lookup_key.iter().any(|code| code == "J2114"));

    // Membership of a non-map is rejected: J2115.
    let contains_non_map = diagnostic_codes(
        r"
module contains_non_map;
fn main() -> bool effects [] { let values: [i64; 2] = [1, 2]; return contains(values, 1); }
",
    )?;
    assert!(contains_non_map.iter().any(|code| code == "J2115"));

    // A membership key must have the map's key type: J2116.
    let wrong_contains_key = diagnostic_codes(
        r#"
module wrong_contains_key;
fn main() -> bool effects [] { let table: map[string; i64; 1] = { "a" => 1 }; return contains(table, true); }
"#,
    )?;
    assert!(wrong_contains_key.iter().any(|code| code == "J2116"));

    // A literal whose inferred capacity disagrees with its annotation
    // is a structural disagreement: J2035.
    let capacity_disagreement = diagnostic_codes(
        r#"
module capacity_disagreement;
fn main() -> i64 effects [] { let table: map[string; i64; 4] = { "a" => 1, "b" => 2 }; return table["a"]; }
"#,
    )?;
    assert!(capacity_disagreement.iter().any(|code| code == "J2035"));

    // Match stays enum-only over a map scrutinee: J2079.
    let match_on_map = diagnostic_codes(
        r#"
module match_on_map;
enum Shade { Light, Dark }
fn main() -> i64 effects [] { let table: map[string; i64; 1] = { "a" => 1 }; return match table { Shade.Light => 1, Shade.Dark => 2 }; }
"#,
    )?;
    assert!(match_on_map.iter().any(|code| code == "J2079"));

    // Maps have no dynamic length: `len` of a map is J2106.
    let len_of_map = diagnostic_codes(
        r#"
module len_of_map;
fn main() -> i64 effects [] { let table: map[string; i64; 1] = { "a" => 1 }; return len(table); }
"#,
    )?;
    assert!(len_of_map.iter().any(|code| code == "J2106"));
    Ok(())
}

#[test]
fn set_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r#"
module numbers;
record Bag { values: set[i64; 4] }
enum Wrap { Values(set[string; 2]), Empty }
fn has(values: set[i64; 4], needle: i64) -> bool effects [] { return contains(values, needle); }
fn score(part: set[string; 2]) -> i64 effects [] { let by_flag: map[bool; i64; 2] = { true => 2, false => 0 }; return by_flag[contains(part, "a")]; }
fn main() -> i64 effects [] {
  let values: set[i64; 4] = { 9, 4, 7, 1 };
  let bag: Bag = Bag { values: values };
  let wrap: Wrap = Wrap.Values({ "a", "b" });
  let from_wrap: i64 = match wrap { Wrap.Values(part) => score(part), Wrap.Empty => 0 };
  let by_flag: map[bool; i64; 2] = { true => 1, false => 0 };
  let pair: (set[bool; 2], i64) = ({ true, false }, by_flag[has(bag.values, 7)]);
  let many: [set[i64; 1]; 2] = [{ 9 }, { 10 }];
  let weights: map[bool; i64; 2] = { true => 100, false => 0 };
  let dynamic: i64 = 4;
  return pair.1 + from_wrap + weights[contains(many[1], 10)] + weights[contains(values, dynamic)] * 10;
}
"#,
    )?;
    check(&program)?;
    Ok(())
}

#[test]
fn set_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // A set type capacity of zero is outside 1..=64: J2117.
    let zero_capacity = diagnostic_codes(
        r"
module zero_capacity;
fn main() -> i64 effects [] { let values: set[i64; 0] = { 1 }; return 0; }
",
    )?;
    assert!(zero_capacity.iter().any(|code| code == "J2117"));

    // A set type capacity of 65 is outside 1..=64: J2117.
    let over_capacity = diagnostic_codes(
        r"
module over_capacity;
fn main() -> i64 effects [] { let values: set[i64; 65] = { 1 }; return 0; }
",
    )?;
    assert!(over_capacity.iter().any(|code| code == "J2117"));

    // A literal with 65 elements exceeds the bound: J2117.
    let mut elements = String::new();
    for index in 0..65 {
        if index > 0 {
            elements.push_str(", ");
        }
        elements.push_str(&index.to_string());
    }
    let big_literal = diagnostic_codes(&format!(
        "\nmodule big_literal;\nfn main() -> i64 effects [] {{ let values: set[i64; 64] = {{ {elements} }}; return 0; }}\n"
    ))?;
    assert!(big_literal.iter().any(|code| code == "J2117"));

    // Literal elements must share one type: J2118.
    let mixed_elements = diagnostic_codes(
        r#"
module mixed_elements;
fn main() -> i64 effects [] { let values: set[i64; 2] = { 1, "a" }; return 0; }
"#,
    )?;
    assert!(mixed_elements.iter().any(|code| code == "J2118"));

    // A tuple is not a permitted element type: J2119.
    let tuple_element = diagnostic_codes(
        r"
module tuple_element;
fn main() -> i64 effects [] { let values: set[(i64, i64); 2] = { (1, 2) }; return 0; }
",
    )?;
    assert!(tuple_element.iter().any(|code| code == "J2119"));

    // A declared record is not a permitted element type either: J2119.
    let record_element = diagnostic_codes(
        r"
module record_element;
record Point { x: i64 }
fn main() -> i64 effects [] { let values: set[Point; 1] = { Point { x: 1 } }; return 0; }
",
    )?;
    assert!(record_element.iter().any(|code| code == "J2119"));
    Ok(())
}

#[test]
fn set_access_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // A membership element must have the set's element type: J2122.
    let wrong_contains_element = diagnostic_codes(
        r#"
module wrong_contains_element;
fn main() -> bool effects [] { let values: set[i64; 1] = { 1 }; return contains(values, "a"); }
"#,
    )?;
    assert!(wrong_contains_element.iter().any(|code| code == "J2122"));

    // A literal whose inferred capacity disagrees with its annotation
    // is a structural disagreement: J2035.
    let capacity_disagreement = diagnostic_codes(
        r"
module capacity_disagreement;
fn main() -> i64 effects [] { let values: set[i64; 4] = { 1, 2 }; return 0; }
",
    )?;
    assert!(capacity_disagreement.iter().any(|code| code == "J2035"));

    // Match stays enum-only over a set scrutinee: J2079.
    let match_on_set = diagnostic_codes(
        r"
module match_on_set;
enum Shade { Light, Dark }
fn main() -> i64 effects [] { let values: set[i64; 1] = { 1 }; return match values { Shade.Light => 1, Shade.Dark => 2 }; }
",
    )?;
    assert!(match_on_set.iter().any(|code| code == "J2079"));

    // Sets have no dynamic length: `len` of a set is J2106.
    let len_of_set = diagnostic_codes(
        r"
module len_of_set;
fn main() -> i64 effects [] { let values: set[i64; 1] = { 1 }; return len(values); }
",
    )?;
    assert!(len_of_set.iter().any(|code| code == "J2106"));

    // Sets are not indexable: index access on a set is J2100.
    let index_of_set = diagnostic_codes(
        r"
module index_of_set;
fn main() -> i64 effects [] { let values: set[i64; 1] = { 1 }; return values[0]; }
",
    )?;
    assert!(index_of_set.iter().any(|code| code == "J2100"));
    Ok(())
}

#[test]
fn if_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"
module billing;
record Receipt { total: i64, waived: bool }
enum Tier { Basic, Premium }
fn ping() -> unit effects [] { return; }
fn discount(total: i64, member: bool) -> i64 effects [] { return if member { total / 10 } else { 0 }; }
fn tier_of(score: i64) -> Tier effects [] { return if score >= 50 { Tier.Premium } else { Tier.Basic }; }
fn main() -> i64 effects [] {
  let receipt: Receipt = Receipt { total: 200, waived: false };
  let charged: i64 = if receipt.waived { 0 } else { receipt.total - discount(receipt.total, true) };
  let tier: Tier = tier_of(charged);
  let label: i64 = match tier { Tier.Basic => 1, Tier.Premium => if charged > 100 { 3 } else { 2 } };
  let pair: (i64, bool) = (if label == 3 { 30 } else { 20 }, label == 3);
  let cells: [i64; 2] = [if pair.1 { 1 } else { 0 }, pair.0];
  if charged > 0 { ping() };
  return charged + label + cells[0] * 10 + cells[1];
}
",
    )?;
    check(&program)?;
    Ok(())
}

#[test]
fn if_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // The condition must be a bool value: J2120.
    let numeric_condition = diagnostic_codes(
        r"
module numeric_condition;
fn main() -> i64 effects [] { return if 1 { 2 } else { 3 }; }
",
    )?;
    assert!(numeric_condition.iter().any(|code| code == "J2120"));

    // An else-less conditional is the statement form: its branch
    // must produce unit: J2121.
    let valued_branch = diagnostic_codes(
        r"
module valued_branch;
fn main() -> i64 effects [] { if true { 2 }; return 0; }
",
    )?;
    assert!(valued_branch.iter().any(|code| code == "J2121"));

    // The else branch must produce the then branch's type: J2035.
    let mismatched_else = diagnostic_codes(
        r"
module mismatched_else;
fn main() -> i64 effects [] { return if true { 2 } else { false }; }
",
    )?;
    assert!(mismatched_else.iter().any(|code| code == "J2035"));
    Ok(())
}

#[test]
fn while_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"
module loops;
enum Gate { Open, Shut }
fn ping() -> unit effects [] { return; }
fn cycle(flag: bool) -> i64 effects [] {
  while flag fuel 3 { ping() };
  return if flag { 1 } else { 2 };
}
fn main() -> i64 effects [] {
  let gate: Gate = Gate.Shut;
  while 1 < 2 fuel 2 { while 2 < 3 fuel 2 { ping() } };
  if gate == Gate.Shut { while gate == Gate.Open fuel 1 { ping() } };
  let label: i64 = match gate {
    Gate.Open => 1,
    Gate.Shut => if 2 < 3 { cycle(false) } else { 0 }
  };
  return label + cycle(true);
}
",
    )?;
    let receipt = check(&program)?;
    // A program with loops declares the fuel-bounded termination
    // profile seated by L03-b.
    assert_eq!(
        receipt.termination_profile,
        "fuel-bounded-loops-acyclic-call-graph-bounded-vm"
    );
    // A loop-free program keeps the historical profile string
    // bit-identically, so pre-L03-b receipts stay as issued.
    let loopless = parse(
        r"
module plain;
fn main() -> i64 effects [] { return if 1 < 2 { 10 } else { 20 }; }
",
    )?;
    let loopless_receipt = check(&loopless)?;
    assert_eq!(
        loopless_receipt.termination_profile,
        "no-loops-acyclic-call-graph-bounded-vm"
    );
    Ok(())
}

#[test]
fn while_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // The condition must be a bool value: J2123.
    let numeric_condition = diagnostic_codes(
        r"
module numeric_condition;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { while 1 fuel 3 { ping() }; return 0; }
",
    )?;
    assert!(numeric_condition.iter().any(|code| code == "J2123"));

    // The body must produce unit: J2124.
    let valued_body = diagnostic_codes(
        r"
module valued_body;
fn main() -> i64 effects [] { while true fuel 3 { 2 }; return 0; }
",
    )?;
    assert!(valued_body.iter().any(|code| code == "J2124"));

    // The fuel budget must lie in 1..=1024: J2125 at both ends.
    let zero_fuel = diagnostic_codes(
        r"
module zero_fuel;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { while true fuel 0 { ping() }; return 0; }
",
    )?;
    assert!(zero_fuel.iter().any(|code| code == "J2125"));
    let oversized_fuel = diagnostic_codes(
        r"
module oversized_fuel;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { while true fuel 1025 { ping() }; return 0; }
",
    )?;
    assert!(oversized_fuel.iter().any(|code| code == "J2125"));
    Ok(())
}

#[test]
fn for_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r#"
module walk;
fn ping() -> unit effects [] { return; }
fn note(value: i64) -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let values: [i64; 3] = [7, 8, 9];
  let view: slice[i64; 3] = slice(values, 2);
  let data: bytes = bytes("hi");
  let table: map[string; i64; 2] = { "b" => 2, "a" => 1 };
  let names: set[string; 2] = { "zoe", "ana" };
  for item in values { note(item) };
  for item in view { note(item) };
  for byte in data { note(byte) };
  for entry in table { note(entry.1) };
  for name in names { if name == "ana" { ping() } };
  return 5;
}
"#,
    )?;
    let receipt = check(&program)?;
    // A program with an iteration loop declares the fuel-bounded
    // termination profile seated by L03-b, like a while program.
    assert_eq!(
        receipt.termination_profile,
        "fuel-bounded-loops-acyclic-call-graph-bounded-vm"
    );
    Ok(())
}

#[test]
fn for_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // The collection must be one of the five collection types:
    // J2126.
    let scalar_collection = diagnostic_codes(
        r"
module scalar_collection;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { for x in 42 { ping() }; return 0; }
",
    )?;
    assert!(scalar_collection.iter().any(|code| code == "J2126"));
    let text_collection = diagnostic_codes(
        r#"
module text_collection;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { for x in "abc" { ping() }; return 0; }
"#,
    )?;
    assert!(text_collection.iter().any(|code| code == "J2126"));

    // The body must produce unit: J2127.
    let valued_body = diagnostic_codes(
        r"
module valued_body;
fn main() -> i64 effects [] { let xs: [i64; 2] = [1, 2]; for x in xs { x }; return 0; }
",
    )?;
    assert!(valued_body.iter().any(|code| code == "J2127"));

    // The iteration variable is not in scope in the collection
    // expression: reading it there is an unknown variable. (The
    // name sits inside an array literal: a bare unknown name
    // before `{` would read as a record construction, the
    // L01-d grammar rule every primary form shares.)
    let self_collection = diagnostic_codes(
        r"
module self_collection;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { for x in [x] { ping() }; return 0; }
",
    )?;
    assert!(!self_collection.is_empty());
    assert!(self_collection.iter().all(|code| code != "J2126"));

    // Nor after the loop: the binding ends with the body.
    let escaped_variable = diagnostic_codes(
        r"
module escaped_variable;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { let xs: [i64; 2] = [1, 2]; for x in xs { ping() }; return x; }
",
    )?;
    assert!(!escaped_variable.is_empty());

    // A map binds the (key, value) pair: `.1` is the value, and
    // using the pair as the key type fails on its own terms.
    let pair_as_key = diagnostic_codes(
        r#"
module pair_as_key;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let table: map[string; i64; 1] = { "a" => 1 };
  for entry in table { if contains(table, entry) { ping() } };
  return 0;
}
"#,
    )?;
    assert!(!pair_as_key.is_empty());
    Ok(())
}

#[test]
fn break_continue_program_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r#"
module exits;
enum Gate { Open, Shut }
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let gate: Gate = Gate.Shut;
  let flag: bool = true;
  let values: [i64; 3] = [7, 8, 9];
  let grid: [[i64; 2]; 2] = [[1, 2], [3, 4]];
  while flag fuel 3 { if flag { break } else { ping() } };
  while flag fuel 3 { break };
  for item in values { if item == 8 { continue } else { ping() } };
  for item in values { match gate { Gate.Open => break, Gate.Shut => ping() } };
  while 1 > 2 fuel 2 { match gate { Gate.Open => continue, Gate.Shut => ping() } };
  for row in grid { for cell in row { if cell == 2 { break } else { ping() } } };
  while flag fuel 3 { for item in values { if item == 9 { continue } else { ping() } } };
  return 5;
}
"#,
    )?;
    let receipt = check(&program)?;
    assert_eq!(
        receipt.termination_profile,
        "fuel-bounded-loops-acyclic-call-graph-bounded-vm"
    );
    Ok(())
}

#[test]
fn break_continue_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // A break outside any loop body: J2128 — as a statement, in
    // a let initializer, and inside a function of its own (a
    // caller loop does not lend its body across a call).
    let statement_break = diagnostic_codes(
        r"
module statement_break;
fn main() -> i64 effects [] { break; return 0; }
",
    )?;
    assert!(statement_break.iter().any(|code| code == "J2128"));
    let let_break = diagnostic_codes(
        r"
module let_break;
fn main() -> i64 effects [] { let value: i64 = break; return value; }
",
    )?;
    assert!(let_break.iter().any(|code| code == "J2128"));
    let helper_break = diagnostic_codes(
        r"
module helper_break;
fn ping() -> unit effects [] { return; }
fn helper() -> unit effects [] { break; return; }
fn main() -> i64 effects [] { while 1 > 2 fuel 2 { helper() }; return 0; }
",
    )?;
    assert!(helper_break.iter().any(|code| code == "J2128"));

    // A continue outside any loop body: J2129.
    let statement_continue = diagnostic_codes(
        r"
module statement_continue;
fn main() -> i64 effects [] { continue; return 0; }
",
    )?;
    assert!(statement_continue.iter().any(|code| code == "J2129"));

    // Inside a loop but not in an exit position: J2130/J2131 —
    // as a call argument, in a nested loop's condition, and in a
    // nested iteration's collection.
    let argument_break = diagnostic_codes(
        r"
module argument_break;
fn note(value: i64) -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let values: [i64; 2] = [1, 2];
  for item in values { note(break) };
  return 0;
}
",
    )?;
    assert!(argument_break.iter().any(|code| code == "J2130"));
    let condition_continue = diagnostic_codes(
        r"
module condition_continue;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let flag: bool = true;
  while flag fuel 3 { while continue == true fuel 2 { ping() } };
  return 0;
}
",
    )?;
    assert!(condition_continue.iter().any(|code| code == "J2131"));
    let collection_break = diagnostic_codes(
        r"
module collection_break;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let flag: bool = true;
  while flag fuel 3 { for item in [break] { ping() } };
  return 0;
}
",
    )?;
    assert!(collection_break.iter().any(|code| code == "J2130"));

    // In a scrutinee: the exit binds the loop, never the value
    // being matched on.
    let scrutinee_continue = diagnostic_codes(
        r"
module scrutinee_continue;
enum Gate { Open, Shut }
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let values: [i64; 2] = [1, 2];
  for item in values { match (continue) { Gate.Open => ping(), Gate.Shut => ping() } };
  return 0;
}
",
    )?;
    assert!(scrutinee_continue.iter().any(|code| code == "J2131"));
    Ok(())
}
