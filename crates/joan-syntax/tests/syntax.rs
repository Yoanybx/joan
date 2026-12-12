//! Parser and canonical-formatter contract tests.

use joan_syntax::{format_source, parse};
use proptest::prelude::*;

const CANONICAL: &str = r#"module agent;

fn main() -> i64 effects [network_send] {
  let answer: i64 = 40 + 2;
  request network_send("agent-b", answer);
  return answer;
}
"#;

#[test]
fn formatter_is_idempotent() -> Result<(), Box<dyn std::error::Error>> {
    let dense = r#"module agent; fn main()->i64 effects[network_send]{let answer:i64=40+2;request network_send("agent-b",answer);return answer;}"#;
    let once = format_source(dense)?;
    let twice = format_source(&once)?;
    assert_eq!(once, CANONICAL);
    assert_eq!(once, twice);
    Ok(())
}

#[test]
fn linear_authority_syntax_formats_canonically() -> Result<(), Box<dyn std::error::Error>> {
    let dense = r#"module linear;fn main()->unit effects[network_send]authorities[send_once:network_send]{request network_send("peer")using send_once;return;}"#;
    let expected = r#"module linear;

fn main() -> unit effects [network_send] authorities [send_once: network_send] {
  request network_send("peer") using send_once;
  return;
}
"#;
    let formatted = format_source(dense)?;
    assert_eq!(formatted, expected);
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn linear_context_words_remain_valid_legacy_identifiers() -> Result<(), Box<dyn std::error::Error>>
{
    let source = r"module contextual;
fn echo(authorities: i64) -> i64 effects [] {
  let using: i64 = authorities;
  return using;
}
fn main() -> i64 effects [] { return echo(42); }
";
    let formatted = format_source(source)?;
    assert!(formatted.contains("echo(authorities: i64)"));
    assert!(formatted.contains("let using: i64 = authorities;"));
    Ok(())
}

#[test]
fn information_flow_syntax_formats_canonically() -> Result<(), Box<dyn std::error::Error>> {
    let dense = r#"module secure flow;fn relay(payload:string flow[secret,tenant:agent_a,purpose:handoff])->string flow[secret,tenant:agent_a,purpose:handoff]effects[]authorities[]{let copy:string flow[secret,tenant:agent_a,purpose:handoff]=payload;return copy;}fn main()->unit flow[public]effects[network_send]authorities[send_once:network_send]{let payload:string flow[secret,tenant:agent_a,purpose:handoff]="classified";request network_send(payload)using send_once flow[secret,tenant:agent_a,purpose:handoff];return;}"#;
    let expected = r#"module secure flow;

fn relay(payload: string flow [secret, tenant:agent_a, purpose:handoff]) -> string flow [secret, tenant:agent_a, purpose:handoff] effects [] authorities [] {
  let copy: string flow [secret, tenant:agent_a, purpose:handoff] = payload;
  return copy;
}

fn main() -> unit flow [public] effects [network_send] authorities [send_once: network_send] {
  let payload: string flow [secret, tenant:agent_a, purpose:handoff] = "classified";
  request network_send(payload) using send_once flow [secret, tenant:agent_a, purpose:handoff];
  return;
}
"#;
    let formatted = format_source(dense)?;
    assert_eq!(formatted, expected);
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn flow_context_word_remains_a_legacy_identifier() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"module contextual;
fn echo(flow: i64) -> i64 effects [] { return flow; }
fn main() -> i64 effects [] { return echo(42); }
";
    let formatted = format_source(source)?;
    assert!(formatted.contains("echo(flow: i64)"));
    Ok(())
}

#[test]
fn malformed_source_has_a_stable_parse_diagnostic() -> Result<(), Box<dyn std::error::Error>> {
    let Err(report) = parse("module missing_semicolon") else {
        return Err("malformed source unexpectedly parsed".into());
    };
    assert_eq!(report.phase, "parse");
    assert_eq!(report.diagnostics[0].code, "J1003");
    Ok(())
}

#[test]
fn line_and_nested_block_comments_are_ignored() -> Result<(), Box<dyn std::error::Error>> {
    let commented = r"/* outer /* nested */ block */
module agent; // module declaration
fn main() -> i64 effects [] { return 42; }
";
    let program = parse(commented)?;
    assert_eq!(program.module, "agent");
    assert_eq!(program.functions.len(), 1);
    Ok(())
}

#[test]
fn unterminated_block_comment_has_a_stable_diagnostic() -> Result<(), Box<dyn std::error::Error>> {
    let Err(report) = parse("/* never closed") else {
        return Err("unterminated block comment unexpectedly parsed".into());
    };
    assert_eq!(report.phase, "lex");
    assert_eq!(report.diagnostics[0].code, "J0012");
    Ok(())
}

#[test]
fn enum_declarations_format_canonically() -> Result<(), Box<dyn std::error::Error>> {
    let dense = r"module traffic;enum Color{Red,Green,Blue}fn favorite()->Color effects[]{return Color.Green;}fn main()->Color effects[]{return favorite();}";
    let expected = r"module traffic;

enum Color { Red, Green, Blue }

fn favorite() -> Color effects [] {
  return Color.Green;
}

fn main() -> Color effects [] {
  return favorite();
}
";
    let formatted = format_source(dense)?;
    assert_eq!(formatted, expected);
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn enum_context_word_remains_a_legacy_identifier() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"module contextual;
fn echo(enum: i64) -> i64 effects [] { return enum; }
fn main() -> i64 effects [] { return echo(42); }
";
    let program = parse(source)?;
    assert!(program.enums.is_empty());
    let formatted = format_source(source)?;
    assert!(formatted.contains("echo(enum: i64)"));
    Ok(())
}

#[test]
fn enum_declaration_is_recorded_in_source_order() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse(
        r"module shapes;
enum Shape { Circle, Square }
fn main() -> Shape effects [] { return Shape.Circle; }
enum Color { Red, Blue }
",
    )?;
    assert_eq!(program.enums.len(), 2);
    assert_eq!(program.enums[0].name, "Shape");
    assert_eq!(
        program.enums[0]
            .variants
            .iter()
            .map(joan_ast::EnumVariant::name)
            .collect::<Vec<_>>(),
        ["Circle", "Square"]
    );
    assert_eq!(program.enums[1].name, "Color");
    Ok(())
}

#[test]
fn payload_enum_declaration_is_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn main() -> Shape effects [] { return Shape.Origin; }
";
    let program = parse(source)?;
    let variants = &program.enums[0].variants;
    assert_eq!(variants.len(), 3);
    assert_eq!(variants[0].name(), "Circle");
    assert_eq!(variants[0].payload(), [joan_ast::Type::I64]);
    assert_eq!(variants[1].name(), "Rect");
    assert_eq!(
        variants[1].payload(),
        [joan_ast::Type::I64, joan_ast::Type::I64]
    );
    assert_eq!(variants[2].name(), "Origin");
    assert!(variants[2].payload().is_empty());
    let formatted = format_source(source)?;
    assert!(formatted.contains("enum Shape { Circle(i64), Rect(i64, i64), Origin }"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn payload_variant_construction_is_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>>
{
    let source = r"module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn main() -> Shape effects [] { return Shape.Circle(40 + 2); }
";
    let formatted = format_source(source)?;
    assert!(formatted.contains("return Shape.Circle(40 + 2);"));
    assert_eq!(format_source(&formatted)?, formatted);
    // Empty parentheses normalize to the unit construction.
    let unit = format_source(
        r"module shapes;
enum Shape { Circle(i64), Origin }
fn main() -> Shape effects [] { return Shape.Origin(); }
",
    )?;
    assert!(unit.contains("return Shape.Origin;"));
    Ok(())
}

#[test]
fn match_expression_is_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"module shapes;
enum Shape { Circle(i64), Rect(i64, i64), Origin }
fn area(shape: Shape) -> i64 effects [] { return match shape { Shape.Circle(radius) => radius * radius, Shape.Rect(width, height) => width * height, Shape.Origin => 0 }; }
fn main() -> i64 effects [] { return area(Shape.Rect(3, 4)); }
";
    let program = parse(source)?;
    let function = &program.functions[0];
    let joan_ast::Statement::Return {
        value: Some(joan_ast::Expression::Match { arms, .. }),
        ..
    } = &function.body[0]
    else {
        return Err("return value is not a match expression".into());
    };
    assert_eq!(arms.len(), 3);
    let joan_ast::MatchPattern::Variant {
        enum_name,
        variant,
        bindings,
        ..
    } = &arms[1].pattern
    else {
        return Err("second arm is not a variant pattern".into());
    };
    assert_eq!(enum_name, "Shape");
    assert_eq!(variant, "Rect");
    assert_eq!(
        bindings.iter().map(String::as_str).collect::<Vec<_>>(),
        ["width", "height"]
    );
    let formatted = format_source(source)?;
    assert!(formatted.contains(
        "return match shape { Shape.Circle(radius) => radius * radius, Shape.Rect(width, height) => width * height, Shape.Origin => 0 };"
    ));
    assert_eq!(format_source(&formatted)?, formatted);
    // A wildcard arm formats as `_` and dense source parses identically.
    let dense = r"module shapes;enum Shape{Circle(i64),Origin}fn main()->i64 effects[]{return match Shape.Circle(3){Shape.Circle(r)=>r,_=>0};}";
    let dense_formatted = format_source(dense)?;
    assert!(dense_formatted.contains("match Shape.Circle(3) { Shape.Circle(r) => r, _ => 0 }"));
    assert_eq!(format_source(&dense_formatted)?, dense_formatted);
    Ok(())
}

#[test]
fn match_word_remains_a_legacy_identifier() -> Result<(), Box<dyn std::error::Error>> {
    // `match` opens a match expression only when a scrutinee is followed by
    // `{`; a variable or function named `match` keeps its legacy meaning.
    let source = r"module legacy;
fn match(value: i64) -> i64 effects [] { return value + 1; }
fn main() -> i64 effects [] { let match: i64 = match(41); return match; }
";
    let formatted = format_source(source)?;
    assert!(formatted.contains("let match: i64 = match(41);"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn record_declaration_is_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"module geometry;
record Point { x: i64, y: i64 }
fn main() -> Point effects [] { return Point { x: 3, y: 4 }; }
";
    let program = parse(source)?;
    assert_eq!(program.records.len(), 1);
    assert_eq!(program.records[0].name, "Point");
    assert_eq!(
        program.records[0]
            .fields
            .iter()
            .map(|field| field.name.as_str())
            .collect::<Vec<_>>(),
        ["x", "y"]
    );
    let formatted = format_source(source)?;
    assert!(formatted.contains("record Point { x: i64, y: i64 }"));
    assert!(formatted.contains("return Point { x: 3, y: 4 };"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn record_construction_fields_canonicalize_sorted_and_access_is_recorded()
-> Result<(), Box<dyn std::error::Error>> {
    // Construction fields may be written in any order; the canonical form
    // sorts them by field name. Field access is a postfix expression.
    let source = r"module geometry;
record Point { x: i64, y: i64 }
fn main() -> i64 effects [] { let p: Point = Point { y: 4, x: 3 }; return p.x + p.y; }
";
    let program = parse(source)?;
    let function = &program.functions[0];
    let joan_ast::Statement::Let {
        value:
            joan_ast::Expression::Record {
                record_name,
                fields,
                ..
            },
        ..
    } = &function.body[0]
    else {
        return Err("let value is not a record construction".into());
    };
    assert_eq!(record_name, "Point");
    assert_eq!(
        fields
            .iter()
            .map(|field| field.name.as_str())
            .collect::<Vec<_>>(),
        ["y", "x"]
    );
    let joan_ast::Statement::Return {
        value: Some(joan_ast::Expression::Binary { left, right, .. }),
        ..
    } = &function.body[1]
    else {
        return Err("return value is not a binary expression".into());
    };
    assert!(matches!(
        left.as_ref(),
        joan_ast::Expression::FieldAccess { field, .. } if field == "x"
    ));
    assert!(matches!(
        right.as_ref(),
        joan_ast::Expression::FieldAccess { field, .. } if field == "y"
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("Point { x: 3, y: 4 }"));
    assert!(formatted.contains("return p.x + p.y;"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn record_word_remains_a_legacy_identifier() -> Result<(), Box<dyn std::error::Error>> {
    // `record` opens a declaration only at module top level; a function or
    // variable named `record` keeps its legacy meaning.
    let source = r"module legacy;
fn record(value: i64) -> i64 effects [] { return value + 1; }
fn main() -> i64 effects [] { let record: i64 = record(41); return record; }
";
    let formatted = format_source(source)?;
    assert!(formatted.contains("let record: i64 = record(41);"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn tuple_literal_and_type_are_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"module pairs;
fn swap(pair: (i64, bool)) -> (bool, i64) effects [] { return (pair.1, pair.0); }
fn main() -> i64 effects [] { let picked: (i64, bool) = (7, true); return picked.0; }
";
    let program = parse(source)?;
    let swap = &program.functions[0];
    assert_eq!(
        swap.parameters[0].value_type,
        joan_ast::Type::Tuple(vec![joan_ast::Type::I64, joan_ast::Type::Bool])
    );
    assert_eq!(
        swap.return_type,
        joan_ast::Type::Tuple(vec![joan_ast::Type::Bool, joan_ast::Type::I64])
    );
    let main = &program.functions[1];
    let joan_ast::Statement::Let {
        value: joan_ast::Expression::Tuple { elements, .. },
        ..
    } = &main.body[0]
    else {
        return Err("let value is not a tuple literal".into());
    };
    assert_eq!(elements.len(), 2);
    let joan_ast::Statement::Return {
        value: Some(joan_ast::Expression::TupleAccess { index, base, .. }),
        ..
    } = &main.body[1]
    else {
        return Err("return value is not a tuple access".into());
    };
    assert_eq!(*index, 0);
    assert!(matches!(
        base.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "picked"
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("fn swap(pair: (i64, bool)) -> (bool, i64)"));
    assert!(formatted.contains("return (pair.1, pair.0);"));
    assert!(formatted.contains("let picked: (i64, bool) = (7, true);"));
    assert!(formatted.contains("return picked.0;"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn tuple_access_chains_and_nested_literals_are_recorded() -> Result<(), Box<dyn std::error::Error>>
{
    let source = r"module nested;
fn main() -> i64 effects [] { let nested: ((i64, i64), i64) = ((1, 2), 3); return nested.0.1 + nested.1; }
";
    let program = parse(source)?;
    let function = &program.functions[0];
    let joan_ast::Statement::Let {
        value_type,
        value: joan_ast::Expression::Tuple { elements, .. },
        ..
    } = &function.body[0]
    else {
        return Err("let value is not a tuple literal".into());
    };
    assert_eq!(
        *value_type,
        joan_ast::Type::Tuple(vec![
            joan_ast::Type::Tuple(vec![joan_ast::Type::I64, joan_ast::Type::I64]),
            joan_ast::Type::I64,
        ])
    );
    assert!(matches!(
        &elements[0],
        joan_ast::Expression::Tuple { elements, .. } if elements.len() == 2
    ));
    let joan_ast::Statement::Return {
        value: Some(joan_ast::Expression::Binary { left, right, .. }),
        ..
    } = &function.body[1]
    else {
        return Err("return value is not a binary expression".into());
    };
    assert!(matches!(
        left.as_ref(),
        joan_ast::Expression::TupleAccess { index: 1, base, .. }
            if matches!(base.as_ref(), joan_ast::Expression::TupleAccess { index: 0, .. })
    ));
    assert!(matches!(
        right.as_ref(),
        joan_ast::Expression::TupleAccess { index: 1, .. }
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("let nested: ((i64, i64), i64) = ((1, 2), 3);"));
    assert!(formatted.contains("return nested.0.1 + nested.1;"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn grouping_is_not_a_tuple_and_single_element_forms_are_rejected()
-> Result<(), Box<dyn std::error::Error>> {
    // A parenthesized single expression is a grouping, in both the
    // expression and the type position: no tuple node is recorded.
    let grouped = parse(
        r"module grouped;
fn main() -> (i64) effects [] { return (40 + 2); }
",
    )?;
    assert_eq!(grouped.functions[0].return_type, joan_ast::Type::I64);
    let joan_ast::Statement::Return {
        value: Some(joan_ast::Expression::Binary { .. }),
        ..
    } = &grouped.functions[0].body[0]
    else {
        return Err("grouped return is not the inner binary expression".into());
    };

    let Err(report) = parse(
        r"module one_tuple;
fn main() -> i64 effects [] { let picked: (i64, i64) = (7,); return picked.0; }
",
    ) else {
        return Err("single-element tuple literal parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1065");

    let Err(report) = parse(
        r"module one_tuple_type;
fn main() -> (i64,) effects [] { return (7, 8); }
",
    ) else {
        return Err("single-element tuple type parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1067");
    Ok(())
}

#[test]
fn array_literal_and_type_are_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"module cells;
fn pick(cells: [i64; 3], index: i64) -> i64 effects [] { return cells[index]; }
fn main() -> i64 effects [] { let values: [i64; 3] = [7, 8, 9]; return pick(values, 1); }
";
    let program = parse(source)?;
    let pick = &program.functions[0];
    assert_eq!(
        pick.parameters[0].value_type,
        joan_ast::Type::Array {
            element: Box::new(joan_ast::Type::I64),
            length: 3
        }
    );
    let joan_ast::Statement::Return {
        value: Some(joan_ast::Expression::IndexAccess { base, index, .. }),
        ..
    } = &pick.body[0]
    else {
        return Err("return value is not an index access".into());
    };
    assert!(matches!(
        base.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "cells"
    ));
    assert!(matches!(
        index.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "index"
    ));
    let main = &program.functions[1];
    let joan_ast::Statement::Let {
        value: joan_ast::Expression::ArrayLiteral { elements, .. },
        ..
    } = &main.body[0]
    else {
        return Err("let value is not an array literal".into());
    };
    assert_eq!(elements.len(), 3);
    let formatted = format_source(source)?;
    assert!(formatted.contains("fn pick(cells: [i64; 3], index: i64) -> i64"));
    assert!(formatted.contains("return cells[index];"));
    assert!(formatted.contains("let values: [i64; 3] = [7, 8, 9];"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn array_access_chains_and_nested_literals_are_recorded() -> Result<(), Box<dyn std::error::Error>>
{
    let source = r"module grid;
record Board { cells: [i64; 2] }
fn main() -> i64 effects [] { let grid: [[i64; 2]; 2] = [[1, 2], [3, 4]]; let board: Board = Board { cells: [5, 6] }; return grid[1][0] + board.cells[1]; }
";
    let program = parse(source)?;
    assert_eq!(
        program.records[0].fields[0].value_type,
        joan_ast::Type::Array {
            element: Box::new(joan_ast::Type::I64),
            length: 2
        }
    );
    let function = &program.functions[0];
    let joan_ast::Statement::Let {
        value_type,
        value: joan_ast::Expression::ArrayLiteral { elements, .. },
        ..
    } = &function.body[0]
    else {
        return Err("let value is not an array literal".into());
    };
    assert_eq!(
        *value_type,
        joan_ast::Type::Array {
            element: Box::new(joan_ast::Type::Array {
                element: Box::new(joan_ast::Type::I64),
                length: 2
            }),
            length: 2
        }
    );
    assert!(matches!(
        &elements[0],
        joan_ast::Expression::ArrayLiteral { elements, .. } if elements.len() == 2
    ));
    let joan_ast::Statement::Return {
        value: Some(joan_ast::Expression::Binary { left, right, .. }),
        ..
    } = &function.body[2]
    else {
        return Err("return value is not a binary expression".into());
    };
    assert!(matches!(
        left.as_ref(),
        joan_ast::Expression::IndexAccess { base, .. }
            if matches!(base.as_ref(), joan_ast::Expression::IndexAccess { .. })
    ));
    assert!(matches!(
        right.as_ref(),
        joan_ast::Expression::IndexAccess { base, .. }
            if matches!(base.as_ref(), joan_ast::Expression::FieldAccess { .. })
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("let grid: [[i64; 2]; 2] = [[1, 2], [3, 4]];"));
    assert!(formatted.contains("return grid[1][0] + board.cells[1];"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn array_syntax_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let Err(report) = parse(
        r"module missing_semicolon;
fn main() -> i64 effects [] { let values: [i64 3] = [7, 8, 9]; return values[0]; }
",
    ) else {
        return Err("array type without `;` parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1069");

    let Err(report) = parse(
        r"module named_length;
fn main() -> i64 effects [] { let values: [i64; three] = [7, 8, 9]; return values[0]; }
",
    ) else {
        return Err("array type with a named length parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1070");

    let Err(report) = parse(
        r"module unterminated_type;
fn main() -> [i64; 3 effects [] { return [7, 8, 9]; }
",
    ) else {
        return Err("unterminated array type parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1071");

    let Err(report) = parse(
        r"module unterminated_literal;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8; return values[0]; }
",
    ) else {
        return Err("unterminated array literal parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1068");

    let Err(report) = parse(
        r"module unterminated_access;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8]; return values[0; }
",
    ) else {
        return Err("unterminated index access parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1072");
    Ok(())
}

#[test]
fn slice_type_construction_and_length_are_recorded_and_formatted()
-> Result<(), Box<dyn std::error::Error>> {
    let source = r"module views;
fn head(view: slice[i64; 4], count: i64) -> i64 effects [] { return view[0] + count; }
fn main() -> i64 effects [] { let values: [i64; 4] = [7, 8, 9, 10]; let view: slice[i64; 4] = slice(values, 3); return head(view, len(view)); }
";
    let program = parse(source)?;
    let head = &program.functions[0];
    assert_eq!(
        head.parameters[0].value_type,
        joan_ast::Type::Slice {
            element: Box::new(joan_ast::Type::I64),
            max_length: 4
        }
    );
    let main = &program.functions[1];
    let joan_ast::Statement::Let {
        value_type,
        value: joan_ast::Expression::SliceConstruction { base, length, .. },
        ..
    } = &main.body[1]
    else {
        return Err("let value is not a slice construction".into());
    };
    assert_eq!(
        *value_type,
        joan_ast::Type::Slice {
            element: Box::new(joan_ast::Type::I64),
            max_length: 4
        }
    );
    assert!(matches!(
        base.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "values"
    ));
    assert!(matches!(
        length.as_ref(),
        joan_ast::Expression::Integer { value: 3, .. }
    ));
    let joan_ast::Statement::Return {
        value: Some(joan_ast::Expression::Call { arguments, .. }),
        ..
    } = &main.body[2]
    else {
        return Err("return value is not a call".into());
    };
    assert!(matches!(
        &arguments[1],
        joan_ast::Expression::SliceLength { base, .. }
            if matches!(base.as_ref(), joan_ast::Expression::Variable { name, .. } if name == "view")
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("fn head(view: slice[i64; 4], count: i64) -> i64"));
    assert!(formatted.contains("let view: slice[i64; 4] = slice(values, 3);"));
    assert!(formatted.contains("return head(view, len(view));"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn slice_chains_and_nested_types_are_recorded() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"module views;
record Board { view: slice[i64; 2] }
fn main() -> i64 effects [] { let grid: [[i64; 2]; 2] = [[1, 2], [3, 4]]; let flat: slice[i64; 2] = slice(grid[1], 2); let board: Board = Board { view: flat }; let again: slice[i64; 2] = slice(board.view, len(flat) - 1); return again[0] + board.view[1]; }
";
    let program = parse(source)?;
    assert_eq!(
        program.records[0].fields[0].value_type,
        joan_ast::Type::Slice {
            element: Box::new(joan_ast::Type::I64),
            max_length: 2
        }
    );
    let function = &program.functions[0];
    let joan_ast::Statement::Let {
        value: joan_ast::Expression::SliceConstruction { base, .. },
        ..
    } = &function.body[1]
    else {
        return Err("let value is not a slice construction".into());
    };
    assert!(matches!(
        base.as_ref(),
        joan_ast::Expression::IndexAccess { .. }
    ));
    let joan_ast::Statement::Let {
        value: joan_ast::Expression::SliceConstruction { base, length, .. },
        ..
    } = &function.body[3]
    else {
        return Err("let value is not a re-slicing construction".into());
    };
    assert!(matches!(
        base.as_ref(),
        joan_ast::Expression::FieldAccess { .. }
    ));
    assert!(matches!(
        length.as_ref(),
        joan_ast::Expression::Binary { .. }
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("record Board { view: slice[i64; 2] }"));
    assert!(formatted.contains("let flat: slice[i64; 2] = slice(grid[1], 2);"));
    assert!(formatted.contains("let again: slice[i64; 2] = slice(board.view, len(flat) - 1);"));
    assert!(formatted.contains("return again[0] + board.view[1];"));
    assert_eq!(format_source(&formatted)?, formatted);
    // Dense source formats to the same canonical text.
    let dense = "module views;fn main()->i64 effects[]{let values:[i64;4]=[7,8,9,10];let view:slice[i64;4]=slice(values,3);return view[0]+len(view);}";
    let formatted_dense = format_source(dense)?;
    assert!(formatted_dense.contains("let view: slice[i64; 4] = slice(values, 3);"));
    assert!(formatted_dense.contains("return view[0] + len(view);"));
    Ok(())
}

#[test]
fn slice_syntax_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let Err(report) = parse(
        r"module missing_semicolon;
fn main() -> i64 effects [] { let view: slice[i64 4] = slice([7, 8], 1); return view[0]; }
",
    ) else {
        return Err("slice type without `;` parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1073");

    let Err(report) = parse(
        r"module named_maximum;
fn main() -> i64 effects [] { let view: slice[i64; four] = slice([7, 8], 1); return view[0]; }
",
    ) else {
        return Err("slice type with a named maximum parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1074");

    let Err(report) = parse(
        r"module unterminated_type;
fn main() -> slice[i64; 4 effects [] { return slice([7, 8], 1); }
",
    ) else {
        return Err("unterminated slice type parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1075");

    let Err(report) = parse(
        r"module missing_comma;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8]; let view: slice[i64; 2] = slice(values 1); return view[0]; }
",
    ) else {
        return Err("slice construction without `,` parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1076");

    let Err(report) = parse(
        r"module unterminated_construction;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8]; let view: slice[i64; 2] = slice(values, 1; return view[0]; }
",
    ) else {
        return Err("unterminated slice construction parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1077");

    let Err(report) = parse(
        r"module unterminated_length;
fn main() -> i64 effects [] { let values: [i64; 2] = [7, 8]; let view: slice[i64; 2] = slice(values, 1); return len(view; }
",
    ) else {
        return Err("unterminated len operation parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1078");
    Ok(())
}

#[test]
fn bytes_type_literal_and_conversions_are_recorded_and_formatted()
-> Result<(), Box<dyn std::error::Error>> {
    let source = r#"module blobs;
fn weigh(data: bytes) -> i64 effects [] { return data[0] + len(data); }
fn main() -> i64 effects [] { let raw: bytes = b"hi\x00\xff"; let text: string = string(raw); let encoded: bytes = bytes(text); return weigh(encoded); }
"#;
    let program = parse(source)?;
    let weigh = &program.functions[0];
    assert_eq!(weigh.parameters[0].value_type, joan_ast::Type::Bytes);
    let main = &program.functions[1];
    let joan_ast::Statement::Let {
        value_type,
        value: joan_ast::Expression::BytesLiteral { value, .. },
        ..
    } = &main.body[0]
    else {
        return Err("let value is not a byte literal".into());
    };
    assert_eq!(*value_type, joan_ast::Type::Bytes);
    assert_eq!(*value, vec![104, 105, 0, 255]);
    let joan_ast::Statement::Let {
        value: joan_ast::Expression::TextDecode { bytes, .. },
        ..
    } = &main.body[1]
    else {
        return Err("let value is not a decode conversion".into());
    };
    assert!(matches!(
        bytes.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "raw"
    ));
    let joan_ast::Statement::Let {
        value: joan_ast::Expression::BytesEncode { text, .. },
        ..
    } = &main.body[2]
    else {
        return Err("let value is not an encode conversion".into());
    };
    assert!(matches!(
        text.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "text"
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("fn weigh(data: bytes) -> i64"));
    assert!(formatted.contains(r#"let raw: bytes = b"hi\x00\xff";"#));
    assert!(formatted.contains("let text: string = string(raw);"));
    assert!(formatted.contains("let encoded: bytes = bytes(text);"));
    assert_eq!(format_source(&formatted)?, formatted);
    // Dense source formats to the same canonical text, and the byte
    // escapes canonicalize: a raw tab byte written as `\x09` prints
    // as the named escape `\t`.
    let dense = r#"module blobs;fn main()->bytes effects[]{return b"a\x09~";}"#;
    let formatted_dense = format_source(dense)?;
    assert!(formatted_dense.contains(r#"return b"a\t~";"#));
    // A local named `b` is not stolen by the byte-literal merge: the
    // merge needs the quote immediately after the name.
    let control =
        parse("module control;\nfn main() -> i64 effects [] { let b: i64 = 3; return b + 1; }\n")?;
    assert_eq!(control.functions.len(), 1);
    Ok(())
}

#[test]
fn bytes_syntax_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // The source ends inside the literal: end of input before the
    // closing quote is the unterminated case.
    let Err(report) = parse(
        "module unterminated_literal;\nfn main() -> i64 effects [] { let data: bytes = b\"abc",
    ) else {
        return Err("unterminated byte literal parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1079");

    let Err(report) = parse(
        r#"module unsupported_escape;
fn main() -> i64 effects [] { let data: bytes = b"\q"; return len(data); }
"#,
    ) else {
        return Err("byte literal with an unsupported escape parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1080");

    let Err(report) = parse(
        r#"module short_hex_escape;
fn main() -> i64 effects [] { let data: bytes = b"\x1"; return len(data); }
"#,
    ) else {
        return Err("byte literal with a one-digit hex escape parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1081");

    let Err(report) = parse(
        r#"module non_hex_escape;
fn main() -> i64 effects [] { let data: bytes = b"\xzz"; return len(data); }
"#,
    ) else {
        return Err("byte literal with a non-hex escape parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1081");

    let Err(report) = parse(
        r#"module non_ascii_literal;
fn main() -> i64 effects [] { let data: bytes = b"á"; return len(data); }
"#,
    ) else {
        return Err("byte literal with a non-ASCII character parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1082");

    let Err(report) = parse(
        "module raw_newline;\nfn main() -> i64 effects [] { let data: bytes = b\"a\nb\"; return len(data); }\n",
    ) else {
        return Err("byte literal with a raw newline parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1083");

    let Err(report) = parse(
        r#"module unterminated_encode;
fn main() -> bytes effects [] { return bytes("a"; }
"#,
    ) else {
        return Err("unterminated encode conversion parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1084");

    let Err(report) = parse(
        r#"module unterminated_decode;
fn main() -> string effects [] { return string(b"a"; }
"#,
    ) else {
        return Err("unterminated decode conversion parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1085");

    // A bare conversion keyword without its argument list is not an
    // expression.
    let Err(report) = parse(
        r"module bare_keyword;
fn main() -> i64 effects [] { let data: bytes = bytes; return len(data); }
",
    ) else {
        return Err("bare bytes keyword parsed as an expression".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1051");
    Ok(())
}

#[test]
fn map_type_literal_and_membership_are_recorded_and_formatted()
-> Result<(), Box<dyn std::error::Error>> {
    let source = r#"module scores;
fn lookup(table: map[string; i64; 4], name: string) -> i64 effects [] { return table[name]; }
fn main() -> i64 effects [] { let table: map[string; i64; 4] = { "luis" => 5, "ana" => 3 }; let found: bool = contains(table, "ana"); return lookup(table, "luis"); }
"#;
    let program = parse(source)?;
    let lookup = &program.functions[0];
    assert_eq!(
        lookup.parameters[0].value_type,
        joan_ast::Type::Map {
            key: Box::new(joan_ast::Type::String),
            value: Box::new(joan_ast::Type::I64),
            capacity: 4
        }
    );
    let main = &program.functions[1];
    let joan_ast::Statement::Let {
        value_type,
        value: joan_ast::Expression::MapLiteral { entries, .. },
        ..
    } = &main.body[0]
    else {
        return Err("let value is not a map literal".into());
    };
    assert_eq!(
        *value_type,
        joan_ast::Type::Map {
            key: Box::new(joan_ast::Type::String),
            value: Box::new(joan_ast::Type::I64),
            capacity: 4
        }
    );
    assert_eq!(entries.len(), 2);
    assert!(matches!(
        &entries[0].key,
        joan_ast::Expression::String { value, .. } if value == "luis"
    ));
    assert!(matches!(
        &entries[0].value,
        joan_ast::Expression::Integer { value: 5, .. }
    ));
    let joan_ast::Statement::Let {
        value: joan_ast::Expression::MapContains { base, key, .. },
        ..
    } = &main.body[1]
    else {
        return Err("let value is not a map membership".into());
    };
    assert!(matches!(
        base.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "table"
    ));
    assert!(matches!(
        key.as_ref(),
        joan_ast::Expression::String { value, .. } if value == "ana"
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("fn lookup(table: map[string; i64; 4], name: string) -> i64"));
    assert!(
        formatted.contains("let table: map[string; i64; 4] = { \"luis\" => 5, \"ana\" => 3 };")
    );
    assert!(formatted.contains("let found: bool = contains(table, \"ana\");"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn map_syntax_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let Err(report) = parse(
        r#"module missing_semicolon;
fn main() -> i64 effects [] { let table: map[string i64; 4] = { "a" => 1 }; return table["a"]; }
"#,
    ) else {
        return Err("map type without `;` parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1086");

    let Err(report) = parse(
        r#"module named_capacity;
fn main() -> i64 effects [] { let table: map[string; i64; four] = { "a" => 1 }; return table["a"]; }
"#,
    ) else {
        return Err("map type with a named capacity parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1087");

    let Err(report) = parse(
        r#"module unterminated_type;
fn main() -> map[string; i64; 4 effects [] { return { "a" => 1 }; }
"#,
    ) else {
        return Err("unterminated map type parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1088");

    let Err(report) = parse(
        r#"module missing_arrow;
fn main() -> i64 effects [] { let table: map[string; i64; 1] = { "a" 1 }; return table["a"]; }
"#,
    ) else {
        return Err("map literal entry without `=>` parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1089");

    let Err(report) = parse(
        r#"module unterminated_literal;
fn main() -> i64 effects [] { let table: map[string; i64; 1] = { "a" => 1; return table["a"]; }
"#,
    ) else {
        return Err("unterminated map literal parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1101");

    let Err(report) = parse(
        r#"module missing_comma;
fn main() -> bool effects [] { let table: map[string; i64; 1] = { "a" => 1 }; return contains(table "a"); }
"#,
    ) else {
        return Err("contains without `,` parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1102");

    let Err(report) = parse(
        r#"module unterminated_contains;
fn main() -> bool effects [] { let table: map[string; i64; 1] = { "a" => 1 }; return contains(table, "a"; }
"#,
    ) else {
        return Err("unterminated contains parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1103");
    Ok(())
}

#[test]
fn set_type_literal_and_membership_are_recorded_and_formatted()
-> Result<(), Box<dyn std::error::Error>> {
    let source = r"module numbers;
fn has(values: set[i64; 4], needle: i64) -> bool effects [] { return contains(values, needle); }
fn main() -> i64 effects [] { let values: set[i64; 4] = { 9, 4, 7, 1 }; let found: bool = contains(values, 4); return 0; }
";
    let program = parse(source)?;
    let has = &program.functions[0];
    assert_eq!(
        has.parameters[0].value_type,
        joan_ast::Type::Set {
            element: Box::new(joan_ast::Type::I64),
            capacity: 4
        }
    );
    let main = &program.functions[1];
    let joan_ast::Statement::Let {
        value_type,
        value: joan_ast::Expression::SetLiteral { elements, .. },
        ..
    } = &main.body[0]
    else {
        return Err("let value is not a set literal".into());
    };
    assert_eq!(
        *value_type,
        joan_ast::Type::Set {
            element: Box::new(joan_ast::Type::I64),
            capacity: 4
        }
    );
    assert_eq!(elements.len(), 4);
    assert!(matches!(
        &elements[0],
        joan_ast::Expression::Integer { value: 9, .. }
    ));
    let joan_ast::Statement::Let {
        value: joan_ast::Expression::MapContains { base, key, .. },
        ..
    } = &main.body[1]
    else {
        return Err("let value is not a membership".into());
    };
    assert!(matches!(
        base.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "values"
    ));
    assert!(matches!(
        key.as_ref(),
        joan_ast::Expression::Integer { value: 4, .. }
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("fn has(values: set[i64; 4], needle: i64) -> bool"));
    assert!(formatted.contains("let values: set[i64; 4] = { 9, 4, 7, 1 };"));
    assert!(formatted.contains("let found: bool = contains(values, 4);"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn set_syntax_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let Err(report) = parse(
        r"module missing_semicolon;
fn main() -> i64 effects [] { let values: set[i64 4] = { 1 }; return 0; }
",
    ) else {
        return Err("set type without `;` parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1104");

    let Err(report) = parse(
        r"module named_capacity;
fn main() -> i64 effects [] { let values: set[i64; four] = { 1 }; return 0; }
",
    ) else {
        return Err("set type with a named capacity parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1105");

    let Err(report) = parse(
        r"module unterminated_type;
fn main() -> set[i64; 4 effects [] { return { 1 }; }
",
    ) else {
        return Err("unterminated set type parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1106");

    let Err(report) = parse(
        r"module unterminated_literal;
fn main() -> i64 effects [] { let values: set[i64; 2] = { 1, 2; return 0; }
",
    ) else {
        return Err("unterminated set literal parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1107");

    let Err(report) = parse(
        r#"module map_then_bare;
fn main() -> i64 effects [] { let table: map[string; i64; 2] = { "a" => 1, 2 }; return table["a"]; }
"#,
    ) else {
        return Err("map literal continued with a bare element parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1089");

    let Err(report) = parse(
        r"module set_then_arrow;
fn main() -> i64 effects [] { let values: set[i64; 2] = { 1, 2 => 3 }; return 0; }
",
    ) else {
        return Err("set literal continued with `=>` parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1107");
    Ok(())
}

#[test]
fn if_expression_is_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"module billing;
fn discount(total: i64, member: bool) -> i64 effects [] { return if member { total / 10 } else { 0 }; }
fn grade(score: i64) -> i64 effects [] { return if score >= 90 { 4 } else if score >= 60 { 2 } else { 1 }; }
fn main() -> i64 effects [] { return discount(100, true) + grade(75); }
";
    let program = parse(source)?;
    let function = &program.functions[0];
    let joan_ast::Statement::Return {
        value:
            Some(joan_ast::Expression::If {
                else_branch: Some(_),
                ..
            }),
        ..
    } = &function.body[0]
    else {
        return Err("return value is not an if expression with an else branch".into());
    };
    // The else-if chain is a nested conditional in the else position.
    let joan_ast::Statement::Return {
        value:
            Some(joan_ast::Expression::If {
                else_branch: Some(nested),
                ..
            }),
        ..
    } = &program.functions[1].body[0]
    else {
        return Err("grade return value is not an if expression".into());
    };
    assert!(matches!(
        nested.as_ref(),
        joan_ast::Expression::If {
            else_branch: Some(_),
            ..
        }
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("return if member { total / 10 } else { 0 };"));
    assert!(
        formatted.contains("return if score >= 90 { 4 } else if score >= 60 { 2 } else { 1 };")
    );
    assert_eq!(format_source(&formatted)?, formatted);
    // Dense source parses identically, and an else-less conditional
    // formats without an else part.
    let dense = r"module billing;fn main()->i64 effects[]{if true{ping()};return if false{1}else{2};}fn ping()->unit effects[]{return;}";
    let dense_formatted = format_source(dense)?;
    assert!(dense_formatted.contains("if true { ping() };"));
    assert!(dense_formatted.contains("return if false { 1 } else { 2 };"));
    assert_eq!(format_source(&dense_formatted)?, dense_formatted);
    Ok(())
}

#[test]
fn if_word_remains_a_legacy_identifier() -> Result<(), Box<dyn std::error::Error>> {
    // `if` opens a conditional only when no local named `if` is in
    // scope and a complete condition is followed by `{`; a variable
    // or function named `if` keeps its legacy meaning.
    let source = r"module legacy;
fn if(value: i64) -> i64 effects [] { return value + 1; }
fn main() -> i64 effects [] { let if: i64 = if(41); return if; }
";
    let formatted = format_source(source)?;
    assert!(formatted.contains("let if: i64 = if(41);"));
    assert!(formatted.contains("return if;"));
    assert_eq!(format_source(&formatted)?, formatted);
    // A local named `if` shadows the keyword even inside a brace
    // form: the set literal reads the variable, not a conditional.
    let shadowed = r"module legacy;
fn main() -> i64 effects [] { let if: i64 = 5; let values: set[i64; 2] = { if, 2 }; return if; }
";
    let shadowed_formatted = format_source(shadowed)?;
    assert!(shadowed_formatted.contains("let values: set[i64; 2] = { if, 2 };"));
    assert_eq!(format_source(&shadowed_formatted)?, shadowed_formatted);
    Ok(())
}

#[test]
fn if_syntax_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // An else-if whose condition is not followed by `{`: J1108.
    let Err(report) = parse(
        r"module missing_chain_brace;
fn main() -> i64 effects [] { return if true { 1 } else if false 2 } else { 3 }; }
",
    ) else {
        return Err("else-if without a branch brace parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1108");

    // An unterminated then branch: J1109.
    let Err(report) = parse(
        r"module unterminated_branch;
fn main() -> i64 effects [] { return if true { 1; } else { 2 }; }
",
    ) else {
        return Err("unterminated if branch parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1109");

    // An `else` followed by neither `{` nor `if`: J1110.
    let Err(report) = parse(
        r"module bare_else;
fn main() -> i64 effects [] { return if true { 1 } else 2; }
",
    ) else {
        return Err("else without a branch parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1110");
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn arbitrary_utf8_never_panics(source in any::<String>()) {
        let _ = parse(&source);
    }
}

#[test]
fn while_expressions_are_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module loops;
fn ping() -> unit effects [] { return; }
fn cycle(flag: bool) -> i64 effects [] {
  while flag fuel 3 { ping() };
  return if flag { 1 } else { 2 };
}
fn main() -> i64 effects [] {
  while 1 < 2 fuel 10 { ping() };
  return cycle(false);
}
";
    let program = parse(source)?;
    let cycle = program
        .functions
        .iter()
        .find(|function| function.name == "cycle")
        .ok_or("parsed program has no cycle function")?;
    let Some(joan_ast::Statement::Expression { expression, .. }) = cycle.body.first() else {
        return Err("cycle body does not start with an expression statement".into());
    };
    let joan_ast::Expression::While {
        condition,
        fuel,
        body,
        ..
    } = expression
    else {
        return Err("cycle statement is not a while loop".into());
    };
    assert_eq!(*fuel, 3);
    assert!(matches!(
        condition.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "flag"
    ));
    assert!(matches!(body.as_ref(), joan_ast::Expression::Call { .. }));
    let formatted = format_source(source)?;
    assert!(formatted.contains("while flag fuel 3 { ping() };"));
    assert!(formatted.contains("while 1 < 2 fuel 10 { ping() };"));
    assert_eq!(format_source(&formatted)?, formatted);
    // Dense source parses identically.
    let dense = r"module loops;fn ping()->unit effects[]{return;}fn main()->i64 effects[]{while 1<2 fuel 2 { ping() };return 7;}";
    let dense_formatted = format_source(dense)?;
    assert!(dense_formatted.contains("while 1 < 2 fuel 2 { ping() };"));
    assert_eq!(format_source(&dense_formatted)?, dense_formatted);
    Ok(())
}

#[test]
fn while_word_remains_a_legacy_identifier() -> Result<(), Box<dyn std::error::Error>> {
    // `while` opens a loop only when no local named `while` is in
    // scope and a complete condition is followed by the `fuel`
    // clause or `{`; a variable or function named `while` keeps
    // its legacy meaning.
    let source = r"module legacy;
fn while(value: i64) -> i64 effects [] { return value + 1; }
fn main() -> i64 effects [] { let while: i64 = while(41); return while; }
";
    let formatted = format_source(source)?;
    assert!(formatted.contains("let while: i64 = while(41);"));
    assert!(formatted.contains("return while;"));
    assert_eq!(format_source(&formatted)?, formatted);
    // A local named `while` shadows the keyword even inside a
    // brace form: the set literal reads the variable, not a loop.
    let shadowed = r"module legacy;
fn main() -> bool effects [] { let while: bool = true; let values: set[bool; 2] = { while, false }; return while; }
";
    let shadowed_formatted = format_source(shadowed)?;
    assert!(shadowed_formatted.contains("let values: set[bool; 2] = { while, false };"));
    assert_eq!(format_source(&shadowed_formatted)?, shadowed_formatted);
    Ok(())
}

#[test]
fn while_syntax_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // A condition directly followed by `{` is the missing-fuel
    // shape: a loop without a declared budget does not exist in
    // J1, so the grammar refuses to read one: J1111.
    let Err(report) = parse(
        r"module missing_fuel;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { while true { ping() }; return 0; }
",
    ) else {
        return Err("while without a fuel clause parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1111");

    // No budget literal after `fuel`: J1112.
    let Err(report) = parse(
        r"module missing_budget;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { while true fuel { ping() }; return 0; }
",
    ) else {
        return Err("while without a fuel budget parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1112");

    // No braced body after the budget: J1113.
    let Err(report) = parse(
        r"module missing_body_brace;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { while true fuel 3 ping(); return 0; }
",
    ) else {
        return Err("while without a braced body parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1113");

    // An unterminated body: J1114.
    let Err(report) = parse(
        r"module unterminated_body;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { while true fuel 3 { ping(); }; return 0; }
",
    ) else {
        return Err("unterminated while body parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1114");
    Ok(())
}

#[test]
fn for_expressions_are_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>> {
    let source = r#"
module walk;
fn ping() -> unit effects [] { return; }
fn drain(values: [i64; 3]) -> i64 effects [] {
  for item in values { ping() };
  return 1;
}
fn main() -> i64 effects [] {
  let table: map[string; i64; 2] = { "b" => 2, "a" => 1 };
  for entry in table { ping() };
  return drain([7, 8, 9]);
}
"#;
    let program = parse(source)?;
    let drain = program
        .functions
        .iter()
        .find(|function| function.name == "drain")
        .ok_or("parsed program has no drain function")?;
    let Some(joan_ast::Statement::Expression { expression, .. }) = drain.body.first() else {
        return Err("drain body does not start with an expression statement".into());
    };
    let joan_ast::Expression::For {
        variable,
        collection,
        body,
        ..
    } = expression
    else {
        return Err("drain statement is not a for loop".into());
    };
    assert_eq!(variable, "item");
    assert!(matches!(
        collection.as_ref(),
        joan_ast::Expression::Variable { name, .. } if name == "values"
    ));
    assert!(matches!(body.as_ref(), joan_ast::Expression::Call { .. }));
    let formatted = format_source(source)?;
    assert!(formatted.contains("for item in values { ping() };"));
    assert!(formatted.contains("for entry in table { ping() };"));
    assert_eq!(format_source(&formatted)?, formatted);
    // Dense source parses identically; no fuel is ever written.
    let dense = r"module walk;fn ping()->unit effects[]{return;}fn main()->i64 effects[]{let xs:[i64;2]=[1,2];for x in xs { ping() };return 7;}";
    let dense_formatted = format_source(dense)?;
    assert!(dense_formatted.contains("for x in xs { ping() };"));
    assert!(!dense_formatted.contains("fuel"));
    assert_eq!(format_source(&dense_formatted)?, dense_formatted);
    Ok(())
}

#[test]
fn for_word_remains_a_legacy_identifier() -> Result<(), Box<dyn std::error::Error>> {
    // `for` opens an iteration only when no local named `for` is
    // in scope and an identifier plus the word `in` follow it; a
    // variable or function named `for` keeps its legacy meaning.
    let source = r"module legacy;
fn for(value: i64) -> i64 effects [] { return value + 1; }
fn main() -> i64 effects [] { let for: i64 = for(41); return for; }
";
    let formatted = format_source(source)?;
    assert!(formatted.contains("let for: i64 = for(41);"));
    assert!(formatted.contains("return for;"));
    assert_eq!(format_source(&formatted)?, formatted);
    // A local named `for` shadows the keyword even inside a
    // brace form: the set literal reads the variable, not a loop.
    let shadowed = r"module legacy;
fn main() -> bool effects [] { let for: bool = true; let values: set[bool; 2] = { for, false }; return for; }
";
    let shadowed_formatted = format_source(shadowed)?;
    assert!(shadowed_formatted.contains("let values: set[bool; 2] = { for, false };"));
    assert_eq!(format_source(&shadowed_formatted)?, shadowed_formatted);
    Ok(())
}

#[test]
fn for_binding_scope_is_the_body_only() -> Result<(), Box<dyn std::error::Error>> {
    // Inside the body the binding name is a local: a binding
    // named `while` makes the body read the variable, not a
    // loop. After the loop the name leaves the parser's scope,
    // so a real `while` loop still parses as one.
    let source = r"
module scoped;
fn ping() -> unit effects [] { return; }
fn note(value: bool) -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let flags: [bool; 2] = [true, false];
  for while in flags { note(while) };
  while 1 > 2 fuel 2 { ping() };
  return 5;
}
";
    let program = parse(source)?;
    let main = program
        .functions
        .iter()
        .find(|function| function.name == "main")
        .ok_or("parsed program has no main function")?;
    let Some(joan_ast::Statement::Let { .. }) = main.body.first() else {
        return Err("main body does not start with a let statement".into());
    };
    let Some(joan_ast::Statement::Expression { expression, .. }) = main.body.get(1) else {
        return Err("main body has no second statement".into());
    };
    let joan_ast::Expression::For { variable, body, .. } = expression else {
        return Err("second statement is not a for loop".into());
    };
    assert_eq!(variable, "while");
    let joan_ast::Expression::Call { arguments, .. } = body.as_ref() else {
        return Err("for body is not a call".into());
    };
    assert!(matches!(
        arguments.first(),
        Some(joan_ast::Expression::Variable { name, .. }) if name == "while"
    ));
    let Some(joan_ast::Statement::Expression { expression, .. }) = main.body.get(2) else {
        return Err("main body has no third statement".into());
    };
    assert!(matches!(expression, joan_ast::Expression::While { .. }));
    let formatted = format_source(source)?;
    assert!(formatted.contains("for while in flags { note(while) };"));
    assert!(formatted.contains("while 1 > 2 fuel 2 { ping() };"));
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn for_syntax_defects_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    // No braced body after the collection: J1115.
    let Err(report) = parse(
        r"module missing_body_brace;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { let xs: [i64; 2] = [1, 2]; for x in xs ping(); return 0; }
",
    ) else {
        return Err("for without a braced body parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1115");

    // An unterminated body: J1116.
    let Err(report) = parse(
        r"module unterminated_body;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] { let xs: [i64; 2] = [1, 2]; for x in xs { ping(); }; return 0; }
",
    ) else {
        return Err("unterminated for body parsed".into());
    };
    assert_eq!(report.diagnostics[0].code, "J1116");
    Ok(())
}

#[test]
fn break_continue_are_recorded_and_formatted() -> Result<(), Box<dyn std::error::Error>> {
    let source = r"
module exits;
fn ping() -> unit effects [] { return; }
fn drain(flag: bool) -> i64 effects [] {
  while flag fuel 3 { if flag { break } else { ping() } };
  return 1;
}
fn main() -> i64 effects [] {
  let values: [i64; 3] = [7, 8, 9];
  for item in values { if item == 8 { continue } else { ping() } };
  return drain(true);
}
";
    let program = parse(source)?;
    let drain = program
        .functions
        .iter()
        .find(|function| function.name == "drain")
        .ok_or("parsed program has no drain function")?;
    let Some(joan_ast::Statement::Expression { expression, .. }) = drain.body.first() else {
        return Err("drain body does not start with an expression statement".into());
    };
    let joan_ast::Expression::While { body, .. } = expression else {
        return Err("drain statement is not a while loop".into());
    };
    let joan_ast::Expression::If {
        then_branch,
        else_branch,
        ..
    } = body.as_ref()
    else {
        return Err("while body is not a conditional".into());
    };
    assert!(matches!(
        then_branch.as_ref(),
        joan_ast::Expression::Break { .. }
    ));
    assert!(matches!(
        else_branch.as_deref(),
        Some(joan_ast::Expression::Call { .. })
    ));
    let main = program
        .functions
        .iter()
        .find(|function| function.name == "main")
        .ok_or("parsed program has no main function")?;
    let Some(joan_ast::Statement::Expression { expression, .. }) = main.body.get(1) else {
        return Err("main body has no second statement".into());
    };
    let joan_ast::Expression::For { body, .. } = expression else {
        return Err("second statement is not a for loop".into());
    };
    let joan_ast::Expression::If { then_branch, .. } = body.as_ref() else {
        return Err("for body is not a conditional".into());
    };
    assert!(matches!(
        then_branch.as_ref(),
        joan_ast::Expression::Continue { .. }
    ));
    let formatted = format_source(source)?;
    assert!(formatted.contains("while flag fuel 3 { if flag { break } else { ping() } };"));
    assert!(
        formatted.contains("for item in values { if item == 8 { continue } else { ping() } };")
    );
    assert_eq!(format_source(&formatted)?, formatted);
    Ok(())
}

#[test]
fn break_continue_words_remain_legacy_identifiers() -> Result<(), Box<dyn std::error::Error>> {
    // `break` and `continue` are the exit forms only as bare
    // primaries with no local of that name in scope: a call, a
    // record construction, a variant construction and an index
    // access all keep their legacy identifier readings.
    let source = r"module legacy;
fn break(value: i64) -> i64 effects [] { return value + 1; }
fn main() -> i64 effects [] { let break: i64 = break(41); return break; }
";
    let formatted = format_source(source)?;
    assert!(formatted.contains("let break: i64 = break(41);"));
    assert!(formatted.contains("return break;"));
    assert_eq!(format_source(&formatted)?, formatted);

    let constructions = r"
module legacy_forms;
enum break { Open, Shut }
record continue { x: i64 }
fn main() -> i64 effects [] {
  let point: continue = continue { x: 3 };
  let gate: break = break.Open;
  let values: [i64; 2] = [10, 20];
  return point.x + values[1];
}
";
    let program = parse(constructions)?;
    let main = program
        .functions
        .iter()
        .find(|function| function.name == "main")
        .ok_or("parsed program has no main function")?;
    let Some(joan_ast::Statement::Let { value, .. }) = main.body.first() else {
        return Err("main body does not start with a let statement".into());
    };
    assert!(matches!(
        value,
        joan_ast::Expression::Record { record_name, .. } if record_name == "continue"
    ));
    let Some(joan_ast::Statement::Let { value, .. }) = main.body.get(1) else {
        return Err("main body has no second statement".into());
    };
    assert!(matches!(
        value,
        joan_ast::Expression::Variant { enum_name, .. } if enum_name == "break"
    ));
    let formatted = format_source(constructions)?;
    assert!(formatted.contains("let point: continue = continue { x: 3 };"));
    assert!(formatted.contains("let gate: break = break.Open;"));
    assert_eq!(format_source(&formatted)?, formatted);

    // A local named `break` shadows the keyword outright, even
    // inside a loop body: the word reads as the variable there.
    let shadowed = r"
module shadowed;
fn ping() -> unit effects [] { return; }
fn main() -> i64 effects [] {
  let break: i64 = 3;
  let values: [i64; 2] = [1, 2];
  for item in values { if break == 3 { ping() } };
  return break;
}
";
    let program = parse(shadowed)?;
    let main = program
        .functions
        .iter()
        .find(|function| function.name == "main")
        .ok_or("parsed program has no main function")?;
    let Some(joan_ast::Statement::Expression { expression, .. }) = main.body.get(2) else {
        return Err("main body has no third statement".into());
    };
    let joan_ast::Expression::For { body, .. } = expression else {
        return Err("third statement is not a for loop".into());
    };
    let joan_ast::Expression::If { condition, .. } = body.as_ref() else {
        return Err("for body is not a conditional".into());
    };
    assert!(matches!(
        condition.as_ref(),
        joan_ast::Expression::Binary { left, .. }
            if matches!(left.as_ref(), joan_ast::Expression::Variable { name, .. } if name == "break")
    ));
    Ok(())
}
