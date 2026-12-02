# J1 · L01 — Algebraic data types, slice L01-a: unit-only enums

Status: implemented in this change set (VM copy first, Mac branch second).
Parent gate: roadmap J1-L01 "records, tuples, enums, option/result, match".
This slice closes the **enum declaration + unit-variant construction** part
of L01 end-to-end. Payload variants (L01-b) and `match` (L01-c) are closed
by the sections appended at the end of this document. The three slices
are designed below so they compose.

## Scope of L01-a

A module may declare unit-only enums and use them as first-class types:

```joan
module traffic;

enum Color { Red, Green, Blue }

fn favorite() -> Color effects [] {
  return Color.Green;
}

fn main() -> bool effects [] {
  let picked: Color = favorite();
  return picked == Color.Green;
}
```

Running `main` yields `true`. Enum values flow through parameters, locals,
returns and equality exactly like primitives, with nominal typing: a `Color`
is never a `Shape`, even with identical variant names.

## Grammar (joan-syntax)

```text
enum_declaration := "enum" identifier "{" [ identifier ("," identifier)* [","] ] "}"
type             := "i64" | "bool" | "string" | "unit" | identifier
primary          := identifier "." identifier        (* variant construction *)
```

- `enum` is a *contextual* keyword, following the repo's existing rule for
  `flow`/`using`/`authorities`: it opens a declaration only at module top
  level, so legacy programs may keep using `enum` as an ordinary identifier
  everywhere else. `.` is a new token; it previously lexed as an error, so no
  previously valid program changes meaning.
- Declarations may appear anywhere at module top level, interleaved with
  functions. The parser records them in source order.
- A trailing comma in the variant list is accepted, matching the formatter.

## AST and canonical form (joan-ast)

- `Program.enums: Vec<EnumDeclaration>` and
  `CanonicalProgram.enums: Vec<CanonicalEnumDeclaration>` carry
  `#[serde(default, skip_serializing_if = "Vec::is_empty")]`: a module with no
  enums serializes byte-identically to before this slice, so every frozen
  conformance vector and semantic digest of a pre-L01 program is unchanged.
- Canonical enums are sorted by name (same rule as functions); the variant
  list keeps declaration order because order fixes the discriminant.
- `Type::Named(String)` is the enum type. Serde keeps primitives as bare
  strings (`"i64"`) and encodes a named type as `{"named":"Color"}`.
- `Type::as_str()` now returns `String` (it was `&'static str`); all call
  sites were format contexts.
- New expression forms: `Expression::Variant` /
  `CanonicalExpression::Variant` with fields `enum_name` and `variant`.

## Static checks (joan-check)

New diagnostics, all in the previously free J2070 block:

| Code  | Condition |
|-------|-----------|
| J2070 | duplicate enum declaration |
| J2071 | enum declares no variants |
| J2072 | duplicate variant inside one enum |
| J2073 | enum count > 256, or variants per enum > 256 |
| J2074 | a `Type::Named` names no declared enum (parameter, return, local) |
| J2075 | variant construction names an undeclared enum |
| J2076 | variant construction names a variant the enum does not declare |

A variant construction has public information label and type
`Type::Named(enum_name)`; equality between different named types is rejected
by the existing J2031/J2035 machinery because `Type` equality is nominal.
The check receipt gains `enum_count`, omitted when zero so pre-L01 receipts
stay byte-identical.

## Bytecode and VM (joan-bytecode, joan-compiler)

- New runtime value `Value::Variant { enum_name, variant }`
  (serde adjacent tag `"variant"`).
- Both emitters (compiler and the verifier's independent emitter) lower a
  variant construction to a single `Push` of that value; byte-exact agreement
  is therefore preserved by construction.
- The abstract verifier needs no new rules: `Push` is typed through
  `Value::value_type()`, and equality already requires identical types on
  both sides. `validate_canonical_shape` additionally requires canonical
  enums to be strictly name-sorted, non-empty, identifier-clean and
  duplicate-free, mirroring the function-table rules.
- The VM compares values structurally, so enum equality works with no new
  opcode. `execute_bytecode_function` accepts variant arguments through
  `value_matches_type` (named-type arm).

## What this slice does NOT do (seated, in order)

- **L01-b — payload variants.** Implemented in the section below
  (L01-b: payload variants).
- **L01-c — `match`.** Implemented in the section at the end of this
  document (L01-c: match expressions and the CFG verifier).
- **Records and tuples** (rest of L01) follow the same slice pattern:
  declaration → canonical form → checker → dual emitters → verifier → VM.
- Option/Result are ordinary enums once L01-b lands; no special casing.
- **Native backend subset.** joan-native keeps its documented subset
  (i64/bool/unit, strings already excluded): enum types and variant values
  fail closed with `NativeError::Unsupported("enum values are outside the
  native subset")` at argument/result normalization. Discriminant encoding
  for the native subset is backend work (B-series), not part of L01-a; the
  bytecode VM is the reference executor for enum programs meanwhile.

## Evidence required before this slice is called closed

- `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`,
  `cargo test --workspace --all-features`, `cargo test --doc --workspace`,
  `cargo build --workspace --release` — all green (repo AGENTS.md battery).
- New tests: syntax round-trip, checker accept/reject per diagnostic above,
  compiler end-to-end runs, verifier tamper rejection, and a regression test
  proving a pre-L01 program's canonical bytes and bytecode digest are
  unchanged.
- The hosted language surface answers a real enum program through
  check/compile/run/fmt, and the pre-L01 hello program's bytecode digest is
  bit-identical before and after the binary swap.

---

# L01-b: payload variants

Status: implemented in this change set (VM copy first, Mac branch second).
L01-a above stays in force; this section only adds the payload delta.
`match` (L01-c) is closed by the section appended after this one; L01 as a
whole remains OPEN (records and tuples are still to come).

A variant may declare typed payload fields, and construction supplies one
expression per field:

```joan
module shapes;

enum Shape { Circle(i64), Rect(i64, i64), Origin }
enum List { Nil, Cons(i64, List) }

fn main() -> bool effects [] {
  let picked: Shape = Shape.Rect(3, 4);
  return picked == Shape.Rect(3, 4)
    && List.Cons(1, List.Nil) == List.Cons(1, List.Nil);
}
```

Running `main` yields `true`. Payload values flow through parameters,
locals, returns and equality exactly like unit variants; typing stays
nominal (a payload variant of one enum is never another enum's type, and
each payload argument must match its declared field type). Recursive
payloads are legal: a payload type may name its own enum or one declared
later in the module.

## Grammar (joan-syntax)

```text
enum_declaration := "enum" identifier "{" [ variant ("," variant)* [","] ] "}"
variant          := identifier [ "(" [ type ("," type)* ] ")" ]
primary          := identifier "." identifier [ "(" [ expression ("," expression)* ] ")" ]
```

- `Circle()` in a declaration normalizes to the unit variant `Circle`, and
  `Shape.Origin()` normalizes to the unit construction `Shape.Origin`; the
  canonical formatter prints payload declarations as `Circle(i64)` and
  payload constructions as `Shape.Circle(1)`.
- New parse diagnostic **J1033**: expected `)` after variant payload types.

## AST and canonical form (joan-ast)

- New `EnumVariant` type shared by `EnumDeclaration` and
  `CanonicalEnumDeclaration`. Its serde form is untagged: a unit variant is
  its bare name (`"Red"`, byte-identical to L01-a) and a payload variant is
  `{"name":"Circle","payload":["i64"]}`. Canonicalization normalizes an
  empty payload list to the unit form.
- `Expression::Variant` / `CanonicalExpression::Variant` gain `arguments`,
  omitted from the encoding when empty, so every L01-a canonical byte and
  digest is unchanged (pinned by a regression test against the L01-a
  traffic program's bytecode digest).

## Static checks (joan-check)

The enum table now stores each variant's payload types. Payload types in a
declaration resolve after all enum names are collected (J2074 covers an
unknown payload type, including forward and self references). New
diagnostics continuing the J207x series:

| Code  | Condition |
|-------|-----------|
| J2077 | construction argument count differs from the declared payload count (either direction; also arguments given to a unit variant) |
| J2078 | payload type count per variant exceeds 64 |

Each construction argument is type-checked against its declared field type
(J2035 on mismatch), and the construction's information label is the join
of its arguments' labels (J2063 on an incompatible join), mirroring binary
expressions. The result type stays `Type::Named(enum_name)`.

## Bytecode and VM (joan-bytecode, joan-compiler)

- `Value::Variant` gains `payload: Vec<Value>`, omitted from the encoding
  when empty: L01-a value bytes are unchanged.
- New instruction `MakeVariant { enum_name, variant, argument_count }`
  (op tag `make-variant`). Both emitters lower a construction with no
  arguments to the same single `Push` as L01-a, and a construction with
  arguments to the argument instructions followed by one `MakeVariant`;
  the byte-exact dual-emitter agreement is preserved by construction.
- The verifier reads the enum table from the program's own canonical AST —
  it already travels inside `BytecodeProgram` and is bound by the semantic
  identity and the codegen agreement, so no second table field exists. New
  verifier rules, each covering only the new representation:
  - `MakeVariant` must name a declared variant, its `argument_count` must
    equal the declared payload count, the popped argument types must equal
    the declared payload types in order, and the result is
    `Type::Named(enum_name)` with the joined argument information.
  - A `Push` carrying a payload literal (a form the emitters never emit)
    must name a declared variant whose payload types equal the literal's
    value types, recursively, depth-bounded at 256. Unit literals keep the
    L01-a rejection path (checker + codegen agreement).
- VM equality is structural over the payload vector, so payload equality
  needs no new opcode. `execute_bytecode_function` additionally validates
  dynamic variant arguments recursively against the program's declarations
  (name, arity and payload types); the plain name-only matcher is unchanged
  for non-variant values.
- joan-native rejects `MakeVariant` with `NativeError::Unsupported` both in
  its subset pre-check and in code generation, and joan-tool-forge already
  classifies variant values as unsupported: payload enums stay outside both
  subsets, fail closed, exactly as seated for L01-a.

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace tests, doc
  tests, release build) green on the Mac branch.
- New tests: syntax declaration/construction recording and canonical
  formatting, checker accept plus J2074/J2077/J2078/J2035 rejections,
  compiler end-to-end payload runs (equality, recursion, dynamic-argument
  conformance), verifier tamper rejection for `MakeVariant` and for a
  payload `Push`, and the L01-a digest regression anchor.
- The hosted language surface answers a real payload program through
  check/compile/run/fmt, and the pre-L01 hello program's bytecode digest is
  bit-identical before and after the binary swap.

---

# L01-c: match expressions and the CFG verifier

Status: implemented in this change set (VM copy first, Mac branch second).
L01-a and L01-b above stay in force; this section only adds the `match`
delta. L01 as a whole remains OPEN: records and tuples are still to come,
in the same slice pattern.

A `match` expression dispatches on the variant of an enum value, binds the
payload fields of the matched variant, and yields the selected arm's body:

```joan
module shapes;

enum Shape { Circle(i64), Rect(i64, i64), Origin }

fn area(shape: Shape) -> i64 effects [] {
  return match shape {
    Shape.Circle(radius) => radius * radius,
    Shape.Rect(width, height) => width * height,
    Shape.Origin => 0
  };
}
```

Arms are tried in source order. A match must be **exhaustive**: either the
named arms cover every variant of the scrutinee's enum, or a wildcard arm
`_` catches the rest. Every arm must produce the same type, and the match
is an ordinary expression — it may appear anywhere a value may, including
nested inside another arm, as a call argument, or as a statement.

## Grammar (joan-syntax)

```text
match_expression := "match" expression "{" arm ("," arm)* [","] "}"
arm              := pattern "=>" expression
pattern          := identifier "." identifier [ "(" [ identifier ("," identifier)* ] ")" ]
                  | "_"
```

- `match` is a *contextual* keyword in primary position, following the
  repo's rule for `enum`/`flow`/`using`: it opens a match expression only
  when a complete scrutinee expression is immediately followed by `{`.
  The tentative parse is side-effect free (parser state is just a cursor),
  so a legacy variable, function or variant construction named `match`
  keeps its meaning everywhere else.
- `=>` is a new token (it previously lexed as `=` + `>`, a sequence no
  valid program could contain), so no previously valid program changes
  meaning.
- Patterns name the enum explicitly, exactly like constructions
  (`Shape.Circle(radius)`); a unit-variant pattern omits the parentheses.
  A binding named `_` discards its payload field and may repeat inside one
  pattern.
- The canonical formatter prints a match on one line:
  `match shape { Shape.Circle(radius) => radius * radius, _ => 0 }`.
- New parse diagnostics: **J1034** (expected `{` after the scrutinee),
  **J1035** (expected a pattern, variant or binding name), **J1036**
  (expected `)` after pattern bindings), **J1037** (expected `=>` after a
  pattern), **J1038** (unterminated match / expected `}`), **J1039**
  (match requires at least one arm).

## AST and canonical form (joan-ast)

- `Expression::Match { scrutinee, arms }` and
  `CanonicalExpression::Match` carry `MatchArm` / `CanonicalMatchArm`
  values whose pattern is `MatchPattern` / `CanonicalMatchPattern`:
  `Variant { enum_name, variant, bindings }` (bindings omitted from the
  encoding when empty) or `Wildcard`. A module with no match serializes
  byte-identically to before this slice, so every frozen digest of a
  pre-L01-c program is unchanged — pinned by the hello and L01-a digest
  regression anchors.

## Static checks (joan-check)

New diagnostics continuing the J207x series:

| Code  | Condition |
|-------|-----------|
| J2079 | match scrutinee is not an enum value (or names an undeclared enum) |
| J2080 | match is not exhaustive; the note lists the missing variants |
| J2081 | unreachable arm: a variant already covered, any arm after a wildcard, or a wildcard after full coverage |
| J2082 | pattern names a variant the scrutinee's enum does not declare, or patterns on a different enum |
| J2083 | pattern binding count differs from the declared payload count |
| J2084 | duplicate binding name inside one pattern |

Arm bodies are checked with the pattern bindings in scope; bindings are
scoped per arm (the same name in two arms is two bindings, and a binding
may shadow an outer local inside its arm only). Each binding carries its
declared payload type and the **scrutinee's information label** — a
binding is not a source-level boundary, so flow modules need no extra
annotation for it. Every arm must produce the first arm's type (J2035),
and the match's label is the join of the scrutinee label and every arm
label (J2063 on an incompatible join), mirroring the binary-expression
and variant-construction joins.

## Bytecode and VM (joan-bytecode, joan-compiler)

Six new instructions (op tags `test-variant`, `jump-if-false`, `jump`,
`bind-variant-field`, `pop-second`, `unreachable`). Both emitters lower a
match with the scrutinee left on the stack throughout:

- each tested arm: `test-variant` (peek the scrutinee, push "is this
  variant", carrying the scrutinee's information label), `jump-if-false`
  to the next arm, one `bind-variant-field` per binding (peek the
  scrutinee, copy one payload field into a fresh frame slot), the body,
  then a `jump` to the shared exit;
- a wildcard arm — and a final arm whose enum is already fully covered by
  the named arms — needs no test: reaching it proves the scrutinee;
- if the final arm is tested anyway (a shape the checker rejects as
  non-exhaustive), its failed test lands on an `unreachable` trap placed
  between the body and the exit;
- the exit is one `pop-second`, dropping the scrutinee below the result.

Binding slots are allocated fresh per binding from the frame's type table
(the next slot is always `local_types.len()`; a slot is never reused) and
the binding's name leaves scope when its arm ends. In the flow profile a
binding slot's label is the scrutinee expression's label, recomputed from
the canonical AST by both emitters with the checker's own join rules, so
the verifier's flow check on `bind-variant-field` is exact.

### The CFG verifier

`match` is the first J1 piece with jumps, so the abstract verifier is now
a control-flow analysis instead of a linear scan:

- A structural pre-pass keeps `return` the unique last instruction and
  requires every jump target to be a **forward** in-range index.
  Forward-only jumps keep verified bytecode loop-free, preserving the
  termination profile (`no-loops-acyclic-call-graph-bounded-vm`) without
  any new receipt field.
- Because all edges go forward, one pass in index order meets every
  predecessor before its successors. Each instruction index carries an
  abstract state: operand stack (types plus information labels, joined at
  merges), a definite-assignment bitset (AND at merges), a
  possible-assignment bitset (OR at merges), and the consumed linear
  authority set (must be identical across merged paths — a request is a
  statement and can never hide inside an arm). An instruction no path
  reaches is rejected, as is a merge with inconsistent stack shape.
- `load-local` requires definite assignment; `store-local` and
  `bind-variant-field` require the slot to be unassigned on *every* path
  (immutability is a per-path property). `test-variant` requires the top
  of stack to hold the named enum and the variant to be declared;
  `bind-variant-field` additionally requires the slot's declared type to
  equal the declared payload field type and the scrutinee's label to flow
  into the slot's label. `unreachable` ends its path with no obligation.
- Programs without jumps verify exactly as before: the two assignment
  bitsets coincide on linear paths and every receipt value (including
  `max_stack_depth`) is unchanged.

The VM executes the new instructions directly: `test-variant` and
`bind-variant-field` compare the runtime value's enum and variant names
(failing closed on any mismatch), jumps move the program counter, and
`unreachable` is a runtime error. Variant equality stays structural, so
match results compose with the L01-a/L01-b machinery unchanged.

## Native backend subset

joan-native rejects all six match instructions with
`NativeError::Unsupported`, both in its subset pre-check and in code
generation; joan-tool-forge already classifies variant values as
unsupported. Match programs stay outside both subsets, fail closed,
exactly as seated for L01-a/L01-b.

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace tests, doc
  tests, release build) green on the Mac branch.
- New tests: syntax recording/formatting plus the legacy `match`
  identifier, checker accept plus J2079/J2080/J2081/J2082/J2083/J2084 and
  binding scoping, compiler end-to-end match runs (payload dispatch,
  wildcard, variant-valued arms, nesting, flow labels, secret-leak
  rejection), verifier tamper rejection for backward jump targets and
  forged test/bind instructions, native fail-closed, and the pre-L01
  digest anchors unchanged.
- The hosted language surface answers a real match program through
  check/compile/run/fmt, a non-exhaustive match returns J2080 live, and
  the pre-L01 hello program's bytecode digest is bit-identical before and
  after the binary swap.

---

# L01-d: records

Status: implemented in this change set (VM copy first, Mac branch second).
L01-a, L01-b and L01-c above stay in force; this section only adds the
record delta. L01 as a whole remains OPEN: **tuples** are still to come as
slice L01-e (measured at the end of this section), in the same slice
pattern.

A module may declare record types — named product types with named,
typed fields — and use them as first-class values:

```joan
module geometry;

record Point { x: i64, y: i64 }
record Named { name: string, at: Point }

fn sum(point: Point) -> i64 effects [] { return point.x + point.y; }

fn main() -> i64 effects [] {
  let picked: Point = Point { x: 3, y: 4 };
  return sum(picked);
}
```

Running `main` yields `7`. Record values flow through parameters, locals,
returns and equality exactly like enum values, with nominal typing: a
`Point` is never a `Named`, and two records with identical fields are
still different types. A record field may hold any type, including an
enum, another record, or the record itself (records are values, so a
self-referential field is a finite nested value, never a pointer cycle).

## Grammar (joan-syntax)

```text
record_declaration := "record" identifier "{" [ field ("," field)* [","] ] "}"
field              := identifier ":" type
primary            := identifier "{" [ field_value ("," field_value)* [","] ] "}"
field_value        := identifier ":" expression
postfix            := primary ("." identifier)*
```

- `record` is a *contextual* keyword, following the repo's rule for
  `enum`/`flow`/`using`: it opens a declaration only at module top level,
  so legacy programs may keep using `record` as an ordinary identifier
  everywhere else.
- The parser resolves the two surface ambiguities of the dot and brace
  forms with the local scope it already walks: `Name.member` is a field
  access when `Name` is a local in scope (a parameter, a `let` binding
  or a `match` binding) and a variant construction otherwise, and
  `Name { ... }` in primary position is a record construction only when
  `Name` is not a local in scope — so a `match` scrutinee such as
  `match shape { ... }` is untouched, an undeclared construction still
  reaches the checker and fails there with J2075/J2089, and a local
  shadows a type name in member position (the two namespaces already
  coexist for `Color.Red`). Every previously accepted program parses to
  the same AST as before this slice.
- A construction supplies fields by name, in any order; the canonical
  form sorts them by field name (see below). A trailing comma is
  accepted in declarations and constructions, matching the formatter.
- Field access is a postfix `.field` on any primary: a variable, a call
  result, a construction, a parenthesized expression or a `match`
  result. Chains compose (`named.at.x`).
- New parse diagnostics: **J1053** (expected record name), **J1054**
  (expected `{` after the record name), **J1055** (expected a field
  name), **J1056** (expected `:` after a field name), **J1057**
  (expected `}` after record fields), **J1058** (expected a field name
  in a record construction), **J1059** (expected `:` after a construction
  field name), **J1062** (expected `}` after a record construction),
  **J1063** (expected a field name after `.`).

## AST and canonical form (joan-ast)

- `Program.records: Vec<RecordDeclaration>` and
  `CanonicalProgram.records: Vec<CanonicalRecordDeclaration>` carry the
  same `#[serde(default, skip_serializing_if = "Vec::is_empty")]`
  treatment as enums: a module with no records serializes
  byte-identically to before this slice, so every frozen vector and
  digest of a pre-L01-d program is unchanged.
- A `RecordDeclaration` is a name plus ordered `RecordField` values
  (`name`, `value_type`). Canonical declarations are sorted by record
  name; the field list keeps declaration order because order is the
  declared layout.
- Record types reuse `Type::Named`: a named type now denotes a declared
  enum *or* a declared record, and the checker keeps the two tables
  distinct, so nominal typing needs no new type form.
- New expression forms: `Expression::Record { record_name, fields }`
  with `RecordFieldValue { name, value }` entries, and
  `Expression::FieldAccess { base, field }`, with canonical mirrors.
  A canonical record construction lists its fields **sorted by field
  name**: two constructions supplying the same fields in different
  source orders are the same value and share one identity.

## Static checks (joan-check)

The checker keeps a record table beside the enum table. A named type is
known when it names a declared enum or a declared record (J2074, whose
message now reads "unknown type"). Field and payload types resolve once
every type name is collected, so records and enums may reference each
other and themselves in any declaration order. New diagnostics
continuing the J208x series:

| Code  | Condition |
|-------|-----------|
| J2085 | duplicate record declaration, or a record name collides with another declared type name |
| J2086 | record declares no fields |
| J2087 | duplicate field inside one record |
| J2088 | record count > 256, or fields per record > 64 |
| J2089 | record construction names no declared record (an enum, or an unknown name) |
| J2090 | construction omits a declared field; the note lists the missing fields |
| J2091 | construction supplies a field the record does not declare |
| J2092 | construction supplies the same field twice |
| J2093 | field access on a value that is not a record |
| J2094 | field access names a field the record does not declare |

Each supplied construction field is type-checked against its declared
field type (J2035 on mismatch), and the construction's information
label is the join of its field values' labels (J2063), mirroring
variant constructions. A field access carries its base value's label —
projecting a field reveals the record, so access never launders a
label, exactly as a `match` binding carries the scrutinee's label. The
check receipt gains `record_count`, omitted when zero so pre-L01-d
receipts stay byte-identical.

## Bytecode and VM (joan-bytecode, joan-compiler)

- New runtime value `Value::Record { record_name, fields }`, where
  `fields` is a name/value list **sorted by field name** — the one
  canonical layout, shared by literals, constructions and dynamic
  arguments, so structural equality is exact.
- New instructions: `MakeRecord { record_name, fields }` (op tag
  `make-record`; `fields` is the sorted field-name list, and the values
  are already on the stack in that order) and `GetField { field }` (op
  tag `get-field`; pops one record value and pushes the named field's
  value). Both emitters lower a construction to its field expressions
  in canonical order plus one `MakeRecord`, and an access to the base
  plus one `GetField`: the byte-exact dual-emitter agreement is
  preserved by construction.
- The verifier reads the record table from the program's own canonical
  AST, exactly like the enum table. New rules, each covering only the
  new representation:
  - `MakeRecord` must name a declared record, its field list must equal
    the record's declared field names sorted, and the popped value
    types must equal the declared field types in that order; the result
    is `Type::Named(record_name)` with the joined field information.
  - `GetField` must pop a value whose type names a declared record
    declaring that field; the result is the field's declared type with
    the popped value's information label.
  - A `Push` carrying a record literal (a form the emitters never emit)
    must name a declared record, carry exactly its declared fields in
    sorted order, and carry values whose types equal the declared field
    types, recursively, depth-bounded at 256 — the same direct
    validation payload variant literals receive, extended to descend
    through record fields and variant payloads alike.
- VM equality is structural over the sorted field list. `GetField`
  fails closed on a non-record value or a missing field.
  `execute_bytecode_function` validates dynamic record arguments
  recursively against the program's declarations (exact field set in
  sorted order, field types, nested conformance), mirroring the dynamic
  variant-argument validation of L01-b.
- joan-native rejects `MakeRecord` and `GetField` with
  `NativeError::Unsupported` in its subset pre-check and in code
  generation, and record values fail closed at argument/result
  normalization ("record values are outside the native subset");
  joan-tool-forge classifies record values as unsupported. Records stay
  outside both subsets, exactly as seated for L01-a/L01-b/L01-c.

## What this slice does NOT do (seated)

- **Tuples (L01-e).** Tuples cannot ride on `Type::Named`: they need a
  new `Type::Tuple(Vec<Type>)` form, which is exhaustive-matched across
  the checker, both bytecode emitters, the verifier, the native subset
  and tool-forge, plus parenthesized type syntax, tuple literals
  (disambiguated from grouping parentheses by the comma), positional
  access `value.0` (a `.` followed by an integer token in postfix
  position), a `Value::Tuple` form and `make-tuple`/`get-index`
  instructions or a positional reuse of the record machinery. Measured
  scope: the same five core crates plus native and tool-forge, a
  separate slice of comparable size to L01-b. L01 stays OPEN until it
  lands.
- **Record update syntax and record patterns in `match`.** Neither is
  part of the L01 gate as designed; `match` keeps dispatching on enum
  variants only.

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace tests, doc
  tests, release build) green on the Mac branch.
- New tests: syntax declaration/construction/access recording and
  canonical formatting plus the legacy `record` identifier, checker
  accept plus J2085–J2094 and nominal-typing rejections, compiler
  end-to-end record runs (construction in any field order, nested
  records, equality, dynamic-argument conformance, flow labels),
  verifier tamper rejection for `MakeRecord` and `GetField`, native
  fail-closed, and the pre-L01 digest anchors unchanged.
- The hosted language surface answers a real record program through
  check/compile/run/fmt, a defective record program returns its new
  diagnostic live, and the pre-L01 hello program's bytecode digest is
  bit-identical before and after the binary swap.

---

# L01-e: tuples

Status: implemented in this change set (VM copy first, Mac branch second).
L01-a through L01-d above stay in force; this section only adds the
tuple delta. With records (L01-d) and tuples (L01-e) landed, **L01 is
closed**: enums (unit and payload), `match`, records and tuples are all
implemented end-to-end. Option/Result remain ordinary enums, as seated
in L01-a.

A module may use tuple types and tuple values — anonymous product
types with positional elements:

```joan
module pairs;

fn swap(pair: (i64, bool)) -> (bool, i64) effects [] {
  return (pair.1, pair.0);
}

fn main() -> i64 effects [] {
  let flipped: (bool, i64) = swap((7, true));
  return flipped.1;
}
```

Running `main` yields `7`. Tuple values flow through parameters,
locals, returns and equality exactly like record values, but typing is
**structural**, not nominal: tuples are anonymous, so a `(i64, bool)`
is the same type as any other `(i64, bool)` and a different type from
`(bool, i64)`. An element may hold any type, including an enum, a
record, or another tuple.

## Grammar (joan-syntax)

```text
type    := "i64" | "bool" | "string" | "unit" | identifier
         | "(" type ("," type)* [","] ")"
primary := "(" expression ("," expression)* [","] ")"
postfix := primary ("." identifier | "." integer)*
```

- The comma is the tuple marker in both positions: `(T)` is a
  parenthesized type and `(e)` a parenthesized expression (a grouping),
  exactly as before this slice, so no previously valid program changes
  meaning. A trailing comma is accepted in tuple types and literals,
  matching declarations.
- Positional access reuses the postfix dot of L01-d: after a `.`, an
  integer token is a tuple index and an identifier is a field name. No
  new token exists: the lexer already produces integer tokens, and an
  index is only special in member position. One consequence: `1.5`,
  previously a parse error (J1063), now parses as an index access on an
  integer and is rejected by the checker (J2096) instead — still
  fail-closed, and still never a valid program.
- A tuple holds **2..=64 elements**. The single-element forms `(e,)`
  and `(T,)` are parse errors, not one-tuples: **J1065** (literal) and
  **J1067** (type). Further parse diagnostics: **J1064** (expected `)`
  after tuple literal elements) and **J1066** (expected `)` after a
  parenthesized or tuple type).

## AST and canonical form (joan-ast)

- New type form `Type::Tuple(Vec<Type>)`, encoded as `{"tuple":[...]}`;
  primitive and named encodings are unchanged, and a module with no
  tuple types serializes byte-identically to before this slice.
  `Type::as_str()` spells a tuple type `(i64, bool)`, recursively.
- New expression forms: `Expression::Tuple { elements }` and
  `Expression::TupleAccess { base, index }`, with canonical mirrors.
  Element order is the tuple's identity, so canonicalization keeps it
  (unlike record constructions, which sort).

## Static checks (joan-check)

Tuples need no declaration table. New diagnostics continuing the
J209x series:

| Code  | Condition |
|-------|-----------|
| J2095 | tuple arity outside 2..=64, in a tuple type or a tuple literal |
| J2096 | tuple index access on a value that is not a tuple |
| J2097 | tuple index out of range for the tuple's arity |

`require_known_type` recurses into tuple element types, so an unknown
named type inside a tuple type is J2074 and the arity rule applies in
every type position (parameters, returns, locals, payload types,
record fields, nested tuples). A literal's label is the join of its
element labels (J2063); an access carries its base value's label, so
projecting an element never launders a label, exactly as field access.
`match` on a tuple is J2079 and field access on a tuple is J2093:
`match` stays enum-only and `.field` stays record-only.

## Bytecode and VM (joan-bytecode, joan-compiler)

- New runtime value `Value::Tuple(Vec<Value>)` (adjacent tag
  `"tuple"`); its `value_type()` is the tuple of its elements' types,
  recursively, so structural equality and typing are exact.
- New instructions: `MakeTuple { element_count }` (op tag
  `make-tuple`) and `GetIndex { index }` (op tag `get-index`). Both
  emitters lower a literal to its element expressions in order plus
  one `MakeTuple`, and an access to the base plus one `GetIndex`: the
  byte-exact dual-emitter agreement is preserved by construction.
- The verifier types both instructions exactly: `MakeTuple` requires
  an element count in 2..=64, pops that many values and pushes their
  tuple type with the joined information; `GetIndex` requires a tuple
  on top of the stack and an in-range index, and pushes the element
  type with the base value's information. A `Push` carrying a tuple
  literal (a form the emitters never emit) is validated directly: the
  arity rule holds and every composite element is validated as one
  tree (variant payloads, record fields and nested tuples alike).
- VM equality is structural over the element vector. `GetIndex` fails
  closed on a non-tuple value or an out-of-range index.
  `execute_bytecode_function` matches dynamic tuple arguments
  structurally, element by element and recursively
  (`value_matches_type`), and validates composite elements inside a
  tuple against their own declarations.
- joan-native rejects `MakeTuple` and `GetIndex` with
  `NativeError::Unsupported` in its subset pre-check and in code
  generation, and tuple types and values fail closed at argument and
  result normalization ("tuple values are outside the native
  subset"); joan-tool-forge classifies tuple values as unsupported.
  Tuples stay outside both subsets, exactly as seated for
  L01-a/L01-b/L01-c/L01-d.

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace tests,
  doc tests, release build) green on the Mac branch.
- New tests: syntax literal/type/access recording and canonical
  formatting plus the grouping and single-element rejections, checker
  accept plus J2095/J2096/J2097/J2074/J2035/J2079 rejections, compiler
  end-to-end tuple runs (access, swap, nesting, composition with
  records/enums/`match`, dynamic-argument conformance, flow labels,
  secret-leak rejection), verifier tamper rejection for `MakeTuple`,
  `GetIndex` and a pushed tuple literal, native fail-closed, and the
  pre-L01 digest anchors unchanged.
- The hosted language surface answers a real tuple program through
  check/compile/run/fmt, defective tuple programs return their new
  diagnostics live, and the pre-L01 hello program's bytecode digest is
  bit-identical before and after the binary swap.

# L02 — Collections

L01 closed the algebraic core: enums with payloads, `match` with the
CFG verifier, records and tuples. L02 adds the collection types the
termination plan names for this line: fixed arrays, slices, bytes,
UTF-8 strings, maps and sets. Every collection in J1 is bounded and
value-typed: no heap handles, no unbounded growth, no aliasing. A
collection value is copied whole, exactly like a record or a tuple,
and its size bound is part of its type, so the checker and the
bytecode verifier can both account for it statically.

L02 is decomposed into sub-pieces in dependency order, mirroring the
L01 decomposition:

- **L02-a: fixed arrays** — `[T; N]` types, list literals and dynamic
  indexing with an `i64` index expression. The first bounded
  homogeneous collection; it introduces the dynamic-access
  instruction shape (`GetElement`) that slices and maps reuse.
- **L02-b: slices** — `slice[T]` borrowed views over arrays with a
  statically known maximum length; construction from an array plus a
  length, element access through the same dynamic-access discipline.
- **L02-c: bytes and UTF-8 strings** — a `bytes` type distinct from
  `string`, byte literals, length and element access, and the checked
  boundary between raw bytes and UTF-8 text (validation is an explicit
  operation, never an implicit coercion).
- **L02-d: bounded maps** — `map[K; V; N]` with literal construction,
  lookup and membership; the capacity bound is part of the type.
- **L02-e: bounded sets** — `set[T; N]` with literal construction,
  membership and insertion; closes L02.

Each sub-piece lands end-to-end in the L01 pattern: spec section,
lexer/parser/checker with new diagnostics in the next free J-codes,
bytecode with both emitters byte-identical, exact CFG verifier
typing, fail-closed native and tool-forge subsets, canonical `fmt`,
full battery green, live verification against the pre-existing digest
anchors, and an execution note per sub-piece.

# L02-a: fixed arrays

A fixed array is a homogeneous, fixed-length sequence value. Its
type `[T; N]` carries the element type `T` and the exact length `N`;
two array types are equal only when both agree, so a literal of the
wrong length never satisfies an annotation. Arrays are values: they
are copied on binding and on return, they nest inside records,
tuples, variant payloads and other arrays, and they compare
structurally with `==`/`!=`. There is no array mutation in J1: an
array is built once by a literal (or received as a parameter or a
return value) and read by indexing.

## Grammar (joan-syntax)

- Array type: `[` type `;` length `]`, where length is a
  non-negative integer literal in source text. Whitespace and a
  trailing structure follow the canonical formatter: `[i64; 3]`.
- Array literal: `[` expression (`,` expression)* `,`? `]`. The
  empty literal `[]` and the one-element literal `[e]` parse; the
  checker rejects any literal whose element count falls outside the
  length bound, because an empty literal has no element type to
  infer and an over-long literal exceeds the static bound.
- Index access is a postfix form on any primary expression:
  primary `[` expression `]`. It chains (`a[i][j]` indexes a nested
  array) and composes with field and tuple access (`r.cells[0].1`).
  The index is an arbitrary `i64` expression, evaluated at run time;
  bounds are a run-time fail-closed check, never a panic.
- New parse diagnostics: J1068 expected `]` after the elements of an
  array literal; J1069 expected `;` between the element type and the
  length of an array type; J1070 the length of an array type is not
  an integer literal; J1071 expected `]` after an array type; J1072
  expected `]` after an index expression.

## AST and canonical form (joan-ast)

- `Type::Array { element: Box<Type>, length: usize }`, serialized as
  `{"array":{"element":…,"length":…}}`; `as_str()` renders the
  canonical spelling `[i64; 3]`, recursively for nested arrays.
- `Expression::ArrayLiteral { elements: Vec<Expression> }` with kind
  `array-literal`, and `Expression::IndexAccess { base, index }`
  with kind `index-access`; both have canonical mirrors in
  `canonical_expression`, so the semantic digest covers array
  programs exactly as it covers tuple programs.

## Static checks (joan-check)

- One length bound governs every position: `1..=64` elements, the
  same bound family as tuple arity. `require_known_type` recurses
  into the element type and enforces the bound for array types in
  every position (return, parameter, local, record field, tuple
  element, variant payload, nested array element) with **J2098**
  (array length outside 1..=64); unknown element types stay J2074.
- A literal's type is inferred from its elements: every element must
  share the first element's type, else **J2099** (array literal
  elements have differing types). The literal's count is checked
  against the same bound with J2098. A literal whose inferred type
  disagrees with an annotation — including a length disagreement —
  is rejected by the general structural rule (J2035), because the
  inferred literal type is a full array type.
- Index access: the base must have an array type, else **J2100**
  (index access on a non-array value); the index expression must
  have type `i64`, else **J2101** (array index is not an integer).
  The result is the element type. Indexing carries the joined
  information of the base and the index expression, and a literal
  carries the joined information of its elements, so the generic
  flow rules (J2062/J2063) cover arrays without new machinery.
- Existing generic rejections apply unchanged: `match` on an array
  is J2079 (match stays enum-only), field access on an array is
  J2093, tuple access on an array is J2096, and an array of `unit`
  elements is rejected wherever unit values are rejected.

## Bytecode and VM (joan-bytecode, joan-compiler)

- `Value::Array(Vec<Value>)` with tag `array`; its `value_type()` is
  the structural array type of its elements. Two new instructions:
  `MakeArray { element_count }` (op `make-array`) and `GetElement`
  (op `get-element`, no operands: it pops the index, then the
  array, and pushes the element).
- Both emitters lower a literal to its elements in order plus one
  `MakeArray`, and an access to the base plus the index plus one
  `GetElement`: the byte-exact dual-emitter agreement is preserved
  by construction.
- The verifier types both instructions exactly: `MakeArray`
  requires an element count in 1..=64, pops that many values,
  requires them all to share one type, and pushes the array type
  with the joined information; `GetElement` requires an `i64` index
  over an array value and pushes the element type with the joined
  information of base and index. A `Push` carrying an array literal
  (a form the emitters never emit) is validated directly: the count
  bound holds and every composite element is validated as one tree
  (variant payloads, record fields, tuple elements and nested array
  elements alike).
- VM equality is structural over the element vector. `GetElement`
  fails closed on a non-array value, a non-`i64` index and an
  out-of-range index. `execute_bytecode_function` matches dynamic
  array arguments structurally (`value_matches_type`: length plus
  element-by-element recursion) and validates composite elements
  inside an array against their own declarations.
- joan-native rejects `MakeArray` and `GetElement` with
  `NativeError::Unsupported` in its subset pre-check and in code
  generation, and array types and values fail closed at argument
  and result normalization ("array values are outside the native
  subset"); joan-tool-forge classifies array values as unsupported.
  Arrays stay outside both subsets, exactly as seated for
  L01-a/L01-b/L01-c/L01-d/L01-e.

## What this slice does NOT do (seated, in order)

- No slices, no `bytes`, no maps, no sets: those are L02-b…L02-e.
- No array mutation, no append, no length operation: an array's
  length is static in its type in J1; a `len` operation arrives, if
  at all, with slices in L02-b where the length is dynamic.
- No multi-dimensional sugar: `[[i64; 2]; 3]` is already a nested
  array type and needs no further machinery.
- No string indexing: `string` stays opaque in J1 until L02-c
  defines the bytes/text boundary.

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace tests,
  doc tests, release build) green on the Mac branch.
- New tests: syntax literal/type/access recording and canonical
  formatting plus the new parse rejections, checker accept plus
  J2098/J2099/J2100/J2101/J2035/J2079 rejections, compiler
  end-to-end array runs (indexing, dynamic index, nesting,
  composition with records/tuples/enums/`match`, dynamic-argument
  conformance, flow labels, secret-leak rejection), verifier tamper
  rejection for `MakeArray`, `GetElement` and a pushed array
  literal, native fail-closed, and the pre-L02 digest anchors
  unchanged.
- The hosted language surface answers a real array program through
  check/compile/run/fmt, defective array programs return their new
  diagnostics live, and the pre-L01 hello program's bytecode digest
  is bit-identical before and after the binary swap.

# L02-b: slices

A slice is a bounded view over a prefix of an array or of another
slice. The L02 decomposition names the type `slice[T]`; because the
L02 preamble seats every collection's size bound inside its type,
the bound is declared in the type itself, and the spelling is
`slice[T; N]`: the element type `T` plus the **maximum length** `N`.
Two slice types are equal only when both agree, so a slice built
over a longer base never satisfies an annotation naming a smaller
bound. A slice value carries a **run-time length** between 0 and
`N` inclusive — the first length where a J1 collection may be
empty, which is exactly why the length operation arrives here and
not with arrays. Slices are values, copied whole like arrays: the
word "view" describes the construction, never aliasing — a slice
holds its own elements, and building one copies the prefix it
names. There is no slice mutation in J1, and no way to grow a slice
after construction.

## Grammar (joan-syntax)

- Slice type: `slice[T; N]`, where `slice` is a contextual keyword
  in type position: an identifier `slice` immediately followed by
  `[` opens a slice type; a bare `slice` with no `[` stays an
  ordinary declared type name. `N` is a non-negative integer
  literal in source text. The canonical spelling follows the
  formatter: `slice[i64; 4]`.
- Slice construction: `slice(base, length)`, where `slice` is a
  contextual keyword in primary position. `base` is an array or
  slice expression and `length` is an `i64` expression naming how
  many leading elements the new slice holds. A local binding named
  `slice` shadows the keyword, mirroring record construction: with
  a local `slice` in scope, `slice(...)` parses as an ordinary call
  and the checker rejects it as any unknown callee. Declaring a
  function named `slice` is therefore not useful in J1: its call
  sites parse as constructions.
- Length operation: `len(base)`, where `len` is a contextual
  keyword in primary position under the same shadowing rule. It
  yields the run-time length of a slice as an `i64`.
- Element access reuses the array postfix form: `view[i]`, with the
  same dynamic `i64` index expression, the same chaining and the
  same composition with field and tuple access (`board.view[0].1`).
  Bounds are a run-time fail-closed check against the slice's
  run-time length, never a panic.
- New parse diagnostics: J1073 expected `;` between the element
  type and the maximum length of a slice type; J1074 the maximum
  length of a slice type is not an integer literal; J1075 expected
  `]` after a slice type; J1076 expected `,` between the base and
  the length of a slice construction; J1077 expected `)` after a
  slice construction; J1078 expected `)` after the argument of a
  `len` operation.

## AST and canonical form (joan-ast)

- `Type::Slice { element: Box<Type>, max_length: usize }`,
  serialized as `{"slice":{"element":…,"max_length":…}}`;
  `as_str()` renders the canonical spelling `slice[i64; 4]`,
  recursively for nested element types.
- `Expression::SliceConstruction { base, length }` with kind
  `slice-construction` and `Expression::SliceLength { base }` with
  kind `slice-length`; both have canonical mirrors in
  `canonical_expression`, so the semantic digest covers slice
  programs exactly as it covers array programs.

## Static checks (joan-check)

- One bound governs every slice type position: the maximum length
  is `1..=64`, the same bound family as arrays. `require_known_type`
  recurses into the element type and enforces the bound for slice
  types in every position (return, parameter, local, record field,
  tuple element, variant payload, nested element) with **J2102**
  (slice maximum length outside 1..=64); unknown element types stay
  J2074.
- Construction: the base must be an array or a slice, else **J2103**
  (slice construction base is not an array or a slice); the length
  expression must have type `i64`, else **J2104** (slice length is
  not an integer). The result type is `slice[T; M]`, where `T` is
  the base's element type and `M` is the base's own bound — the
  array's exact length or the base slice's maximum length. The
  construction carries the joined information of the base and the
  length expression (J2063 on incompatible labels). A construction
  whose inferred type disagrees with an annotation — including a
  bound disagreement — is rejected by the general structural rule
  (J2035), exactly as array length disagreements are.
- Whether the run-time length fits is **not** a static question:
  the length expression is dynamic, so `0 <= length <= base length`
  is a run-time fail-closed check in the VM, never a panic and
  never a static diagnostic.
- Element access on a slice base: the index must be an `i64`
  expression, else **J2105** (slice index is not an integer); the
  result is the element type with the joined information of base
  and index. Indexing a value that is neither an array nor a slice
  stays J2100, and a non-`i64` array index stays J2101.
- Length operation: the argument must be a slice, else **J2106**
  (`len` argument is not a slice). Arrays have no `len` in J1:
  their length is static in the type. The result is `i64` carrying
  the base value's information label, since the length of a secret
  slice is itself secret-derived.
- Existing generic rejections apply unchanged: `match` on a slice
  is J2079 (match stays enum-only), field access on a slice is
  J2093, tuple access on a slice is J2096.

## Bytecode and VM (joan-bytecode, joan-compiler)

- `Value::Slice(Vec<Value>)` with tag `slice`: the element values
  in order; the vector's length is the value's run-time length.
  Two new instructions: `MakeSlice` (op `make-slice`, no operands:
  it pops the `i64` length, then the array or slice base, and
  pushes the slice holding the base's first `length` elements) and
  `SliceLength` (op `slice-length`, no operands: it pops a slice
  and pushes its run-time length as an `i64`). `GetElement` now
  accepts an array **or** a slice base under the same discipline.
- Both emitters lower a construction to the base plus the length
  plus one `MakeSlice`, a length operation to the base plus one
  `SliceLength`, and an access to the base plus the index plus one
  `GetElement`: the byte-exact dual-emitter agreement is preserved
  by construction.
- The verifier types the new instructions exactly: `MakeSlice`
  requires an `i64` length over an array or slice base and pushes
  the slice type carrying the base's element type and the base's
  own bound, with the joined information of base and length;
  `SliceLength` requires a slice base and pushes `i64` with the
  base's information; `GetElement` accepts either base kind and
  pushes the element type with the joined information. A `Push`
  carrying a slice literal (a form the emitters never emit) is
  validated directly as one tree — at most 64 elements, all of one
  type, composite elements validated recursively — and is typed by
  its own element count as its bound, so a pushed slice can only
  flow where that exact bound is declared; an empty pushed slice
  is typed with the unit element type and that type is never
  trusted, exactly as for arrays.
- VM execution fails closed, never panics: `MakeSlice` rejects a
  non-array/non-slice base, a non-`i64` length, a negative length
  and a length past the base's run-time length; `SliceLength`
  rejects a non-slice value; `GetElement` over a slice rejects a
  non-`i64` index and an index outside the slice's run-time
  length. VM equality is structural over the element vector, so
  two slices are equal exactly when their run-time elements agree.
  `execute_bytecode_function` matches a dynamic slice argument
  structurally (`value_matches_type`: run-time length at most the
  declared maximum, element by element, recursively) and validates
  composite elements inside a slice against their own declarations.
- joan-native rejects `MakeSlice` and `SliceLength` with
  `NativeError::Unsupported` in its subset pre-check and in code
  generation, and slice types and values fail closed at argument
  and result normalization ("slice values are outside the native
  subset"); joan-tool-forge classifies slice values as unsupported.
  Slices stay outside both subsets, exactly as seated for
  L01-a…L01-e and L02-a.

## What this slice does NOT do (seated, in order)

- No offset or range slicing: construction always takes a prefix
  of the base. A start offset, if it ever arrives, is a later
  piece; `base[..n]`-style syntax is not J1 surface.
- No slice mutation, no append, no growth: a slice is built once
  by construction (or received as a parameter or a return value)
  and read by indexing and `len`.
- No `len` for arrays, tuples, records or strings: the operation
  exists only where a length is dynamic, and in J1 that is slices
  alone (strings stay opaque until L02-c defines the bytes/text
  boundary).
- No bytes, no maps, no sets: those are L02-c…L02-e.

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace tests,
  doc tests, release build) green on the Mac branch.
- New tests: syntax type/construction/length recording and
  canonical formatting plus the new parse rejections, checker
  accept plus J2102/J2103/J2104/J2105/J2106/J2035/J2079
  rejections, compiler end-to-end slice runs (construction,
  dynamic length, `len`, indexing, re-slicing, nesting,
  composition with records/tuples/enums/`match`, dynamic-argument
  conformance, flow labels, secret-leak rejection), verifier
  tamper rejection for `MakeSlice`, `SliceLength`, `GetElement`
  over a slice and a pushed slice literal, native fail-closed,
  and the pre-L02 digest anchors unchanged.
- The hosted language surface answers a real slice program through
  check/compile/run/fmt, defective slice programs return their new
  diagnostics live, and the pre-L01 hello program's bytecode digest
  is bit-identical before and after the binary swap.

# L02-c: bytes and UTF-8 strings

The `bytes` type is a primitive value type, distinct from `string`: a
bytes value is an opaque sequence of bytes whose length is known only
at run time, like a string's. `bytes` joins the hard keywords, so it
cannot name a local, a function, or a declared type, exactly like
`string`. A bytes value is copied whole, compares structurally with
`==` and `!=`, and nests inside records, tuples, enum payloads,
arrays, and slices exactly where a string does. Its static shape
carries no bound; the bounds of J1 live in the literal forms and in
the checked boundary below.

## Byte literals

A byte literal is written `b"..."`: the identifier `b` immediately
followed by a string body. Inside the body, plain ASCII characters
stand for their own byte values, and the escapes `\n`, `\r`, `\t`,
`\\`, and `\"` stand for the control and quote bytes, as in a string
literal. Any other byte is written with the escape `\xNN`, where `NN`
is exactly two hexadecimal digits; that is the only way to write a
byte outside printable ASCII, including NUL (`\x00`). A raw character
outside ASCII is rejected (J1082), a raw newline or control character
is rejected (J1083), an unsupported escape is rejected (J1080), a
malformed `\x` escape is rejected (J1081), and an unterminated
literal is rejected (J1079). The canonical spelling of a byte literal
escapes the named bytes as above, prints printable ASCII raw, and
writes every remaining byte as `\xNN` with lowercase hex digits.

## The bytes/text boundary

The boundary between raw bytes and UTF-8 text is crossed only by two
explicit conversions, written in primary position and named by their
target type. There is no implicit coercion in either direction
anywhere in J1: a `bytes` value never satisfies a `string`
annotation, argument, or comparison, and a `string` value never
satisfies a `bytes` one.

- `bytes(text)` encodes a string value to its UTF-8 bytes. Encoding
  is total: every string encodes. The argument must have type
  `string` (J2108 otherwise). A missing closing parenthesis is J1084.
- `string(data)` decodes a bytes value to text, validating UTF-8 at
  run time. The argument must have type `bytes` (J2109 otherwise). A
  missing closing parenthesis is J1085. Decoding is fail-closed: if
  the bytes are not well-formed UTF-8, the run fails with a runtime
  error — never a lossy replacement, never a panic, never a partial
  string.

Both conversions carry the information label of their argument, so a
secret string stays secret as bytes, and bytes decoded to text keep
the label of the bytes they came from.

## Length and element access

`len(value)` extends to bytes: it pushes the run-time byte length as
an `i64`. The `len` operation remains one operation for slices and
bytes; any other argument type is J2106, and `string` is not one of
the accepted types — text stays opaque, and its byte length is
measured as `len(bytes(text))`.

Index access extends to bytes: `data[index]` reads one byte and
pushes it as an `i64` in the range `0..=255`. The index must have
type `i64` (J2107 otherwise), and the bounds check is dynamic and
fail-closed, exactly as for arrays and slices: an out-of-range index
is a runtime error, never a panic. Indexing a `string` remains
rejected (J2100): text is never indexable in J1.

## Bytecode shape

A byte literal compiles to a single pushed `bytes` value, exactly as
a string literal compiles to a pushed string; no construction
instruction exists. The encode conversion compiles to the
`encode-bytes` instruction (pop a string, push its bytes) and the
decode conversion to `decode-text` (pop bytes, push the validated
string). The exact verifier types both instructions, `get-element`
over a bytes base pushes an `i64`, and `slice-length` accepts a
slice or bytes base and pushes its run-time length. Both emitters
produce byte-identical instruction streams by construction.

## What bytes does not do

- No mutation: there is no byte assignment, append, concatenation,
  or sub-slicing of bytes in J1. A new bytes value is built by
  encoding a string or by writing a literal.
- No character type and no Unicode scalar operations: the only
  text operation is the whole-value decode validation above.
- No conversion between `bytes` and integer arrays in either
  direction: `bytes` is not `[i64; N]`, and an array literal never
  has type `bytes`.
- The native subset and the tool forge reject bytes fail-closed:
  a program that uses bytes values, the `bytes` type, or either
  conversion is outside the native subset, and bytes values are
  unsupported tool values.

# L02-d: bounded maps

A bounded map is a finite association from keys to values. Its type
`map[K; V; N]` carries the key type `K`, the value type `V` and the
**capacity** `N`: the maximum number of entries a value of the type
may hold. Two map types are equal only when all three agree, so a
map built over a smaller capacity never satisfies an annotation
naming a larger one. Maps are values, copied whole like records and
arrays: they nest inside records, tuples, variant payloads, arrays,
slices and other maps exactly where their key and value types nest,
and they compare structurally with `==`/`!=`. There is no map
mutation in J1: a map is built once by a literal (or received as a
parameter or a return value) and read by lookup and membership.

## Keys and entry order

- The key type is one of the scalar types with structural equality:
  `i64`, `bool`, `string` or `bytes`. Any other key type — `unit`,
  a declared enum or record, a tuple, an array, a slice or a map —
  is rejected by the checker wherever a map type is resolved and
  wherever a literal's key type is inferred (J2113).
- Entries have one canonical order: ascending by key. The order is
  numeric for `i64`, `false` before `true` for `bool`, and bytewise
  lexicographic for `string` and `bytes`. A map value stores its
  entries in canonical order whatever order the literal wrote them
  in, so two maps are equal exactly when their canonical entry
  sequences agree, and a program's meaning never depends on the
  source order of a literal's entries. Lookup and membership scan
  the canonical sequence; with at most 64 entries the scan is
  bounded by construction.

## Grammar (joan-syntax)

- Map type: `map[K; V; N]`, where `map` is a contextual keyword in
  type position: an identifier `map` immediately followed by `[`
  opens a map type; a bare `map` with no `[` stays an ordinary
  declared type name. `N` is a non-negative integer literal in
  source text. The canonical spelling follows the formatter:
  `map[string; i64; 4]`.
- Map literal: `{` entry (`,` entry)* `,`? `}`, where an entry is
  expression `=>` expression — the key, the arrow, the value. No
  other primary form opens with `{`, so the literal is unambiguous
  in expression position. The empty literal `{}` parses; the
  checker rejects any literal whose entry count falls outside the
  capacity bound, because an empty literal has no key or value type
  to infer. Keys and values are arbitrary expressions; a key may be
  computed, not only written as a constant.
- Lookup reuses the dynamic-access postfix form: `scores[key]`
  reads the value stored under `key`. It chains and composes with
  field, tuple and index access exactly as array indexing does
  (`table.rows[0]`, `maps[i]["ana"]`).
- Membership: `contains(map, key)`, where `contains` is a
  contextual keyword in primary position under the same shadowing
  rule as `slice` and `len`: a local binding named `contains`
  shadows the keyword, the form then parses as an ordinary call,
  and the checker rejects it as any unknown callee. The result is a
  `bool`: whether the map holds an entry under the key.
- New parse diagnostics: J1086 expected `;` in a map type; J1087
  the capacity of a map type is not an integer literal; J1088
  expected `]` after a map type; J1089 expected `=>` between the
  key and the value of a map literal entry; J1101 expected `}` after
  the entries of a map literal; J1102 expected `,` between the map
  and the key of a `contains` operation; J1103 expected `)` after a
  `contains` operation. (J1090–J1100 are the information-label
  series, allocated earlier; the map series continues after them.)

## AST and canonical form (joan-ast)

- `Type::Map { key: Box<Type>, value: Box<Type>, capacity: usize }`,
  serialized as `{"map":{"key":…,"value":…,"capacity":…}}`;
  `as_str()` renders the canonical spelling `map[string; i64; 4]`,
  recursively for nested key and value types.
- `Expression::MapLiteral { entries: Vec<MapEntry> }` with kind
  `map-literal`, where a `MapEntry` pairs one key expression with
  one value expression; and `Expression::MapContains { base, key }`
  with kind `map-contains`. Both have canonical mirrors in
  `canonical_expression`. A literal's canonical form keeps its
  entries in source order, exactly as an array literal keeps its
  elements: the semantic digest covers the program as written,
  while the canonical *entry order* above is a property of values,
  applied when a literal is built at run time.

## Static checks (joan-check)

- One capacity bound governs every position: `1..=64` entries, the
  same bound family as arrays and slices. `require_known_type`
  recurses into the key and value types and enforces the bound for
  map types in every position (return, parameter, local, record
  field, tuple element, variant payload, nested element) with
  **J2110** (map capacity outside 1..=64); unknown key or value
  types stay J2074, and a key type outside the permitted scalar set
  is **J2113**.
- A literal's type is inferred from its entries: every key must
  share the first key's type, else **J2111** (map literal keys have
  differing types), and every value must share the first value's
  type, else **J2112** (map literal values have differing types).
  The inferred key type must be a permitted key type (J2113). The
  entry count is checked against the same bound with J2110, and the
  literal's inferred type is the full map type `map[K; V; count]`,
  so a literal whose inferred type disagrees with an annotation —
  including a capacity disagreement — is rejected by the general
  structural rule (J2035), exactly as array length disagreements
  are. A literal carries the joined information of all its keys and
  values, so the generic flow rules (J2062/J2063) cover maps
  without new machinery.
- Duplicate keys are **not** a static question: keys are dynamic
  expressions, so two entries whose keys turn out equal at run time
  are a run-time fail-closed error in the VM — never a silent
  last-wins overwrite, never a panic.
- Lookup: the base must have a map type and the index expression
  must have the map's key type, else **J2114** (map lookup key has
  the wrong type); the result is the value type. Indexing a value
  that is not an array, slice, bytes or map stays J2100. Whether
  the key is present is **not** a static question: absence is a
  run-time fail-closed error, exactly as an out-of-range array
  index is — a lookup never yields a silent default.
- Membership: the first argument must have a map type, else
  **J2115** (`contains` argument is not a map); the second must
  have the map's key type, else **J2116** (`contains` key has the
  wrong type). The result is `bool` carrying the joined information
  of the map and the key: learning whether a secret map holds a
  secret key reveals both.
- Existing generic rejections apply unchanged: `match` on a map is
  J2079 (match stays enum-only), field access on a map is J2093,
  tuple access on a map is J2096, and a map of `unit` keys or values
  is rejected wherever unit values are rejected.

## Bytecode and VM (joan-bytecode, joan-compiler)

- `Value::Map(Vec<(Value, Value)>)` with tag `map`: the entries in
  canonical (ascending key) order; the vector's length is the
  value's entry count. Its `value_type()` is the structural map
  type of its first entry with its own entry count as the
  capacity; an empty map value takes the unit key and value types,
  which are never trusted, exactly as for arrays and slices.
- Two new instructions: `MakeMap { entry_count }` (op `make-map`:
  it pops that many key/value pairs — the stack holds key, value,
  key, value in entry order — and pushes the map) and `MapContains`
  (op `map-contains`, no operands: it pops the key, then the map,
  and pushes the membership boolean). Lookup reuses `GetElement`:
  it pops the key, then the map, and pushes the stored value.
  Both emitters lower a literal to its entries in source order
  (key then value, entry by entry) plus one `MakeMap`, a lookup to
  the base plus the key plus one `GetElement`, and a membership to
  the base plus the key plus one `MapContains`: the byte-exact
  dual-emitter agreement is preserved by construction.
- The verifier types the new instructions exactly: `MakeMap`
  requires an entry count in 1..=64, pops twice that many values,
  requires the keys to share one permitted key type and the values
  to share one type, and pushes the map type with the joined
  information of every key and value; `MapContains` requires a key
  of the map's key type over a map value and pushes `bool` with the
  joined information; `GetElement` over a map base requires the
  popped key to have the map's key type and pushes the value type
  with the joined information of base and key. A `Push` carrying a
  map literal (a form the emitters never emit) is validated
  directly: the count bound holds, the entries are in strictly
  ascending canonical key order with permitted key types, and
  every key and value is validated as one tree (variant payloads,
  record fields, tuple elements and nested collection elements
  alike).
- VM execution fails closed, never panics: `MakeMap` rejects a
  non-scalar key value and two entries whose keys are equal, and
  stores the entries in canonical order; `GetElement` over a map
  rejects a key of the wrong shape and an absent key; `MapContains`
  rejects a non-map base. VM equality is structural over the
  canonical entry sequence. `execute_bytecode_function` matches a
  dynamic map argument structurally (`value_matches_type`: entry
  count at most the declared capacity, every key matching the key
  type and every value matching the value type, recursively) and
  validates composite keys and values inside a map against their
  own declarations.
- joan-native rejects `MakeMap` and `MapContains` with
  `NativeError::Unsupported` in its subset pre-check and in code
  generation, and map types and values fail closed at argument and
  result normalization ("map values are outside the native
  subset"); joan-tool-forge classifies map values as unsupported.
  Maps stay outside both subsets, exactly as seated for
  L01-a…L01-e and L02-a…L02-c.

## What this slice does NOT do (seated, in order)

- No map mutation, no insertion, no removal: a map is built once
  by a literal and only read. Insertion belongs to sets (L02-e),
  if anywhere, under its own design.
- No `len` for maps: the operation exists only where a length is
  dynamic in a way the type cannot state, and a map's entry count
  is fixed by its construction; the capacity is static in the type.
- No iteration syntax: J1 has no loop forms at all, so there is no
  entry traversal to order; the canonical entry order governs
  storage, equality and digests, and is stated here so a later
  traversal form inherits it.
- No default-value lookup and no optional result: absence fails
  closed at run time, and membership is the one way to ask first.
- No sets: those are L02-e, which closes L02.

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace tests,
  doc tests, release build) green on the Mac branch.
- New tests: syntax type/literal/membership recording and canonical
  formatting plus the new parse rejections, checker accept plus
  J2110/J2111/J2112/J2113/J2114/J2115/J2116/J2035/J2079
  rejections, compiler end-to-end map runs (literal construction in
  shuffled source order, lookup, membership, dynamic keys, nesting,
  composition with records/tuples/enums/`match`, duplicate-key and
  absent-key run-time failures, dynamic-argument conformance, flow
  labels, secret-leak rejection), verifier tamper rejection for
  `MakeMap`, `MapContains`, `GetElement` over a map and a pushed
  map literal, native fail-closed, and the pre-L02 digest anchors
  unchanged.
- The hosted language surface answers a real map program through
  check/compile/run/fmt, defective map programs return their new
  diagnostics live, and the pre-L01 hello program's bytecode digest
  is bit-identical before and after the binary swap.

# L02-e: bounded sets

A bounded set is a finite collection of distinct elements of one
type. Its type `set[T; N]` carries the element type `T` and the
**capacity** `N`: the maximum number of elements a value of the
type may hold. Two set types are equal only when both agree, so a
set built over a smaller capacity never satisfies an annotation
naming a larger one. Sets are values, copied whole like maps and
arrays: they nest inside records, tuples, variant payloads,
arrays, slices and maps exactly where their element type nests,
and they compare structurally with `==`/`!=`. There is no set
mutation in J1: a set is built once by a literal (or received as a
parameter or a return value) and read by membership. This slice
closes L02.

## Elements and element order

- The element type is one of the scalar types with structural
  equality and a canonical order: `i64`, `bool`, `string` or
  `bytes` — the same family as map keys (L02-d). Any other element
  type — `unit`, a declared enum or record, a tuple, an array, a
  slice, a map or a set — is rejected by the checker wherever a
  set type is resolved and wherever a literal's element type is
  inferred (J2119).
- Elements have one canonical order: ascending by element — the
  map key order of L02-d, applied to elements. The order is
  numeric for `i64`, `false` before `true` for `bool`, and
  bytewise lexicographic for `string` and `bytes`. A set value
  stores its elements in canonical order whatever order the
  literal wrote them in, so two sets are equal exactly when their
  canonical element sequences agree, and a program's meaning
  never depends on the source order of a literal's elements.
  Membership scans the canonical sequence; with at most 64
  elements the scan is bounded by construction.

## Grammar (joan-syntax)

- Set type: `set[T; N]`, where `set` is a contextual keyword in
  type position: an identifier `set` immediately followed by `[`
  opens a set type; a bare `set` with no `[` stays an ordinary
  declared type name. `N` is a non-negative integer literal in
  source text. The canonical spelling follows the formatter:
  `set[string; 4]`.
- Set literal: `{` element (`,` element)* `,`? `}` — a brace
  literal whose elements carry no `=>`. The brace literal is the
  one collection-literal form of J1: a first element followed by
  `=>` makes it a map literal (L02-d), a first element followed
  by `,` or `}` makes it a set literal, and a first element
  followed by anything else keeps the historical map diagnosis
  (J1089, expected `=>`). A literal that starts as one kind and
  continues as the other fails closed: a bare element after map
  entries is J1089, a `=>` after set elements is J1107. The
  empty literal `{}` stays the empty map literal of L02-d,
  rejected by the checker (J2110): an empty set literal is not
  writable, because it has no element type to infer, exactly as
  an empty map literal has no key or value type. Elements are
  arbitrary expressions; an element may be computed, not only
  written as a constant.
- Membership reuses the L02-d form: `contains(set, element)`,
  where `contains` is the same contextual keyword in primary
  position under the same shadowing rule as for maps. The
  result is a `bool`: whether the set holds the element. One
  surface form serves both collection kinds, exactly as `len`
  serves slices and bytes under one form (L02-b/L02-c).
- New parse diagnostics: J1104 expected `;` in a set type; J1105
  the capacity of a set type is not an integer literal; J1106
  expected `]` after a set type; J1107 expected `}` after the
  elements of a set literal. (`insert` has no parse diagnostics:
  there is no insertion form, as the last section states.)

## AST and canonical form (joan-ast)

- `Type::Set { element: Box<Type>, capacity: usize }`, serialized
  as `{"set":{"element":…,"capacity":…}}`, mirroring the map
  form; `as_str()` renders the canonical spelling `set[i64; 4]`,
  recursively for a nested element type.
- `Expression::SetLiteral { elements: Vec<Expression> }` with
  kind `set-literal`, and its canonical mirror
  `CanonicalExpression::SetLiteral`. A literal's canonical form
  keeps its elements in source order, exactly as a map literal
  keeps its entries in source order: the semantic digest covers
  the program as written, while the canonical *element order*
  above is a property of values, applied when a literal is
  built at run time.
- Membership over a set is the L02-d node
  `Expression::MapContains { base, key }` with a set base: one
  AST form for one surface form, as `SliceLength` is one AST
  form for slices and bytes. The checker, the bytecode verifier
  and the VM each dispatch on the base's type.

## Static checks (joan-check)

- One capacity bound governs every position: `1..=64` elements,
  the same bound family as arrays, slices and maps.
  `require_known_type` recurses into the element type and
  enforces the bound for set types in every position (return,
  parameter, local, record field, tuple element, variant
  payload, nested element) with **J2117** (set capacity outside
  1..=64); unknown element types stay J2074, and an element type
  outside the permitted scalar set is **J2119**.
- A literal's type is inferred from its elements: every element
  must share the first element's type, else **J2118** (set
  literal elements have differing types). The inferred element
  type must be a permitted element type (J2119). The element
  count is checked against the same bound with J2117, and the
  literal's inferred type is the full set type `set[T; count]`,
  so a literal whose inferred type disagrees with an annotation
  — including a capacity disagreement — is rejected by the
  general structural rule (J2035), exactly as map capacity
  disagreements are. A literal carries the joined information of
  all its elements, so the generic flow rules (J2062/J2063)
  cover sets without new machinery.
- Duplicate elements are **not** a static question: elements are
  dynamic expressions, so two elements that turn out equal at
  run time are a run-time fail-closed error in the VM — never a
  silent deduplication, exactly as duplicate map keys are a
  run-time error and never a silent last-wins overwrite.
- Membership: over a map base the L02-d rules are unchanged
  (J2115/J2116). Over a set base, the element expression must
  have the set's element type, else **J2122** (`contains`
  element has the wrong type). A base that is neither a map nor
  a set stays J2115, whose message now names both kinds. The
  result is `bool` carrying the joined information of the set
  and the element: learning whether a secret set holds a secret
  element reveals both.
- Existing generic rejections apply unchanged: `match` on a set
  is J2079 (match stays enum-only), field access on a set is
  J2093, tuple access on a set is J2096, indexing a set is J2100
  (a set is not an array, slice, bytes or map), `len` of a set
  is J2106 (a set's element count is fixed by its construction,
  like a map's), and a set of `unit` elements is rejected
  wherever unit values are rejected.

## Bytecode and VM (joan-bytecode, joan-compiler)

- `Value::Set(Vec<Value>)` with tag `set`: the elements in
  canonical (ascending) order; the vector's length is the
  value's element count. Its `value_type()` is the structural
  set type of its first element with its own element count as
  the capacity; an empty set value takes the unit element type,
  which is never trusted, exactly as for maps, arrays and
  slices.
- One new instruction: `MakeSet { element_count }` (op
  `make-set`: it pops that many element values and pushes the
  set). Membership reuses `MapContains`: it pops the element,
  then the set, and pushes the membership boolean. Both
  emitters lower a literal to its elements in source order plus
  one `MakeSet`, and a membership to the base plus the element
  plus one `MapContains`: the byte-exact dual-emitter agreement
  is preserved by construction.
- The verifier types the new and extended instructions exactly:
  `MakeSet` requires an element count in 1..=64, pops that many
  values, requires the elements to share one permitted element
  type, and pushes the set type with the joined information of
  every element; `MapContains` over a set base requires the
  popped element to have the set's element type and pushes
  `bool` with the joined information. A `Push` carrying a set
  literal (a form the emitters never emit) is validated
  directly: the count bound holds, the elements are of one
  permitted type in strictly ascending canonical order, and
  every element is validated as one tree (variant payloads,
  record fields, tuple elements and nested collection elements
  alike).
- VM execution fails closed, never panics: `MakeSet` rejects a
  non-scalar element value and two elements that are equal, and
  stores the elements in canonical order; `MapContains` over a
  set rejects a non-set, non-map base. VM equality is structural
  over the canonical element sequence. `execute_bytecode_function`
  matches a dynamic set argument structurally
  (`value_matches_type`: element count at most the declared
  capacity, every element matching the element type,
  recursively) and validates composite elements inside a set
  against their own declarations.
- joan-native rejects `MakeSet` with `NativeError::Unsupported`
  in its subset pre-check and in code generation, and set types
  and values fail closed at argument and result normalization
  ("set values are outside the native subset"); joan-tool-forge
  classifies set values as unsupported. Sets stay outside both
  subsets, exactly as seated for L01-a…L01-e and L02-a…L02-d.

## What this slice does NOT do (seated, in order)

- No insertion, in any form. The L02 overview anticipated
  insertion for sets and L02-d deferred it here "if anywhere,
  under its own design"; this slice's design does not admit it,
  for two seated reasons. First, J1 has no mutation anywhere:
  `let` bindings are immutable and every collection in
  L02-a…L02-d is built once and only read, so an in-place
  insertion has no semantic home. Second, a pure insertion
  returning a new set cannot be made sound inside the current
  machine: the capacity lives in the type, never in the value,
  and neither the bytecode emitters nor the VM carry static
  types at expression level, so a growing insertion could
  exceed the declared capacity with no run-time check able to
  fail closed — the verifier's exact typing would be silently
  breakable, which is the one invariant every L02 slice has
  preserved. Membership is the one read a set offers, and it is
  enough to close L02; insertion can return only with a design
  that carries the bound where execution can see it.
- No `len` for sets: the operation exists only where a length
  is dynamic in a way the type cannot state, and a set's
  element count is fixed by its construction; the capacity is
  static in the type. Same rule as maps (L02-d).
- No removal, no union/intersection forms, no iteration syntax:
  J1 has no loop forms at all, so there is no traversal to
  order; the canonical element order governs storage, equality
  and digests, and is stated here so a later traversal form
  inherits it.
- No indexing: a set has no positions and no associated values,
  so there is nothing for `s[i]` to read; membership is the
  only access.

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace
  tests, doc tests, release build) green on the Mac branch.
- New tests: syntax type/literal/membership recording and
  canonical formatting plus the new parse rejections, checker
  accept plus J2117/J2118/J2119/J2122/J2115/J2035/J2079/J2106
  rejections, compiler end-to-end set runs (literal construction
  in shuffled source order, membership, dynamic elements,
  nesting, composition with records/tuples/enums/`match`,
  duplicate-element run-time failure, dynamic-argument
  conformance, flow labels, secret-leak rejection), verifier
  tamper rejection for `MakeSet`, `MapContains` over a set and
  a pushed set literal, native fail-closed, and the pre-L02
  digest anchors unchanged.
- The hosted language surface answers a real set program through
  check/compile/run/fmt, defective set programs return their new
  diagnostics live, and the pre-L01 hello program's bytecode
  digest is bit-identical before and after the binary swap.
- With this slice the L02 block is closed: fixed arrays,
  slices, bytes and UTF-8 strings, bounded maps and bounded
  sets, each landed end-to-end in the L01 pattern.

---

# L03 — Control flow

L01 gave J1 its data and its first branch: the `match` expression
(L01-c), with the CFG verifier and the forward-only jump discipline
that keeps verified bytecode loop-free. L02 completed the bounded
collections. L03 is the control-flow line the termination plan
names: `if`, `match`, iterators, fuel-bounded loops, `break` and
`continue`. Of those, `match` already exists (L01-c); the rest is
decomposed into sub-pieces in dependency order, mirroring the L01
and L02 decompositions:

- **L03-a: conditional expressions** — `if`/`else`, the boolean
  branch. Forward-only jumps, no new bytecode instructions, no
  change to the termination profile: an `if` is the same control
  shape the CFG verifier already proves for `match`, minus the
  scrutinee. It lands first because it is the only remaining L03
  piece that does not touch the loop-free invariant.
- **L03-b: fuel-bounded `while` loops** — the first backward edge.
  Loops break the forward-only discipline, so this piece must
  introduce the fuel mechanism that keeps verified bytecode
  terminating: a loop may only repeat while a declared fuel
  budget lasts, and the verifier must prove the budget is
  consumed on every backward pass. The termination profile
  changes here, and only here.
- **L03-c: iterators** — `for` over the bounded collections of
  L02 (arrays, slices, maps, sets and bytes), in each collection's
  canonical order, built on the L03-b loop machinery with the
  collection's static bound informing the fuel bound.
- **L03-d: `break` and `continue`** — early exit and next-pass
  jumps inside the L03-b/L03-c loop forms; they have no meaning
  before a loop exists, so they close the block.

Each sub-piece lands end-to-end in the L01 pattern: spec section,
lexer/parser/checker with new diagnostics in the next free
J-codes, bytecode with both emitters byte-identical, exact CFG
verifier typing, fail-closed native and tool-forge subsets,
canonical `fmt`, full battery green, live verification against
the pre-existing digest anchors, and an execution note per
sub-piece.

# L03-a: conditional expressions

Status: implemented in this change set (VM copy first, Mac branch
second). L01 and L02 above stay in force; this section only adds
the `if` delta. L03 as a whole remains OPEN: loops, iterators
and early exits are still to come, in the sub-piece order seated
in the L03 overview.

An `if` expression branches on a boolean condition and yields the
selected branch's value:

```joan
module billing;

fn discount(total: i64, member: bool) -> i64 effects [] {
  return if member { total / 10 } else { 0 };
}
```

With an `else` branch the expression yields a value of the
branches' shared type and may appear anywhere a value may —
nested inside a match arm, as a call argument, as a branch of
another conditional. Without `else` the then-branch must produce
`unit` and the whole expression is `unit`: the statement form,
evaluated for the calls it performs (the language's standing
unit rules — no unit locals, J2024, and unit functions return
with `return;`, J2027 — make the expression statement its one
home). An `else if` chain nests a second conditional as the else
branch, without braces.

## Grammar (joan-syntax)

```text
if_expression := "if" expression "{" expression "}"
                 [ "else" ( if_expression | "{" expression "}" ) ]
```

- `if` is a *contextual* keyword in primary position, following
  the repo's rule for `match`: it opens a conditional only when a
  complete condition expression is immediately followed by `{`,
  and — the `slice`/`len`/`contains` guard — only when no local
  named `if` is in scope. The tentative parse is side-effect free
  (parser state is just a cursor), so a legacy variable or
  function named `if` keeps its meaning everywhere else, and a
  local named `if` shadows the keyword outright.
- `else` is likewise contextual: an identifier `else` immediately
  after the then-branch's closing `}` is the else marker; any
  other token ends the conditional.
- Branch bodies are single expressions in braces. J1 has no
  statement blocks anywhere (match arm bodies are the
  precedent), so a branch that needs several steps calls a
  function, exactly as a match arm does.
- Postfix operators (`.field`, `[index]`, `.0`) bind inside the
  braces, to the branch body. Projecting or indexing the whole
  conditional's result needs parentheses —
  `(if c { a } else { b }).x` — because the closing brace ends a
  branch, not the expression itself, so a postfix after it would
  be ambiguous with the branch body.
- The canonical formatter prints a conditional on one line:
  `if member { total / 10 } else { 0 }`, an else-if chain as
  `if a { 1 } else if b { 2 } else { 3 }`, and an else-less
  conditional as `if ready { ping() }`.
- New parse diagnostics: **J1108** (expected `{` after the if
  condition), **J1109** (expected `}` after an if branch),
  **J1110** (expected `{` or `if` after `else`).

## AST and canonical form (joan-ast)

- `Expression::If { condition, then_branch, else_branch }` and
  `CanonicalExpression::If` carry the else branch as an `Option`,
  omitted from the encoding when absent (the `Variant` arguments
  and `Request` authority precedent). A module with no
  conditional serializes byte-identically to before this slice,
  so every frozen digest of a pre-L03 program is unchanged —
  pinned by the eleven existing digest anchors.

## Static checks (joan-check)

New diagnostics continuing the J212x series. J2120 and J2121 are
the two codes L02-e left unassigned; both were confirmed free in
the code before assignment:

| Code  | Condition |
|-------|-----------|
| J2120 | if condition is not a bool value |
| J2121 | else-less if whose then-branch is not unit |

The condition is a distinguished operand with a kind requirement,
so it takes a dedicated code — the scrutinee precedent (J2079)
and the index precedent (J2101) — rather than the generic
mismatch. The else branch must produce the then branch's type
(J2035, the match-arm rule). Both branches are checked in the
enclosing scope: a conditional binds no names. The expression's
information label is the join of the condition label and both
branch labels (J2063 on an incompatible join), mirroring the
match join of scrutinee and arms: branching on a labelled
condition taints the result exactly as dispatching on a labelled
scrutinee does.

## Bytecode and VM (joan-bytecode, joan-compiler)

No new instructions. Both emitters lower a conditional with the
condition consumed by the branch test and no value kept below
the result — the match layout minus the scrutinee, the variant
tests and the closing `pop-second`:

- with `else`: the condition, `jump-if-false` to the else
  branch, the then branch, a `jump` to the shared exit, then the
  else branch;
- without `else`: the condition, `jump-if-false` to a `push` of
  the unit value, the then branch (statically unit), a `jump`
  to the shared exit, then the unit push.

Every target is a forward index, so the CFG verifier's existing
analysis proves the shape unchanged: at the merge, both paths
leave exactly one value of the branch type carrying the joined
label, and every instruction is reached. The VM executes the
two jump instructions it already has; nothing in the runtime
changes. The termination profile
(`no-loops-acyclic-call-graph-bounded-vm`) is untouched — an
`if` cannot repeat anything.

## Native backend subset

joan-native already rejects `jump` and `jump-if-false` (the
match instructions of L01-c), so conditional programs stay
outside the native subset fail-closed with no new code.
joan-tool-forge classifies values, and a conditional introduces
no value, so it is unchanged.

## What this slice does NOT do (seated, in order)

- No loops, no iteration, no `break`/`continue`: L03-b, L03-c
  and L03-d, in the order seated in the L03 overview. An `if`
  is not a loop back-door: its jumps are forward-only by
  construction.
- No statement blocks and no `let` inside a branch: branch
  bodies are expressions, as match arms are; sequencing lives
  in function bodies.
- No pattern conditions and no condition-less forms: the
  condition is a plain `bool` expression; pattern dispatch is
  `match`'s job.

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace
  tests, doc tests, release build) green on the Mac branch.
- New tests: syntax recording/formatting plus the legacy `if`
  identifier and the shadowing local, checker accept plus
  J2120/J2121/J2035 rejections and the flow-label join,
  compiler end-to-end conditional runs (value selection both
  ways, else-if chains, else-less unit conditionals as
  statements, nesting inside match arms and as call arguments,
  composition with records/tuples/collections, secret-leak
  rejection), native fail-closed, and the pre-L03 digest
  anchors unchanged.
- The hosted language surface answers a real conditional
  program through check/compile/run/fmt, defective conditional
  programs return their new diagnostics live, and the pre-L01
  hello program's bytecode digest is bit-identical before and
  after the binary swap.

# L03-b: fuel-bounded while loops

`while` is the first repetition in J1 and the first backward edge
in verified bytecode. It is designed so that the backward edge is
exactly as checkable as the forward edges of L01-c and L03-a: the
loop declares its repetition bound in the source, the bound is
carried through every layer (AST, canonical AST, checker,
bytecode, VM), and the CFG verifier admits this one loop shape
and no other backward edge. A loop that still wants to repeat
when its budget is spent is a runtime error, never an infinite
loop and never a silent truncation.

```joan
fn cycle(flag: bool) -> i64 effects [] {
  while flag fuel 3 { ping() };
  return if flag { 1 } else { 2 };
}
```

## Surface syntax

```text
while_expression := "while" expression "fuel" integer "{" expression "}"
```

- `while` is a contextual keyword in primary position (the `if`
  precedent of L03-a): a tentative parse reads a complete
  condition expression, and the parse commits only when the
  condition is followed by the `fuel` clause or by `{`. The
  tentative parse is side-effect free, so a legacy variable or
  function named `while` keeps working, and a local named
  `while` in scope shadows the keyword outright, the
  `slice`/`len` guard.
- The `fuel` clause is not optional decoration. A condition
  directly followed by `{` is the missing-fuel shape and is
  rejected at parse time (J1111): in J1 a loop without a declared
  budget does not exist, so the grammar refuses to read one.
- The condition is a complete expression. An identifier cannot
  continue a complete expression in J1, so the `fuel` clause is
  unambiguous even when the condition itself mentions a variable
  named `fuel`.
- The body is one expression in braces, the match-arm and
  if-branch precedent. There are no statement blocks and no
  `let` inside a loop body in J1; sequencing lives in function
  bodies, and a body that needs several steps calls a function.
  Postfix operators bind inside the braces, as in if branches.
- Canonical formatting keeps the loop on one line:
  `while ready fuel 10 { ping() }`.

## Why fuel, and why declared in the source

J1 has no mutation: locals initialize once and can never be
reassigned, and there are no mutable cells anywhere in the
language. A `while` condition therefore cannot change value
between passes — with today's value model a loop is bounded
repetition, not state-driven iteration. That is honest, and it
is exactly the machinery L03-c needs: a `for` over an L02
collection lowers to internal compiler state (a cursor the
program cannot name), and its pass bound is the collection's
declared capacity. Seating the bounded-loop machinery now, on a
condition that cannot yet vary, keeps L03-c a pure lowering.

The budget is declared in the source (`fuel N`) rather than
inferred or hidden in a runtime constant, for the same reason
collection capacities live in types: every bound in J1 is
visible where the program is read, is part of the canonical
AST (so two spellings of the same loop have the same digest),
and is checked identically by the checker, the canonical
validator, the bytecode verifier and the VM. The admitted range
is 1..=1024 passes, in line with the other J1 bounds (64
elements, 64 parameters); L03-c's derived budgets come from
collection capacities of at most 64, well inside the range.

Fuel is a per-entry budget, not a per-call or per-program one:
each time execution reaches the loop head, the budget is armed
again. A loop inside a function called a thousand times may
pass 1024 times per call. The VM's global instruction budget
(1,000,000 per call) remains as a second, independent net, so a
program of nested loops is still bounded in total work even
though each loop is bounded per entry.

Exhaustion is fail-closed. When the condition still holds and
no pass remains, execution stops with the runtime error
`loop fuel exhausted`. The alternative readings were rejected:
silently leaving the loop would make the fuel a lie the program
cannot observe, and truncating to a partial result would hide
exactly the defect the budget exists to expose.

## Static semantics

- The condition must be `bool` (J2123, the dedicated-code
  precedent of J2120 for `if`).
- The body must be `unit` (J2124): a loop produces no value per
  pass, so a valued body would be a value computed and dropped
  N times. The `while` expression itself has type `unit`, so it
  lives where an else-less `if` lives: statement position, the
  branch of an else-less `if`, a unit match arm.
- The fuel literal must lie in 1..=1024 (J2125).
- The loop's information label is the join of the condition's
  and the body's labels (J2063 on an incompatible join), the
  `if` precedent: what the loop does is conditioned on the
  condition, and a secret condition labels the loop exactly as
  it labels a conditional.

## Termination profile: the one explicit change

The termination profile declared on every check receipt changes
here, and only here, as the L03 overview seated. Programs that
contain no loop keep the historical string bit-identically —
`no-loops-acyclic-call-graph-bounded-vm` — so every receipt and
digest issued before this slice stays exactly as issued.
Programs containing at least one `while` declare
`fuel-bounded-loops-acyclic-call-graph-bounded-vm`: loops now
exist, each one repeats only while a declared, verified fuel
budget lasts, the call graph is still acyclic, and the VM is
still bounded by its global instruction budget. The profile is
a per-program property computed from the checked AST, not a new
receipt field and not a language-version bump.

## Bytecode: three instructions, one loop shape

```text
LoopBegin { fuel: u64 }   marks a loop head; arms the budget
LoopPass  { head: usize } consumes one pass of the head's budget
JumpBack  { head: usize } jumps to the instruction after the head
```

Both emitters (joan-compiler and the independent emitter in
joan-bytecode, byte-identical as always) lower a loop to exactly:

```text
head:  LoopBegin { fuel }
       <condition>
       JumpIfFalse -> exit
       LoopPass { head }
       <body>
       Pop
       JumpBack { head }
exit:  Push unit
```

The pass consumption sits on the backward path itself, after
the exit test: every backward pass crosses exactly one
`LoopPass`, so the body executes at most `fuel` times, exactly.
The VM keeps one counter per loop head per call frame (keyed by
instruction index, so recursion through other functions cannot
mix budgets): `LoopBegin` (re)arms it, `LoopPass` errors with
`loop fuel exhausted` when it is spent, `JumpBack` returns to
the head. The condition is re-evaluated on every pass, so the
shape stays correct the day a condition can vary.

## The CFG verifier: one admitted backward edge

`Jump` and `JumpIfFalse` remain forward-only, unchanged. The
verifier gains an exact structural discipline for the loop
shape, checked before the abstract interpretation, fail-closed
against every other backward edge:

- Every `LoopPass` and `JumpBack` names an index that holds a
  `LoopBegin`; every `LoopBegin` is named by exactly one
  `LoopPass` and exactly one `JumpBack`, in that order, and its
  declared fuel lies in 1..=1024.
- The condition region (head, pass) contains no loop
  instruction: a loop cannot nest inside another loop's
  condition.
- A forward jump inside a loop's span [head, back] lands at or
  before the loop's exit (back + 1); a forward jump inside the
  condition region lands at or before the `LoopPass` or exactly
  on the exit — no jump may skip the pass consumption.
- No forward jump from outside a loop's span lands inside it
  past the head: a loop is entered only at its head — by
  fall-through or by a forward jump to the head itself, the
  match-arm and else-branch shapes — never into its middle or
  onto its exit.
- In the abstract interpretation, `LoopBegin` records the
  abstract state at the head and `LoopPass` is a no-op.
  `JumpBack` does not propagate; instead it proves the loop
  invariant exactly: the state at the back edge must equal the
  recorded head state — same operand stack (types and
  information labels), same consumed linear authorities, same
  definite/possible assignment bits — except for slots written
  inside the loop region, which are per-pass slots (a match
  binding inside the body is the seated example: written on the
  pass that reaches the back edge, unread before that write on
  any pass, and invisible outside the loop). Because the state
  is invariant, one pass in index order remains a complete
  proof; no fixpoint is needed and none is taken. A slot already
  assigned before the loop can never be written inside it:
  `store-local` and `bind-variant-field` still demand the slot
  be unassigned on every path, and the single pass reaches the
  back edge with that fact intact.

Anything outside this shape — a backward `Jump`, a `JumpBack`
without its `LoopPass`, a second back edge, a jump into a loop
body, a back-edge state that differs from the head state — is
rejected by the standalone verifier on its own, before the
emitter comparison runs.

## Native backend subset

joan-native gains no loop support: `loop-begin`, `loop-pass`
and `jump-back` join its explicit unsupported-instruction list,
so loop programs stay outside the native subset fail-closed.
joan-tool-forge classifies values, and a loop introduces no
value, so it is unchanged.

## What this slice does NOT do (seated, in order)

- No `for`: L03-c lowers iteration over L02 collections onto
  this machinery, with the static collection bound informing
  the fuel.
- No `break`/`continue`: L03-d. The admitted shape has exactly
  one exit (the condition) and exactly one back edge; early
  exits are a separate design.
- No mutation and no varying conditions: a condition that can
  change between passes waits for a value model that can
  change, which J1 does not have; the loop shape and the
  verifier proof are already written for that day.
- No fuel arithmetic: the budget is a literal in the source,
  not an expression, not a parameter, not a sum of nested
  budgets. Nested loops each carry their own literal budget.

## Diagnostics introduced by this slice

- J1111 — expected `fuel` after while condition
- J1112 — expected fuel budget after `fuel` in while loop
- J1113 — expected `{` after while fuel budget
- J1114 — expected `}` after while body
- J2123 — while condition must have type bool
- J2124 — while body must have type unit
- J2125 — while fuel budget must be between 1 and 1024 passes

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace
  tests, doc tests, release build) green on the Mac branch.
- New tests: syntax recording/formatting plus the legacy
  `while` identifier and the shadowing local and J1111–J1114,
  checker accept plus J2123/J2124/J2125 rejections, the
  termination-profile split (loop programs declare the new
  profile, loop-free programs keep the old string
  bit-identically), compiler end-to-end loop runs (false
  condition, nesting, loops inside if branches and match arms,
  composition with the L01/L02 values), an exact pass-count
  proof (the fuel error fires after exactly `fuel` passes,
  discriminated from the global instruction budget), native
  fail-closed, tampered-bytecode rejections (back edge without
  its pass, a head that is not a `LoopBegin`, fuel 0 in the
  instruction, a jump out of or into a loop), and the pre-L03
  digest anchors unchanged.
- The hosted language surface answers a real loop program
  through check/compile/run/fmt, defective loop programs
  return their new diagnostics live, a fuel-exhaustion program
  returns its runtime error live, and the pre-L01 hello
  program's bytecode digest is bit-identical before and after
  the binary swap.

# L03-c: `for` iteration over the bounded collections

L02 gave J1 five bounded collection types — fixed arrays,
slices, bytes, bounded maps and bounded sets — and each one
stores its values in a canonical order: arrays, slices and
bytes by index, maps and sets ascending by key or element
(the order the value itself carries, fixed at construction).
L03-b gave J1 its first backward edge, guarded by declared
fuel. This slice joins the two: a `for` expression iterates
one collection in its canonical order, binding each element
to a fresh local for one evaluation of a unit body. The loop
bound is not declared in the source — it is a property of the
iterated value's type — and the L03-b fuel machinery is the
execution net underneath, armed with a budget derived from
that type.

## Surface syntax

```joan
for x in xs { ping() }
```

`for` is a contextual keyword in primary position, the
`if`/`while` precedent: it opens an iteration only when no
local named `for` is in scope and the tokens ahead are
exactly `for`, an identifier, and the contextual word `in`.
Before that third token the parse is tentative and
side-effect free (cursor and scope stack restored on
fallback), so a legacy variable, call or construction named
`for` parses exactly as before; a local named `for` shadows
the keyword outright, the `slice`/`len`/`contains` guard.
Once `in` is consumed the parse is committed: the collection
expression follows, then `{` (J1115), the body expression
parsed with the iteration variable pushed as a local scope
name, and `}` (J1116). The iteration variable is in scope
only inside the braces — never in the collection expression,
which is evaluated in the enclosing scope.

The collection expression is an ordinary expression and
inherits the grammar's one standing ambiguity unchanged: a
bare name that is not a local in scope, immediately followed
by `{`, reads as a record construction (the L01-d rule every
primary form shares) — so an unknown name in collection
position fails as record constructions fail, and a local
collection name, being in scope, never does.

Postfix projections bind inside the braces exactly as they
do for `if` and `while`: `for x in xs { ping() }.0` projects
the `for` expression's result (always unit) the way any
primary result is projected, and the checker's unit rules
apply unchanged.

Canonical formatting keeps the loop on one line:
`for x in xs { … }`, the body formatted at precedence 0, the
`while` formatter precedent.

## The iteration variable and the element type

Exactly one variable is bound, a new local scoped to the
body, the match-binding precedent. Its type is the element
type of the iterated collection:

- array `[T; N]` → `T`
- slice `slice[T; N]` → `T`
- set `set[T; N]` → `T`
- bytes → `i64` — the L02-c indexing rule: a byte reads as
  an `i64` in `0..=255`, and iteration yields exactly what
  indexing yields, one rule for both doors.
- map `map[K; V; N]` → the pair `(K, V)`, a tuple value:
  `.0` is the key, `.1` is the value.

### Maps iterate pairs, bound as one tuple value

The alternatives were weighed and rejected in the open. A
two-name binding form (`for (k, v) in table { … }`) invents
a second binding syntax the language does not have anywhere
else, needs its own diagnostics, and buys nothing the tuple
does not already give: J1 has had tuples and `.0`/`.1`
projection since L01-e, and a pair *is* a tuple value. A
keys-only iteration discards the value and forces a second
lookup through an operation that can fail; a values-only
iteration discards the key, the one thing a map is for.
Binding the pair as a single tuple value keeps one binding
rule for all five collections — the variable's type is
whatever one step of the iteration produces — and composes
with everything tuples already do: it can be passed, matched
on, stored in a record field, or destructured by projection.
A two-name form may be added later as pure sugar over this
one; it is not needed to close the slice.

## Static semantics

The collection expression is type-checked in the enclosing
scope. It must have one of the five collection types;
anything else is J2126. The body is type-checked in a scope
cloned from the enclosing locals with the iteration variable
inserted at its element type — the match-binding scope
discipline, so the variable shadows an outer local of the
same name for the body only and the outer binding is
untouched after the loop. The body must have type unit,
J2127: J1 has no mutation and no accumulation primitive, so
a valued body would compute a value per element and discard
all but an arbitrary one of them; the `while` precedent
(J2124) is the same rule for the same reason. The `for`
expression itself has type unit.

Information flow follows the `while` rule: the element
carries the collection's information label (the body reads
the element under that label, exactly as it would read an
indexing of the collection), and the label of the whole
`for` expression is the join of the collection's label and
the body's label; an incompatible join is rejected with the
house join diagnostic J2063, as for `while`.

The collection expression is evaluated once, before the
first pass. Iteration observes the value as evaluated:
element *i* of the iteration is element *i* of that value,
in the value's canonical order. Since J1 values are
immutable, no pass can observe a different collection than
the pass before it.

## Fuel: derived from the type, never declared

A `while` loop declares its fuel in the source because its
condition is opaque: nothing about `while flag` says how
many passes are honest, so the budget is a second fact the
programmer states and the verifier checks. A `for` loop is
the opposite case. Its bound is already a fact of the
iterated value's *type*:

- array `[T; N]` → at most `N` elements, `N` in `1..=64`;
- slice `slice[T; N]` → at most `N` elements (the length is
  a value, never above the static maximum), `N` in `1..=64`;
- map `map[K; V; N]` → at most `N` entries, `N` in `1..=64`;
- set `set[T; N]` → at most `N` elements, `N` in `1..=64`;
- bytes → the one unbounded case: a bytes value's static
  shape carries no bound (L02-c), so the derived budget is
  the global loop-fuel maximum, 1024.

A declared `fuel` clause on a `for` would therefore be a
second, disagreeable source of truth: `for x in xs fuel 3`
over a four-element array would silently iterate a prefix,
and `fuel 100` over the same array would declare passes
that cannot exist. J1 does not admit budgets that can lie
about the value they bound. The `for` node carries **no
fuel field** — a deliberate, documented contrast with
`while`, whose fuel field exists precisely because its
bound cannot be derived.

The derived budget is what the emitter writes into the
loop's `LoopBegin` instruction, so the L03-b execution net
is armed exactly as for `while`: the budget is re-armed on
every entry to the loop, consumed once per pass by
`LoopPass`, and exhaustion is the same fail-closed runtime
error, `loop fuel exhausted`. For the four statically
bounded collections the budget can never be exhausted by a
value that type-checks: the element count is at most the
derived budget by construction, and the last pass is the
one that observes the end of the collection and exits.
Bytes is the honest exception, and it is documented as
such: a bytes value can hold more than 1024 elements (the
source cap is 1 MiB), and iterating one longer than 1024
elements exhausts the net and fails closed with
`loop fuel exhausted` — never a silent truncation, never a
partial result presented as complete. Raising that case's
budget would require raising the global loop-fuel maximum
for every loop in the language, which is a termination-
profile decision, not an iterator decision; it is not made
here.

Because a `for` is a loop, a program containing one
declares the fuel-bounded termination profile,
`fuel-bounded-loops-acyclic-call-graph-bounded-vm`, exactly
as a `while` program does; loop-free programs keep the
historical profile string bit-identically. The termination
profile itself does not change in this slice.

## Bytecode: two new instructions, and why they are necessary

The L03-b loop shape was designed for an opaque condition:
an arbitrary expression re-evaluated before each pass. A
`for` condition is not opaque — it is "the cursor has not
reached the end of this value" — and the design question
was whether the iteration state could live in the existing
instructions alone. It cannot, for two independent reasons,
both consequences of the L03-b verifier's own exactness:

1. **A program-readable cursor slot is impossible under the
   verified loop shape.** The L03-b invariance proof
   projects out every slot written inside the loop region:
   such a slot's value differs between the first pass and
   later passes, so the condition region — which the
   verifier types once, abstractly, for all passes — may
   not read it. And a slot assigned *before* the loop may
   never be written inside it (the same projection removes
   it from the body's frame). A cursor the program itself
   maintained would have to be both: written inside the
   loop and read in the condition. The verifier forbids
   exactly that, correctly.
2. **Positional access does not cover the collections.**
   Maps and sets have no index operation at all, and no
   collection has a length *instruction* usable as a loop
   bound for maps and sets (`len` exists only for slices
   and bytes). Lowering iteration to index arithmetic would
   need a new positional-access operation for maps and sets
   anyway — the same new machinery, wearing an index.

So the cursor is verifier-owned state, like the fuel budget
itself: armed by `LoopBegin`, advanced only by the
iteration instructions, and never addressable by the
program. Two instructions carry it:

- `IterHasNext { head }` — peeks the collection value on
  top of the operand stack (it does not consume it) and
  pushes a `bool`: whether the cursor armed for `head` is
  below the collection's element count.
- `IterElement { head }` — peeks the collection value on
  top of the operand stack, pushes the element at the
  cursor armed for `head` (for a map, the `(key, value)`
  tuple), and advances the cursor by one. Executing it with
  the cursor at or past the end is a fail-closed runtime
  error, the `GetElement` out-of-bounds precedent: verified
  bytecode never reaches it, and unverified bytecode gains
  nothing from it.

The collection value rides the operand stack underneath the
whole loop, the match-scrutinee precedent: it is pushed
once before the head and stays the bottom element of the
loop's abstract frame for every pass. The lowering is exact
and both emitters produce it byte-identically:

```text
<collection>
LoopBegin { fuel: <derived budget> }
IterHasNext { head }              ; the condition region
JumpIfFalse -> exit
LoopPass { head }
IterElement { head }
StoreLocal { slot: <variable> }
<body>
Pop                               ; the body's unit
JumpBack { head }
exit: PushUnit                    ; the for expression's unit
PopSecond                         ; drop the collection, keep unit
```

The head is the `LoopBegin` index, as for `while`; the
variable's slot is allocated by the emitter before the body
is emitted, scoped to the body exactly as a match binding's
slot is, and its declared type in the function's frame is
the element type. A `for` nested in a `for` body composes
by the same rules as nested `while` loops: disjoint spans,
each head with its own cursor and budget.

In the VM, each frame gains a cursor map beside its fuel
map, keyed by head index. `LoopBegin` execution arms both:
the fuel budget from the instruction and the cursor at
zero — re-armed on every entry, so a loop inside another
loop's body, or a function called once per pass, starts
each entry at the first element, the fuel re-arming rule
applied to the cursor. `IterHasNext` and `IterElement`
fail closed when no cursor is armed for their head, the
`loop pass without an armed fuel budget` precedent.

## The CFG verifier: the condition region is pinned exactly

The verifier's structural discipline for a `for` head is
stricter than for a `while` head, because the condition is
no longer an arbitrary expression:

- A head whose condition region is an iteration condition
  has **exactly** the two-instruction region
  `[IterHasNext { head }, JumpIfFalse]`, and the
  `JumpIfFalse` target is exactly the instruction after the
  head's `JumpBack`. Any other instruction in that region,
  a second `IterHasNext`, or a `JumpIfFalse` target anywhere
  else rejects the program.
- `IterElement { head }` may appear **only** at exactly
  `head + pass offset + 1` of its named head — immediately
  after that head's `LoopPass` — at most once per head, and
  a head carries an `IterElement` if and only if its
  condition region is an iteration condition. Neither
  iteration instruction may appear inside another loop's
  span, nor name a head that is not its own.
- Abstract typing: `IterHasNext` requires a collection type
  (array, slice, bytes, map or set) on top of the abstract
  stack and pushes `bool` carrying that value's information
  label; `IterElement` requires a collection on top and
  pushes the collection's element type (the pair tuple for
  a map) carrying the collection's label. The loop frame
  invariance proof of L03-b then covers the variable's slot
  unchanged: it is written inside the region by the admitted
  `IterElement` + `StoreLocal` pair at the region's fixed
  head, and read only by the body.

Every other L03-b rule stands untouched: one `LoopPass` per
head as the body's first instruction, exactly one
`JumpBack` as the region's last instruction, fuel in
`1..=1024` in the instruction itself, no jump into or out
of a loop span except the admitted condition exit. A
`while` head keeps its arbitrary condition region; the two
head kinds are distinguished by whether the condition
region is the pinned iteration shape.

## Native backend subset

The native backend gains no iteration support in this
slice: `IterHasNext` and `IterElement` join `LoopBegin`,
`LoopPass` and `JumpBack` on its explicit unsupported list,
and a function containing one is rejected fail-closed with
the loop-instruction diagnostic, the L03-b precedent. The
tool-forge subset is unchanged (it admits no loop
instructions). The hosted judge and the VM are the
execution surfaces for iteration, as they are for `while`.

## What this slice does NOT do (seated, in order)

- No `break`/`continue`: L03-d. The admitted shape has
  exactly one exit (the exhausted cursor) and one back edge.
- No mutation of the iterated collection, no insertion into
  maps or sets (L02-d/L02-e already seat insertion as a
  value-model decision), no reassignment of the iteration
  variable: it is a fresh binding per the checker's ordinary
  local rules, and J1 has no assignment.
- No two-name pair binding: rejected above as a second
  binding syntax; possible future sugar over the tuple
  binding, not a semantic gap.
- No iteration over records, tuples, enums or strings:
  strings are text, not a collection of characters; bytes
  is the byte door. A record's fields have names, not an
  order the language promises to iterate.
- No declared fuel on `for`, and no raising of the bytes
  budget: both decided above with their reasons.
- No user-defined iteration: there is no iterator protocol,
  no generator, no lazy sequence. The five collection types
  are the iterable types, closed.

## Diagnostics introduced by this slice

- J1115 — expected `{` after for collection
- J1116 — expected `}` after for body
- J2126 — for collection must be an array, slice, bytes, map
  or set value
- J2127 — for body must have type unit

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`,
  workspace tests, doc tests, release build) green on the
  Mac branch.
- New tests: syntax recording/formatting plus the legacy
  `for` identifier, the shadowing local, the binding's
  scope (invisible in the collection expression and after
  the loop) and J1115/J1116; checker accept for all five
  collections plus J2126/J2127 rejections and the map pair
  type (`.0` key, `.1` value) and bytes element type;
  compiler end-to-end runs proving canonical order per
  collection (observed through a per-element effect whose
  order is the result), exact pass counts (a body effect
  fires exactly once per element, including the empty
  collection's zero passes and a full 64-element
  collection), nested `for`, `for` inside `if`/`match`/`while`
  and `while` inside `for`, the derived-budget boundary
  (a 64-element collection completes; a bytes value of
  exactly 1024 elements completes and 1025 fails closed
  with `loop fuel exhausted`), the termination-profile
  split unchanged, native fail-closed, tampered-bytecode
  rejections (an `IterElement` away from its pinned
  position, an iteration condition with an extra
  instruction or a wrong exit target, an iteration
  instruction naming another loop's head, a `for` head
  missing its `IterElement`), and the pre-L03 digest
  anchors unchanged.
- The hosted language surface answers a real iteration
  program through check/compile/run/fmt, defective
  iteration programs return their new diagnostics live, a
  bytes-over-1024 iteration returns `loop fuel exhausted`
  live, and the pre-L01 hello program's bytecode digest is
  bit-identical before and after the binary swap.

# L03-d: `break` and `continue` — the second exit form inside the loop span

L03-b seated the loop machinery (`LoopBegin`/`LoopPass`/`JumpBack`,
the exact CFG verifier with its invariance proof and the refined
head-entry rule) and its execution note named the debt this slice
pays: `break` and `continue` are a SECOND form of exit/return inside
the loop span, and they require their own exact extension of the
verifier — not a shortcut. L03-c then pinned the iteration shape
(`IterHasNext`/`IterElement`, the cursor as verifier state). This
slice adds the two exit forms to both loop kinds, on top of both
shapes, with the verifier extended exactly and fail-closed. It is
the last piece of the L03 block.

## Surface syntax

`break` and `continue` are contextual keywords in primary position.
Each is a bare primary expression: no operand, no braces, no label,
no value. The canonical formatter prints the bare word.

The contextual rule is the house shadowing guard, identical in
spirit to the one `for` already lives under: the word reads as the
loop-exit form only when no local of that name is in scope AND the
next token does not continue a legacy primary — `(` (a call), `{`
(record construction), `.` (variant construction), `[` (indexing).
Otherwise the ordinary identifier path runs unchanged, so a legacy
variable, function, record or enum named `break` or `continue`
keeps its meaning, and a local named `break` shadows the keyword
inside its scope exactly as a local named `for` does today.

No parse diagnostics are introduced: the forms are bare primaries
with nothing to bracket and nothing to malform. Every defect of
these forms is a placement defect, and placement is the checker's.

## Static semantics

`break` and `continue` have type `unit` and the public information
label. They carry no data: the expression's whole meaning is the
jump. A loop's value is unchanged by their presence — a loop is
`unit` (L03-b/L03-c: the body must be unit, J2124/J2127), `break`
produces no value and opens no second result channel, and there is
no break-with-value and no loop result value in J1. A body that
falls through must still be unit on every path; a break branch of
an `if` inside the body is unit, so `if c { break } else { ping() }`
is a unit body, while `if c { break } else { 3 }` fails the ordinary
if-branch agreement (J2035) exactly as any unit/valued mix does.

Placement — exit positions. A `break`/`continue` is admitted only
in an *exit position* of a loop body:

- the body expression of a `while`/`for` is an exit position;
- the branches of an `if` in exit position are exit positions;
- the arms of a `match` in exit position are exit positions;
- every other position — operand, call or variant argument, literal
  element, entry or key, condition, collection, scrutinee, return
  value, let initializer — is not an exit position.

The rationale is exact, not aesthetic: the exit positions are
precisely the positions where the operand stack above the loop's
frame holds only the scrutinees of the enclosing `match`
expressions, so the unwinding the emitter performs is a counted,
provable discard (below), and they are precisely the positions an
else-less `if` — the language's other unit control form — can
already occupy. A body that needs an early exit from deeper inside
an expression calls a function or restructures through `if`/`match`;
J1 has no statement blocks inside expressions, and this is the same
austerity.

Binding is to the INNERMOST enclosing loop body; there are no
labels and a `break` in an inner loop never exits an outer one. A
loop's condition and a `for`'s collection are NOT inside that
loop's body for placement: a `break` there binds an OUTER loop if
one encloses the whole loop expression (and is then a non-exit
position of it), and is outside any loop otherwise. Function
boundaries reset placement: each function is checked against its
own loops, exactly as a `return` belongs to its own function.

## Bytecode

`break` lowers to the forward `Jump` the L03-b shape already
admits from inside a span, targeting the loop's exit — the
instruction after its `JumpBack` — preceded by the unwinding pops
below. It needs NO new instruction: the exit merge it joins is the
ordinary forward merge L03-b already proves.

`continue` lowers to the same unwinding followed by ONE new
instruction:

- `LoopContinue { head }` (canonical kebab `loop-continue`): jump
  to the instruction after the `LoopBegin` at `head` — re-test the
  condition / re-test the cursor — WITHOUT re-arming the fuel
  budget, WITHOUT touching the iteration cursor, and WITHOUT
  consuming a pass. The pass it begins is consumed by the loop's
  own `LoopPass` after the condition test, exactly as a
  fall-through pass is. Nobody skips consumption: the current pass
  was consumed before the body ran, and the next pass is consumed
  before the body runs again. In a `for`, the cursor already
  advanced when `IterElement` bound the current element, so
  re-testing at `head + 1` tests the NEXT element.

Unwinding. Between a loop body root and an exit position, the only
values that can sit on the operand stack above the loop's frame
are the scrutinees of the enclosing `match` expressions (`if`
branches add none; every other construct ends the exit-position
chain). Both emitters count them identically — a match-depth
counter relative to the depth recorded when the loop body began —
and emit that many `Pop`s before the jump. A `Pop` of a scrutinee
is the match shape's own discard: the fall-through path discards
it with `PopSecond`, so the exit path discards exactly what the
completing path discards, and local slots are never reused, so no
slot bookkeeping is owed on either edge.

VM execution: `LoopContinue` executes exactly as `JumpBack` does
(`program_counter = head + 1`); the fuel and cursor maps are
untouched. The difference between the two edges lives entirely in
the verifier: `JumpBack` closes the loop region and is unique;
`LoopContinue` is an interior edge and may appear any number of
times per head.

## The CFG verifier extension (exact, fail-closed)

Structural rules, enforced in the loop-shape validation:

- Every `LoopContinue` names an index holding a `LoopBegin`.
- Its position is pinned inside its own head's body region:
  `pass < index < back`, where `pass` and `back` are that head's
  `LoopPass` and `JumpBack`. It may not sit in a condition region,
  at the pass, at the back, or outside the span.
- Its head is the INNERMOST loop whose body region contains it:
  among all loops whose span contains the instruction, the named
  head is the greatest. A `LoopContinue` naming an outer loop from
  inside an inner loop's span — body or condition region alike —
  is rejected, as is one naming any loop from inside a disjoint
  loop's span (which the position rule already bars).
- Any number of `LoopContinue` instructions may name one head,
  one per exit position the emitter reached. This is the single
  multiplicity the extension grants; `LoopPass` and `JumpBack`
  remain exactly one per head.

Abstract interpretation: `LoopContinue` is discharged EXACTLY as
`JumpBack` is — the state at the instruction must restore the
recorded head state, with the same per-pass projection (slots
written by instructions in `head + 1..=index` are per-pass slots),
because the destination obligation is identical: execution resumes
at `head + 1` under the head state. It does not propagate and does
not fall through. The projection's scan range ends at the continue
itself for the same reason the back edge's ends at the back edge:
a slot has exactly one write site in a function (slots are never
reused), so a slot written later in the body is unwritten at the
continue on every path that reaches it, and the head state agrees.

`break` needs no verifier change, and the spec records why: its
`Jump` is the forward jump inside a span that L03-b already admits
(target at or before the loop's exit), and the state it carries
into the exit — the loop frame after unwinding, plus per-pass
slots possibly initialized — merges through the ordinary forward
merge (`absorb`) against the condition-exit's head state: equal
stack depth and types (the unwinding makes them equal), equal
consumed authorities (a body holds no requests — requests are
statements and cannot hide inside expressions), and the AND/OR
initialization merge, which is the merge's own seated semantics
for per-pass slots.

What the extension does NOT admit, each with a tampered-bytecode
test: a `LoopContinue` outside its span; naming a non-head;
inside a condition region; naming an outer head from an inner
body; a restoration-state violation at the continue; a second
`JumpBack`; a backward plain `Jump` (unchanged). Any other new
edge form remains rejected.

The dead closing edge. A body that exits on every path —
`while c { break }`, or an `if` whose branches both break —
never falls through to its loop's closing edge, and the emitters
leave no dead instruction behind a diverging branch (an `if`'s
end jump, a `match` arm's end jump and exit pop, and a body's
unit pop are all emitted only for paths that reach them). The
one instruction that must still exist is the `JumpBack` itself:
the shape admits exactly one per head. The verifier discharges
it exactly: an instruction with no incoming state is rejected —
except a `JumpBack`, whose restoration obligation is a claim
about the executions that reach it. The single forward pass has
met every predecessor in index order, so the absence of a state
at the `JumpBack` IS the proof that no execution reaches it, and
the obligation is vacuously true. If any state does reach it —
including a tampered jump landing on it — the full restoration
proof runs unchanged. No other instruction gains this discharge,
and no execution can take the dead edge: the VM reaches a
`JumpBack` only by falling into it, which is precisely the path
the proof shows does not exist.

## Native and tool-forge

`joan-native` stays fail-closed: `loop-continue` joins the
explicit unsupported-instruction lists with the loop-instruction
diagnostic, next to `loop-begin`/`loop-pass`/`jump-back`/
`iter-has-next`/`iter-element`. `joan-tool-forge` admits no loop
instructions at all and is unchanged.

## Termination profile

Unchanged. A program using `break`/`continue` contains a loop, so
it already declares the fuel-bounded profile; a loop-free program
cannot contain either form (the checker rejects them), so no
existing program's receipt changes.

## What this slice does NOT do

- No labeled `break`/`continue`, no break-with-value, no loop
  result values.
- No `break`/`continue` in conditions, collections, scrutinees,
  operands or arguments — exit positions only.
- No change to fuel, to the cursor, or to the pinned iteration
  shape of L03-c.

## Diagnostics introduced by this slice

- J2128 — break is not inside a loop body
- J2129 — continue is not inside a loop body
- J2130 — break is not in an exit position of a loop body
- J2131 — continue is not in an exit position of a loop body

(No parse diagnostics: see Surface syntax.)

## Evidence required before this slice is called closed

- The full repo battery (fmt, clippy `-D warnings`, workspace
  tests, doc tests, release build) green on the Mac branch.
- New tests: syntax recording/formatting of both forms plus the
  legacy `break`/`continue` identifiers and the shadowing locals;
  checker accepts in `while` and `for` bodies, in `if` branches
  and `match` arms of a body, and innermost-only nesting, plus
  J2128/J2129/J2130/J2131 rejections (outside a loop, in a
  condition, in a collection, as an operand, as a call argument,
  in a scrutinee); compiler end-to-end runs proving `break`
  stops a `for` at the named element and `continue` skips exactly
  one element (observed through the per-element effect), `break`/
  `continue` in `while` (including that a `continue` still
  consumes its next pass: an always-continue loop exhausts its
  declared fuel with `loop fuel exhausted`), nested loops where
  the inner exit leaves the outer loop running, a `break` inside
  a `match` arm of a body (scrutinee unwinding), native
  fail-closed, tampered-bytecode rejections (a `LoopContinue`
  outside its span, naming a non-head, inside a condition
  region, naming an outer head from an inner body, and a
  restoration-state violation at the continue), and the
  pre-L03-d digest anchors unchanged.
- The hosted language surface answers a real break/continue
  program through check/compile/run/fmt, defective exit programs
  return J2128–J2131 live, and the pre-L01 hello program's
  bytecode digest is bit-identical before and after the binary
  swap.

This slice closes the L03 block: conditions and loops (L03-a),
the `while` machinery and its exact verifier (L03-b), iteration
over the five collections (L03-c), and the second exit form
(L03-d). The next cut in the termination plan's order is L06
(memory).
