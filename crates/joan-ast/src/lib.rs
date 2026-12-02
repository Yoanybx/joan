//! Stable abstract syntax and diagnostics for the JOAN language preview.

use serde::{Deserialize, Serialize};
use std::fmt;

/// One 1-based source position plus its 0-based UTF-8 byte offset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    /// UTF-8 byte offset.
    pub offset: usize,
    /// One-based line.
    pub line: usize,
    /// One-based Unicode-scalar column.
    pub column: usize,
}

/// Half-open source span.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Span {
    /// Inclusive start.
    pub start: Position,
    /// Exclusive end.
    pub end: Position,
}

impl Span {
    /// Join two ordered spans.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        Self {
            start: self.start,
            end: other.end,
        }
    }
}

/// Stable diagnostic severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Compilation cannot continue.
    Error,
}

/// Machine-readable language diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    /// Stable diagnostic code.
    pub code: String,
    /// Severity.
    pub severity: Severity,
    /// Human-readable summary.
    pub message: String,
    /// Exact source span when known.
    pub span: Span,
    /// Additional bounded context.
    pub notes: Vec<String>,
}

impl Diagnostic {
    /// Construct an error diagnostic.
    #[must_use]
    pub fn error(code: impl Into<String>, message: impl Into<String>, span: Span) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Error,
            message: message.into(),
            span,
            notes: Vec::new(),
        }
    }

    /// Add one note.
    #[must_use]
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.notes.push(note.into());
        self
    }
}

/// Stable report returned for rejected source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticReport {
    /// Report schema.
    pub schema: String,
    /// Compile phase such as `parse` or `check`.
    pub phase: String,
    /// Always `rejected` for this report type.
    pub status: String,
    /// Ordered diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

impl DiagnosticReport {
    /// Build a deterministic rejected report.
    #[must_use]
    pub fn rejected(phase: impl Into<String>, diagnostics: Vec<Diagnostic>) -> Self {
        Self {
            schema: "joan.diagnostic-report.v0".to_owned(),
            phase: phase.into(),
            status: "rejected".to_owned(),
            diagnostics,
        }
    }
}

impl fmt::Display for DiagnosticReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(first) = self.diagnostics.first() {
            write!(
                formatter,
                "{} rejected with {}: {}",
                self.phase, first.code, first.message
            )
        } else {
            write!(formatter, "{} rejected without diagnostics", self.phase)
        }
    }
}

impl std::error::Error for DiagnosticReport {}

/// JOAN value type: a primitive or a declared named type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Type {
    /// Signed 64-bit integer.
    I64,
    /// Boolean.
    Bool,
    /// UTF-8 string.
    String,
    /// Unit value.
    Unit,
    /// An enum (J1 slices L01-a/L01-b) or record (J1 slice L01-d) declared
    /// in the same module.
    Named(String),
    /// An anonymous tuple of element types (J1 slice L01-e), such as
    /// `(i64, bool)`. Tuples are structural: two tuple types are equal
    /// exactly when their element types are equal in order. The checker
    /// bounds the arity to 2..=64.
    Tuple(Vec<Type>),
    /// A fixed-length homogeneous array (J1 slice L02-a), such as
    /// `[i64; 3]`. Arrays are structural: two array types are equal
    /// exactly when their element types and lengths are equal. The
    /// checker bounds the length to 1..=64.
    Array {
        /// Element type shared by every position.
        element: Box<Type>,
        /// Exact element count.
        length: usize,
    },
    /// A bounded slice view (J1 slice L02-b), such as `slice[i64; 4]`.
    /// Slices are structural: two slice types are equal exactly when
    /// their element types and maximum lengths are equal. A slice
    /// value's run-time length sits between 0 and the maximum; the
    /// checker bounds the maximum to 1..=64.
    Slice {
        /// Element type shared by every position.
        element: Box<Type>,
        /// Maximum run-time length.
        max_length: usize,
    },
    /// An opaque sequence of raw bytes (J1 slice L02-c), distinct from
    /// `string`. Bytes are structural and carry no static bound: the
    /// length lives in the value, as a string's does. The only bridge
    /// between bytes and text is the checked UTF-8 boundary defined by
    /// the encode/decode conversions.
    Bytes,
    /// A bounded map from keys to values (J1 slice L02-d), such as
    /// `map[string; i64; 4]`. Maps are structural: two map types are
    /// equal exactly when their key types, value types and capacities
    /// are equal. The capacity bounds the entry count to 1..=64, and
    /// the key type is one of the scalar types (`i64`, `bool`,
    /// `string`, `bytes`), both enforced by the checker.
    Map {
        /// Key type shared by every entry.
        key: Box<Type>,
        /// Value type shared by every entry.
        value: Box<Type>,
        /// Maximum entry count.
        capacity: usize,
    },
    /// A bounded set of distinct elements (J1 slice L02-e), such as
    /// `set[i64; 4]`. Sets are structural: two set types are equal
    /// exactly when their element types and capacities are equal.
    /// The capacity bounds the element count to 1..=64, and the
    /// element type is one of the scalar types (`i64`, `bool`,
    /// `string`, `bytes`), both enforced by the checker.
    Set {
        /// Element type shared by every element.
        element: Box<Type>,
        /// Maximum element count.
        capacity: usize,
    },
}

impl Type {
    /// Canonical source spelling.
    #[must_use]
    pub fn as_str(&self) -> String {
        match self {
            Self::I64 => "i64".to_owned(),
            Self::Bool => "bool".to_owned(),
            Self::String => "string".to_owned(),
            Self::Unit => "unit".to_owned(),
            Self::Named(name) => name.clone(),
            Self::Tuple(elements) => {
                let spellings = elements
                    .iter()
                    .map(Self::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("({spellings})")
            }
            Self::Array { element, length } => {
                format!("[{}; {length}]", element.as_str())
            }
            Self::Slice {
                element,
                max_length,
            } => {
                format!("slice[{}; {max_length}]", element.as_str())
            }
            Self::Bytes => "bytes".to_owned(),
            Self::Map {
                key,
                value,
                capacity,
            } => {
                format!("map[{}; {}; {capacity}]", key.as_str(), value.as_str())
            }
            Self::Set { element, capacity } => {
                format!("set[{}; {capacity}]", element.as_str())
            }
        }
    }
}

/// Explicit information-flow label for values and effect sinks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "lowercase", deny_unknown_fields)]
pub enum InformationLabel {
    /// Unrestricted information.
    #[default]
    Public,
    /// Protected information scoped to one tenant and one declared purpose.
    Secret {
        /// Tenant isolation boundary.
        tenant: String,
        /// Authorized use of the information.
        purpose: String,
    },
}

impl InformationLabel {
    /// Whether a value with this label may enter the destination label.
    #[must_use]
    pub fn can_flow_to(&self, destination: &Self) -> bool {
        self == destination || matches!(self, Self::Public)
    }

    /// Join two expression labels, rejecting incompatible protected domains.
    #[must_use]
    pub fn join(&self, other: &Self) -> Option<Self> {
        if self == other {
            Some(self.clone())
        } else if matches!(self, Self::Public) {
            Some(other.clone())
        } else if matches!(other, Self::Public) {
            Some(self.clone())
        } else {
            None
        }
    }
}

/// Unary operator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnaryOperator {
    /// Arithmetic negation.
    Negate,
    /// Boolean negation.
    Not,
}

/// Binary operator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BinaryOperator {
    /// Integer addition.
    Add,
    /// Integer subtraction.
    Subtract,
    /// Integer multiplication.
    Multiply,
    /// Integer division.
    Divide,
    /// Integer remainder.
    Remainder,
    /// Equality.
    Equal,
    /// Inequality.
    NotEqual,
    /// Less than.
    Less,
    /// Less than or equal.
    LessEqual,
    /// Greater than.
    Greater,
    /// Greater than or equal.
    GreaterEqual,
    /// Boolean conjunction.
    And,
    /// Boolean disjunction.
    Or,
}

/// Expression node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Expression {
    /// Integer literal.
    Integer {
        /// Value.
        value: i64,
        /// Source span excluded from semantic serialization.
        #[serde(skip, default)]
        span: Span,
    },
    /// Boolean literal.
    Boolean {
        /// Value.
        value: bool,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// String literal after escape decoding.
    String {
        /// Value.
        value: String,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Local variable reference.
    Variable {
        /// Name.
        name: String,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Unary expression.
    Unary {
        /// Operator.
        operator: UnaryOperator,
        /// Operand.
        operand: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Binary expression.
    Binary {
        /// Operator.
        operator: BinaryOperator,
        /// Left operand.
        left: Box<Self>,
        /// Right operand.
        right: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Function call.
    Call {
        /// Function name.
        function: String,
        /// Arguments.
        arguments: Vec<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Variant construction such as `Color.Red` or `Shape.Circle(1)` (J1 slices L01-a/L01-b).
    Variant {
        /// Declared enum name.
        enum_name: String,
        /// Variant name inside the enum.
        variant: String,
        /// Payload arguments in declaration order; empty for unit variants,
        /// so L01-a source encodings stay byte-identical.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        arguments: Vec<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Pattern match over an enum value (J1 slice L01-c).
    Match {
        /// Scrutinee expression; its type must be a declared enum.
        scrutinee: Box<Self>,
        /// Arms in source order; tried in order at runtime.
        arms: Vec<MatchArm>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Conditional expression such as `if member { 1 } else { 0 }`
    /// (J1 slice L03-a). The else branch is absent only when the then
    /// branch produces `unit`, so an else-less conditional is the
    /// statement form and yields `unit`.
    If {
        /// Boolean condition expression.
        condition: Box<Self>,
        /// Branch evaluated when the condition holds.
        then_branch: Box<Self>,
        /// Branch evaluated when the condition does not hold; empty for
        /// the else-less unit form, so else-less source encodings carry
        /// no else field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        else_branch: Option<Box<Self>>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Fuel-bounded loop such as `while ready fuel 10 { ping() }`
    /// (J1 slice L03-b). The fuel budget is declared in the source,
    /// is part of the canonical form, and bounds how many passes
    /// the body may execute per entry to the loop.
    While {
        /// Boolean condition expression, re-evaluated on every pass.
        condition: Box<Self>,
        /// Declared pass budget for one entry to the loop.
        fuel: u64,
        /// Unit body expression evaluated on each pass.
        body: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Iteration over a bounded collection such as
    /// `for x in xs { ping() }` (J1 slice L03-c). The collection is
    /// evaluated once and iterated in its canonical order; the
    /// variable binds each element for one evaluation of the unit
    /// body. The loop bound is derived from the collection's type,
    /// so the node carries no fuel field (spec section L03-c).
    For {
        /// Name of the iteration variable, a local of the body only.
        variable: String,
        /// Collection expression, evaluated once in the enclosing scope.
        collection: Box<Self>,
        /// Unit body expression evaluated once per element.
        body: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Loop exit such as `break` (J1 slice L03-d). A bare primary
    /// expression of type unit, admitted by the checker only in an
    /// exit position of the innermost enclosing loop body; it jumps
    /// to that loop's exit and carries no value.
    Break {
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Loop continuation such as `continue` (J1 slice L03-d). A bare
    /// primary expression of type unit, admitted by the checker only
    /// in an exit position of the innermost enclosing loop body; it
    /// jumps to that loop's next pass, whose fuel/cursor consumption
    /// still happens at the loop's own pass point.
    Continue {
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Record construction such as `Point { x: 3, y: 4 }` (J1 slice L01-d).
    Record {
        /// Declared record name.
        record_name: String,
        /// Field values in source order; canonical form sorts by field name.
        fields: Vec<RecordFieldValue>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Field access such as `point.x` (J1 slice L01-d).
    FieldAccess {
        /// Value whose field is projected; its type must be a declared record.
        base: Box<Self>,
        /// Declared field name.
        field: String,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Tuple literal such as `(3, true)` (J1 slice L01-e). The comma is
    /// what makes it a tuple: a parenthesized single expression stays a
    /// grouping and never reaches this form. The checker bounds the
    /// element count to 2..=64.
    Tuple {
        /// Element expressions in order.
        elements: Vec<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Positional tuple access such as `pair.0` (J1 slice L01-e).
    TupleAccess {
        /// Value whose element is projected; its type must be a tuple.
        base: Box<Self>,
        /// Zero-based element index.
        index: usize,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Array literal such as `[3, 4, 5]` (J1 slice L02-a). Every
    /// element shares one type; the checker bounds the element count
    /// to 1..=64 and infers the array type from the elements.
    ArrayLiteral {
        /// Element expressions in order.
        elements: Vec<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Dynamic array access such as `cells[i]` (J1 slice L02-a). The
    /// index is an arbitrary `i64` expression checked at run time.
    IndexAccess {
        /// Value whose element is read; its type must be an array.
        base: Box<Self>,
        /// Index expression; its type must be `i64`.
        index: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Slice construction such as `slice(cells, 2)` (J1 slice L02-b):
    /// a slice holding the first `length` elements of an array or
    /// slice base. The length is an arbitrary `i64` expression whose
    /// fit is checked at run time.
    SliceConstruction {
        /// Array or slice value the new slice views.
        base: Box<Self>,
        /// Number of leading elements the new slice holds.
        length: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Slice length operation such as `len(view)` (J1 slice L02-b):
    /// the run-time length of a slice value, as an `i64`. L02-c
    /// extends the same operation to bytes bases.
    SliceLength {
        /// Slice value whose run-time length is read.
        base: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Byte literal such as `b"hi\x00"` (J1 slice L02-c), after escape
    /// decoding. The value is the exact byte sequence; no text
    /// interpretation is attached to it.
    BytesLiteral {
        /// Decoded bytes in order.
        value: Vec<u8>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Encode conversion `bytes(text)` (J1 slice L02-c): the UTF-8
    /// bytes of a string value. Encoding is total.
    BytesEncode {
        /// String expression being encoded.
        text: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Decode conversion `string(data)` (J1 slice L02-c): the text of
    /// a bytes value, validated as UTF-8 at run time, fail-closed.
    TextDecode {
        /// Bytes expression being decoded.
        bytes: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Map literal such as `{ "ana" => 3, "luis" => 5 }` (J1 slice
    /// L02-d). Every key shares one permitted scalar type and every
    /// value shares one type; the checker bounds the entry count to
    /// 1..=64 and infers the map type from the entries.
    MapLiteral {
        /// Entries in source order.
        entries: Vec<MapEntry>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Set literal such as `{ 3, 1, 2 }` (J1 slice L02-e). Every
    /// element shares one permitted scalar type; the checker bounds
    /// the element count to 1..=64 and infers the set type from the
    /// elements.
    SetLiteral {
        /// Elements in source order.
        elements: Vec<Expression>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Map membership such as `contains(scores, "ana")` (J1 slice
    /// L02-d): whether the map holds an entry under the key.
    MapContains {
        /// Map value being asked.
        base: Box<Self>,
        /// Key expression being looked for.
        key: Box<Self>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
}

/// One key/value entry inside a map literal (J1 slice L02-d).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapEntry {
    /// Key expression.
    pub key: Expression,
    /// Value expression.
    pub value: Expression,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// One named field value inside a record construction (J1 slice L01-d).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordFieldValue {
    /// Declared field name.
    pub name: String,
    /// Field value expression.
    pub value: Expression,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// One arm of a `match` expression (J1 slice L01-c).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchArm {
    /// Pattern tested against the scrutinee.
    pub pattern: MatchPattern,
    /// Arm body, evaluated with the pattern bindings in scope.
    pub body: Expression,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// One `match` arm pattern (J1 slice L01-c).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum MatchPattern {
    /// Variant pattern such as `Shape.Circle(radius)`; each binding names
    /// one payload field in declaration order.
    Variant {
        /// Declared enum name; must equal the scrutinee's enum type.
        enum_name: String,
        /// Variant name inside the enum.
        variant: String,
        /// Payload binding names in declaration order; empty for unit
        /// variants, so unit patterns encode exactly like unit constructions.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bindings: Vec<String>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Wildcard pattern `_`; matches any remaining variant.
    Wildcard {
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
}

impl MatchPattern {
    /// Source span.
    #[must_use]
    pub const fn span(&self) -> Span {
        match self {
            Self::Variant { span, .. } | Self::Wildcard { span } => *span,
        }
    }
}

impl Expression {
    /// Source span.
    #[must_use]
    pub const fn span(&self) -> Span {
        match self {
            Self::Integer { span, .. }
            | Self::Boolean { span, .. }
            | Self::String { span, .. }
            | Self::Variable { span, .. }
            | Self::Unary { span, .. }
            | Self::Binary { span, .. }
            | Self::Call { span, .. }
            | Self::Variant { span, .. }
            | Self::Match { span, .. }
            | Self::If { span, .. }
            | Self::While { span, .. }
            | Self::For { span, .. }
            | Self::Break { span }
            | Self::Continue { span }
            | Self::Record { span, .. }
            | Self::FieldAccess { span, .. }
            | Self::Tuple { span, .. }
            | Self::TupleAccess { span, .. }
            | Self::ArrayLiteral { span, .. }
            | Self::IndexAccess { span, .. }
            | Self::SliceConstruction { span, .. }
            | Self::SliceLength { span, .. }
            | Self::BytesLiteral { span, .. }
            | Self::BytesEncode { span, .. }
            | Self::TextDecode { span, .. }
            | Self::MapLiteral { span, .. }
            | Self::SetLiteral { span, .. }
            | Self::MapContains { span, .. } => *span,
        }
    }
}

/// Statement node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Statement {
    /// Immutable local binding.
    Let {
        /// Local name.
        name: String,
        /// Declared type.
        value_type: Type,
        /// Explicit destination label in the information-flow profile.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        information: Option<InformationLabel>,
        /// Initializer.
        value: Expression,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Function return.
    Return {
        /// Optional value for `unit` functions.
        value: Option<Expression>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// A host-effect request that is recorded but never executed by the preview VM.
    Request {
        /// Declared effect name.
        effect: String,
        /// Linear authority slot moved into this request, when enabled.
        authority: Option<String>,
        /// Explicit request sink label in the information-flow profile.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        information: Option<InformationLabel>,
        /// Request arguments.
        arguments: Vec<Expression>,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
    /// Expression evaluated only for its value-independent checks.
    Expression {
        /// Expression.
        expression: Expression,
        /// Source span.
        #[serde(skip, default)]
        span: Span,
    },
}

impl Statement {
    /// Source span.
    #[must_use]
    pub const fn span(&self) -> Span {
        match self {
            Self::Let { span, .. }
            | Self::Return { span, .. }
            | Self::Request { span, .. }
            | Self::Expression { span, .. } => *span,
        }
    }
}

/// Function parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parameter {
    /// Parameter name.
    pub name: String,
    /// Parameter type.
    pub value_type: Type,
    /// Explicit parameter label in the information-flow profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub information: Option<InformationLabel>,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// One externally supplied, per-invocation linear authority slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityParameter {
    /// Slot name used by exactly one request.
    pub name: String,
    /// Only effect this slot can authorize.
    pub effect: String,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// Function declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Function {
    /// Function name.
    pub name: String,
    /// Ordered parameters.
    pub parameters: Vec<Parameter>,
    /// Return type.
    pub return_type: Type,
    /// Explicit return label in the information-flow profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_information: Option<InformationLabel>,
    /// Explicit effect row.
    pub effects: Vec<String>,
    /// Explicit linear authority profile. `None` preserves the legacy request profile.
    pub authorities: Option<Vec<AuthorityParameter>>,
    /// Ordered body statements.
    pub body: Vec<Statement>,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// One variant of an enum declaration (J1 slices L01-a/L01-b).
///
/// The untagged encoding keeps a unit variant as its bare name (`"Red"`), so
/// every L01-a source and canonical encoding stays byte-identical; only a
/// payload-carrying variant gains the object form
/// (`{"name":"Circle","payload":["i64"]}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EnumVariant {
    /// Variant without payload, such as `Red` (J1 slice L01-a).
    Unit(String),
    /// Variant carrying typed payload fields, such as `Circle(i64)` (J1 slice L01-b).
    Payload {
        /// Variant name.
        name: String,
        /// Ordered payload types; never empty in a normalized declaration.
        payload: Vec<Type>,
    },
}

impl EnumVariant {
    /// Variant name in both forms.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Unit(name) | Self::Payload { name, .. } => name,
        }
    }

    /// Ordered payload types; empty for a unit variant.
    #[must_use]
    pub fn payload(&self) -> &[Type] {
        match self {
            Self::Unit(_) => &[],
            Self::Payload { payload, .. } => payload,
        }
    }

    /// Canonical form: a payload list with no types is the unit form.
    #[must_use]
    pub fn normalized(&self) -> Self {
        match self {
            Self::Payload { name, payload } if payload.is_empty() => Self::Unit(name.clone()),
            other => other.clone(),
        }
    }
}

/// Enum declaration (J1 slices L01-a/L01-b).
///
/// Unit variants land in L01-a; payload variants in L01-b. `match` remains
/// seated as slice L01-c in `spec/language-j1-l01.md`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumDeclaration {
    /// Enum type name.
    pub name: String,
    /// Variants in declaration order; order fixes discriminants.
    pub variants: Vec<EnumVariant>,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// One named field of a record declaration (J1 slice L01-d).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordField {
    /// Field name.
    pub name: String,
    /// Declared field type.
    pub value_type: Type,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// Record declaration (J1 slice L01-d): a named product type whose fields
/// are named and typed, such as `record Point { x: i64, y: i64 }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordDeclaration {
    /// Record type name.
    pub name: String,
    /// Fields in declaration order; order is the declared layout.
    pub fields: Vec<RecordField>,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// Complete JOAN source module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    /// AST schema.
    pub schema: String,
    /// Module name.
    pub module: String,
    /// Enum declarations in source order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enums: Vec<EnumDeclaration>,
    /// Record declarations in source order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<RecordDeclaration>,
    /// Function declarations in source order.
    pub functions: Vec<Function>,
    /// Whether this module requires complete information-flow annotations.
    #[serde(default, skip_serializing_if = "is_false")]
    pub information_flow: bool,
    /// Source span.
    #[serde(skip, default)]
    pub span: Span,
}

/// Span-free, declaration-normalized AST used for semantic identity.
///
/// This representation is intentionally separate from [`Program`]: it freezes
/// identity semantics without making diagnostics or parser internals part of a
/// program digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalProgram {
    /// Canonical AST schema.
    pub schema: String,
    /// Module name.
    pub module: String,
    /// Enum declarations sorted by name; absent when the module declares none,
    /// so pre-L01 canonical encodings stay byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enums: Vec<CanonicalEnumDeclaration>,
    /// Record declarations sorted by name; absent when the module declares
    /// none, so pre-L01-d canonical encodings stay byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<CanonicalRecordDeclaration>,
    /// Functions sorted by name.
    pub functions: Vec<CanonicalFunction>,
}

/// One span-free canonical enum declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalEnumDeclaration {
    /// Enum type name.
    pub name: String,
    /// Variants in declaration order; order fixes discriminants.
    pub variants: Vec<EnumVariant>,
}

/// One span-free canonical record declaration (J1 slice L01-d).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalRecordDeclaration {
    /// Record type name.
    pub name: String,
    /// Fields in declaration order; order is the declared layout.
    pub fields: Vec<CanonicalRecordField>,
}

/// One span-free canonical record field (J1 slice L01-d).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalRecordField {
    /// Field name.
    pub name: String,
    /// Declared field type.
    pub value_type: Type,
}

impl CanonicalProgram {
    /// Compatibility alias for the legacy schema.
    pub const SCHEMA: &'static str = Self::LEGACY_SCHEMA;
    /// Legacy receipt-only effect profile.
    pub const LEGACY_SCHEMA: &'static str = "joan.canonical-ast.v0";
    /// Linear one-shot authority profile.
    pub const LINEAR_SCHEMA: &'static str = "joan.canonical-ast.v1";
    /// Tenant-and-purpose information-flow profile.
    pub const INFORMATION_SCHEMA: &'static str = "joan.canonical-ast.v2";

    /// Whether this canonical schema is supported by the language preview.
    #[must_use]
    pub fn supports_schema(schema: &str) -> bool {
        matches!(
            schema,
            Self::LEGACY_SCHEMA | Self::LINEAR_SCHEMA | Self::INFORMATION_SCHEMA
        )
    }

    /// Whether this program uses the linear authority profile.
    #[must_use]
    pub fn is_linear(&self) -> bool {
        matches!(
            self.schema.as_str(),
            Self::LINEAR_SCHEMA | Self::INFORMATION_SCHEMA
        )
    }

    /// Whether this program uses explicit information-flow labels.
    #[must_use]
    pub fn is_information_flow(&self) -> bool {
        self.schema == Self::INFORMATION_SCHEMA
    }
}

/// One canonical function declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalFunction {
    /// Function name.
    pub name: String,
    /// Ordered parameters.
    pub parameters: Vec<CanonicalParameter>,
    /// Declared return type.
    pub return_type: Type,
    /// Explicit return label in the information-flow profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_information: Option<InformationLabel>,
    /// Lexicographically sorted effect row.
    pub effects: Vec<String>,
    /// Sorted per-invocation authority slots; absent only in the legacy profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorities: Option<Vec<CanonicalAuthorityParameter>>,
    /// Ordered body statements.
    pub body: Vec<CanonicalStatement>,
}

/// One canonical linear authority slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalAuthorityParameter {
    /// Slot name.
    pub name: String,
    /// Only effect this slot can authorize.
    pub effect: String,
}

/// One canonical function parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalParameter {
    /// Parameter name.
    pub name: String,
    /// Parameter type.
    pub value_type: Type,
    /// Explicit parameter label in the information-flow profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub information: Option<InformationLabel>,
}

/// One span-free canonical statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "kebab-case")]
pub enum CanonicalStatement {
    /// Immutable local binding.
    Let {
        /// Local name.
        name: String,
        /// Declared type.
        value_type: Type,
        /// Explicit destination label in the information-flow profile.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        information: Option<InformationLabel>,
        /// Initializer.
        value: CanonicalExpression,
    },
    /// Function return.
    Return {
        /// Optional value for `unit` functions.
        value: Option<CanonicalExpression>,
    },
    /// Host-effect request.
    Request {
        /// Declared effect name.
        effect: String,
        /// Linear authority slot moved into this request.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authority: Option<String>,
        /// Explicit request sink label in the information-flow profile.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        information: Option<InformationLabel>,
        /// Ordered request arguments.
        arguments: Vec<CanonicalExpression>,
    },
    /// Expression statement.
    Expression {
        /// Expression.
        expression: CanonicalExpression,
    },
}

/// One span-free canonical expression.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "kebab-case")]
pub enum CanonicalExpression {
    /// Exact signed integer encoded as decimal text for lossless JCE1 transport.
    Integer {
        /// Canonical base-10 `i64` spelling.
        value: String,
    },
    /// Boolean literal.
    Boolean {
        /// Value.
        value: bool,
    },
    /// Decoded UTF-8 string literal.
    String {
        /// Value.
        value: String,
    },
    /// Local variable reference.
    Variable {
        /// Name.
        name: String,
    },
    /// Unary expression.
    Unary {
        /// Operator.
        operator: UnaryOperator,
        /// Operand.
        operand: Box<Self>,
    },
    /// Binary expression.
    Binary {
        /// Operator.
        operator: BinaryOperator,
        /// Left operand.
        left: Box<Self>,
        /// Right operand.
        right: Box<Self>,
    },
    /// Function call.
    Call {
        /// Function name.
        function: String,
        /// Ordered arguments.
        arguments: Vec<Self>,
    },
    /// Variant construction such as `Color.Red` or `Shape.Circle(1)` (J1 slices L01-a/L01-b).
    Variant {
        /// Declared enum name.
        enum_name: String,
        /// Variant name inside the enum.
        variant: String,
        /// Payload arguments in declaration order; empty for unit variants,
        /// so L01-a canonical encodings stay byte-identical.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        arguments: Vec<Self>,
    },
    /// Pattern match over an enum value (J1 slice L01-c).
    Match {
        /// Scrutinee expression.
        scrutinee: Box<Self>,
        /// Arms in source order.
        arms: Vec<CanonicalMatchArm>,
    },
    /// Conditional expression (J1 slice L03-a).
    If {
        /// Boolean condition expression.
        condition: Box<Self>,
        /// Branch evaluated when the condition holds.
        then_branch: Box<Self>,
        /// Branch evaluated when the condition does not hold; omitted
        /// from the encoding when absent, so an else-less conditional
        /// carries no else field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        else_branch: Option<Box<Self>>,
    },
    /// Fuel-bounded loop (J1 slice L03-b); the declared budget is
    /// part of the canonical form, so loops with different budgets
    /// have different digests.
    While {
        /// Boolean condition expression.
        condition: Box<Self>,
        /// Declared pass budget for one entry to the loop.
        fuel: u64,
        /// Unit body expression.
        body: Box<Self>,
    },
    /// Iteration over a bounded collection (J1 slice L03-c); the
    /// iteration variable's name is part of the canonical form, and
    /// the derived loop bound is a function of the collection's
    /// checked type, so no fuel is carried.
    For {
        /// Name of the iteration variable.
        variable: String,
        /// Collection expression.
        collection: Box<Self>,
        /// Unit body expression.
        body: Box<Self>,
    },
    /// Loop exit (J1 slice L03-d); a bare form with no payload, so
    /// every `break` shares one canonical encoding.
    Break,
    /// Loop continuation (J1 slice L03-d); a bare form with no
    /// payload, so every `continue` shares one canonical encoding.
    Continue,
    /// Record construction (J1 slice L01-d); fields are sorted by field
    /// name, so constructions supplying the same fields in different
    /// source orders share one canonical form.
    Record {
        /// Declared record name.
        record_name: String,
        /// Field values sorted by field name.
        fields: Vec<CanonicalRecordFieldValue>,
    },
    /// Field access (J1 slice L01-d).
    FieldAccess {
        /// Value whose field is projected.
        base: Box<Self>,
        /// Declared field name.
        field: String,
    },
    /// Tuple literal (J1 slice L01-e); elements keep source order, which
    /// is the tuple's identity.
    Tuple {
        /// Element expressions in order.
        elements: Vec<Self>,
    },
    /// Positional tuple access (J1 slice L01-e).
    TupleAccess {
        /// Value whose element is projected.
        base: Box<Self>,
        /// Zero-based element index.
        index: usize,
    },
    /// Array literal (J1 slice L02-a); elements keep source order, which
    /// is the array's identity.
    ArrayLiteral {
        /// Element expressions in order.
        elements: Vec<Self>,
    },
    /// Dynamic array access (J1 slice L02-a).
    IndexAccess {
        /// Value whose element is read.
        base: Box<Self>,
        /// Index expression.
        index: Box<Self>,
    },
    /// Slice construction (J1 slice L02-b).
    SliceConstruction {
        /// Array or slice value the new slice views.
        base: Box<Self>,
        /// Number of leading elements the new slice holds.
        length: Box<Self>,
    },
    /// Slice length operation (J1 slice L02-b).
    SliceLength {
        /// Slice value whose run-time length is read.
        base: Box<Self>,
    },
    /// Byte literal (J1 slice L02-c); the decoded bytes are the value's
    /// identity, serialized as a JSON array of byte numbers.
    BytesLiteral {
        /// Decoded bytes in order.
        value: Vec<u8>,
    },
    /// Encode conversion `bytes(text)` (J1 slice L02-c).
    BytesEncode {
        /// String expression being encoded.
        text: Box<Self>,
    },
    /// Decode conversion `string(data)` (J1 slice L02-c).
    TextDecode {
        /// Bytes expression being decoded.
        bytes: Box<Self>,
    },
    /// Map literal (J1 slice L02-d); entries keep source order, which
    /// is the order the program wrote them in — the canonical entry
    /// order by key is a property of map values, not of this form.
    MapLiteral {
        /// Entries in source order.
        entries: Vec<CanonicalMapEntry>,
    },
    /// Set literal (J1 slice L02-e); elements keep source order,
    /// which is the order the program wrote them in — the canonical
    /// element order is a property of set values, not of this form.
    SetLiteral {
        /// Elements in source order.
        elements: Vec<CanonicalExpression>,
    },
    /// Map membership (J1 slice L02-d).
    MapContains {
        /// Map value being asked.
        base: Box<Self>,
        /// Key expression being looked for.
        key: Box<Self>,
    },
}

/// One span-free canonical map entry (J1 slice L02-d).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalMapEntry {
    /// Key expression.
    pub key: CanonicalExpression,
    /// Value expression.
    pub value: CanonicalExpression,
}

/// One span-free canonical record field value (J1 slice L01-d).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalRecordFieldValue {
    /// Declared field name.
    pub name: String,
    /// Field value expression.
    pub value: CanonicalExpression,
}

/// One span-free canonical `match` arm (J1 slice L01-c).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalMatchArm {
    /// Pattern tested against the scrutinee.
    pub pattern: CanonicalMatchPattern,
    /// Arm body expression.
    pub body: CanonicalExpression,
}

/// One span-free canonical `match` pattern (J1 slice L01-c).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "kebab-case")]
pub enum CanonicalMatchPattern {
    /// Variant pattern; bindings name the payload fields in order.
    Variant {
        /// Declared enum name.
        enum_name: String,
        /// Variant name inside the enum.
        variant: String,
        /// Payload binding names in declaration order; empty for unit variants.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bindings: Vec<String>,
    },
    /// Wildcard pattern.
    Wildcard,
}

impl Program {
    /// Project this parsed AST into its canonical semantic representation.
    #[must_use]
    pub fn canonical(&self) -> CanonicalProgram {
        let mut enums = self
            .enums
            .iter()
            .map(CanonicalEnumDeclaration::from)
            .collect::<Vec<_>>();
        enums.sort_by(|left, right| left.name.cmp(&right.name));
        let mut records = self
            .records
            .iter()
            .map(CanonicalRecordDeclaration::from)
            .collect::<Vec<_>>();
        records.sort_by(|left, right| left.name.cmp(&right.name));
        let mut functions = self
            .functions
            .iter()
            .map(CanonicalFunction::from)
            .collect::<Vec<_>>();
        functions.sort_by(|left, right| left.name.cmp(&right.name));
        let linear = self.functions.iter().any(|function| {
            function.authorities.is_some()
                || function.body.iter().any(|statement| {
                    matches!(
                        statement,
                        Statement::Request {
                            authority: Some(_),
                            ..
                        }
                    )
                })
        });
        CanonicalProgram {
            schema: if self.information_flow {
                CanonicalProgram::INFORMATION_SCHEMA
            } else if linear {
                CanonicalProgram::LINEAR_SCHEMA
            } else {
                CanonicalProgram::LEGACY_SCHEMA
            }
            .to_owned(),
            module: self.module.clone(),
            enums,
            records,
            functions,
        }
    }
}

impl From<&RecordDeclaration> for CanonicalRecordDeclaration {
    fn from(declaration: &RecordDeclaration) -> Self {
        Self {
            name: declaration.name.clone(),
            fields: declaration
                .fields
                .iter()
                .map(|field| CanonicalRecordField {
                    name: field.name.clone(),
                    value_type: field.value_type.clone(),
                })
                .collect(),
        }
    }
}

impl From<&EnumDeclaration> for CanonicalEnumDeclaration {
    fn from(declaration: &EnumDeclaration) -> Self {
        Self {
            name: declaration.name.clone(),
            variants: declaration
                .variants
                .iter()
                .map(EnumVariant::normalized)
                .collect(),
        }
    }
}

impl From<&Function> for CanonicalFunction {
    fn from(function: &Function) -> Self {
        let mut effects = function.effects.clone();
        effects.sort();
        let authorities = function.authorities.as_ref().map(|items| {
            let mut items = items
                .iter()
                .map(CanonicalAuthorityParameter::from)
                .collect::<Vec<_>>();
            items.sort_by(|left, right| left.name.cmp(&right.name));
            items
        });
        Self {
            name: function.name.clone(),
            parameters: function
                .parameters
                .iter()
                .map(CanonicalParameter::from)
                .collect(),
            return_type: function.return_type.clone(),
            return_information: function.return_information.clone(),
            effects,
            authorities,
            body: function.body.iter().map(CanonicalStatement::from).collect(),
        }
    }
}

impl From<&AuthorityParameter> for CanonicalAuthorityParameter {
    fn from(parameter: &AuthorityParameter) -> Self {
        Self {
            name: parameter.name.clone(),
            effect: parameter.effect.clone(),
        }
    }
}

impl From<&Parameter> for CanonicalParameter {
    fn from(parameter: &Parameter) -> Self {
        Self {
            name: parameter.name.clone(),
            value_type: parameter.value_type.clone(),
            information: parameter.information.clone(),
        }
    }
}

impl From<&Statement> for CanonicalStatement {
    fn from(statement: &Statement) -> Self {
        match statement {
            Statement::Let {
                name,
                value_type,
                information,
                value,
                ..
            } => Self::Let {
                name: name.clone(),
                value_type: value_type.clone(),
                information: information.clone(),
                value: CanonicalExpression::from(value),
            },
            Statement::Return { value, .. } => Self::Return {
                value: value.as_ref().map(CanonicalExpression::from),
            },
            Statement::Request {
                effect,
                authority,
                information,
                arguments,
                ..
            } => Self::Request {
                effect: effect.clone(),
                authority: authority.clone(),
                information: information.clone(),
                arguments: arguments.iter().map(CanonicalExpression::from).collect(),
            },
            Statement::Expression { expression, .. } => Self::Expression {
                expression: CanonicalExpression::from(expression),
            },
        }
    }
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if hooks must borrow the field"
)]
const fn is_false(value: &bool) -> bool {
    !*value
}

impl From<&Expression> for CanonicalExpression {
    #[allow(
        clippy::too_many_lines,
        reason = "one flat canonicalization match keeps every expression form's projection reviewable in one place"
    )]
    fn from(expression: &Expression) -> Self {
        match expression {
            Expression::Integer { value, .. } => Self::Integer {
                value: value.to_string(),
            },
            Expression::Boolean { value, .. } => Self::Boolean { value: *value },
            Expression::String { value, .. } => Self::String {
                value: value.clone(),
            },
            Expression::Variable { name, .. } => Self::Variable { name: name.clone() },
            Expression::Unary {
                operator, operand, ..
            } => Self::Unary {
                operator: operator.clone(),
                operand: Box::new(Self::from(operand.as_ref())),
            },
            Expression::Binary {
                operator,
                left,
                right,
                ..
            } => Self::Binary {
                operator: operator.clone(),
                left: Box::new(Self::from(left.as_ref())),
                right: Box::new(Self::from(right.as_ref())),
            },
            Expression::Call {
                function,
                arguments,
                ..
            } => Self::Call {
                function: function.clone(),
                arguments: arguments.iter().map(Self::from).collect(),
            },
            Expression::Variant {
                enum_name,
                variant,
                arguments,
                ..
            } => Self::Variant {
                enum_name: enum_name.clone(),
                variant: variant.clone(),
                arguments: arguments.iter().map(Self::from).collect(),
            },
            Expression::Match {
                scrutinee, arms, ..
            } => Self::Match {
                scrutinee: Box::new(Self::from(scrutinee.as_ref())),
                arms: arms.iter().map(CanonicalMatchArm::from).collect(),
            },
            Expression::If {
                condition,
                then_branch,
                else_branch,
                ..
            } => Self::conditional(condition, then_branch, else_branch.as_deref()),
            Expression::While {
                condition,
                fuel,
                body,
                ..
            } => Self::while_loop(condition, *fuel, body),
            Expression::For {
                variable,
                collection,
                body,
                ..
            } => Self::for_loop(variable, collection, body),
            Expression::Break { .. } => Self::Break,
            Expression::Continue { .. } => Self::Continue,
            Expression::Record {
                record_name,
                fields,
                ..
            } => Self::record_literal(record_name, fields),
            Expression::FieldAccess { base, field, .. } => Self::FieldAccess {
                base: Box::new(Self::from(base.as_ref())),
                field: field.clone(),
            },
            Expression::Tuple { elements, .. } => Self::Tuple {
                elements: elements.iter().map(Self::from).collect(),
            },
            Expression::TupleAccess { base, index, .. } => Self::TupleAccess {
                base: Box::new(Self::from(base.as_ref())),
                index: *index,
            },
            Expression::ArrayLiteral { elements, .. } => Self::ArrayLiteral {
                elements: elements.iter().map(Self::from).collect(),
            },
            Expression::IndexAccess { base, index, .. } => Self::IndexAccess {
                base: Box::new(Self::from(base.as_ref())),
                index: Box::new(Self::from(index.as_ref())),
            },
            Expression::SliceConstruction { base, length, .. } => Self::SliceConstruction {
                base: Box::new(Self::from(base.as_ref())),
                length: Box::new(Self::from(length.as_ref())),
            },
            Expression::SliceLength { base, .. } => Self::SliceLength {
                base: Box::new(Self::from(base.as_ref())),
            },
            Expression::BytesLiteral { value, .. } => Self::bytes_literal(value),
            Expression::BytesEncode { text, .. } => Self::bytes_encode(text),
            Expression::TextDecode { bytes, .. } => Self::text_decode(bytes),
            Expression::MapLiteral { entries, .. } => Self::map_literal(entries),
            Expression::SetLiteral { elements, .. } => Self::set_literal(elements),
            Expression::MapContains { base, key, .. } => Self::map_contains(base, key),
        }
    }
}

impl CanonicalExpression {
    /// Project one byte literal (J1 slice L02-c).
    fn bytes_literal(value: &[u8]) -> Self {
        Self::BytesLiteral {
            value: value.to_vec(),
        }
    }

    /// Project one encode conversion (J1 slice L02-c).
    fn bytes_encode(text: &Expression) -> Self {
        Self::BytesEncode {
            text: Box::new(Self::from(text)),
        }
    }

    /// Project one decode conversion (J1 slice L02-c).
    fn text_decode(bytes: &Expression) -> Self {
        Self::TextDecode {
            bytes: Box::new(Self::from(bytes)),
        }
    }

    /// Project one map literal (J1 slice L02-d), keeping its entries
    /// in source order.
    fn map_literal(entries: &[MapEntry]) -> Self {
        Self::MapLiteral {
            entries: entries
                .iter()
                .map(|entry| CanonicalMapEntry {
                    key: Self::from(&entry.key),
                    value: Self::from(&entry.value),
                })
                .collect(),
        }
    }

    /// Project one set literal (J1 slice L02-e), keeping its
    /// elements in source order.
    fn set_literal(elements: &[Expression]) -> Self {
        Self::SetLiteral {
            elements: elements.iter().map(Self::from).collect(),
        }
    }

    /// Project one map membership operation (J1 slice L02-d).
    fn map_contains(base: &Expression, key: &Expression) -> Self {
        Self::MapContains {
            base: Box::new(Self::from(base)),
            key: Box::new(Self::from(key)),
        }
    }

    /// Project one record literal, fields in canonical name order.
    fn record_literal(record_name: &str, fields: &[RecordFieldValue]) -> Self {
        let mut fields = fields
            .iter()
            .map(|field| CanonicalRecordFieldValue {
                name: field.name.clone(),
                value: Self::from(&field.value),
            })
            .collect::<Vec<_>>();
        fields.sort_by(|left, right| left.name.cmp(&right.name));
        Self::Record {
            record_name: record_name.to_owned(),
            fields,
        }
    }

    /// Project one conditional expression (J1 slice L03-a).
    fn conditional(
        condition: &Expression,
        then_branch: &Expression,
        else_branch: Option<&Expression>,
    ) -> Self {
        Self::If {
            condition: Box::new(Self::from(condition)),
            then_branch: Box::new(Self::from(then_branch)),
            else_branch: else_branch.map(|branch| Box::new(Self::from(branch))),
        }
    }

    fn while_loop(condition: &Expression, fuel: u64, body: &Expression) -> Self {
        Self::While {
            condition: Box::new(Self::from(condition)),
            fuel,
            body: Box::new(Self::from(body)),
        }
    }

    fn for_loop(variable: &str, collection: &Expression, body: &Expression) -> Self {
        Self::For {
            variable: variable.to_owned(),
            collection: Box::new(Self::from(collection)),
            body: Box::new(Self::from(body)),
        }
    }
}

impl From<&MatchArm> for CanonicalMatchArm {
    fn from(arm: &MatchArm) -> Self {
        Self {
            pattern: CanonicalMatchPattern::from(&arm.pattern),
            body: CanonicalExpression::from(&arm.body),
        }
    }
}

impl From<&MatchPattern> for CanonicalMatchPattern {
    fn from(pattern: &MatchPattern) -> Self {
        match pattern {
            MatchPattern::Variant {
                enum_name,
                variant,
                bindings,
                ..
            } => Self::Variant {
                enum_name: enum_name.clone(),
                variant: variant.clone(),
                bindings: bindings.clone(),
            },
            MatchPattern::Wildcard { .. } => Self::Wildcard,
        }
    }
}
