//! Static type, effect-row, and bounded-termination checks for JOAN v0.

use joan_ast::{
    BinaryOperator, Diagnostic, DiagnosticReport, EnumVariant, Expression, Function,
    InformationLabel, MapEntry, MatchArm, MatchPattern, Program, RecordFieldValue, Span, Statement,
    Type, UnaryOperator,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};

const MAX_FUNCTIONS: usize = 1_024;
const MAX_PARAMETERS: usize = 64;
const MAX_STATEMENTS: usize = 100_000;
const MAX_ENUMS: usize = 256;
const MAX_VARIANTS_PER_ENUM: usize = 256;
const MAX_PAYLOAD_TYPES_PER_VARIANT: usize = 64;
const MAX_RECORDS: usize = 256;
const MAX_FIELDS_PER_RECORD: usize = 64;
const MIN_TUPLE_ELEMENTS: usize = 2;
const MAX_TUPLE_ELEMENTS: usize = 64;
const MIN_ARRAY_LENGTH: usize = 1;
const MAX_ARRAY_LENGTH: usize = 64;
const MIN_SLICE_MAX_LENGTH: usize = 1;
const MAX_SLICE_MAX_LENGTH: usize = 64;
const MIN_MAP_CAPACITY: usize = 1;
const MAX_MAP_CAPACITY: usize = 64;
const MIN_SET_CAPACITY: usize = 1;
const MAX_SET_CAPACITY: usize = 64;
const MIN_LOOP_FUEL: u64 = 1;
const MAX_LOOP_FUEL: u64 = 1_024;

#[derive(Clone)]
struct FunctionSignature {
    parameters: Vec<ValueInfo>,
    return_value: ValueInfo,
    effects: BTreeSet<String>,
    span: Span,
}

#[derive(Clone)]
struct ValueInfo {
    value_type: Type,
    information: InformationLabel,
}

struct RequestCheckContext<'a> {
    locals: &'a HashMap<String, ValueInfo>,
    authority_slots: &'a HashMap<String, String>,
    available_authorities: &'a mut BTreeSet<String>,
    function: &'a Function,
}

/// Successful static-check receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckReceipt {
    /// Receipt schema.
    pub schema: String,
    /// Always `accepted`.
    pub status: String,
    /// Module name.
    pub module: String,
    /// Number of functions.
    pub function_count: usize,
    /// Number of declared unit-only enums; absent when the module declares none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub enum_count: usize,
    /// Number of declared records; absent when the module declares none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub record_count: usize,
    /// Number of statements.
    pub statement_count: usize,
    /// Distinct declared effect names.
    pub declared_effects: Vec<String>,
    /// Why every accepted program terminates under v0 semantics.
    pub termination_profile: String,
    /// External effects are requests only.
    pub effect_profile: String,
    /// Static authority discipline applied to requests.
    pub authority_profile: String,
    /// Number of declared per-invocation authority slots.
    pub authority_slot_count: usize,
    /// Information-flow discipline, present only for flow modules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub information_flow_profile: Option<String>,
    /// Number of secret value and effect boundaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_boundary_count: Option<usize>,
}

/// Validate types, names, effects, entrypoint, and the acyclic call graph.
pub fn check(program: &Program) -> Result<CheckReceipt, DiagnosticReport> {
    let mut checker = Checker::new(program);
    checker.run()?;
    let authority_profile = if checker.linear_profile {
        "linear-one-shot-per-invocation"
    } else {
        "legacy-receipt-only"
    };
    let authority_slot_count = program
        .functions
        .iter()
        .filter_map(|function| function.authorities.as_ref())
        .map(Vec::len)
        .sum();
    Ok(CheckReceipt {
        schema: if program.information_flow {
            "joan.check-receipt.v1"
        } else {
            "joan.check-receipt.v0"
        }
        .to_owned(),
        status: "accepted".to_owned(),
        module: program.module.clone(),
        function_count: program.functions.len(),
        enum_count: program.enums.len(),
        record_count: program.records.len(),
        statement_count: program
            .functions
            .iter()
            .map(|function| function.body.len())
            .sum(),
        declared_effects: checker.all_effects.into_iter().collect(),
        termination_profile: if program_has_loop(program) {
            "fuel-bounded-loops-acyclic-call-graph-bounded-vm".to_owned()
        } else {
            "no-loops-acyclic-call-graph-bounded-vm".to_owned()
        },
        effect_profile: "requests-recorded-never-executed".to_owned(),
        authority_profile: authority_profile.to_owned(),
        authority_slot_count,
        information_flow_profile: program
            .information_flow
            .then(|| "explicit-tenant-purpose-no-declassification".to_owned()),
        protected_boundary_count: program
            .information_flow
            .then(|| protected_boundary_count(program)),
    })
}

struct Checker<'a> {
    program: &'a Program,
    enums: HashMap<String, Vec<EnumVariant>>,
    records: HashMap<String, Vec<(String, Type)>>,
    signatures: HashMap<String, FunctionSignature>,
    calls: HashMap<String, Vec<(String, Span)>>,
    all_effects: BTreeSet<String>,
    linear_profile: bool,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> Checker<'a> {
    fn new(program: &'a Program) -> Self {
        let linear_profile = program.information_flow
            || program.functions.iter().any(|function| {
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
        Self {
            program,
            enums: HashMap::new(),
            records: HashMap::new(),
            signatures: HashMap::new(),
            calls: HashMap::new(),
            all_effects: BTreeSet::new(),
            linear_profile,
            diagnostics: Vec::new(),
        }
    }

    fn run(&mut self) -> Result<(), DiagnosticReport> {
        self.collect_enums();
        self.collect_records();
        self.resolve_type_references();
        self.collect_signatures();
        self.check_entrypoint();
        self.check_bodies();
        self.check_loop_exit_placement();
        self.check_acyclic_calls();
        if self.diagnostics.is_empty() {
            Ok(())
        } else {
            Err(DiagnosticReport::rejected(
                "check",
                std::mem::take(&mut self.diagnostics),
            ))
        }
    }

    fn collect_enums(&mut self) {
        if self.program.enums.len() > MAX_ENUMS {
            self.diagnostics.push(Diagnostic::error(
                "J2073",
                format!("enum count exceeds {MAX_ENUMS}"),
                self.program.span,
            ));
        }
        for declaration in &self.program.enums {
            if declaration.variants.is_empty() {
                self.diagnostics.push(Diagnostic::error(
                    "J2071",
                    format!("enum `{}` declares no variants", declaration.name),
                    declaration.span,
                ));
            }
            if declaration.variants.len() > MAX_VARIANTS_PER_ENUM {
                self.diagnostics.push(Diagnostic::error(
                    "J2073",
                    format!(
                        "enum `{}` variant count exceeds {MAX_VARIANTS_PER_ENUM}",
                        declaration.name
                    ),
                    declaration.span,
                ));
            }
            let mut seen = HashSet::new();
            for variant in &declaration.variants {
                if !seen.insert(variant.name()) {
                    self.diagnostics.push(Diagnostic::error(
                        "J2072",
                        format!(
                            "duplicate variant `{}` in enum `{}`",
                            variant.name(),
                            declaration.name
                        ),
                        declaration.span,
                    ));
                }
                if variant.payload().len() > MAX_PAYLOAD_TYPES_PER_VARIANT {
                    self.diagnostics.push(Diagnostic::error(
                        "J2078",
                        format!(
                            "variant `{}` in enum `{}` payload type count exceeds {MAX_PAYLOAD_TYPES_PER_VARIANT}",
                            variant.name(),
                            declaration.name
                        ),
                        declaration.span,
                    ));
                }
            }
            if self
                .enums
                .insert(declaration.name.clone(), declaration.variants.clone())
                .is_some()
            {
                self.diagnostics.push(Diagnostic::error(
                    "J2070",
                    format!("duplicate enum `{}`", declaration.name),
                    declaration.span,
                ));
            }
        }
    }

    fn collect_records(&mut self) {
        if self.program.records.len() > MAX_RECORDS {
            self.diagnostics.push(Diagnostic::error(
                "J2088",
                format!("record count exceeds {MAX_RECORDS}"),
                self.program.span,
            ));
        }
        for declaration in &self.program.records {
            if declaration.fields.is_empty() {
                self.diagnostics.push(Diagnostic::error(
                    "J2086",
                    format!("record `{}` declares no fields", declaration.name),
                    declaration.span,
                ));
            }
            if declaration.fields.len() > MAX_FIELDS_PER_RECORD {
                self.diagnostics.push(Diagnostic::error(
                    "J2088",
                    format!(
                        "record `{}` field count exceeds {MAX_FIELDS_PER_RECORD}",
                        declaration.name
                    ),
                    declaration.span,
                ));
            }
            let mut seen = HashSet::new();
            for field in &declaration.fields {
                if !seen.insert(&field.name) {
                    self.diagnostics.push(Diagnostic::error(
                        "J2087",
                        format!(
                            "duplicate field `{}` in record `{}`",
                            field.name, declaration.name
                        ),
                        declaration.span,
                    ));
                }
            }
            let fields = declaration
                .fields
                .iter()
                .map(|field| (field.name.clone(), field.value_type.clone()))
                .collect::<Vec<_>>();
            let collides = self.enums.contains_key(&declaration.name);
            if collides
                || self
                    .records
                    .insert(declaration.name.clone(), fields)
                    .is_some()
            {
                self.diagnostics.push(Diagnostic::error(
                    "J2085",
                    if collides {
                        format!(
                            "record `{}` collides with a declared enum of the same name",
                            declaration.name
                        )
                    } else {
                        format!("duplicate record `{}`", declaration.name)
                    },
                    declaration.span,
                ));
            }
        }
    }

    /// Payload and field types resolve once every type name is collected,
    /// so a payload or field may name its own type or one declared later
    /// (recursive enums such as `enum List { Nil, Cons(i64, List) }` and
    /// records holding records are legal).
    fn resolve_type_references(&mut self) {
        let declarations: Vec<_> = self.program.enums.clone();
        for declaration in &declarations {
            for variant in &declaration.variants {
                for payload_type in variant.payload() {
                    self.require_known_type(payload_type, declaration.span);
                }
            }
        }
        let records: Vec<_> = self.program.records.clone();
        for declaration in &records {
            for field in &declaration.fields {
                self.require_known_type(&field.value_type, declaration.span);
            }
        }
    }

    fn require_known_type(&mut self, value_type: &Type, span: Span) {
        match value_type {
            Type::Named(name) => {
                if !self.enums.contains_key(name) && !self.records.contains_key(name) {
                    self.diagnostics.push(Diagnostic::error(
                        "J2074",
                        format!("unknown type `{name}`"),
                        span,
                    ));
                }
            }
            Type::Tuple(elements) => {
                // Tuple types are structural (J1 slice L01-e): the arity
                // is bounded and every element type must itself resolve,
                // recursively.
                self.require_tuple_arity(elements.len(), span);
                for element in elements {
                    self.require_known_type(element, span);
                }
            }
            Type::Array { element, length } => {
                // Array types are structural (J1 slice L02-a): the length
                // is bounded and the element type must itself resolve,
                // recursively.
                self.require_array_length(*length, span);
                self.require_known_type(element, span);
            }
            Type::Slice {
                element,
                max_length,
            } => {
                // Slice types are structural (J1 slice L02-b): the maximum
                // length is bounded and the element type must itself
                // resolve, recursively.
                self.require_slice_max_length(*max_length, span);
                self.require_known_type(element, span);
            }
            Type::Map {
                key,
                value,
                capacity,
            } => {
                // Map types are structural (J1 slice L02-d): the capacity
                // is bounded, the key type must be one of the permitted
                // scalar key types, and both types must themselves
                // resolve, recursively.
                self.require_map_capacity(*capacity, span);
                self.require_map_key_type(key, span);
                self.require_known_type(key, span);
                self.require_known_type(value, span);
            }
            Type::Set { element, capacity } => {
                // Set types are structural (J1 slice L02-e): the
                // capacity is bounded, the element type must be one
                // of the permitted scalar element types, and the
                // element type must itself resolve, recursively.
                self.require_set_capacity(*capacity, span);
                self.require_set_element_type(element, span);
                self.require_known_type(element, span);
            }
            Type::I64 | Type::Bool | Type::String | Type::Bytes | Type::Unit => {}
        }
    }

    /// The one length rule for array types and array literals alike
    /// (J1 slice L02-a): an array holds 1..=64 elements.
    fn require_array_length(&mut self, length: usize, span: Span) {
        if !(MIN_ARRAY_LENGTH..=MAX_ARRAY_LENGTH).contains(&length) {
            self.diagnostics.push(Diagnostic::error(
                "J2098",
                format!(
                    "array has {length} elements but an array requires {MIN_ARRAY_LENGTH}..={MAX_ARRAY_LENGTH} elements"
                ),
                span,
            ));
        }
    }

    /// The one bound rule for slice types (J1 slice L02-b): a slice
    /// holds at most 1..=64 elements; its run-time length may be any
    /// count from 0 up to that maximum.
    fn require_slice_max_length(&mut self, max_length: usize, span: Span) {
        if !(MIN_SLICE_MAX_LENGTH..=MAX_SLICE_MAX_LENGTH).contains(&max_length) {
            self.diagnostics.push(Diagnostic::error(
                "J2102",
                format!(
                    "slice has a maximum length of {max_length} but a slice requires a maximum of {MIN_SLICE_MAX_LENGTH}..={MAX_SLICE_MAX_LENGTH} elements"
                ),
                span,
            ));
        }
    }

    /// The one capacity rule for map types and map literals alike
    /// (J1 slice L02-d): a map holds 1..=64 entries.
    fn require_map_capacity(&mut self, capacity: usize, span: Span) {
        if !(MIN_MAP_CAPACITY..=MAX_MAP_CAPACITY).contains(&capacity) {
            self.diagnostics.push(Diagnostic::error(
                "J2110",
                format!(
                    "map has a capacity of {capacity} but a map requires a capacity of {MIN_MAP_CAPACITY}..={MAX_MAP_CAPACITY} entries"
                ),
                span,
            ));
        }
    }

    /// The one key-type rule for maps (J1 slice L02-d): keys are the
    /// scalar types with structural equality — `i64`, `bool`,
    /// `string` and `bytes`. Any other key type is J2113. A named key
    /// type that does not resolve at all stays J2074 alone, from the
    /// recursive resolution that follows this check.
    fn require_map_key_type(&mut self, key_type: &Type, span: Span) {
        let permitted = matches!(
            key_type,
            Type::I64 | Type::Bool | Type::String | Type::Bytes
        );
        let unresolved_name = matches!(key_type, Type::Named(name)
            if !self.enums.contains_key(name) && !self.records.contains_key(name));
        if !permitted && !unresolved_name {
            self.diagnostics.push(Diagnostic::error(
                "J2113",
                format!(
                    "map key has type {} which is not a permitted key type (i64, bool, string or bytes)",
                    key_type.as_str()
                ),
                span,
            ));
        }
    }

    /// The one capacity rule for set types and set literals alike
    /// (J1 slice L02-e): a set holds 1..=64 elements.
    fn require_set_capacity(&mut self, capacity: usize, span: Span) {
        if !(MIN_SET_CAPACITY..=MAX_SET_CAPACITY).contains(&capacity) {
            self.diagnostics.push(Diagnostic::error(
                "J2117",
                format!(
                    "set has a capacity of {capacity} but a set requires a capacity of {MIN_SET_CAPACITY}..={MAX_SET_CAPACITY} elements"
                ),
                span,
            ));
        }
    }

    /// The one element-type rule for sets (J1 slice L02-e): elements
    /// are the scalar types with structural equality — `i64`,
    /// `bool`, `string` and `bytes`, the same family as map keys.
    /// Any other element type is J2119. A named element type that
    /// does not resolve at all stays J2074 alone, from the recursive
    /// resolution that follows this check.
    fn require_set_element_type(&mut self, element_type: &Type, span: Span) {
        let permitted = matches!(
            element_type,
            Type::I64 | Type::Bool | Type::String | Type::Bytes
        );
        let unresolved_name = matches!(element_type, Type::Named(name)
            if !self.enums.contains_key(name) && !self.records.contains_key(name));
        if !permitted && !unresolved_name {
            self.diagnostics.push(Diagnostic::error(
                "J2119",
                format!(
                    "set element has type {} which is not a permitted element type (i64, bool, string or bytes)",
                    element_type.as_str()
                ),
                span,
            ));
        }
    }

    /// The one arity rule for tuple types and tuple literals alike
    /// (J1 slice L01-e): a tuple holds 2..=64 elements.
    fn require_tuple_arity(&mut self, elements: usize, span: Span) {
        if !(MIN_TUPLE_ELEMENTS..=MAX_TUPLE_ELEMENTS).contains(&elements) {
            self.diagnostics.push(Diagnostic::error(
                "J2095",
                format!(
                    "tuple has {elements} elements but a tuple requires {MIN_TUPLE_ELEMENTS}..={MAX_TUPLE_ELEMENTS} elements"
                ),
                span,
            ));
        }
    }

    fn collect_signatures(&mut self) {
        if self.program.functions.len() > MAX_FUNCTIONS {
            self.diagnostics.push(Diagnostic::error(
                "J2001",
                format!("function count exceeds {MAX_FUNCTIONS}"),
                self.program.span,
            ));
        }
        let mut statement_count = 0usize;
        for function in &self.program.functions {
            self.check_information_shape(function);
            for parameter in &function.parameters {
                self.require_known_type(&parameter.value_type, parameter.span);
            }
            self.require_known_type(&function.return_type, function.span);
            statement_count = statement_count.saturating_add(function.body.len());
            if function.parameters.len() > MAX_PARAMETERS {
                self.diagnostics.push(Diagnostic::error(
                    "J2002",
                    format!("function parameter count exceeds {MAX_PARAMETERS}"),
                    function.span,
                ));
            }
            let mut effects = BTreeSet::new();
            for effect in &function.effects {
                if !effects.insert(effect.clone()) {
                    self.diagnostics.push(Diagnostic::error(
                        "J2003",
                        format!("duplicate effect `{effect}`"),
                        function.span,
                    ));
                }
                self.all_effects.insert(effect.clone());
            }
            let signature = FunctionSignature {
                parameters: function
                    .parameters
                    .iter()
                    .map(|parameter| ValueInfo {
                        value_type: parameter.value_type.clone(),
                        information: parameter.information.clone().unwrap_or_default(),
                    })
                    .collect(),
                return_value: ValueInfo {
                    value_type: function.return_type.clone(),
                    information: function.return_information.clone().unwrap_or_default(),
                },
                effects,
                span: function.span,
            };
            if self
                .signatures
                .insert(function.name.clone(), signature)
                .is_some()
            {
                self.diagnostics.push(Diagnostic::error(
                    "J2004",
                    format!("duplicate function `{}`", function.name),
                    function.span,
                ));
            }
        }
        if statement_count > MAX_STATEMENTS {
            self.diagnostics.push(Diagnostic::error(
                "J2005",
                format!("statement count exceeds {MAX_STATEMENTS}"),
                self.program.span,
            ));
        }
    }

    fn check_entrypoint(&mut self) {
        let Some(main) = self.signatures.get("main") else {
            self.diagnostics.push(Diagnostic::error(
                "J2010",
                "module must declare `fn main()`",
                self.program.span,
            ));
            return;
        };
        if !main.parameters.is_empty() {
            self.diagnostics.push(Diagnostic::error(
                "J2011",
                "`main` cannot accept parameters in JOAN v0",
                main.span,
            ));
        }
    }

    fn check_information_shape(&mut self, function: &Function) {
        let mut boundary = |present: bool, span: Span, description: String| {
            if self.program.information_flow && !present {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2060",
                        format!("{description} requires an explicit `flow [...]` label"),
                        span,
                    )
                    .with_note("flow modules require labels on every value and request boundary"),
                );
            } else if !self.program.information_flow && present {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2061",
                        format!("{description} uses `flow [...]` outside a flow module"),
                        span,
                    )
                    .with_note("declare the module as `module <name> flow;`"),
                );
            }
        };
        boundary(
            function.return_information.is_some(),
            function.span,
            format!("return of function `{}`", function.name),
        );
        for parameter in &function.parameters {
            boundary(
                parameter.information.is_some(),
                parameter.span,
                format!("parameter `{}`", parameter.name),
            );
        }
        for statement in &function.body {
            match statement {
                Statement::Let {
                    name,
                    information,
                    span,
                    ..
                } => boundary(information.is_some(), *span, format!("local `{name}`")),
                Statement::Request {
                    effect,
                    information,
                    span,
                    ..
                } => boundary(information.is_some(), *span, format!("request `{effect}`")),
                Statement::Return { .. } | Statement::Expression { .. } => {}
            }
        }
    }

    fn check_bodies(&mut self) {
        for function in &self.program.functions {
            self.check_function(function);
        }
    }

    /// Placement of the loop exits `break`/`continue` (J1 slice
    /// L03-d). The type walk types both forms `unit` wherever they
    /// stand; this separate syntactic walk is the only judge of
    /// where they may stand, because placement is a property of
    /// the path from the loop body root, not of any subexpression's
    /// type. The walk is per function: a function boundary resets
    /// placement, exactly as a `return` belongs to its own
    /// function.
    fn check_loop_exit_placement(&mut self) {
        for function in &self.program.functions {
            for statement in &function.body {
                statement_exit_placement(statement, &mut self.diagnostics);
            }
        }
    }

    fn check_function(&mut self, function: &Function) {
        let mut locals = HashMap::new();
        let Some((authority_slots, mut available_authorities)) = self.authority_state(function)
        else {
            return;
        };
        for parameter in &function.parameters {
            if parameter.value_type == Type::Unit {
                self.diagnostics.push(Diagnostic::error(
                    "J2020",
                    "parameters cannot have type unit",
                    parameter.span,
                ));
            }
            if locals
                .insert(
                    parameter.name.clone(),
                    ValueInfo {
                        value_type: parameter.value_type.clone(),
                        information: parameter.information.clone().unwrap_or_default(),
                    },
                )
                .is_some()
            {
                self.diagnostics.push(Diagnostic::error(
                    "J2021",
                    format!("duplicate parameter `{}`", parameter.name),
                    parameter.span,
                ));
            }
        }
        if function.body.is_empty() {
            self.diagnostics.push(Diagnostic::error(
                "J2022",
                "function body cannot be empty",
                function.span,
            ));
            return;
        }
        let mut returned = false;
        for statement in &function.body {
            if returned {
                self.diagnostics.push(Diagnostic::error(
                    "J2023",
                    "unreachable statement after return",
                    statement.span(),
                ));
                continue;
            }
            returned = self.check_statement(
                statement,
                &mut locals,
                &authority_slots,
                &mut available_authorities,
                function,
            );
        }
        if !returned {
            self.diagnostics.push(Diagnostic::error(
                "J2029",
                "every function must end with an explicit return",
                function.span,
            ));
        }
        if self.linear_profile {
            for authority in available_authorities {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2057",
                        format!("authority slot `{authority}` was not consumed"),
                        function.span,
                    )
                    .with_note("linear authority slots must be moved exactly once"),
                );
            }
        }
    }

    fn authority_state(
        &mut self,
        function: &Function,
    ) -> Option<(HashMap<String, String>, BTreeSet<String>)> {
        let mut authority_slots = HashMap::new();
        let mut available_authorities = BTreeSet::new();
        if self.linear_profile {
            let Some(authorities) = &function.authorities else {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2050",
                        format!(
                            "function `{}` must declare `authorities [...]` in a linear module",
                            function.name
                        ),
                        function.span,
                    )
                    .with_note("authority profiles cannot be mixed inside one module"),
                );
                return None;
            };
            for authority in authorities {
                if authority_slots
                    .insert(authority.name.clone(), authority.effect.clone())
                    .is_some()
                {
                    self.diagnostics.push(Diagnostic::error(
                        "J2051",
                        format!("duplicate authority slot `{}`", authority.name),
                        authority.span,
                    ));
                }
                available_authorities.insert(authority.name.clone());
                if !function
                    .effects
                    .iter()
                    .any(|declared| declared == &authority.effect)
                {
                    self.diagnostics.push(
                        Diagnostic::error(
                            "J2052",
                            format!(
                                "authority slot `{}` names undeclared effect `{}`",
                                authority.name, authority.effect
                            ),
                            authority.span,
                        )
                        .with_note("authority cannot widen the function effect row"),
                    );
                }
            }
        }
        Some((authority_slots, available_authorities))
    }

    fn check_statement(
        &mut self,
        statement: &Statement,
        locals: &mut HashMap<String, ValueInfo>,
        authority_slots: &HashMap<String, String>,
        available_authorities: &mut BTreeSet<String>,
        function: &Function,
    ) -> bool {
        match statement {
            Statement::Let {
                name,
                value_type,
                information,
                value,
                span,
            } => {
                if *value_type == Type::Unit {
                    self.diagnostics.push(Diagnostic::error(
                        "J2024",
                        "local bindings cannot have type unit",
                        *span,
                    ));
                }
                self.require_known_type(value_type, *span);
                let actual = self.expression_type(value, locals, function);
                self.require_type(
                    value_type,
                    actual.as_ref().map(|value| &value.value_type),
                    value.span(),
                    "initializer",
                );
                let destination = information.clone().unwrap_or_default();
                self.require_flow(
                    actual.as_ref().map(|value| &value.information),
                    &destination,
                    value.span(),
                    "initializer",
                );
                if locals
                    .insert(
                        name.clone(),
                        ValueInfo {
                            value_type: value_type.clone(),
                            information: destination,
                        },
                    )
                    .is_some()
                {
                    self.diagnostics.push(Diagnostic::error(
                        "J2025",
                        format!("duplicate local `{name}`"),
                        *span,
                    ));
                }
                false
            }
            Statement::Return { value, span } => {
                self.check_return(value.as_ref(), *span, locals, function);
                true
            }
            Statement::Request {
                effect,
                authority,
                information,
                arguments,
                span,
            } => {
                let mut context = RequestCheckContext {
                    locals,
                    authority_slots,
                    available_authorities,
                    function,
                };
                self.check_request(
                    effect,
                    authority.as_deref(),
                    information.as_ref(),
                    arguments,
                    *span,
                    &mut context,
                );
                false
            }
            Statement::Expression { expression, .. } => {
                self.expression_type(expression, locals, function);
                false
            }
        }
    }

    fn check_return(
        &mut self,
        value: Option<&Expression>,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        function: &Function,
    ) {
        match (value, &function.return_type) {
            (None, Type::Unit) => {}
            (None, expected) => self.diagnostics.push(Diagnostic::error(
                "J2026",
                format!("return requires a value of type {}", expected.as_str()),
                span,
            )),
            (Some(_), Type::Unit) => self.diagnostics.push(Diagnostic::error(
                "J2027",
                "unit function must use `return;`",
                span,
            )),
            (Some(expression), expected) => {
                let actual = self.expression_type(expression, locals, function);
                self.require_type(
                    expected,
                    actual.as_ref().map(|value| &value.value_type),
                    expression.span(),
                    "return value",
                );
                self.require_flow(
                    actual.as_ref().map(|value| &value.information),
                    function
                        .return_information
                        .as_ref()
                        .unwrap_or(&InformationLabel::Public),
                    expression.span(),
                    "return value",
                );
            }
        }
    }

    fn check_request(
        &mut self,
        effect: &str,
        authority: Option<&str>,
        information: Option<&InformationLabel>,
        arguments: &[Expression],
        span: Span,
        context: &mut RequestCheckContext<'_>,
    ) {
        if !context
            .function
            .effects
            .iter()
            .any(|declared| declared == effect)
        {
            self.diagnostics.push(
                Diagnostic::error(
                    "J2028",
                    format!("effect `{effect}` is not declared by this function"),
                    span,
                )
                .with_note("add the effect to `effects [...]` or remove the request"),
            );
        }
        let sink = information.cloned().unwrap_or_default();
        for argument in arguments {
            let actual = self.expression_type(argument, context.locals, context.function);
            self.require_flow(
                actual.as_ref().map(|value| &value.information),
                &sink,
                argument.span(),
                "request argument",
            );
        }
        if !self.linear_profile {
            return;
        }
        let Some(name) = authority else {
            self.diagnostics.push(
                Diagnostic::error(
                    "J2053",
                    format!("effect `{effect}` request has no linear authority slot"),
                    span,
                )
                .with_note("append `using <slot>` to move one declared authority"),
            );
            return;
        };
        let Some(allowed_effect) = context.authority_slots.get(name) else {
            self.diagnostics.push(Diagnostic::error(
                "J2054",
                format!("unknown authority slot `{name}`"),
                span,
            ));
            return;
        };
        if allowed_effect != effect {
            self.diagnostics.push(
                Diagnostic::error(
                    "J2055",
                    format!("authority slot `{name}` permits `{allowed_effect}`, not `{effect}`"),
                    span,
                )
                .with_note("authority slots are effect-specific and cannot widen"),
            );
            return;
        }
        if !context.available_authorities.remove(name) {
            self.diagnostics.push(
                Diagnostic::error(
                    "J2056",
                    format!("authority slot `{name}` was already consumed"),
                    span,
                )
                .with_note("one slot can authorize only one request per invocation"),
            );
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one flat expression dispatcher keeps every typing rule reviewable in one place"
    )]
    fn expression_type(
        &mut self,
        expression: &Expression,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        match expression {
            Expression::Integer { .. } => Some(public_value(Type::I64)),
            Expression::Boolean { .. } => Some(public_value(Type::Bool)),
            Expression::String { .. } => Some(public_value(Type::String)),
            Expression::Variable { name, span } => locals.get(name).cloned().or_else(|| {
                self.diagnostics.push(Diagnostic::error(
                    "J2030",
                    format!("unknown local `{name}`"),
                    *span,
                ));
                None
            }),
            Expression::Unary {
                operator,
                operand,
                span,
            } => Some(self.unary_type(operator, operand, *span, locals, caller)),
            Expression::Binary {
                operator,
                left,
                right,
                span,
            } => Some(self.binary_type(operator, left, right, *span, locals, caller)),
            Expression::Call {
                function,
                arguments,
                span,
            } => self.call_type(function, arguments, *span, locals, caller),
            Expression::Variant {
                enum_name,
                variant,
                arguments,
                span,
            } => self.variant_type(enum_name, variant, arguments, *span, locals, caller),
            Expression::Match {
                scrutinee,
                arms,
                span,
            } => self.match_type(scrutinee, arms, *span, locals, caller),
            Expression::If {
                condition,
                then_branch,
                else_branch,
                span,
            } => self.if_type(
                condition,
                then_branch,
                else_branch.as_deref(),
                *span,
                locals,
                caller,
            ),
            Expression::While {
                condition,
                fuel,
                body,
                span,
            } => self.while_type(condition, *fuel, body, *span, locals, caller),
            Expression::For {
                variable,
                collection,
                body,
                span,
            } => self.for_type(variable, collection, body, *span, locals, caller),
            // The loop exits (J1 slice L03-d) are unit and public:
            // they carry no data, only the jump. Whether one may
            // stand where it stands is the placement walk's call
            // (J2128–J2131), not the type walk's.
            Expression::Break { .. } | Expression::Continue { .. } => {
                Some(public_value(Type::Unit))
            }
            Expression::Record {
                record_name,
                fields,
                span,
            } => self.record_type(record_name, fields, *span, locals, caller),
            Expression::FieldAccess { base, field, span } => {
                self.field_access_type(base, field, *span, locals, caller)
            }
            Expression::Tuple { elements, span } => {
                self.tuple_type(elements, *span, locals, caller)
            }
            Expression::TupleAccess { base, index, span } => {
                self.tuple_access_type(base, *index, *span, locals, caller)
            }
            Expression::ArrayLiteral { elements, span } => {
                self.array_literal_type(elements, *span, locals, caller)
            }
            Expression::IndexAccess { base, index, span } => {
                self.index_access_type(base, index, *span, locals, caller)
            }
            Expression::SliceConstruction { base, length, span } => {
                self.slice_construction_type(base, length, *span, locals, caller)
            }
            Expression::SliceLength { base, span } => {
                self.slice_length_type(base, *span, locals, caller)
            }
            Expression::BytesLiteral { .. } => Some(public_value(Type::Bytes)),
            Expression::BytesEncode { text, span } => {
                self.bytes_encode_type(text, *span, locals, caller)
            }
            Expression::TextDecode { bytes, span } => {
                self.text_decode_type(bytes, *span, locals, caller)
            }
            Expression::MapLiteral { entries, span } => {
                self.map_literal_type(entries, *span, locals, caller)
            }
            Expression::SetLiteral { elements, span } => {
                self.set_literal_type(elements, *span, locals, caller)
            }
            Expression::MapContains { base, key, span } => {
                self.map_contains_type(base, key, *span, locals, caller)
            }
        }
    }

    /// Type one unary operation: negation takes an integer operand,
    /// logical negation a bool one, and the result carries the
    /// operand's information label.
    fn unary_type(
        &mut self,
        operator: &UnaryOperator,
        operand: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> ValueInfo {
        let actual = self.expression_type(operand, locals, caller);
        let expected = match operator {
            UnaryOperator::Negate => Type::I64,
            UnaryOperator::Not => Type::Bool,
        };
        self.require_type(
            &expected,
            actual.as_ref().map(|value| &value.value_type),
            span,
            "unary operand",
        );
        ValueInfo {
            value_type: expected,
            information: actual.map(|value| value.information).unwrap_or_default(),
        }
    }

    /// Type one encode conversion (J1 slice L02-c).
    ///
    /// The argument must be a string value (J2108): encoding is the
    /// only way a string becomes bytes, and it is total. The result
    /// carries the argument's information label, since the bytes of a
    /// secret string are the secret in another shape.
    fn bytes_encode_type(
        &mut self,
        text: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let text_info = self.expression_type(text, locals, caller)?;
        if text_info.value_type != Type::String {
            self.diagnostics.push(Diagnostic::error(
                "J2108",
                format!(
                    "bytes conversion argument has type {} which is not a string",
                    text_info.value_type.as_str()
                ),
                span,
            ));
            return None;
        }
        Some(ValueInfo {
            value_type: Type::Bytes,
            information: text_info.information,
        })
    }

    /// Type one decode conversion (J1 slice L02-c).
    ///
    /// The argument must be a bytes value (J2109): decoding is the
    /// only way bytes become text, and its UTF-8 validation is a
    /// run-time fail-closed check in the VM. The result carries the
    /// argument's information label, since text decoded from secret
    /// bytes stays secret.
    fn text_decode_type(
        &mut self,
        bytes: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let bytes_info = self.expression_type(bytes, locals, caller)?;
        if bytes_info.value_type != Type::Bytes {
            self.diagnostics.push(Diagnostic::error(
                "J2109",
                format!(
                    "string conversion argument has type {} which is not bytes",
                    bytes_info.value_type.as_str()
                ),
                span,
            ));
            return None;
        }
        Some(ValueInfo {
            value_type: Type::String,
            information: bytes_info.information,
        })
    }

    /// Type one slice construction (J1 slice L02-b).
    ///
    /// The base must be an array or a slice value (J2103) and the
    /// length must be an `i64` expression (J2104); whether the length
    /// fits the base is a run-time fail-closed check in the VM, since
    /// the length is dynamic. The result is a slice over the base's
    /// element type carrying the base's own bound — the array's exact
    /// length or the base slice's maximum length — and the joined
    /// information of the base and the length: building a slice out
    /// of a secret base through a secret length reveals both.
    fn slice_construction_type(
        &mut self,
        base: &Expression,
        length: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let base_info = self.expression_type(base, locals, caller)?;
        let length_info = self.expression_type(length, locals, caller)?;
        if length_info.value_type != Type::I64 {
            self.diagnostics.push(Diagnostic::error(
                "J2104",
                format!(
                    "slice length has type {} but a slice length must be i64",
                    length_info.value_type.as_str()
                ),
                length.span(),
            ));
            return None;
        }
        let (element, bound) = match base_info.value_type.clone() {
            Type::Array { element, length } => (element, length),
            Type::Slice {
                element,
                max_length,
            } => (element, max_length),
            other => {
                self.diagnostics.push(Diagnostic::error(
                    "J2103",
                    format!(
                        "slice construction base has type {} which is not an array or a slice",
                        other.as_str()
                    ),
                    span,
                ));
                return None;
            }
        };
        let information = base_info
            .information
            .join(&length_info.information)
            .unwrap_or_else(|| {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2063",
                        "expression combines incompatible tenant or purpose labels",
                        span,
                    )
                    .with_note(
                        "protected values may combine only inside the same tenant and purpose",
                    ),
                );
                InformationLabel::Public
            });
        Some(ValueInfo {
            value_type: Type::Slice {
                element,
                max_length: bound,
            },
            information,
        })
    }

    /// Type one slice length operation (J1 slice L02-b).
    ///
    /// The argument must be a slice value or a bytes value (J2106,
    /// extended by L02-c): arrays have no `len` in J1 because their
    /// length is static in the type, and strings have no `len`
    /// because text stays opaque — its byte length is measured as
    /// `len(bytes(text))`. The result is an `i64` carrying the base
    /// value's information label, since the length of a secret slice
    /// or secret bytes is itself secret-derived.
    fn slice_length_type(
        &mut self,
        base: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let base_info = self.expression_type(base, locals, caller)?;
        if !matches!(base_info.value_type, Type::Slice { .. } | Type::Bytes) {
            self.diagnostics.push(Diagnostic::error(
                "J2106",
                format!(
                    "len argument has type {} which is not a slice or bytes",
                    base_info.value_type.as_str()
                ),
                span,
            ));
            return None;
        }
        Some(ValueInfo {
            value_type: Type::I64,
            information: base_info.information,
        })
    }

    /// Type one array literal (J1 slice L02-a).
    ///
    /// Arrays are structural and homogeneous: the literal's type is the
    /// array of its shared element type with its exact element count,
    /// and its information label is the join of the element labels
    /// (J2063), mirroring tuple literals. The count is bounded by the
    /// same rule as array types (J2098); an element whose type differs
    /// from the first element's is J2099. An empty literal has no
    /// element type to infer, so it yields no type after J2098.
    fn array_literal_type(
        &mut self,
        elements: &[Expression],
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        self.require_array_length(elements.len(), span);
        let mut element_type: Option<Type> = None;
        let mut information = InformationLabel::Public;
        let mut complete = true;
        for element in elements {
            let actual = self.expression_type(element, locals, caller);
            match actual {
                Some(actual) => {
                    match &element_type {
                        None => element_type = Some(actual.value_type.clone()),
                        Some(expected) if *expected != actual.value_type => {
                            self.diagnostics.push(Diagnostic::error(
                                "J2099",
                                format!(
                                    "array literal element has type {} but the first element has type {}",
                                    actual.value_type.as_str(),
                                    expected.as_str()
                                ),
                                element.span(),
                            ));
                            complete = false;
                        }
                        Some(_) => {}
                    }
                    information = information.join(&actual.information).unwrap_or_else(|| {
                        self.diagnostics.push(
                            Diagnostic::error(
                                "J2063",
                                "expression combines incompatible tenant or purpose labels",
                                span,
                            )
                            .with_note(
                                "protected values may combine only inside the same tenant and purpose",
                            ),
                        );
                        InformationLabel::Public
                    });
                }
                None => complete = false,
            }
        }
        let element_type = element_type?;
        complete.then_some(ValueInfo {
            value_type: Type::Array {
                element: Box::new(element_type),
                length: elements.len(),
            },
            information,
        })
    }

    /// Type one map literal (J1 slice L02-d).
    ///
    /// Maps are structural and homogeneous: the literal's type is the
    /// map of its shared key type and shared value type with its
    /// exact entry count as the capacity, and its information label
    /// is the join of every key and value label (J2063), mirroring
    /// array literals. The count is bounded by the same rule as map
    /// types (J2110); a key whose type differs from the first key's
    /// is J2111 and a value whose type differs from the first
    /// value's is J2112. The inferred key type must be a permitted
    /// key type (J2113). An empty literal has no key or value type
    /// to infer, so it yields no type after J2110. Duplicate keys
    /// are not checked here: keys are dynamic expressions, so two
    /// entries whose keys turn out equal are a run-time fail-closed
    /// error in the VM, never a silent overwrite.
    fn map_literal_type(
        &mut self,
        entries: &[MapEntry],
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        self.require_map_capacity(entries.len(), span);
        let mut key_type: Option<Type> = None;
        let mut value_type: Option<Type> = None;
        let mut information = InformationLabel::Public;
        let mut complete = true;
        for entry in entries {
            let key_actual = self.expression_type(&entry.key, locals, caller);
            let value_actual = self.expression_type(&entry.value, locals, caller);
            for actual in [&key_actual, &value_actual].into_iter().flatten() {
                information = information.join(&actual.information).unwrap_or_else(|| {
                    self.diagnostics.push(
                        Diagnostic::error(
                            "J2063",
                            "expression combines incompatible tenant or purpose labels",
                            span,
                        )
                        .with_note(
                            "protected values may combine only inside the same tenant and purpose",
                        ),
                    );
                    InformationLabel::Public
                });
            }
            match key_actual {
                Some(actual) => match &key_type {
                    None => key_type = Some(actual.value_type.clone()),
                    Some(expected) if *expected != actual.value_type => {
                        self.diagnostics.push(Diagnostic::error(
                            "J2111",
                            format!(
                                "map literal key has type {} but the first key has type {}",
                                actual.value_type.as_str(),
                                expected.as_str()
                            ),
                            entry.key.span(),
                        ));
                        complete = false;
                    }
                    Some(_) => {}
                },
                None => complete = false,
            }
            match value_actual {
                Some(actual) => match &value_type {
                    None => value_type = Some(actual.value_type.clone()),
                    Some(expected) if *expected != actual.value_type => {
                        self.diagnostics.push(Diagnostic::error(
                            "J2112",
                            format!(
                                "map literal value has type {} but the first value has type {}",
                                actual.value_type.as_str(),
                                expected.as_str()
                            ),
                            entry.value.span(),
                        ));
                        complete = false;
                    }
                    Some(_) => {}
                },
                None => complete = false,
            }
        }
        let key_type = key_type?;
        let value_type = value_type?;
        self.require_map_key_type(&key_type, span);
        complete.then_some(ValueInfo {
            value_type: Type::Map {
                key: Box::new(key_type),
                value: Box::new(value_type),
                capacity: entries.len(),
            },
            information,
        })
    }

    /// Type one set literal (J1 slice L02-e).
    ///
    /// Sets are structural and homogeneous: the literal's type is
    /// the set of its shared element type with its exact element
    /// count as the capacity, and its information label is the join
    /// of every element label (J2063), mirroring map literals. The
    /// count is bounded by the same rule as set types (J2117); an
    /// element whose type differs from the first element's is
    /// J2118. The inferred element type must be a permitted element
    /// type (J2119). An empty literal never reaches this function:
    /// empty braces parse as the empty map literal, which
    /// `map_literal_type` rejects (J2110). Duplicate elements are
    /// not checked here: elements are dynamic expressions, so two
    /// elements that turn out equal are a run-time fail-closed
    /// error in the VM, never a silent deduplication.
    fn set_literal_type(
        &mut self,
        elements: &[Expression],
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        self.require_set_capacity(elements.len(), span);
        let mut element_type: Option<Type> = None;
        let mut information = InformationLabel::Public;
        let mut complete = true;
        for element in elements {
            let actual = self.expression_type(element, locals, caller);
            if let Some(actual) = &actual {
                information = information.join(&actual.information).unwrap_or_else(|| {
                    self.diagnostics.push(
                        Diagnostic::error(
                            "J2063",
                            "expression combines incompatible tenant or purpose labels",
                            span,
                        )
                        .with_note(
                            "protected values may combine only inside the same tenant and purpose",
                        ),
                    );
                    InformationLabel::Public
                });
            }
            match actual {
                Some(actual) => match &element_type {
                    None => element_type = Some(actual.value_type.clone()),
                    Some(expected) if *expected != actual.value_type => {
                        self.diagnostics.push(Diagnostic::error(
                            "J2118",
                            format!(
                                "set literal element has type {} but the first element has type {}",
                                actual.value_type.as_str(),
                                expected.as_str()
                            ),
                            element.span(),
                        ));
                        complete = false;
                    }
                    Some(_) => {}
                },
                None => complete = false,
            }
        }
        let element_type = element_type?;
        self.require_set_element_type(&element_type, span);
        complete.then_some(ValueInfo {
            value_type: Type::Set {
                element: Box::new(element_type),
                capacity: elements.len(),
            },
            information,
        })
    }

    /// Type one membership operation (J1 slices L02-d/L02-e).
    ///
    /// The first argument must be a map value (J2115) or a set value
    /// (J2115) and the second must have the map's key type (J2116)
    /// or the set's element type (J2122). The result is a `bool`
    /// carrying the joined information of the collection and the
    /// element: learning whether a secret collection holds a secret
    /// element reveals both.
    fn map_contains_type(
        &mut self,
        base: &Expression,
        key: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let base_info = self.expression_type(base, locals, caller)?;
        let key_info = self.expression_type(key, locals, caller)?;
        let (expected, mismatch_code, mismatch_message) = match &base_info.value_type {
            Type::Map {
                key: expected_key, ..
            } => (
                (**expected_key).clone(),
                "J2116",
                format!(
                    "contains key has type {} but the map key has type {}",
                    key_info.value_type.as_str(),
                    expected_key.as_str()
                ),
            ),
            Type::Set {
                element: expected_element,
                ..
            } => (
                (**expected_element).clone(),
                "J2122",
                format!(
                    "contains element has type {} but the set element has type {}",
                    key_info.value_type.as_str(),
                    expected_element.as_str()
                ),
            ),
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    "J2115",
                    format!(
                        "contains argument has type {} which is not a map or a set",
                        base_info.value_type.as_str()
                    ),
                    span,
                ));
                return None;
            }
        };
        if key_info.value_type != expected {
            self.diagnostics.push(Diagnostic::error(
                mismatch_code,
                mismatch_message,
                key.span(),
            ));
            return None;
        }
        let information = base_info
            .information
            .join(&key_info.information)
            .unwrap_or_else(|| {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2063",
                        "expression combines incompatible tenant or purpose labels",
                        span,
                    )
                    .with_note(
                        "protected values may combine only inside the same tenant and purpose",
                    ),
                );
                InformationLabel::Public
            });
        Some(ValueInfo {
            value_type: Type::Bool,
            information,
        })
    }

    /// Type one dynamic index access (J1 slices L02-a/L02-b/L02-c/L02-d).
    ///
    /// The base must be an array value (J2100), a slice value, a
    /// bytes value or a map value and the index must be an `i64`
    /// expression (J2101 for an array base, J2105 for a slice base,
    /// J2107 for a bytes base) or the map's key type (J2114 for a map
    /// base); the bounds or presence check itself is a run-time
    /// fail-closed check in the VM, since the index is dynamic. A
    /// bytes element reads as an `i64` in the range 0..=255. The
    /// result carries the joined information of the base and the
    /// index: reading through a secret index reveals the base,
    /// exactly as a secret element taints its literal.
    fn index_access_type(
        &mut self,
        base: &Expression,
        index: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let base_info = self.expression_type(base, locals, caller)?;
        let index_info = self.expression_type(index, locals, caller)?;
        let element =
            self.index_element_type(base_info.value_type.clone(), &index_info, index, span)?;
        let information = base_info
            .information
            .join(&index_info.information)
            .unwrap_or_else(|| {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2063",
                        "expression combines incompatible tenant or purpose labels",
                        span,
                    )
                    .with_note(
                        "protected values may combine only inside the same tenant and purpose",
                    ),
                );
                InformationLabel::Public
            });
        Some(ValueInfo {
            value_type: (*element).clone(),
            information,
        })
    }

    /// The element type one index access reads, by base type (J1
    /// slices L02-a/L02-b/L02-c/L02-d): each base kind checks the
    /// index against its own rule — an `i64` index for arrays
    /// (J2101), slices (J2105) and bytes (J2107), the declared key
    /// type for maps (J2114) — and a base of any other type is not
    /// indexable at all (J2100).
    fn index_element_type(
        &mut self,
        base_type: Type,
        index_info: &ValueInfo,
        index: &Expression,
        span: Span,
    ) -> Option<Box<Type>> {
        match base_type {
            Type::Array { element, .. } => {
                self.require_i64_index(index_info, index, "J2101", "array")?;
                Some(element)
            }
            Type::Slice { element, .. } => {
                self.require_i64_index(index_info, index, "J2105", "slice")?;
                Some(element)
            }
            Type::Bytes => {
                self.require_i64_index(index_info, index, "J2107", "bytes")?;
                Some(Box::new(Type::I64))
            }
            Type::Map { key, value, .. } => {
                if index_info.value_type != *key {
                    self.diagnostics.push(Diagnostic::error(
                        "J2114",
                        format!(
                            "map lookup key has type {} but the map key has type {}",
                            index_info.value_type.as_str(),
                            key.as_str()
                        ),
                        index.span(),
                    ));
                    return None;
                }
                Some(value)
            }
            other => {
                self.require_i64_index(index_info, index, "J2101", "array")?;
                self.diagnostics.push(Diagnostic::error(
                    "J2100",
                    format!(
                        "index access on a value of type {} which is not an array, slice, bytes or map",
                        other.as_str()
                    ),
                    span,
                ));
                None
            }
        }
    }

    /// The shared `i64` index rule for array, slice and bytes bases:
    /// the diagnostic code and the base name in its message are the
    /// caller's, the shape is one.
    fn require_i64_index(
        &mut self,
        index_info: &ValueInfo,
        index: &Expression,
        code: &'static str,
        base_name: &'static str,
    ) -> Option<()> {
        if index_info.value_type != Type::I64 {
            self.diagnostics.push(Diagnostic::error(
                code,
                format!(
                    "{base_name} index has type {} but an index must be i64",
                    index_info.value_type.as_str()
                ),
                index.span(),
            ));
            return None;
        }
        Some(())
    }

    /// Type one tuple literal (J1 slice L01-e).
    ///
    /// Tuples are structural: the literal's type is the tuple of its
    /// element types, in order, and its information label is the join of
    /// the element labels (J2063), mirroring variant and record
    /// constructions. The arity is bounded by the same rule as tuple
    /// types (J2095).
    fn tuple_type(
        &mut self,
        elements: &[Expression],
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        self.require_tuple_arity(elements.len(), span);
        let mut element_types = Vec::with_capacity(elements.len());
        let mut information = InformationLabel::Public;
        let mut complete = true;
        for element in elements {
            let actual = self.expression_type(element, locals, caller);
            match actual {
                Some(actual) => {
                    element_types.push(actual.value_type);
                    information = information.join(&actual.information).unwrap_or_else(|| {
                        self.diagnostics.push(
                            Diagnostic::error(
                                "J2063",
                                "expression combines incompatible tenant or purpose labels",
                                span,
                            )
                            .with_note(
                                "protected values may combine only inside the same tenant and purpose",
                            ),
                        );
                        InformationLabel::Public
                    });
                }
                None => complete = false,
            }
        }
        complete.then_some(ValueInfo {
            value_type: Type::Tuple(element_types),
            information,
        })
    }

    /// Type one positional tuple access (J1 slice L01-e).
    ///
    /// The base must be a tuple value (J2096) and the index must name
    /// one of its elements (J2097). The result carries the base value's
    /// information label: projecting an element reveals the tuple, so
    /// access never launders a label, exactly as field access.
    fn tuple_access_type(
        &mut self,
        base: &Expression,
        index: usize,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let base_info = self.expression_type(base, locals, caller)?;
        let Type::Tuple(elements) = base_info.value_type.clone() else {
            self.diagnostics.push(Diagnostic::error(
                "J2096",
                format!(
                    "tuple index access on a value of type {} which is not a tuple",
                    base_info.value_type.as_str()
                ),
                span,
            ));
            return None;
        };
        let Some(element_type) = elements.get(index) else {
            self.diagnostics.push(Diagnostic::error(
                "J2097",
                format!(
                    "tuple index {index} is out of range for a tuple of {} elements",
                    elements.len()
                ),
                span,
            ));
            return None;
        };
        Some(ValueInfo {
            value_type: element_type.clone(),
            information: base_info.information,
        })
    }

    /// Type one record construction (J1 slice L01-d).
    ///
    /// The name must declare a record (J2089). Every supplied field must
    /// be declared (J2091), supplied at most once (J2092) and match its
    /// declared type (J2035); every declared field must be supplied
    /// (J2090, with the missing names in a note). The result is the
    /// record's nominal type with the join of the field values' labels
    /// (J2063), mirroring variant constructions.
    fn record_type(
        &mut self,
        record_name: &str,
        fields: &[RecordFieldValue],
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let Some(declared) = self.records.get(record_name).cloned() else {
            self.diagnostics.push(Diagnostic::error(
                "J2089",
                if self.enums.contains_key(record_name) {
                    format!("type `{record_name}` is an enum, not a record")
                } else {
                    format!("unknown record `{record_name}`")
                },
                span,
            ));
            return None;
        };
        let mut supplied: HashSet<&str> = HashSet::new();
        let mut information = InformationLabel::Public;
        for field in fields {
            let actual = self.expression_type(&field.value, locals, caller);
            if !supplied.insert(field.name.as_str()) {
                self.diagnostics.push(Diagnostic::error(
                    "J2092",
                    format!(
                        "field `{}` is supplied twice in the construction of `{record_name}`",
                        field.name
                    ),
                    field.span,
                ));
            } else if let Some((_, expected)) =
                declared.iter().find(|(name, _)| name == &field.name)
            {
                self.require_type(
                    expected,
                    actual.as_ref().map(|value| &value.value_type),
                    field.value.span(),
                    "record field",
                );
            } else {
                self.diagnostics.push(Diagnostic::error(
                    "J2091",
                    format!("record `{record_name}` has no field `{}`", field.name),
                    field.span,
                ));
            }
            if let Some(actual) = actual {
                information = information.join(&actual.information).unwrap_or_else(|| {
                    self.diagnostics.push(
                        Diagnostic::error(
                            "J2063",
                            "expression combines incompatible tenant or purpose labels",
                            span,
                        )
                        .with_note(
                            "protected values may combine only inside the same tenant and purpose",
                        ),
                    );
                    InformationLabel::Public
                });
            }
        }
        let missing: Vec<&str> = declared
            .iter()
            .map(|(name, _)| name.as_str())
            .filter(|name| !supplied.contains(name))
            .collect();
        if !missing.is_empty() {
            self.diagnostics.push(
                Diagnostic::error(
                    "J2090",
                    format!("construction of `{record_name}` omits declared fields"),
                    span,
                )
                .with_note(format!("missing fields: {}", missing.join(", "))),
            );
        }
        Some(ValueInfo {
            value_type: Type::Named(record_name.to_owned()),
            information,
        })
    }

    /// Type one field access (J1 slice L01-d).
    ///
    /// The base must be a record value (J2093) and the field must be
    /// declared by its record (J2094). The result carries the base
    /// value's information label: projecting a field reveals the record,
    /// so access never launders a label, exactly as a `match` binding
    /// carries the scrutinee's label.
    fn field_access_type(
        &mut self,
        base: &Expression,
        field: &str,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let base_info = self.expression_type(base, locals, caller)?;
        let Type::Named(name) = base_info.value_type.clone() else {
            self.diagnostics.push(Diagnostic::error(
                "J2093",
                format!(
                    "field access on a value of type {} which is not a record",
                    base_info.value_type.as_str()
                ),
                span,
            ));
            return None;
        };
        let Some(declared) = self.records.get(&name) else {
            self.diagnostics.push(Diagnostic::error(
                "J2093",
                if self.enums.contains_key(&name) {
                    format!("field access on an enum value of type `{name}`")
                } else {
                    format!("field access on a value of type `{name}` which is not a record")
                },
                span,
            ));
            return None;
        };
        let Some((_, field_type)) = declared.iter().find(|(name, _)| name == field) else {
            self.diagnostics.push(Diagnostic::error(
                "J2094",
                format!("record `{name}` has no field `{field}`"),
                span,
            ));
            return None;
        };
        Some(ValueInfo {
            value_type: field_type.clone(),
            information: base_info.information,
        })
    }

    /// Type one `match` expression (J1 slice L01-c).
    ///
    /// The scrutinee must be an enum value. Every variant pattern must name
    /// a variant of that enum, bind exactly the declared payload fields, and
    /// cover new ground: a repeated variant, or any arm after a wildcard, is
    /// unreachable (J2081). Without a wildcard the named variants must cover
    /// the whole enum (J2080). Arm bodies are checked with the pattern
    /// bindings in scope — each binding carries its declared payload type
    /// and the scrutinee's information label — and every arm must produce
    /// the first arm's type (J2035); the match label is the join of the
    /// scrutinee label and every arm label (J2063), mirroring the binary
    /// and variant-construction joins.
    #[allow(
        clippy::too_many_lines,
        reason = "one flat match checker keeps exhaustiveness, reachability and the arm joins reviewable together"
    )]
    fn match_type(
        &mut self,
        scrutinee: &Expression,
        arms: &[MatchArm],
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let scrutinee_info = self.expression_type(scrutinee, locals, caller)?;
        let Type::Named(enum_name) = scrutinee_info.value_type.clone() else {
            self.diagnostics.push(Diagnostic::error(
                "J2079",
                format!(
                    "match scrutinee has type {} but an enum value was required",
                    scrutinee_info.value_type.as_str()
                ),
                scrutinee.span(),
            ));
            return None;
        };
        let Some(declared) = self.enums.get(&enum_name).cloned() else {
            self.diagnostics.push(Diagnostic::error(
                "J2079",
                if self.records.contains_key(&enum_name) {
                    format!(
                        "match scrutinee has record type {enum_name} but an enum value was required"
                    )
                } else {
                    format!("match scrutinee names undeclared enum `{enum_name}`")
                },
                scrutinee.span(),
            ));
            return None;
        };
        let mut covered: HashSet<&str> = HashSet::new();
        let mut wildcard_seen = false;
        let mut expected_type: Option<Type> = None;
        let mut information = scrutinee_info.information.clone();
        let mut join_failed = false;
        for arm in arms {
            let mut scoped = locals.clone();
            let mut joins_result = true;
            match &arm.pattern {
                MatchPattern::Wildcard { .. } => {
                    if wildcard_seen || (!declared.is_empty() && covered.len() == declared.len()) {
                        self.diagnostics.push(Diagnostic::error(
                            "J2081",
                            "match arm is unreachable: every variant is already covered",
                            arm.pattern.span(),
                        ));
                    }
                    wildcard_seen = true;
                }
                MatchPattern::Variant {
                    enum_name: pattern_enum,
                    variant,
                    bindings,
                    span: pattern_span,
                } => {
                    if pattern_enum != &enum_name {
                        self.diagnostics.push(Diagnostic::error(
                            "J2082",
                            format!(
                                "match pattern names `{pattern_enum}.{variant}` but the scrutinee has type {enum_name}"
                            ),
                            *pattern_span,
                        ));
                        joins_result = false;
                    } else if let Some(payload) = declared
                        .iter()
                        .find(|declared| declared.name() == variant.as_str())
                        .map(|declared| declared.payload().to_vec())
                    {
                        if wildcard_seen {
                            self.diagnostics.push(Diagnostic::error(
                                "J2081",
                                format!(
                                    "match arm for `{enum_name}.{variant}` is unreachable: it follows a wildcard arm"
                                ),
                                *pattern_span,
                            ));
                        } else if covered.contains(variant.as_str()) {
                            self.diagnostics.push(Diagnostic::error(
                                "J2081",
                                format!(
                                    "match arm for `{enum_name}.{variant}` is unreachable: the variant is already covered"
                                ),
                                *pattern_span,
                            ));
                        } else {
                            covered.insert(variant.as_str());
                        }
                        if bindings.len() != payload.len() {
                            self.diagnostics.push(Diagnostic::error(
                                "J2083",
                                format!(
                                    "pattern `{enum_name}.{variant}` binds {} names but the variant declares {} payload fields",
                                    bindings.len(),
                                    payload.len()
                                ),
                                *pattern_span,
                            ));
                        }
                        let mut seen_bindings = HashSet::new();
                        for (binding, field_type) in bindings.iter().zip(payload.iter()) {
                            // A `_` binding discards its field: it enters
                            // no scope and may repeat inside one pattern.
                            if binding == "_" {
                                continue;
                            }
                            if !seen_bindings.insert(binding.as_str()) {
                                self.diagnostics.push(Diagnostic::error(
                                    "J2084",
                                    format!(
                                        "duplicate binding `{binding}` in pattern `{enum_name}.{variant}`"
                                    ),
                                    *pattern_span,
                                ));
                            }
                            scoped.insert(
                                binding.clone(),
                                ValueInfo {
                                    value_type: field_type.clone(),
                                    information: scrutinee_info.information.clone(),
                                },
                            );
                        }
                    } else {
                        self.diagnostics.push(Diagnostic::error(
                            "J2082",
                            format!("enum `{enum_name}` has no variant `{variant}`"),
                            *pattern_span,
                        ));
                        joins_result = false;
                    }
                }
            }
            let body_info = self.expression_type(&arm.body, &scoped, caller);
            if !joins_result {
                continue;
            }
            if let Some(body_info) = body_info {
                match &expected_type {
                    None => expected_type = Some(body_info.value_type.clone()),
                    Some(expected) => self.require_type(
                        expected,
                        Some(&body_info.value_type),
                        arm.body.span(),
                        "match arm",
                    ),
                }
                if !join_failed {
                    if let Some(joined) = information.join(&body_info.information) {
                        information = joined;
                    } else {
                        join_failed = true;
                        self.diagnostics.push(
                            Diagnostic::error(
                                "J2063",
                                "expression combines incompatible tenant or purpose labels",
                                span,
                            )
                            .with_note(
                                "protected values may combine only inside the same tenant and purpose",
                            ),
                        );
                        information = InformationLabel::Public;
                    }
                }
            }
        }
        if !wildcard_seen {
            let missing: Vec<&str> = declared
                .iter()
                .map(EnumVariant::name)
                .filter(|name| !covered.contains(name))
                .collect();
            if !missing.is_empty() {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2080",
                        format!("match on `{enum_name}` is not exhaustive"),
                        span,
                    )
                    .with_note(format!("missing variants: {}", missing.join(", "))),
                );
            }
        }
        expected_type.map(|value_type| ValueInfo {
            value_type,
            information,
        })
    }

    /// Type one `if` expression (J1 slice L03-a).
    ///
    /// The condition must be a bool value (J2120): a distinguished
    /// operand with a kind requirement, the scrutinee (J2079) and
    /// index (J2101) precedent. The else branch must produce the
    /// then branch's type (J2035, the match-arm rule). An else-less
    /// conditional is the statement form, so its then branch must
    /// produce unit (J2121) and the expression itself is unit. Both
    /// branches are checked in the enclosing scope — a conditional
    /// binds no names — and the result label is the join of the
    /// condition label and both branch labels (J2063), mirroring
    /// the match join of scrutinee and arms.
    fn if_type(
        &mut self,
        condition: &Expression,
        then_branch: &Expression,
        else_branch: Option<&Expression>,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let condition_info = self.expression_type(condition, locals, caller)?;
        if condition_info.value_type != Type::Bool {
            self.diagnostics.push(Diagnostic::error(
                "J2120",
                format!(
                    "if condition has type {} but a bool value was required",
                    condition_info.value_type.as_str()
                ),
                condition.span(),
            ));
            return None;
        }
        let then_info = self.expression_type(then_branch, locals, caller)?;
        let mut information = condition_info.information.clone();
        let mut join_failed = false;
        if let Some(joined) = information.join(&then_info.information) {
            information = joined;
        } else {
            join_failed = true;
            self.diagnostics.push(
                Diagnostic::error(
                    "J2063",
                    "expression combines incompatible tenant or purpose labels",
                    span,
                )
                .with_note("protected values may combine only inside the same tenant and purpose"),
            );
            information = InformationLabel::Public;
        }
        if let Some(else_branch) = else_branch {
            let else_info = self.expression_type(else_branch, locals, caller)?;
            self.require_type(
                &then_info.value_type,
                Some(&else_info.value_type),
                else_branch.span(),
                "else branch",
            );
            if !join_failed {
                if let Some(joined) = information.join(&else_info.information) {
                    information = joined;
                } else {
                    self.diagnostics.push(
                        Diagnostic::error(
                            "J2063",
                            "expression combines incompatible tenant or purpose labels",
                            span,
                        )
                        .with_note(
                            "protected values may combine only inside the same tenant and purpose",
                        ),
                    );
                    information = InformationLabel::Public;
                }
            }
            Some(ValueInfo {
                value_type: then_info.value_type,
                information,
            })
        } else {
            if then_info.value_type != Type::Unit {
                self.diagnostics.push(Diagnostic::error(
                    "J2121",
                    format!(
                        "else-less if branch has type {} but unit was required",
                        then_info.value_type.as_str()
                    ),
                    then_branch.span(),
                ));
                return None;
            }
            Some(ValueInfo {
                value_type: Type::Unit,
                information,
            })
        }
    }

    fn while_type(
        &mut self,
        condition: &Expression,
        fuel: u64,
        body: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        if !(MIN_LOOP_FUEL..=MAX_LOOP_FUEL).contains(&fuel) {
            self.diagnostics.push(Diagnostic::error(
                "J2125",
                format!(
                    "while fuel budget of {fuel} passes is outside the admitted range {MIN_LOOP_FUEL}..={MAX_LOOP_FUEL}"
                ),
                span,
            ));
            return None;
        }
        let condition_info = self.expression_type(condition, locals, caller)?;
        if condition_info.value_type != Type::Bool {
            self.diagnostics.push(Diagnostic::error(
                "J2123",
                format!(
                    "while condition has type {} but a bool value was required",
                    condition_info.value_type.as_str()
                ),
                condition.span(),
            ));
            return None;
        }
        let body_info = self.expression_type(body, locals, caller)?;
        if body_info.value_type != Type::Unit {
            self.diagnostics.push(Diagnostic::error(
                "J2124",
                format!(
                    "while body has type {} but unit was required",
                    body_info.value_type.as_str()
                ),
                body.span(),
            ));
            return None;
        }
        let mut information = condition_info.information.clone();
        if let Some(joined) = information.join(&body_info.information) {
            information = joined;
        } else {
            self.diagnostics.push(
                Diagnostic::error(
                    "J2063",
                    "expression combines incompatible tenant or purpose labels",
                    span,
                )
                .with_note("protected values may combine only inside the same tenant and purpose"),
            );
            information = InformationLabel::Public;
        }
        Some(ValueInfo {
            value_type: Type::Unit,
            information,
        })
    }

    /// Type-check a `for` iteration (J1 slice L03-c). The
    /// collection must be one of the five bounded collection
    /// types (J2126); the body is checked in a scope cloned
    /// from the enclosing locals with the iteration variable
    /// bound at the element type under the collection's
    /// information label — the match-binding discipline, so
    /// the variable shadows an outer local for the body only.
    /// The body must be unit (J2127), the `while` rule. Maps
    /// bind the (key, value) pair as one tuple value; bytes
    /// bind each byte as an `i64`, the L02-c indexing rule.
    /// The loop's label is the join of the collection's and
    /// the body's, as for `while`.
    fn for_type(
        &mut self,
        variable: &str,
        collection: &Expression,
        body: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let collection_info = self.expression_type(collection, locals, caller)?;
        let element_type = match &collection_info.value_type {
            Type::Array { element, .. }
            | Type::Slice { element, .. }
            | Type::Set { element, .. } => element.as_ref().clone(),
            Type::Bytes => Type::I64,
            Type::Map { key, value, .. } => {
                Type::Tuple(vec![key.as_ref().clone(), value.as_ref().clone()])
            }
            other => {
                self.diagnostics.push(Diagnostic::error(
                    "J2126",
                    format!(
                        "for collection has type {} but an array, slice, bytes, map or set value was required",
                        other.as_str()
                    ),
                    collection.span(),
                ));
                return None;
            }
        };
        let mut scoped = locals.clone();
        scoped.insert(
            variable.to_owned(),
            ValueInfo {
                value_type: element_type,
                information: collection_info.information.clone(),
            },
        );
        let body_info = self.expression_type(body, &scoped, caller)?;
        if body_info.value_type != Type::Unit {
            self.diagnostics.push(Diagnostic::error(
                "J2127",
                format!(
                    "for body has type {} but unit was required",
                    body_info.value_type.as_str()
                ),
                body.span(),
            ));
            return None;
        }
        let mut information = collection_info.information.clone();
        if let Some(joined) = information.join(&body_info.information) {
            information = joined;
        } else {
            self.diagnostics.push(
                Diagnostic::error(
                    "J2063",
                    "expression combines incompatible tenant or purpose labels",
                    span,
                )
                .with_note("protected values may combine only inside the same tenant and purpose"),
            );
            information = InformationLabel::Public;
        }
        Some(ValueInfo {
            value_type: Type::Unit,
            information,
        })
    }

    fn variant_type(
        &mut self,
        enum_name: &str,
        variant: &str,
        arguments: &[Expression],
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let declared = self.enums.get(enum_name).and_then(|variants| {
            variants
                .iter()
                .find(|declared| declared.name() == variant)
                .map(|declared| declared.payload().to_vec())
        });
        let Some(declared) = declared else {
            if self.enums.contains_key(enum_name) {
                self.diagnostics.push(Diagnostic::error(
                    "J2076",
                    format!("enum `{enum_name}` has no variant `{variant}`"),
                    span,
                ));
            } else {
                self.diagnostics.push(Diagnostic::error(
                    "J2075",
                    format!("unknown enum `{enum_name}`"),
                    span,
                ));
            }
            return None;
        };
        if arguments.len() != declared.len() {
            self.diagnostics.push(Diagnostic::error(
                "J2077",
                format!(
                    "variant `{enum_name}.{variant}` expects {} payload arguments but received {}",
                    declared.len(),
                    arguments.len()
                ),
                span,
            ));
            return None;
        }
        let mut information = InformationLabel::Public;
        for (index, argument) in arguments.iter().enumerate() {
            let actual = self.expression_type(argument, locals, caller);
            self.require_type(
                &declared[index],
                actual.as_ref().map(|value| &value.value_type),
                argument.span(),
                "variant payload",
            );
            if let Some(actual) = actual {
                information = information.join(&actual.information).unwrap_or_else(|| {
                    self.diagnostics.push(
                        Diagnostic::error(
                            "J2063",
                            "expression combines incompatible tenant or purpose labels",
                            span,
                        )
                        .with_note(
                            "protected values may combine only inside the same tenant and purpose",
                        ),
                    );
                    InformationLabel::Public
                });
            }
        }
        Some(ValueInfo {
            value_type: Type::Named(enum_name.to_owned()),
            information,
        })
    }

    fn binary_type(
        &mut self,
        operator: &BinaryOperator,
        left: &Expression,
        right: &Expression,
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> ValueInfo {
        let left_type = self.expression_type(left, locals, caller);
        let right_type = self.expression_type(right, locals, caller);
        let value_type = match operator {
            BinaryOperator::Add
            | BinaryOperator::Subtract
            | BinaryOperator::Multiply
            | BinaryOperator::Divide
            | BinaryOperator::Remainder => {
                self.require_type(
                    &Type::I64,
                    left_type.as_ref().map(|value| &value.value_type),
                    left.span(),
                    "left operand",
                );
                self.require_type(
                    &Type::I64,
                    right_type.as_ref().map(|value| &value.value_type),
                    right.span(),
                    "right operand",
                );
                Type::I64
            }
            BinaryOperator::Less
            | BinaryOperator::LessEqual
            | BinaryOperator::Greater
            | BinaryOperator::GreaterEqual => {
                self.require_type(
                    &Type::I64,
                    left_type.as_ref().map(|value| &value.value_type),
                    left.span(),
                    "left operand",
                );
                self.require_type(
                    &Type::I64,
                    right_type.as_ref().map(|value| &value.value_type),
                    right.span(),
                    "right operand",
                );
                Type::Bool
            }
            BinaryOperator::And | BinaryOperator::Or => {
                self.require_type(
                    &Type::Bool,
                    left_type.as_ref().map(|value| &value.value_type),
                    left.span(),
                    "left operand",
                );
                self.require_type(
                    &Type::Bool,
                    right_type.as_ref().map(|value| &value.value_type),
                    right.span(),
                    "right operand",
                );
                Type::Bool
            }
            BinaryOperator::Equal | BinaryOperator::NotEqual => {
                if let (Some(left_type), Some(right_type)) = (&left_type, &right_type)
                    && left_type.value_type != right_type.value_type
                {
                    self.diagnostics.push(Diagnostic::error(
                        "J2031",
                        format!(
                            "equality operands differ: {} and {}",
                            left_type.value_type.as_str(),
                            right_type.value_type.as_str()
                        ),
                        span,
                    ));
                }
                Type::Bool
            }
        };
        let information = match (left_type, right_type) {
            (Some(left), Some(right)) => {
                left.information
                    .join(&right.information)
                    .unwrap_or_else(|| {
                        self.diagnostics.push(
                        Diagnostic::error(
                            "J2063",
                            "expression combines incompatible tenant or purpose labels",
                            span,
                        )
                        .with_note(
                            "protected values may combine only inside the same tenant and purpose",
                        ),
                    );
                        InformationLabel::Public
                    })
            }
            (Some(value), None) | (None, Some(value)) => value.information,
            (None, None) => InformationLabel::Public,
        };
        ValueInfo {
            value_type,
            information,
        }
    }

    fn call_type(
        &mut self,
        function: &str,
        arguments: &[Expression],
        span: Span,
        locals: &HashMap<String, ValueInfo>,
        caller: &Function,
    ) -> Option<ValueInfo> {
        let Some(signature) = self.signatures.get(function).cloned() else {
            self.diagnostics.push(Diagnostic::error(
                "J2032",
                format!("unknown function `{function}`"),
                span,
            ));
            for argument in arguments {
                self.expression_type(argument, locals, caller);
            }
            return None;
        };
        self.calls
            .entry(caller.name.clone())
            .or_default()
            .push((function.to_owned(), span));
        if arguments.len() != signature.parameters.len() {
            self.diagnostics.push(Diagnostic::error(
                "J2033",
                format!(
                    "function `{function}` expects {} arguments but received {}",
                    signature.parameters.len(),
                    arguments.len()
                ),
                span,
            ));
        }
        for (index, argument) in arguments.iter().enumerate() {
            let actual = self.expression_type(argument, locals, caller);
            if let Some(expected) = signature.parameters.get(index) {
                self.require_type(
                    &expected.value_type,
                    actual.as_ref().map(|value| &value.value_type),
                    argument.span(),
                    "call argument",
                );
                self.require_flow(
                    actual.as_ref().map(|value| &value.information),
                    &expected.information,
                    argument.span(),
                    "call argument",
                );
            }
        }
        let caller_effects = caller.effects.iter().cloned().collect::<BTreeSet<_>>();
        for effect in &signature.effects {
            if !caller_effects.contains(effect) {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2034",
                        format!(
                            "caller `{}` does not declare callee effect `{effect}`",
                            caller.name
                        ),
                        span,
                    )
                    .with_note("effects are explicit and cannot be acquired through a call"),
                );
            }
        }
        Some(signature.return_value)
    }

    fn require_type(
        &mut self,
        expected: &Type,
        actual: Option<&Type>,
        span: Span,
        context: &'static str,
    ) {
        if let Some(actual) = actual
            && expected != actual
        {
            self.diagnostics.push(Diagnostic::error(
                "J2035",
                format!(
                    "{context} has type {} but {} was required",
                    actual.as_str(),
                    expected.as_str()
                ),
                span,
            ));
        }
    }

    fn require_flow(
        &mut self,
        source: Option<&InformationLabel>,
        destination: &InformationLabel,
        span: Span,
        context: &'static str,
    ) {
        if !self.program.information_flow {
            return;
        }
        if let Some(source) = source
            && !source.can_flow_to(destination)
        {
            self.diagnostics.push(
                Diagnostic::error(
                    "J2062",
                    format!("{context} violates the declared information boundary"),
                    span,
                )
                .with_note("secret data cannot become public, cross tenants, or change purpose"),
            );
        }
    }

    fn check_acyclic_calls(&mut self) {
        let mut visiting = HashSet::new();
        let mut visited = HashSet::new();
        let names = self.signatures.keys().cloned().collect::<Vec<_>>();
        for name in names {
            self.visit(&name, &mut visiting, &mut visited);
        }
    }

    fn visit(&mut self, name: &str, visiting: &mut HashSet<String>, visited: &mut HashSet<String>) {
        if visited.contains(name) {
            return;
        }
        if !visiting.insert(name.to_owned()) {
            let span = self
                .signatures
                .get(name)
                .map_or(self.program.span, |signature| signature.span);
            self.diagnostics.push(
                Diagnostic::error(
                    "J2040",
                    format!("recursive call cycle includes `{name}`"),
                    span,
                )
                .with_note("JOAN v0 forbids recursion to guarantee bounded termination"),
            );
            return;
        }
        let callees = self.calls.get(name).cloned().unwrap_or_default();
        for (callee, span) in callees {
            if visiting.contains(&callee) {
                self.diagnostics.push(
                    Diagnostic::error(
                        "J2040",
                        format!("recursive call cycle from `{name}` to `{callee}`"),
                        span,
                    )
                    .with_note("JOAN v0 forbids recursion to guarantee bounded termination"),
                );
            } else {
                self.visit(&callee, visiting, visited);
            }
        }
        visiting.remove(name);
        visited.insert(name.to_owned());
    }
}

fn public_value(value_type: Type) -> ValueInfo {
    ValueInfo {
        value_type,
        information: InformationLabel::Public,
    }
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if hooks must borrow the field"
)]
const fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Whether any function body in the program contains a `while`
/// loop (J1 slice L03-b). The termination profile declared on the
/// check receipt is a per-program property: loop-free programs
/// keep the historical profile string bit-identically, and only a
/// program with at least one loop declares the fuel-bounded one.
/// Statements live only at a function body's top level, so a
/// statement's expressions start outside any loop and outside any
/// exit position (J1 slice L03-d).
fn statement_exit_placement(statement: &Statement, diagnostics: &mut Vec<Diagnostic>) {
    match statement {
        Statement::Let { value, .. }
        | Statement::Return {
            value: Some(value), ..
        } => {
            expression_exit_placement(value, false, false, diagnostics);
        }
        Statement::Return { value: None, .. } => {}
        Statement::Request { arguments, .. } => {
            for argument in arguments {
                expression_exit_placement(argument, false, false, diagnostics);
            }
        }
        Statement::Expression { expression, .. } => {
            expression_exit_placement(expression, false, false, diagnostics);
        }
    }
}

/// The exit-position walk (J1 slice L03-d). `in_loop` records
/// whether an enclosing loop body exists at all; `exit` records
/// whether this position is an exit position of the innermost
/// such body — the body root itself, or an `if` branch or `match`
/// arm of an exit position. A loop's body is a fresh exit
/// position binding that loop; its condition and a `for`'s
/// collection keep the enclosing placement with `exit` cleared,
/// so an exit form there binds an outer loop or none. Every other
/// construct clears `exit` for its children: an exit form buried
/// in an operand, an argument or a scrutinee is not in an exit
/// position, however close to the body root it stands.
#[allow(
    clippy::too_many_lines,
    reason = "the exit-position walk reads as one flat match over every expression form"
)]
fn expression_exit_placement(
    expression: &Expression,
    in_loop: bool,
    exit: bool,
    diagnostics: &mut Vec<Diagnostic>,
) {
    match expression {
        Expression::Break { span } => {
            if !in_loop {
                diagnostics.push(Diagnostic::error(
                    "J2128",
                    "break is not inside a loop body",
                    *span,
                ));
            } else if !exit {
                diagnostics.push(
                    Diagnostic::error(
                        "J2130",
                        "break is not in an exit position of a loop body",
                        *span,
                    )
                    .with_note(
                        "break may appear only as a loop body, or as an if branch or match arm within one",
                    ),
                );
            }
        }
        Expression::Continue { span } => {
            if !in_loop {
                diagnostics.push(Diagnostic::error(
                    "J2129",
                    "continue is not inside a loop body",
                    *span,
                ));
            } else if !exit {
                diagnostics.push(
                    Diagnostic::error(
                        "J2131",
                        "continue is not in an exit position of a loop body",
                        *span,
                    )
                    .with_note(
                        "continue may appear only as a loop body, or as an if branch or match arm within one",
                    ),
                );
            }
        }
        Expression::While {
            condition, body, ..
        } => {
            expression_exit_placement(condition, in_loop, false, diagnostics);
            expression_exit_placement(body, true, true, diagnostics);
        }
        Expression::For {
            collection, body, ..
        } => {
            expression_exit_placement(collection, in_loop, false, diagnostics);
            expression_exit_placement(body, true, true, diagnostics);
        }
        Expression::If {
            condition,
            then_branch,
            else_branch,
            ..
        } => {
            expression_exit_placement(condition, in_loop, false, diagnostics);
            expression_exit_placement(then_branch, in_loop, exit, diagnostics);
            if let Some(else_branch) = else_branch {
                expression_exit_placement(else_branch, in_loop, exit, diagnostics);
            }
        }
        Expression::Match {
            scrutinee, arms, ..
        } => {
            expression_exit_placement(scrutinee, in_loop, false, diagnostics);
            for arm in arms {
                expression_exit_placement(&arm.body, in_loop, exit, diagnostics);
            }
        }
        Expression::Integer { .. }
        | Expression::Boolean { .. }
        | Expression::String { .. }
        | Expression::Variable { .. }
        | Expression::BytesLiteral { .. } => {}
        Expression::Unary { operand, .. } => {
            expression_exit_placement(operand, in_loop, false, diagnostics);
        }
        Expression::Binary { left, right, .. } => {
            expression_exit_placement(left, in_loop, false, diagnostics);
            expression_exit_placement(right, in_loop, false, diagnostics);
        }
        Expression::Call { arguments, .. } | Expression::Variant { arguments, .. } => {
            for argument in arguments {
                expression_exit_placement(argument, in_loop, false, diagnostics);
            }
        }
        Expression::Record { fields, .. } => {
            for field in fields {
                expression_exit_placement(&field.value, in_loop, false, diagnostics);
            }
        }
        Expression::FieldAccess { base, .. }
        | Expression::TupleAccess { base, .. }
        | Expression::SliceLength { base, .. } => {
            expression_exit_placement(base, in_loop, false, diagnostics);
        }
        Expression::Tuple { elements, .. }
        | Expression::ArrayLiteral { elements, .. }
        | Expression::SetLiteral { elements, .. } => {
            for element in elements {
                expression_exit_placement(element, in_loop, false, diagnostics);
            }
        }
        Expression::IndexAccess { base, index, .. } => {
            expression_exit_placement(base, in_loop, false, diagnostics);
            expression_exit_placement(index, in_loop, false, diagnostics);
        }
        Expression::SliceConstruction { base, length, .. } => {
            expression_exit_placement(base, in_loop, false, diagnostics);
            expression_exit_placement(length, in_loop, false, diagnostics);
        }
        Expression::BytesEncode { text, .. } => {
            expression_exit_placement(text, in_loop, false, diagnostics);
        }
        Expression::TextDecode { bytes, .. } => {
            expression_exit_placement(bytes, in_loop, false, diagnostics);
        }
        Expression::MapLiteral { entries, .. } => {
            for entry in entries {
                expression_exit_placement(&entry.key, in_loop, false, diagnostics);
                expression_exit_placement(&entry.value, in_loop, false, diagnostics);
            }
        }
        Expression::MapContains { base, key, .. } => {
            expression_exit_placement(base, in_loop, false, diagnostics);
            expression_exit_placement(key, in_loop, false, diagnostics);
        }
    }
}

fn program_has_loop(program: &Program) -> bool {
    program
        .functions
        .iter()
        .any(|function| function.body.iter().any(statement_has_loop))
}

fn statement_has_loop(statement: &Statement) -> bool {
    match statement {
        Statement::Let { value, .. }
        | Statement::Return {
            value: Some(value), ..
        } => expression_has_loop(value),
        Statement::Return { value: None, .. } => false,
        Statement::Request { arguments, .. } => arguments.iter().any(expression_has_loop),
        Statement::Expression { expression, .. } => expression_has_loop(expression),
    }
}

fn expression_has_loop(expression: &Expression) -> bool {
    match expression {
        Expression::While { .. } | Expression::For { .. } => true,
        Expression::Integer { .. }
        | Expression::Boolean { .. }
        | Expression::String { .. }
        | Expression::Variable { .. }
        | Expression::Break { .. }
        | Expression::Continue { .. }
        | Expression::BytesLiteral { .. } => false,
        Expression::Unary { operand, .. } => expression_has_loop(operand),
        Expression::Binary { left, right, .. } => {
            expression_has_loop(left) || expression_has_loop(right)
        }
        Expression::Call { arguments, .. } | Expression::Variant { arguments, .. } => {
            arguments.iter().any(expression_has_loop)
        }
        Expression::Match {
            scrutinee, arms, ..
        } => {
            expression_has_loop(scrutinee) || arms.iter().any(|arm| expression_has_loop(&arm.body))
        }
        Expression::If {
            condition,
            then_branch,
            else_branch,
            ..
        } => {
            expression_has_loop(condition)
                || expression_has_loop(then_branch)
                || else_branch
                    .as_ref()
                    .is_some_and(|branch| expression_has_loop(branch))
        }
        Expression::Record { fields, .. } => {
            fields.iter().any(|field| expression_has_loop(&field.value))
        }
        Expression::FieldAccess { base, .. }
        | Expression::TupleAccess { base, .. }
        | Expression::SliceLength { base, .. } => expression_has_loop(base),
        Expression::Tuple { elements, .. }
        | Expression::ArrayLiteral { elements, .. }
        | Expression::SetLiteral { elements, .. } => elements.iter().any(expression_has_loop),
        Expression::IndexAccess { base, index, .. } => {
            expression_has_loop(base) || expression_has_loop(index)
        }
        Expression::SliceConstruction { base, length, .. } => {
            expression_has_loop(base) || expression_has_loop(length)
        }
        Expression::BytesEncode { text, .. } => expression_has_loop(text),
        Expression::TextDecode { bytes, .. } => expression_has_loop(bytes),
        Expression::MapLiteral { entries, .. } => entries
            .iter()
            .any(|entry| expression_has_loop(&entry.key) || expression_has_loop(&entry.value)),
        Expression::MapContains { base, key, .. } => {
            expression_has_loop(base) || expression_has_loop(key)
        }
    }
}

fn protected_boundary_count(program: &Program) -> usize {
    program
        .functions
        .iter()
        .map(|function| {
            usize::from(matches!(
                function.return_information,
                Some(InformationLabel::Secret { .. })
            )) + function
                .parameters
                .iter()
                .filter(|parameter| {
                    matches!(parameter.information, Some(InformationLabel::Secret { .. }))
                })
                .count()
                + function
                    .body
                    .iter()
                    .filter(|statement| {
                        matches!(
                            statement,
                            Statement::Let {
                                information: Some(InformationLabel::Secret { .. }),
                                ..
                            } | Statement::Request {
                                information: Some(InformationLabel::Secret { .. }),
                                ..
                            }
                        )
                    })
                    .count()
        })
        .sum()
}
