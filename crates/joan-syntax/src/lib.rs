//! Bounded lexer, parser, and canonical formatter for JOAN source v0.

use joan_ast::{
    AuthorityParameter, BinaryOperator, Diagnostic, DiagnosticReport, EnumDeclaration, EnumVariant,
    Expression, Function, InformationLabel, MapEntry, MatchArm, MatchPattern, Parameter, Position,
    Program, RecordDeclaration, RecordField, RecordFieldValue, Span, Statement, Type,
    UnaryOperator,
};
use std::collections::HashSet;
use std::fmt::Write as _;

const MAX_SOURCE_BYTES: usize = 1_048_576;
const MAX_TOKENS: usize = 200_000;

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenKind {
    Module,
    Fn,
    Effects,
    Let,
    Return,
    Request,
    True,
    False,
    I64,
    Bool,
    StringType,
    BytesType,
    Unit,
    Identifier(String),
    Integer(i64),
    String(String),
    Bytes(Vec<u8>),
    LeftParen,
    RightParen,
    LeftBrace,
    RightBrace,
    LeftBracket,
    RightBracket,
    Comma,
    Colon,
    Semicolon,
    Dot,
    Arrow,
    FatArrow,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Equal,
    EqualEqual,
    Bang,
    BangEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    AndAnd,
    OrOr,
    Eof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    kind: TokenKind,
    span: Span,
}

struct Lexer<'a> {
    source: &'a str,
    offset: usize,
    line: usize,
    column: usize,
    tokens: Vec<Token>,
}

impl<'a> Lexer<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            offset: 0,
            line: 1,
            column: 1,
            tokens: Vec::new(),
        }
    }

    fn position(&self) -> Position {
        Position {
            offset: self.offset,
            line: self.line,
            column: self.column,
        }
    }

    fn current(&self) -> Option<char> {
        self.source.get(self.offset..)?.chars().next()
    }

    fn next(&self) -> Option<char> {
        let mut chars = self.source.get(self.offset..)?.chars();
        chars.next()?;
        chars.next()
    }

    fn bump(&mut self) -> Option<char> {
        let value = self.current()?;
        self.offset += value.len_utf8();
        if value == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(value)
    }

    fn push(&mut self, kind: TokenKind, start: Position) -> Result<(), Diagnostic> {
        if self.tokens.len() >= MAX_TOKENS {
            return Err(Diagnostic::error(
                "J0003",
                "token limit exceeded",
                Span {
                    start,
                    end: self.position(),
                },
            ));
        }
        self.tokens.push(Token {
            kind,
            span: Span {
                start,
                end: self.position(),
            },
        });
        Ok(())
    }

    fn lex(mut self) -> Result<Vec<Token>, DiagnosticReport> {
        if self.source.len() > MAX_SOURCE_BYTES {
            return Err(DiagnosticReport::rejected(
                "lex",
                vec![Diagnostic::error(
                    "J0001",
                    format!("source exceeds {MAX_SOURCE_BYTES} UTF-8 bytes"),
                    Span::default(),
                )],
            ));
        }
        while let Some(value) = self.current() {
            let start = self.position();
            let result = if value.is_whitespace() {
                self.bump();
                Ok(())
            } else if value == '/' && self.next() == Some('/') {
                self.bump();
                self.bump();
                while self.current().is_some_and(|ch| ch != '\n') {
                    self.bump();
                }
                Ok(())
            } else if value == '/' && self.next() == Some('*') {
                self.block_comment(start)
            } else if value.is_ascii_alphabetic() || value == '_' {
                self.identifier(start)
            } else if value.is_ascii_digit() {
                self.integer(start)
            } else if value == '"' {
                self.string(start)
            } else {
                self.symbol(start, value)
            };
            if let Err(error) = result {
                return Err(DiagnosticReport::rejected("lex", vec![error]));
            }
        }
        let position = self.position();
        self.tokens.push(Token {
            kind: TokenKind::Eof,
            span: Span {
                start: position,
                end: position,
            },
        });
        Ok(self.tokens)
    }

    fn identifier(&mut self, start: Position) -> Result<(), Diagnostic> {
        while self
            .current()
            .is_some_and(|value| value.is_ascii_alphanumeric() || value == '_')
        {
            self.bump();
        }
        let Some(text) = self.source.get(start.offset..self.offset) else {
            return Err(Diagnostic::error(
                "J0002",
                "invalid identifier span",
                Span::default(),
            ));
        };
        // A byte literal is the identifier `b` immediately followed by
        // a string body (J1 slice L02-c). Juxtaposed primaries are
        // invalid everywhere else in the grammar, so this merge can
        // never steal a variable reference.
        if text == "b" && self.current() == Some('"') {
            return self.byte_string(start);
        }
        let kind = match text {
            "module" => TokenKind::Module,
            "fn" => TokenKind::Fn,
            "effects" => TokenKind::Effects,
            "let" => TokenKind::Let,
            "return" => TokenKind::Return,
            "request" => TokenKind::Request,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            "i64" => TokenKind::I64,
            "bool" => TokenKind::Bool,
            "string" => TokenKind::StringType,
            "bytes" => TokenKind::BytesType,
            "unit" => TokenKind::Unit,
            _ => TokenKind::Identifier(text.to_owned()),
        };
        self.push(kind, start)
    }

    /// One byte-literal diagnostic (J1 slice L02-c) spanning from the
    /// literal's opening `b` to the current lexer position.
    fn byte_error(&self, code: &str, message: String, start: Position) -> Diagnostic {
        Diagnostic::error(
            code,
            message,
            Span {
                start,
                end: self.position(),
            },
        )
    }

    /// Scan one byte literal body (J1 slice L02-c) after the opening
    /// quote was seen: plain ASCII characters stand for their own byte
    /// values, the string escapes apply, and `\xNN` writes any other
    /// byte. Non-ASCII characters must be written as `\xNN` escapes.
    fn byte_string(&mut self, start: Position) -> Result<(), Diagnostic> {
        self.bump();
        let mut decoded: Vec<u8> = Vec::new();
        loop {
            let Some(value) = self.current() else {
                return Err(self.byte_error("J1079", "unterminated byte literal".into(), start));
            };
            if value == '"' {
                self.bump();
                break;
            }
            if value == '\n' || value == '\r' || value.is_control() {
                return Err(self.byte_error(
                    "J1083",
                    "byte literals cannot contain raw newlines or control characters".into(),
                    start,
                ));
            }
            if value == '\\' {
                self.bump();
                let Some(escaped) = self.bump() else {
                    return Err(self.byte_error(
                        "J1079",
                        "unterminated byte literal".into(),
                        start,
                    ));
                };
                match escaped {
                    'n' => decoded.push(b'\n'),
                    'r' => decoded.push(b'\r'),
                    't' => decoded.push(b'\t'),
                    '\\' => decoded.push(b'\\'),
                    '"' => decoded.push(b'"'),
                    'x' => decoded.push(self.byte_hex_escape(start)?),
                    _ => {
                        return Err(self.byte_error(
                            "J1080",
                            format!("unsupported byte escape: \\{escaped}"),
                            start,
                        ));
                    }
                }
            } else if !value.is_ascii() {
                return Err(self.byte_error(
                    "J1082",
                    "byte literals cannot contain non-ASCII characters; write the byte as a \\xNN escape".into(),
                    start,
                ));
            } else {
                decoded.push(value as u8);
                self.bump();
            }
        }
        self.push(TokenKind::Bytes(decoded), start)
    }

    /// Scan the two hexadecimal digits of one `\xNN` byte escape (J1
    /// slice L02-c) after the `x` was consumed.
    fn byte_hex_escape(&mut self, start: Position) -> Result<u8, Diagnostic> {
        let malformed = |lexer: &Self| {
            lexer.byte_error(
                "J1081",
                "malformed \\x escape in byte literal: expected two hexadecimal digits".into(),
                start,
            )
        };
        let (Some(high), Some(low)) = (self.bump(), self.bump()) else {
            return Err(malformed(self));
        };
        let (Some(high), Some(low)) = (high.to_digit(16), low.to_digit(16)) else {
            return Err(malformed(self));
        };
        // Both digits are 0..=15, so the value always fits a byte; the
        // fallible conversion keeps the path total regardless.
        u8::try_from(high * 16 + low).map_err(|_| malformed(self))
    }

    fn block_comment(&mut self, start: Position) -> Result<(), Diagnostic> {
        self.bump();
        self.bump();
        let mut depth = 1usize;
        while self.current().is_some() {
            if self.current() == Some('/') && self.next() == Some('*') {
                self.bump();
                self.bump();
                depth += 1;
            } else if self.current() == Some('*') && self.next() == Some('/') {
                self.bump();
                self.bump();
                depth -= 1;
                if depth == 0 {
                    return Ok(());
                }
            } else {
                self.bump();
            }
        }
        Err(Diagnostic::error(
            "J0012",
            "unterminated block comment",
            Span {
                start,
                end: self.position(),
            },
        ))
    }

    fn integer(&mut self, start: Position) -> Result<(), Diagnostic> {
        while self.current().is_some_and(|value| value.is_ascii_digit()) {
            self.bump();
        }
        let Some(text) = self.source.get(start.offset..self.offset) else {
            return Err(Diagnostic::error(
                "J0004",
                "invalid integer span",
                Span::default(),
            ));
        };
        let value = text.parse::<i64>().map_err(|_| {
            Diagnostic::error(
                "J0005",
                "integer literal is outside the i64 range",
                Span {
                    start,
                    end: self.position(),
                },
            )
        })?;
        self.push(TokenKind::Integer(value), start)
    }

    fn string(&mut self, start: Position) -> Result<(), Diagnostic> {
        self.bump();
        let mut decoded = String::new();
        loop {
            let Some(value) = self.current() else {
                return Err(Diagnostic::error(
                    "J0006",
                    "unterminated string literal",
                    Span {
                        start,
                        end: self.position(),
                    },
                ));
            };
            if value == '"' {
                self.bump();
                break;
            }
            if value == '\n' || value == '\r' {
                return Err(Diagnostic::error(
                    "J0007",
                    "string literals cannot contain raw newlines",
                    Span {
                        start,
                        end: self.position(),
                    },
                ));
            }
            if value == '\\' {
                self.bump();
                let Some(escaped) = self.bump() else {
                    return Err(Diagnostic::error(
                        "J0008",
                        "unterminated string escape",
                        Span {
                            start,
                            end: self.position(),
                        },
                    ));
                };
                decoded.push(match escaped {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '\\' => '\\',
                    '"' => '"',
                    _ => {
                        return Err(Diagnostic::error(
                            "J0009",
                            format!("unsupported string escape: \\{escaped}"),
                            Span {
                                start,
                                end: self.position(),
                            },
                        ));
                    }
                });
            } else if value.is_control() {
                return Err(Diagnostic::error(
                    "J0010",
                    "control character must be escaped",
                    Span {
                        start,
                        end: self.position(),
                    },
                ));
            } else {
                decoded.push(value);
                self.bump();
            }
        }
        self.push(TokenKind::String(decoded), start)
    }

    fn symbol(&mut self, start: Position, value: char) -> Result<(), Diagnostic> {
        self.bump();
        let kind = match (value, self.current()) {
            ('-', Some('>')) => {
                self.bump();
                TokenKind::Arrow
            }
            ('=', Some('=')) => {
                self.bump();
                TokenKind::EqualEqual
            }
            ('=', Some('>')) => {
                self.bump();
                TokenKind::FatArrow
            }
            ('!', Some('=')) => {
                self.bump();
                TokenKind::BangEqual
            }
            ('<', Some('=')) => {
                self.bump();
                TokenKind::LessEqual
            }
            ('>', Some('=')) => {
                self.bump();
                TokenKind::GreaterEqual
            }
            ('&', Some('&')) => {
                self.bump();
                TokenKind::AndAnd
            }
            ('|', Some('|')) => {
                self.bump();
                TokenKind::OrOr
            }
            ('(', _) => TokenKind::LeftParen,
            (')', _) => TokenKind::RightParen,
            ('{', _) => TokenKind::LeftBrace,
            ('}', _) => TokenKind::RightBrace,
            ('[', _) => TokenKind::LeftBracket,
            (']', _) => TokenKind::RightBracket,
            (',', _) => TokenKind::Comma,
            (':', _) => TokenKind::Colon,
            (';', _) => TokenKind::Semicolon,
            ('.', _) => TokenKind::Dot,
            ('+', _) => TokenKind::Plus,
            ('-', _) => TokenKind::Minus,
            ('*', _) => TokenKind::Star,
            ('/', _) => TokenKind::Slash,
            ('%', _) => TokenKind::Percent,
            ('=', _) => TokenKind::Equal,
            ('!', _) => TokenKind::Bang,
            ('<', _) => TokenKind::Less,
            ('>', _) => TokenKind::Greater,
            _ => {
                return Err(Diagnostic::error(
                    "J0011",
                    format!("unexpected character: {value}"),
                    Span {
                        start,
                        end: self.position(),
                    },
                ));
            }
        };
        self.push(kind, start)
    }
}

struct Parser {
    tokens: Vec<Token>,
    cursor: usize,
    /// Local names currently in scope, innermost last (J1 slice L01-d).
    ///
    /// The parser tracks parameters, `let` bindings and `match` bindings
    /// so member position can tell a field access on a local (`point.x`)
    /// from a variant construction (`Color.Red`): a local in scope wins.
    /// The checker re-derives the same scopes independently; the two can
    /// only disagree on programs the checker then rejects.
    scopes: Vec<HashSet<String>>,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            cursor: 0,
            scopes: Vec::new(),
        }
    }

    fn in_scope(&self, name: &str) -> bool {
        self.scopes.iter().rev().any(|scope| scope.contains(name))
    }

    fn bind_local(&mut self, name: &str) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_owned());
        }
    }

    fn current(&self) -> &Token {
        &self.tokens[self.cursor]
    }

    fn advance(&mut self) -> Token {
        let token = self.tokens[self.cursor].clone();
        if !matches!(token.kind, TokenKind::Eof) {
            self.cursor += 1;
        }
        token
    }

    fn is(&self, kind: &TokenKind) -> bool {
        std::mem::discriminant(&self.current().kind) == std::mem::discriminant(kind)
    }

    fn consume(&mut self, kind: &TokenKind) -> Option<Token> {
        self.is(kind).then(|| self.advance())
    }

    fn consume_contextual(&mut self, expected: &str) -> Option<Token> {
        if matches!(&self.current().kind, TokenKind::Identifier(value) if value == expected) {
            Some(self.advance())
        } else {
            None
        }
    }

    fn expect(
        &mut self,
        kind: &TokenKind,
        code: &'static str,
        message: &'static str,
    ) -> Result<Token, Diagnostic> {
        if self.is(kind) {
            Ok(self.advance())
        } else {
            Err(Diagnostic::error(code, message, self.current().span))
        }
    }

    fn identifier(
        &mut self,
        code: &'static str,
        message: &'static str,
    ) -> Result<(String, Span), Diagnostic> {
        let token = self.advance();
        if let TokenKind::Identifier(value) = token.kind {
            Ok((value, token.span))
        } else {
            Err(Diagnostic::error(code, message, token.span))
        }
    }

    fn parse(mut self) -> Result<Program, DiagnosticReport> {
        self.parse_program()
            .map_err(|error| DiagnosticReport::rejected("parse", vec![error]))
    }

    fn parse_program(&mut self) -> Result<Program, Diagnostic> {
        let start = self
            .expect(
                &TokenKind::Module,
                "J1001",
                "source must start with `module`",
            )?
            .span;
        let (module, _) = self.identifier("J1002", "expected module name")?;
        let information_flow = self.consume_contextual("flow").is_some();
        self.expect(
            &TokenKind::Semicolon,
            "J1003",
            "expected `;` after module name",
        )?;
        let mut enums = Vec::new();
        let mut records = Vec::new();
        let mut functions = Vec::new();
        while !self.is(&TokenKind::Eof) {
            // `enum` is a contextual keyword, like `flow` or `using`: it only
            // opens a declaration at module top level, so legacy programs may
            // keep using `enum` as an ordinary identifier everywhere else.
            // `record` (J1 slice L01-d) follows the same rule.
            if let Some(keyword) = self.consume_contextual("enum") {
                enums.push(self.enum_declaration(keyword.span)?);
            } else if let Some(keyword) = self.consume_contextual("record") {
                records.push(self.record_declaration(keyword.span)?);
            } else {
                functions.push(self.function()?);
            }
        }
        if functions.is_empty() {
            return Err(Diagnostic::error(
                "J1004",
                "module must declare at least one function",
                self.current().span,
            ));
        }
        Ok(Program {
            schema: "joan.ast.v0".to_owned(),
            module,
            enums,
            records,
            functions,
            information_flow,
            span: start.join(self.current().span),
        })
    }

    fn record_declaration(&mut self, start: Span) -> Result<RecordDeclaration, Diagnostic> {
        let (name, _) = self.identifier("J1053", "expected record name")?;
        self.expect(
            &TokenKind::LeftBrace,
            "J1054",
            "expected `{` after record name",
        )?;
        let mut fields = Vec::new();
        if !self.is(&TokenKind::RightBrace) {
            loop {
                let (field_name, field_start) =
                    self.identifier("J1055", "expected record field name")?;
                self.expect(
                    &TokenKind::Colon,
                    "J1056",
                    "expected `:` after record field name",
                )?;
                let (value_type, type_span) = self.value_type()?;
                fields.push(RecordField {
                    name: field_name,
                    value_type,
                    span: field_start.join(type_span),
                });
                if self.consume(&TokenKind::Comma).is_none() {
                    break;
                }
                if self.is(&TokenKind::RightBrace) {
                    break;
                }
            }
        }
        let end = self
            .expect(
                &TokenKind::RightBrace,
                "J1057",
                "expected `}` after record fields",
            )?
            .span;
        Ok(RecordDeclaration {
            name,
            fields,
            span: start.join(end),
        })
    }

    fn enum_declaration(&mut self, start: Span) -> Result<EnumDeclaration, Diagnostic> {
        let (name, _) = self.identifier("J1027", "expected enum name")?;
        self.expect(
            &TokenKind::LeftBrace,
            "J1028",
            "expected `{` after enum name",
        )?;
        let mut variants = Vec::new();
        if !self.is(&TokenKind::RightBrace) {
            loop {
                let (variant_name, _) = self.identifier("J1029", "expected variant name")?;
                variants.push(self.variant_payload(variant_name)?);
                if self.consume(&TokenKind::Comma).is_none() {
                    break;
                }
                if self.is(&TokenKind::RightBrace) {
                    break;
                }
            }
        }
        let end = self
            .expect(
                &TokenKind::RightBrace,
                "J1032",
                "expected `}` after enum variants",
            )?
            .span;
        Ok(EnumDeclaration {
            name,
            variants,
            span: start.join(end),
        })
    }

    /// Parse the optional payload type list after one variant name (J1 slice L01-b).
    ///
    /// `Circle(i64, bool)` declares two payload fields; `Circle()` normalizes
    /// to the unit form, exactly like a bare `Circle`.
    fn variant_payload(&mut self, name: String) -> Result<EnumVariant, Diagnostic> {
        if self.consume(&TokenKind::LeftParen).is_none() {
            return Ok(EnumVariant::Unit(name));
        }
        let mut payload = Vec::new();
        if !self.is(&TokenKind::RightParen) {
            loop {
                payload.push(self.value_type()?.0);
                if self.consume(&TokenKind::Comma).is_none() {
                    break;
                }
            }
        }
        self.expect(
            &TokenKind::RightParen,
            "J1033",
            "expected `)` after variant payload types",
        )?;
        if payload.is_empty() {
            Ok(EnumVariant::Unit(name))
        } else {
            Ok(EnumVariant::Payload { name, payload })
        }
    }

    fn function(&mut self) -> Result<Function, Diagnostic> {
        let start = self.expect(&TokenKind::Fn, "J1010", "expected `fn`")?.span;
        let (name, _) = self.identifier("J1011", "expected function name")?;
        self.expect(
            &TokenKind::LeftParen,
            "J1012",
            "expected `(` after function name",
        )?;
        let mut parameters = Vec::new();
        if !self.is(&TokenKind::RightParen) {
            loop {
                let (parameter_name, parameter_span) =
                    self.identifier("J1013", "expected parameter name")?;
                self.expect(
                    &TokenKind::Colon,
                    "J1014",
                    "expected `:` after parameter name",
                )?;
                let (value_type, type_span) = self.value_type()?;
                let information = self.information_label()?;
                parameters.push(Parameter {
                    name: parameter_name,
                    value_type,
                    information,
                    span: parameter_span.join(type_span),
                });
                if self.consume(&TokenKind::Comma).is_none() {
                    break;
                }
            }
        }
        self.expect(
            &TokenKind::RightParen,
            "J1015",
            "expected `)` after parameters",
        )?;
        self.expect(
            &TokenKind::Arrow,
            "J1016",
            "expected `->` before return type",
        )?;
        let (return_type, _) = self.value_type()?;
        let return_information = self.information_label()?;
        self.expect(
            &TokenKind::Effects,
            "J1017",
            "every function must declare `effects [...]`",
        )?;
        self.expect(
            &TokenKind::LeftBracket,
            "J1018",
            "expected `[` after `effects`",
        )?;
        let mut effects = Vec::new();
        if !self.is(&TokenKind::RightBracket) {
            loop {
                effects.push(self.identifier("J1019", "expected effect name")?.0);
                if self.consume(&TokenKind::Comma).is_none() {
                    break;
                }
            }
        }
        self.expect(
            &TokenKind::RightBracket,
            "J1020",
            "expected `]` after effect row",
        )?;
        let authorities = self.authority_parameters()?;
        self.scopes.push(
            parameters
                .iter()
                .map(|parameter| parameter.name.clone())
                .collect(),
        );
        let (body, body_span) = self.block()?;
        self.scopes.pop();
        Ok(Function {
            name,
            parameters,
            return_type,
            return_information,
            effects,
            authorities,
            body,
            span: start.join(body_span),
        })
    }

    fn authority_parameters(&mut self) -> Result<Option<Vec<AuthorityParameter>>, Diagnostic> {
        if self.consume_contextual("authorities").is_some() {
            self.expect(
                &TokenKind::LeftBracket,
                "J1022",
                "expected `[` after `authorities`",
            )?;
            let mut authorities = Vec::new();
            if !self.is(&TokenKind::RightBracket) {
                loop {
                    let (authority_name, authority_span) =
                        self.identifier("J1023", "expected authority slot name")?;
                    self.expect(
                        &TokenKind::Colon,
                        "J1024",
                        "expected `:` after authority slot name",
                    )?;
                    let (effect, effect_span) =
                        self.identifier("J1025", "expected authority effect name")?;
                    authorities.push(AuthorityParameter {
                        name: authority_name,
                        effect,
                        span: authority_span.join(effect_span),
                    });
                    if self.consume(&TokenKind::Comma).is_none() {
                        break;
                    }
                }
            }
            self.expect(
                &TokenKind::RightBracket,
                "J1026",
                "expected `]` after authority slots",
            )?;
            Ok(Some(authorities))
        } else {
            Ok(None)
        }
    }

    fn value_type(&mut self) -> Result<(Type, Span), Diagnostic> {
        let token = self.advance();
        let value_type = match token.kind {
            TokenKind::I64 => Type::I64,
            TokenKind::Bool => Type::Bool,
            TokenKind::StringType => Type::String,
            TokenKind::BytesType => Type::Bytes,
            TokenKind::Unit => Type::Unit,
            TokenKind::Identifier(name) => {
                // Contextual type keywords (J1 slices L02-b/L02-d/
                // L02-e): `slice`, `map` and `set` open their type only
                // when `[` follows immediately; a bare name stays an
                // ordinary declared type name.
                if self.is(&TokenKind::LeftBracket) {
                    match name.as_str() {
                        "slice" => return self.slice_type(token.span),
                        "map" => return self.map_type(token.span),
                        "set" => return self.set_type(token.span),
                        _ => {}
                    }
                }
                Type::Named(name)
            }
            TokenKind::LeftParen => {
                // A parenthesized type (J1 slice L01-e): `(T)` is just `T`;
                // a comma makes it a tuple type `(T, U, ...)`. A trailing
                // comma is accepted, matching declarations.
                let (first, _) = self.value_type()?;
                if self.consume(&TokenKind::Comma).is_none() {
                    let end = self
                        .expect(
                            &TokenKind::RightParen,
                            "J1066",
                            "expected `)` after parenthesized type",
                        )?
                        .span;
                    return Ok((first, token.span.join(end)));
                }
                let mut elements = vec![first];
                loop {
                    if self.is(&TokenKind::RightParen) {
                        break;
                    }
                    elements.push(self.value_type()?.0);
                    if self.consume(&TokenKind::Comma).is_none() {
                        break;
                    }
                }
                let end = self
                    .expect(
                        &TokenKind::RightParen,
                        "J1066",
                        "expected `)` after tuple type elements",
                    )?
                    .span;
                if elements.len() < 2 {
                    return Err(Diagnostic::error(
                        "J1067",
                        "tuple type requires at least two element types",
                        token.span.join(end),
                    ));
                }
                return Ok((Type::Tuple(elements), token.span.join(end)));
            }
            TokenKind::LeftBracket => return self.array_type(token.span),
            _ => {
                return Err(Diagnostic::error(
                    "J1021",
                    "expected type: i64, bool, string, bytes, unit, a declared type name, a tuple type, an array type, a slice type, a map type, or a set type",
                    token.span,
                ));
            }
        };
        Ok((value_type, token.span))
    }

    /// Parse a fixed array type (J1 slice L02-a) whose `[` was just
    /// consumed: the element type, `;`, the length literal and `]`.
    /// The length bound itself (1..=64) is the checker's call
    /// (J2098), since the parser cannot see every position the type
    /// appears in.
    fn array_type(&mut self, start: Span) -> Result<(Type, Span), Diagnostic> {
        let (element, _) = self.value_type()?;
        self.expect(
            &TokenKind::Semicolon,
            "J1069",
            "expected `;` between array element type and length",
        )?;
        let length_token = self.advance();
        let TokenKind::Integer(raw_length) = length_token.kind else {
            return Err(Diagnostic::error(
                "J1070",
                "array type length must be a non-negative integer literal",
                length_token.span,
            ));
        };
        let length = usize::try_from(raw_length).map_err(|_| {
            Diagnostic::error(
                "J1070",
                "array type length must be a non-negative integer literal",
                length_token.span,
            )
        })?;
        let end = self
            .expect(
                &TokenKind::RightBracket,
                "J1071",
                "expected `]` after array type",
            )?
            .span;
        Ok((
            Type::Array {
                element: Box::new(element),
                length,
            },
            start.join(end),
        ))
    }

    /// Parse the rest of a slice type (J1 slice L02-b) after the contextual
    /// `slice` name, with `[` as the current token: the element type, `;`,
    /// the maximum length literal and `]`. The maximum length bound itself
    /// (1..=64) is the checker's call (J2102), as for arrays.
    fn slice_type(&mut self, start: Span) -> Result<(Type, Span), Diagnostic> {
        self.advance();
        let (element, _) = self.value_type()?;
        self.expect(
            &TokenKind::Semicolon,
            "J1073",
            "expected `;` between slice element type and maximum length",
        )?;
        let length_token = self.advance();
        let TokenKind::Integer(raw_length) = length_token.kind else {
            return Err(Diagnostic::error(
                "J1074",
                "slice type maximum length must be a non-negative integer literal",
                length_token.span,
            ));
        };
        let max_length = usize::try_from(raw_length).map_err(|_| {
            Diagnostic::error(
                "J1074",
                "slice type maximum length must be a non-negative integer literal",
                length_token.span,
            )
        })?;
        let end = self
            .expect(
                &TokenKind::RightBracket,
                "J1075",
                "expected `]` after slice type",
            )?
            .span;
        Ok((
            Type::Slice {
                element: Box::new(element),
                max_length,
            },
            start.join(end),
        ))
    }

    /// Parse the rest of a map type (J1 slice L02-d) after the contextual
    /// `map` name, with `[` as the current token: the key type, `;`, the
    /// value type, `;`, the capacity literal and `]`. The capacity bound
    /// itself (1..=64) and the permitted key types are the checker's call
    /// (J2110/J2113), as for arrays and slices.
    fn map_type(&mut self, start: Span) -> Result<(Type, Span), Diagnostic> {
        self.advance();
        let (key, _) = self.value_type()?;
        self.expect(&TokenKind::Semicolon, "J1086", "expected `;` in map type")?;
        let (value, _) = self.value_type()?;
        self.expect(&TokenKind::Semicolon, "J1086", "expected `;` in map type")?;
        let capacity_token = self.advance();
        let TokenKind::Integer(raw_capacity) = capacity_token.kind else {
            return Err(Diagnostic::error(
                "J1087",
                "map type capacity must be a non-negative integer literal",
                capacity_token.span,
            ));
        };
        let capacity = usize::try_from(raw_capacity).map_err(|_| {
            Diagnostic::error(
                "J1087",
                "map type capacity must be a non-negative integer literal",
                capacity_token.span,
            )
        })?;
        let end = self
            .expect(
                &TokenKind::RightBracket,
                "J1088",
                "expected `]` after map type",
            )?
            .span;
        Ok((
            Type::Map {
                key: Box::new(key),
                value: Box::new(value),
                capacity,
            },
            start.join(end),
        ))
    }

    /// Parse the rest of a set type (J1 slice L02-e) after the
    /// contextual `set` name, with `[` as the current token: the
    /// element type, `;`, the capacity literal and `]`. The capacity
    /// bound itself (1..=64) and the permitted element types are the
    /// checker's call (J2117/J2119), as for maps.
    fn set_type(&mut self, start: Span) -> Result<(Type, Span), Diagnostic> {
        self.advance();
        let (element, _) = self.value_type()?;
        self.expect(&TokenKind::Semicolon, "J1104", "expected `;` in set type")?;
        let capacity_token = self.advance();
        let TokenKind::Integer(raw_capacity) = capacity_token.kind else {
            return Err(Diagnostic::error(
                "J1105",
                "set type capacity must be a non-negative integer literal",
                capacity_token.span,
            ));
        };
        let capacity = usize::try_from(raw_capacity).map_err(|_| {
            Diagnostic::error(
                "J1105",
                "set type capacity must be a non-negative integer literal",
                capacity_token.span,
            )
        })?;
        let end = self
            .expect(
                &TokenKind::RightBracket,
                "J1106",
                "expected `]` after set type",
            )?
            .span;
        Ok((
            Type::Set {
                element: Box::new(element),
                capacity,
            },
            start.join(end),
        ))
    }

    fn information_label(&mut self) -> Result<Option<InformationLabel>, Diagnostic> {
        if self.consume_contextual("flow").is_none() {
            return Ok(None);
        }
        self.expect(
            &TokenKind::LeftBracket,
            "J1090",
            "expected `[` after `flow`",
        )?;
        let (class, class_span) =
            self.identifier("J1091", "expected information class: public or secret")?;
        let label = match class.as_str() {
            "public" => InformationLabel::Public,
            "secret" => {
                self.expect(
                    &TokenKind::Comma,
                    "J1092",
                    "expected `, tenant:<name>, purpose:<name>` after `secret`",
                )?;
                self.expect_contextual("tenant", "J1093", "expected `tenant` in secret label")?;
                self.expect(&TokenKind::Colon, "J1094", "expected `:` after `tenant`")?;
                let tenant = self.identifier("J1095", "expected tenant name")?.0;
                self.expect(
                    &TokenKind::Comma,
                    "J1096",
                    "expected `,` before secret purpose",
                )?;
                self.expect_contextual("purpose", "J1097", "expected `purpose` in secret label")?;
                self.expect(&TokenKind::Colon, "J1098", "expected `:` after `purpose`")?;
                let purpose = self.identifier("J1099", "expected purpose name")?.0;
                InformationLabel::Secret { tenant, purpose }
            }
            _ => {
                return Err(Diagnostic::error(
                    "J1091",
                    "expected information class: public or secret",
                    class_span,
                ));
            }
        };
        self.expect(
            &TokenKind::RightBracket,
            "J1100",
            "expected `]` after information label",
        )?;
        Ok(Some(label))
    }

    fn expect_contextual(
        &mut self,
        expected: &'static str,
        code: &'static str,
        message: &'static str,
    ) -> Result<Token, Diagnostic> {
        self.consume_contextual(expected)
            .ok_or_else(|| Diagnostic::error(code, message, self.current().span))
    }

    fn block(&mut self) -> Result<(Vec<Statement>, Span), Diagnostic> {
        let start = self
            .expect(&TokenKind::LeftBrace, "J1030", "expected `{`")?
            .span;
        let mut statements = Vec::new();
        while !self.is(&TokenKind::RightBrace) {
            if self.is(&TokenKind::Eof) {
                return Err(Diagnostic::error(
                    "J1031",
                    "unterminated function body",
                    start,
                ));
            }
            statements.push(self.statement()?);
        }
        let end = self.advance().span;
        Ok((statements, start.join(end)))
    }

    fn statement(&mut self) -> Result<Statement, Diagnostic> {
        if self.is(&TokenKind::Let) {
            return self.let_statement();
        }
        if self.is(&TokenKind::Return) {
            return self.return_statement();
        }
        if self.is(&TokenKind::Request) {
            return self.request_statement();
        }
        let expression = self.expression()?;
        let span = expression.span().join(
            self.expect(
                &TokenKind::Semicolon,
                "J1040",
                "expected `;` after expression",
            )?
            .span,
        );
        Ok(Statement::Expression { expression, span })
    }

    fn let_statement(&mut self) -> Result<Statement, Diagnostic> {
        let start = self.advance().span;
        let (name, _) = self.identifier("J1041", "expected local name")?;
        self.expect(&TokenKind::Colon, "J1042", "expected `:` after local name")?;
        let (value_type, _) = self.value_type()?;
        let information = self.information_label()?;
        self.expect(
            &TokenKind::Equal,
            "J1043",
            "expected `=` before initializer",
        )?;
        let value = self.expression()?;
        // The new local enters scope only after its initializer, mirroring
        // the checker: an initializer mentioning the same name sees the
        // outer binding, if any.
        self.bind_local(&name);
        let end = self
            .expect(
                &TokenKind::Semicolon,
                "J1044",
                "expected `;` after local binding",
            )?
            .span;
        Ok(Statement::Let {
            name,
            value_type,
            information,
            value,
            span: start.join(end),
        })
    }

    fn return_statement(&mut self) -> Result<Statement, Diagnostic> {
        let start = self.advance().span;
        let value = if self.is(&TokenKind::Semicolon) {
            None
        } else {
            Some(self.expression()?)
        };
        let end = self
            .expect(&TokenKind::Semicolon, "J1045", "expected `;` after return")?
            .span;
        Ok(Statement::Return {
            value,
            span: start.join(end),
        })
    }

    fn request_statement(&mut self) -> Result<Statement, Diagnostic> {
        let start = self.advance().span;
        let (effect, _) = self.identifier("J1046", "expected requested effect name")?;
        let (arguments, call_span) = self.arguments()?;
        let authority = if self.consume_contextual("using").is_some() {
            Some(
                self.identifier("J1048", "expected authority slot after `using`")?
                    .0,
            )
        } else {
            None
        };
        let information = self.information_label()?;
        let end = self
            .expect(
                &TokenKind::Semicolon,
                "J1047",
                "expected `;` after effect request",
            )?
            .span;
        Ok(Statement::Request {
            effect,
            authority,
            information,
            arguments,
            span: start.join(call_span).join(end),
        })
    }

    fn expression(&mut self) -> Result<Expression, Diagnostic> {
        self.or()
    }

    fn or(&mut self) -> Result<Expression, Diagnostic> {
        let mut expression = self.and()?;
        while self.consume(&TokenKind::OrOr).is_some() {
            let right = self.and()?;
            let span = expression.span().join(right.span());
            expression = Expression::Binary {
                operator: BinaryOperator::Or,
                left: Box::new(expression),
                right: Box::new(right),
                span,
            };
        }
        Ok(expression)
    }

    fn and(&mut self) -> Result<Expression, Diagnostic> {
        let mut expression = self.equality()?;
        while self.consume(&TokenKind::AndAnd).is_some() {
            let right = self.equality()?;
            let span = expression.span().join(right.span());
            expression = Expression::Binary {
                operator: BinaryOperator::And,
                left: Box::new(expression),
                right: Box::new(right),
                span,
            };
        }
        Ok(expression)
    }

    fn equality(&mut self) -> Result<Expression, Diagnostic> {
        let mut expression = self.comparison()?;
        loop {
            let operator = if self.consume(&TokenKind::EqualEqual).is_some() {
                Some(BinaryOperator::Equal)
            } else if self.consume(&TokenKind::BangEqual).is_some() {
                Some(BinaryOperator::NotEqual)
            } else {
                None
            };
            let Some(operator) = operator else { break };
            let right = self.comparison()?;
            let span = expression.span().join(right.span());
            expression = Expression::Binary {
                operator,
                left: Box::new(expression),
                right: Box::new(right),
                span,
            };
        }
        Ok(expression)
    }

    fn comparison(&mut self) -> Result<Expression, Diagnostic> {
        let mut expression = self.term()?;
        loop {
            let operator = if self.consume(&TokenKind::Less).is_some() {
                Some(BinaryOperator::Less)
            } else if self.consume(&TokenKind::LessEqual).is_some() {
                Some(BinaryOperator::LessEqual)
            } else if self.consume(&TokenKind::Greater).is_some() {
                Some(BinaryOperator::Greater)
            } else if self.consume(&TokenKind::GreaterEqual).is_some() {
                Some(BinaryOperator::GreaterEqual)
            } else {
                None
            };
            let Some(operator) = operator else { break };
            let right = self.term()?;
            let span = expression.span().join(right.span());
            expression = Expression::Binary {
                operator,
                left: Box::new(expression),
                right: Box::new(right),
                span,
            };
        }
        Ok(expression)
    }

    fn term(&mut self) -> Result<Expression, Diagnostic> {
        let mut expression = self.factor()?;
        loop {
            let operator = if self.consume(&TokenKind::Plus).is_some() {
                Some(BinaryOperator::Add)
            } else if self.consume(&TokenKind::Minus).is_some() {
                Some(BinaryOperator::Subtract)
            } else {
                None
            };
            let Some(operator) = operator else { break };
            let right = self.factor()?;
            let span = expression.span().join(right.span());
            expression = Expression::Binary {
                operator,
                left: Box::new(expression),
                right: Box::new(right),
                span,
            };
        }
        Ok(expression)
    }

    fn factor(&mut self) -> Result<Expression, Diagnostic> {
        let mut expression = self.unary()?;
        loop {
            let operator = if self.consume(&TokenKind::Star).is_some() {
                Some(BinaryOperator::Multiply)
            } else if self.consume(&TokenKind::Slash).is_some() {
                Some(BinaryOperator::Divide)
            } else if self.consume(&TokenKind::Percent).is_some() {
                Some(BinaryOperator::Remainder)
            } else {
                None
            };
            let Some(operator) = operator else { break };
            let right = self.unary()?;
            let span = expression.span().join(right.span());
            expression = Expression::Binary {
                operator,
                left: Box::new(expression),
                right: Box::new(right),
                span,
            };
        }
        Ok(expression)
    }

    fn unary(&mut self) -> Result<Expression, Diagnostic> {
        let operator = if let Some(token) = self.consume(&TokenKind::Minus) {
            Some((UnaryOperator::Negate, token.span))
        } else {
            self.consume(&TokenKind::Bang)
                .map(|token| (UnaryOperator::Not, token.span))
        };
        if let Some((operator, start)) = operator {
            let operand = self.unary()?;
            let span = start.join(operand.span());
            Ok(Expression::Unary {
                operator,
                operand: Box::new(operand),
                span,
            })
        } else {
            self.primary()
        }
    }

    fn primary(&mut self) -> Result<Expression, Diagnostic> {
        let mut expression = self.primary_atom()?;
        // Postfix field access (J1 slice L01-d): `.field` projects one
        // field of a record value and composes with every primary form —
        // a variable, a call result, a construction, a parenthesized
        // expression or a `match` result — and with itself (`a.b.c`).
        // Postfix tuple access (J1 slice L01-e) shares the dot: `.0`
        // projects one element of a tuple value and composes the same
        // way (`pair.0`, `(f()).1`, `record_field.0` via `a.b.0`).
        // Postfix index access (J1 slice L02-a) shares the loop: `[expr]`
        // reads one element of an array value through a dynamic `i64`
        // index and composes with both dot forms (`a.b[0].1`, `a[i][j]`).
        loop {
            if self.is(&TokenKind::Dot) {
                self.advance();
                let token = self.advance();
                let span = expression.span().join(token.span);
                expression = match token.kind {
                    TokenKind::Identifier(field) => Expression::FieldAccess {
                        base: Box::new(expression),
                        field,
                        span,
                    },
                    TokenKind::Integer(index) => {
                        let index = usize::try_from(index).map_err(|_| {
                            Diagnostic::error("J1063", "tuple index is out of range", token.span)
                        })?;
                        Expression::TupleAccess {
                            base: Box::new(expression),
                            index,
                            span,
                        }
                    }
                    _ => {
                        return Err(Diagnostic::error(
                            "J1063",
                            "expected field name or tuple index after `.`",
                            token.span,
                        ));
                    }
                };
            } else if self.is(&TokenKind::LeftBracket) {
                self.advance();
                let index = self.expression()?;
                let end = self
                    .expect(
                        &TokenKind::RightBracket,
                        "J1072",
                        "expected `]` after index expression",
                    )?
                    .span;
                let span = expression.span().join(end);
                expression = Expression::IndexAccess {
                    base: Box::new(expression),
                    index: Box::new(index),
                    span,
                };
            } else {
                break;
            }
        }
        Ok(expression)
    }

    /// Try to read a conditional expression at the current token
    /// (J1 slice L03-a). `if` is a contextual keyword in primary
    /// position: it opens a conditional only when no local named
    /// `if` is in scope and a complete condition expression is
    /// immediately followed by `{`. The tentative parse is
    /// side-effect free (the parser state is just a cursor and a
    /// scope stack, both restored on fallback), so a legacy variable
    /// or function named `if` falls back to the ordinary primary
    /// path unchanged; a local named `if` shadows the keyword
    /// outright, the `slice`/`len` guard.
    fn if_expression(&mut self) -> Result<Option<Expression>, Diagnostic> {
        if !matches!(&self.current().kind, TokenKind::Identifier(value) if value == "if")
            || self.in_scope("if")
        {
            return Ok(None);
        }
        let saved = self.cursor;
        let saved_scopes = self.scopes.clone();
        let start = self.advance().span;
        if let Ok(condition) = self.expression()
            && self.is(&TokenKind::LeftBrace)
        {
            return self.if_branches(condition, start).map(Some);
        }
        self.cursor = saved;
        self.scopes = saved_scopes;
        Ok(None)
    }

    /// Try to read a fuel-bounded loop at the current token
    /// (J1 slice L03-b). `while` is a contextual keyword in primary
    /// position: it opens a loop only when no local named `while`
    /// is in scope and a complete condition expression is
    /// immediately followed by the `fuel` clause or by `{` (the
    /// missing-fuel shape, which commits so it can be rejected
    /// with its own diagnostic instead of falling back). The
    /// tentative parse is side-effect free (the parser state is
    /// just a cursor and a scope stack, both restored on
    /// fallback), so a legacy variable or function named `while`
    /// falls back to the ordinary primary path unchanged; a local
    /// named `while` shadows the keyword outright, the
    /// `slice`/`len` guard.
    fn while_expression(&mut self) -> Result<Option<Expression>, Diagnostic> {
        if !matches!(&self.current().kind, TokenKind::Identifier(value) if value == "while")
            || self.in_scope("while")
        {
            return Ok(None);
        }
        let saved = self.cursor;
        let saved_scopes = self.scopes.clone();
        let start = self.advance().span;
        if let Ok(condition) = self.expression() {
            if matches!(&self.current().kind, TokenKind::Identifier(value) if value == "fuel") {
                self.advance();
                return self.while_body(condition, start).map(Some);
            }
            if self.is(&TokenKind::LeftBrace) {
                return Err(Diagnostic::error(
                    "J1111",
                    "expected `fuel` after while condition",
                    self.current().span,
                ));
            }
        }
        self.cursor = saved;
        self.scopes = saved_scopes;
        Ok(None)
    }

    /// Read the fuel budget and the braced body of a committed
    /// `while` loop whose condition has already been read.
    fn while_body(&mut self, condition: Expression, start: Span) -> Result<Expression, Diagnostic> {
        let fuel_token = self.advance();
        let TokenKind::Integer(value) = fuel_token.kind else {
            return Err(Diagnostic::error(
                "J1112",
                "expected fuel budget after `fuel` in while loop",
                fuel_token.span,
            ));
        };
        let fuel = u64::try_from(value).map_err(|_| {
            Diagnostic::error(
                "J1112",
                "expected fuel budget after `fuel` in while loop",
                fuel_token.span,
            )
        })?;
        self.expect(
            &TokenKind::LeftBrace,
            "J1113",
            "expected `{` after while fuel budget",
        )?;
        let body = self.expression()?;
        let end = self
            .expect(
                &TokenKind::RightBrace,
                "J1114",
                "expected `}` after while body",
            )?
            .span;
        Ok(Expression::While {
            condition: Box::new(condition),
            fuel,
            body: Box::new(body),
            span: start.join(end),
        })
    }

    /// Try to read a collection iteration at the current token
    /// (J1 slice L03-c). `for` is a contextual keyword in primary
    /// position: it opens an iteration only when no local named
    /// `for` is in scope and the tokens ahead are exactly an
    /// identifier (the iteration variable) and the contextual
    /// word `in`. The peek at those two tokens consumes nothing,
    /// so a legacy variable, call or construction named `for`
    /// falls back to the ordinary primary path unchanged; a
    /// local named `for` shadows the keyword outright, the
    /// `slice`/`len` guard. Once `in` is consumed the parse is
    /// committed: the collection expression, `{`, the body read
    /// with the iteration variable pushed as a scope name (the
    /// match-binding precedent), and `}`. The variable is not
    /// in scope in the collection expression.
    fn for_expression(&mut self) -> Result<Option<Expression>, Diagnostic> {
        if !matches!(&self.current().kind, TokenKind::Identifier(value) if value == "for")
            || self.in_scope("for")
        {
            return Ok(None);
        }
        let variable = match self.tokens.get(self.cursor + 1).map(|token| &token.kind) {
            Some(TokenKind::Identifier(name)) => name.clone(),
            _ => return Ok(None),
        };
        if !matches!(
            self.tokens.get(self.cursor + 2).map(|token| &token.kind),
            Some(TokenKind::Identifier(value)) if value == "in"
        ) {
            return Ok(None);
        }
        let start = self.advance().span;
        self.advance();
        self.advance();
        let collection = self.expression()?;
        self.expect(
            &TokenKind::LeftBrace,
            "J1115",
            "expected `{` after for collection",
        )?;
        let mut scope = HashSet::new();
        scope.insert(variable.clone());
        self.scopes.push(scope);
        let body = self.expression()?;
        self.scopes.pop();
        let end = self
            .expect(
                &TokenKind::RightBrace,
                "J1116",
                "expected `}` after for body",
            )?
            .span;
        Ok(Some(Expression::For {
            variable,
            collection: Box::new(collection),
            body: Box::new(body),
            span: start.join(end),
        }))
    }

    /// Try to read a loop exit at the current token (J1 slice
    /// L03-d). `break` and `continue` are contextual keywords in
    /// primary position: the bare word is the exit form only when
    /// no local of that name is in scope and the next token does
    /// not continue a legacy primary — `(` (a call), `{` (record
    /// construction), `.` (variant construction or field access)
    /// or `[` (index access). The peek consumes nothing, so a
    /// legacy variable, function, record or enum named `break` or
    /// `continue` falls back to the ordinary identifier path
    /// unchanged; a local of that name shadows the keyword
    /// outright, the `slice`/`len` guard. The forms are bare
    /// primaries with nothing to malform, so this slice assigns
    /// no parse diagnostics: every defect is a placement defect
    /// and placement is the checker's (J2128–J2131).
    fn exit_expression(&mut self) -> Option<Expression> {
        let TokenKind::Identifier(name) = &self.current().kind else {
            return None;
        };
        if name != "break" && name != "continue" {
            return None;
        }
        if self.in_scope(name) {
            return None;
        }
        if matches!(
            self.tokens.get(self.cursor + 1).map(|token| &token.kind),
            Some(
                TokenKind::LeftParen
                    | TokenKind::LeftBrace
                    | TokenKind::Dot
                    | TokenKind::LeftBracket
            )
        ) {
            return None;
        }
        let is_break = name == "break";
        let token = self.advance();
        Some(if is_break {
            Expression::Break { span: token.span }
        } else {
            Expression::Continue { span: token.span }
        })
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the primary dispatcher reads as one flat sequence of contextual forms"
    )]
    fn primary_atom(&mut self) -> Result<Expression, Diagnostic> {
        if let Some(conditional) = self.if_expression()? {
            return Ok(conditional);
        }
        if let Some(loop_expression) = self.while_expression()? {
            return Ok(loop_expression);
        }
        if let Some(iteration) = self.for_expression()? {
            return Ok(iteration);
        }
        if let Some(exit) = self.exit_expression() {
            return Ok(exit);
        }
        // `match` is a contextual keyword in primary position (J1 slice
        // L01-c): it opens a match expression only when a complete scrutinee
        // expression is immediately followed by `{`. The tentative parse is
        // side-effect free (the parser state is just a cursor), so a legacy
        // variable, call or variant construction named `match` falls back to
        // the ordinary primary path unchanged.
        if matches!(&self.current().kind, TokenKind::Identifier(value) if value == "match") {
            let saved = self.cursor;
            let start = self.advance().span;
            if let Ok(scrutinee) = self.expression()
                && self.is(&TokenKind::LeftBrace)
            {
                return self.match_arms(scrutinee, start);
            }
            self.cursor = saved;
        }
        let token = self.advance();
        match token.kind {
            TokenKind::Integer(value) => Ok(Expression::Integer {
                value,
                span: token.span,
            }),
            TokenKind::True => Ok(Expression::Boolean {
                value: true,
                span: token.span,
            }),
            TokenKind::False => Ok(Expression::Boolean {
                value: false,
                span: token.span,
            }),
            TokenKind::String(value) => Ok(Expression::String {
                value,
                span: token.span,
            }),
            TokenKind::Bytes(value) => Ok(Expression::BytesLiteral {
                value,
                span: token.span,
            }),
            // The bytes/text conversions (J1 slice L02-c) are written
            // with the target type's keyword in primary position:
            // `bytes(text)` encodes and `string(data)` decodes.
            TokenKind::BytesType => self.conversion_primary(token.span, true),
            TokenKind::StringType => self.conversion_primary(token.span, false),
            TokenKind::Identifier(name) => {
                // `slice` and `len` are contextual keywords in primary
                // position (J1 slice L02-b): `slice(base, length)` is the
                // slice construction and `len(base)` the slice length
                // operation, but only when the name is not a local in
                // scope — a local binding shadows the keyword, mirroring
                // record construction, and the form then parses as an
                // ordinary call the checker rejects on its own terms.
                if (name == "slice" || name == "len" || name == "contains")
                    && !self.in_scope(&name)
                    && self.is(&TokenKind::LeftParen)
                {
                    if name == "slice" {
                        self.slice_construction(token.span)
                    } else if name == "len" {
                        self.slice_length(token.span)
                    } else {
                        self.map_contains(token.span)
                    }
                } else if self.is(&TokenKind::LeftParen) {
                    let (arguments, end) = self.arguments()?;
                    Ok(Expression::Call {
                        function: name,
                        arguments,
                        span: token.span.join(end),
                    })
                } else if !self.in_scope(&name) && self.is(&TokenKind::LeftBrace) {
                    // A record construction (J1 slice L01-d). A name that
                    // is a local in scope is a variable instead, so a
                    // `match` scrutinee or block is never stolen; whether
                    // the name declares a record is the checker's call
                    // (J2089).
                    self.record_construction(name, token.span)
                } else if !self.in_scope(&name) && self.consume(&TokenKind::Dot).is_some() {
                    let (variant, variant_span) =
                        self.identifier("J1052", "expected variant name after `.`")?;
                    if self.is(&TokenKind::LeftParen) {
                        let (arguments, end) = self.arguments()?;
                        Ok(Expression::Variant {
                            enum_name: name,
                            variant,
                            arguments,
                            span: token.span.join(end),
                        })
                    } else {
                        Ok(Expression::Variant {
                            enum_name: name,
                            variant,
                            arguments: Vec::new(),
                            span: token.span.join(variant_span),
                        })
                    }
                } else {
                    Ok(Expression::Variable {
                        name,
                        span: token.span,
                    })
                }
            }
            TokenKind::LeftParen => self.parenthesized(token.span),
            TokenKind::LeftBracket => self.array_literal(token.span),
            TokenKind::LeftBrace => self.brace_literal(token.span),
            _ => Err(Diagnostic::error(
                "J1051",
                "expected expression",
                token.span,
            )),
        }
    }

    /// Parse an array literal whose opening `[` is already consumed
    /// (J1 slice L02-a): elements are comma-separated expressions and a
    /// trailing comma is accepted, matching declarations. The empty
    /// literal parses; the checker rejects element counts outside
    /// 1..=64 (J2098), because an empty literal has no element type to
    /// infer.
    fn array_literal(&mut self, start: Span) -> Result<Expression, Diagnostic> {
        let mut elements = Vec::new();
        if !self.is(&TokenKind::RightBracket) {
            loop {
                elements.push(self.expression()?);
                if self.consume(&TokenKind::Comma).is_none() {
                    break;
                }
                if self.is(&TokenKind::RightBracket) {
                    break;
                }
            }
        }
        let end = self
            .expect(
                &TokenKind::RightBracket,
                "J1068",
                "expected `]` after array literal elements",
            )?
            .span;
        Ok(Expression::ArrayLiteral {
            elements,
            span: start.join(end),
        })
    }

    /// Parse a slice construction whose keyword `slice` is already
    /// consumed and whose current token is the opening `(` (J1 slice
    /// L02-b): `slice(base, length)` builds the slice holding the
    /// first `length` elements of the array or slice base. Whether
    /// the base is an array or a slice and the length an `i64` is the
    /// checker's call (J2103/J2104); whether the length fits is a
    /// run-time check.
    fn slice_construction(&mut self, start: Span) -> Result<Expression, Diagnostic> {
        self.advance();
        let base = self.expression()?;
        self.expect(
            &TokenKind::Comma,
            "J1076",
            "expected `,` between slice construction base and length",
        )?;
        let length = self.expression()?;
        let end = self
            .expect(
                &TokenKind::RightParen,
                "J1077",
                "expected `)` after slice construction",
            )?
            .span;
        Ok(Expression::SliceConstruction {
            base: Box::new(base),
            length: Box::new(length),
            span: start.join(end),
        })
    }

    /// Parse one bytes/text conversion in primary position (J1 slice
    /// L02-c) whose target-type keyword is already consumed: with the
    /// opening `(` the conversion form applies; a bare keyword
    /// without the argument list is not an expression, exactly as
    /// before for `string`.
    fn conversion_primary(&mut self, start: Span, encode: bool) -> Result<Expression, Diagnostic> {
        if !self.is(&TokenKind::LeftParen) {
            return Err(Diagnostic::error("J1051", "expected expression", start));
        }
        if encode {
            self.bytes_encode(start)
        } else {
            self.text_decode(start)
        }
    }

    /// Parse an encode conversion whose keyword `bytes` is already
    /// consumed and whose current token is the opening `(` (J1 slice
    /// L02-c): `bytes(text)` encodes a string value to its UTF-8
    /// bytes. Whether the argument is a string is the checker's call
    /// (J2108).
    fn bytes_encode(&mut self, start: Span) -> Result<Expression, Diagnostic> {
        self.advance();
        let text = self.expression()?;
        let end = self
            .expect(
                &TokenKind::RightParen,
                "J1084",
                "expected `)` after `bytes` conversion argument",
            )?
            .span;
        Ok(Expression::BytesEncode {
            text: Box::new(text),
            span: start.join(end),
        })
    }

    /// Parse a decode conversion whose keyword `string` is already
    /// consumed and whose current token is the opening `(` (J1 slice
    /// L02-c): `string(data)` decodes a bytes value to text with
    /// run-time UTF-8 validation. Whether the argument is bytes is
    /// the checker's call (J2109).
    fn text_decode(&mut self, start: Span) -> Result<Expression, Diagnostic> {
        self.advance();
        let bytes = self.expression()?;
        let end = self
            .expect(
                &TokenKind::RightParen,
                "J1085",
                "expected `)` after `string` conversion argument",
            )?
            .span;
        Ok(Expression::TextDecode {
            bytes: Box::new(bytes),
            span: start.join(end),
        })
    }

    /// Parse a slice length operation whose keyword `len` is already
    /// consumed and whose current token is the opening `(` (J1 slice
    /// L02-b): `len(base)` reads the run-time length of a slice.
    /// Whether the argument is a slice is the checker's call (J2106).
    fn slice_length(&mut self, start: Span) -> Result<Expression, Diagnostic> {
        self.advance();
        let base = self.expression()?;
        let end = self
            .expect(
                &TokenKind::RightParen,
                "J1078",
                "expected `)` after `len` argument",
            )?
            .span;
        Ok(Expression::SliceLength {
            base: Box::new(base),
            span: start.join(end),
        })
    }

    /// Parse a brace literal whose opening `{` is already consumed:
    /// the one collection-literal form of J1, a map literal (J1
    /// slice L02-d) or a set literal (J1 slice L02-e). The first
    /// expression decides: followed by `=>` the literal is a map and
    /// every later element must be a `key => value` entry; followed
    /// by `,` or `}` the literal is a set and every later element is
    /// a bare element; followed by anything else the historical map
    /// diagnosis applies (J1089). A literal that starts as one kind
    /// and continues as the other fails closed. Entries and elements
    /// are comma-separated and a trailing comma is accepted,
    /// matching declarations. The empty literal parses as an empty
    /// map literal; the checker rejects it (J2110), because an empty
    /// literal has no key, value or element type to infer. Whether
    /// the keys or elements share one permitted type and the values
    /// one type is the checker's call (J2111–J2113, J2118/J2119).
    fn brace_literal(&mut self, start: Span) -> Result<Expression, Diagnostic> {
        if self.is(&TokenKind::RightBrace) {
            let end = self.advance().span;
            return Ok(Expression::MapLiteral {
                entries: Vec::new(),
                span: start.join(end),
            });
        }
        let first = self.expression()?;
        if self.is(&TokenKind::FatArrow) {
            return self.map_literal_rest(start, first);
        }
        if self.is(&TokenKind::Comma) || self.is(&TokenKind::RightBrace) {
            return self.set_literal_rest(start, first);
        }
        Err(Diagnostic::error(
            "J1089",
            "expected `=>` between map literal key and value",
            self.current().span,
        ))
    }

    /// Parse the rest of a map literal (J1 slice L02-d) whose first
    /// key is already parsed and whose current token is `=>`: the
    /// first value, then any further comma-separated entries.
    fn map_literal_rest(
        &mut self,
        start: Span,
        first_key: Expression,
    ) -> Result<Expression, Diagnostic> {
        let mut entries = Vec::new();
        let mut key = first_key;
        loop {
            self.expect(
                &TokenKind::FatArrow,
                "J1089",
                "expected `=>` between map literal key and value",
            )?;
            let value = self.expression()?;
            let span = key.span().join(value.span());
            entries.push(MapEntry { key, value, span });
            if self.consume(&TokenKind::Comma).is_none() {
                break;
            }
            if self.is(&TokenKind::RightBrace) {
                break;
            }
            key = self.expression()?;
        }
        let end = self
            .expect(
                &TokenKind::RightBrace,
                "J1101",
                "expected `}` after map literal entries",
            )?
            .span;
        Ok(Expression::MapLiteral {
            entries,
            span: start.join(end),
        })
    }

    /// Parse the rest of a set literal (J1 slice L02-e) whose first
    /// element is already parsed: any further comma-separated bare
    /// elements, then the closing `}`.
    fn set_literal_rest(
        &mut self,
        start: Span,
        first: Expression,
    ) -> Result<Expression, Diagnostic> {
        let mut elements = vec![first];
        loop {
            if self.consume(&TokenKind::Comma).is_none() {
                break;
            }
            if self.is(&TokenKind::RightBrace) {
                break;
            }
            elements.push(self.expression()?);
        }
        let end = self
            .expect(
                &TokenKind::RightBrace,
                "J1107",
                "expected `}` after set literal elements",
            )?
            .span;
        Ok(Expression::SetLiteral {
            elements,
            span: start.join(end),
        })
    }

    /// Parse a map membership operation whose keyword `contains` is
    /// already consumed and whose current token is the opening `(`
    /// (J1 slice L02-d): `contains(map, key)` asks whether the map
    /// holds an entry under the key. Whether the first argument is a
    /// map and the second has its key type is the checker's call
    /// (J2115/J2116).
    fn map_contains(&mut self, start: Span) -> Result<Expression, Diagnostic> {
        self.advance();
        let base = self.expression()?;
        self.expect(
            &TokenKind::Comma,
            "J1102",
            "expected `,` between `contains` map and key",
        )?;
        let key = self.expression()?;
        let end = self
            .expect(
                &TokenKind::RightParen,
                "J1103",
                "expected `)` after `contains` operation",
            )?
            .span;
        Ok(Expression::MapContains {
            base: Box::new(base),
            key: Box::new(key),
            span: start.join(end),
        })
    }

    /// Parse a parenthesized primary whose opening `(` is already
    /// consumed (J1 slice L01-e): with no comma it is a grouping and the
    /// inner expression is returned as-is; a comma makes it a tuple
    /// literal, and a trailing comma is accepted, matching declarations.
    fn parenthesized(&mut self, start: Span) -> Result<Expression, Diagnostic> {
        let first = self.expression()?;
        if self.consume(&TokenKind::Comma).is_none() {
            self.expect(
                &TokenKind::RightParen,
                "J1050",
                "expected `)` after expression",
            )?;
            return Ok(first);
        }
        let mut elements = vec![first];
        loop {
            if self.is(&TokenKind::RightParen) {
                break;
            }
            elements.push(self.expression()?);
            if self.consume(&TokenKind::Comma).is_none() {
                break;
            }
        }
        let end = self
            .expect(
                &TokenKind::RightParen,
                "J1064",
                "expected `)` after tuple literal elements",
            )?
            .span;
        if elements.len() < 2 {
            return Err(Diagnostic::error(
                "J1065",
                "tuple literal requires at least two elements; a single parenthesized expression is a grouping",
                start.join(end),
            ));
        }
        Ok(Expression::Tuple {
            elements,
            span: start.join(end),
        })
    }

    /// Parse the field list of a record construction whose name is already
    /// consumed and whose current token is the opening `{` (J1 slice L01-d).
    fn record_construction(&mut self, name: String, start: Span) -> Result<Expression, Diagnostic> {
        self.advance();
        let mut fields = Vec::new();
        if !self.is(&TokenKind::RightBrace) {
            loop {
                let (field_name, field_start) =
                    self.identifier("J1058", "expected field name in record construction")?;
                self.expect(
                    &TokenKind::Colon,
                    "J1059",
                    "expected `:` after field name in record construction",
                )?;
                let value = self.expression()?;
                let span = field_start.join(value.span());
                fields.push(RecordFieldValue {
                    name: field_name,
                    value,
                    span,
                });
                if self.consume(&TokenKind::Comma).is_none() {
                    break;
                }
                if self.is(&TokenKind::RightBrace) {
                    break;
                }
            }
        }
        let end = self
            .expect(
                &TokenKind::RightBrace,
                "J1062",
                "expected `}` after record construction",
            )?
            .span;
        Ok(Expression::Record {
            record_name: name,
            fields,
            span: start.join(end),
        })
    }

    /// Parse the arm list of a `match` whose scrutinee is already parsed and
    /// whose current token is the opening `{` (J1 slice L01-c).
    fn match_arms(&mut self, scrutinee: Expression, start: Span) -> Result<Expression, Diagnostic> {
        self.expect(
            &TokenKind::LeftBrace,
            "J1034",
            "expected `{` after match scrutinee",
        )?;
        let mut arms = Vec::new();
        while !self.is(&TokenKind::RightBrace) {
            if self.is(&TokenKind::Eof) {
                return Err(Diagnostic::error(
                    "J1038",
                    "unterminated match expression",
                    self.current().span,
                ));
            }
            let pattern = self.match_pattern()?;
            self.expect(
                &TokenKind::FatArrow,
                "J1037",
                "expected `=>` after match pattern",
            )?;
            // The pattern bindings are locals of the arm body only (J1
            // slice L01-d scope tracking): a body expression such as
            // `binding.field` must parse as a field access, not as a
            // variant construction.
            let mut bindings = HashSet::new();
            if let MatchPattern::Variant {
                bindings: names, ..
            } = &pattern
            {
                for name in names {
                    if name != "_" {
                        bindings.insert(name.clone());
                    }
                }
            }
            self.scopes.push(bindings);
            let body = self.expression()?;
            self.scopes.pop();
            let span = pattern.span().join(body.span());
            arms.push(MatchArm {
                pattern,
                body,
                span,
            });
            self.consume(&TokenKind::Comma);
        }
        let end = self
            .expect(
                &TokenKind::RightBrace,
                "J1038",
                "expected `}` after match arms",
            )?
            .span;
        if arms.is_empty() {
            return Err(Diagnostic::error(
                "J1039",
                "match requires at least one arm",
                start.join(end),
            ));
        }
        Ok(Expression::Match {
            scrutinee: Box::new(scrutinee),
            arms,
            span: start.join(end),
        })
    }

    /// Parse the branches of an `if` whose condition is already parsed
    /// and whose current token is the opening `{` (J1 slice L03-a).
    /// `else` is a contextual keyword: an identifier `else` immediately
    /// after the then branch is the else marker, and an `else` followed
    /// directly by another `if` forms an else-if chain.
    fn if_branches(
        &mut self,
        condition: Expression,
        start: Span,
    ) -> Result<Expression, Diagnostic> {
        self.expect(
            &TokenKind::LeftBrace,
            "J1108",
            "expected `{` after if condition",
        )?;
        let then_branch = self.expression()?;
        let then_end = self
            .expect(
                &TokenKind::RightBrace,
                "J1109",
                "expected `}` after if branch",
            )?
            .span;
        if !matches!(&self.current().kind, TokenKind::Identifier(value) if value == "else") {
            return Ok(Expression::If {
                condition: Box::new(condition),
                then_branch: Box::new(then_branch),
                else_branch: None,
                span: start.join(then_end),
            });
        }
        self.advance();
        if self.is(&TokenKind::LeftBrace) {
            self.advance();
            let else_branch = self.expression()?;
            let end = self
                .expect(
                    &TokenKind::RightBrace,
                    "J1109",
                    "expected `}` after if branch",
                )?
                .span;
            return Ok(Expression::If {
                condition: Box::new(condition),
                then_branch: Box::new(then_branch),
                else_branch: Some(Box::new(else_branch)),
                span: start.join(end),
            });
        }
        if matches!(&self.current().kind, TokenKind::Identifier(value) if value == "if")
            && !self.in_scope("if")
        {
            let nested_start = self.advance().span;
            let nested_condition = self.expression()?;
            if !self.is(&TokenKind::LeftBrace) {
                return Err(Diagnostic::error(
                    "J1108",
                    "expected `{` after if condition",
                    self.current().span,
                ));
            }
            let nested = self.if_branches(nested_condition, nested_start)?;
            let end = nested.span();
            return Ok(Expression::If {
                condition: Box::new(condition),
                then_branch: Box::new(then_branch),
                else_branch: Some(Box::new(nested)),
                span: start.join(end),
            });
        }
        Err(Diagnostic::error(
            "J1110",
            "expected `{` or `if` after `else`",
            self.current().span,
        ))
    }

    /// Parse one `match` arm pattern: `_` or `Enum.Variant(binding, ...)`.
    fn match_pattern(&mut self) -> Result<MatchPattern, Diagnostic> {
        let (name, name_span) = self.identifier("J1035", "expected match pattern")?;
        if name == "_" {
            return Ok(MatchPattern::Wildcard { span: name_span });
        }
        self.expect(
            &TokenKind::Dot,
            "J1035",
            "expected `.` after enum name in match pattern",
        )?;
        let (variant, variant_span) =
            self.identifier("J1035", "expected variant name in match pattern")?;
        let mut bindings = Vec::new();
        if self.consume(&TokenKind::LeftParen).is_some() {
            if !self.is(&TokenKind::RightParen) {
                loop {
                    bindings.push(self.identifier("J1035", "expected payload binding name")?.0);
                    if self.consume(&TokenKind::Comma).is_none() {
                        break;
                    }
                }
            }
            self.expect(
                &TokenKind::RightParen,
                "J1036",
                "expected `)` after match pattern bindings",
            )?;
        }
        Ok(MatchPattern::Variant {
            enum_name: name,
            variant,
            bindings,
            span: name_span.join(variant_span),
        })
    }

    fn arguments(&mut self) -> Result<(Vec<Expression>, Span), Diagnostic> {
        let start = self
            .expect(
                &TokenKind::LeftParen,
                "J1060",
                "expected `(` before arguments",
            )?
            .span;
        let mut arguments = Vec::new();
        if !self.is(&TokenKind::RightParen) {
            loop {
                arguments.push(self.expression()?);
                if self.consume(&TokenKind::Comma).is_none() {
                    break;
                }
            }
        }
        let end = self
            .expect(
                &TokenKind::RightParen,
                "J1061",
                "expected `)` after arguments",
            )?
            .span;
        Ok((arguments, start.join(end)))
    }
}

/// Parse one bounded JOAN v0 source module.
pub fn parse(source: &str) -> Result<Program, DiagnosticReport> {
    Parser::new(Lexer::new(source).lex()?).parse()
}

/// Parse and format one source module into canonical JOAN text.
pub fn format_source(source: &str) -> Result<String, DiagnosticReport> {
    Ok(format_program(&parse(source)?))
}

/// Format a parsed program deterministically.
#[must_use]
pub fn format_program(program: &Program) -> String {
    let mut output = String::new();
    let profile = if program.information_flow {
        " flow"
    } else {
        ""
    };
    let _ = writeln!(output, "module {}{profile};", program.module);
    for declaration in &program.enums {
        output.push('\n');
        format_enum(&mut output, declaration);
    }
    for declaration in &program.records {
        output.push('\n');
        format_record(&mut output, declaration);
    }
    for function in &program.functions {
        output.push('\n');
        format_function(&mut output, function);
    }
    output
}

fn format_enum(output: &mut String, declaration: &EnumDeclaration) {
    let _ = write!(output, "enum {} {{", declaration.name);
    for (index, variant) in declaration.variants.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push(' ');
        format_enum_variant(output, variant);
    }
    if !declaration.variants.is_empty() {
        output.push(' ');
    }
    output.push_str("}\n");
}

fn format_record(output: &mut String, declaration: &RecordDeclaration) {
    let _ = write!(output, "record {} {{", declaration.name);
    for (index, field) in declaration.fields.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        let _ = write!(output, " {}: {}", field.name, field.value_type.as_str());
    }
    if !declaration.fields.is_empty() {
        output.push(' ');
    }
    output.push_str("}\n");
}

fn format_enum_variant(output: &mut String, variant: &EnumVariant) {
    match variant {
        EnumVariant::Unit(name) => output.push_str(name),
        EnumVariant::Payload { name, payload } => {
            let _ = write!(output, "{name}(");
            for (index, field) in payload.iter().enumerate() {
                if index > 0 {
                    output.push_str(", ");
                }
                output.push_str(&field.as_str());
            }
            output.push(')');
        }
    }
}

fn format_function(output: &mut String, function: &Function) {
    let _ = write!(output, "fn {}(", function.name);
    for (index, parameter) in function.parameters.iter().enumerate() {
        if index > 0 {
            output.push_str(", ");
        }
        let _ = write!(
            output,
            "{}: {}",
            parameter.name,
            parameter.value_type.as_str()
        );
        format_information_label(output, parameter.information.as_ref());
    }
    let _ = write!(output, ") -> {}", function.return_type.as_str());
    format_information_label(output, function.return_information.as_ref());
    output.push_str(" effects [");
    for (index, effect) in function.effects.iter().enumerate() {
        if index > 0 {
            output.push_str(", ");
        }
        output.push_str(effect);
    }
    output.push(']');
    if let Some(authorities) = &function.authorities {
        output.push_str(" authorities [");
        for (index, authority) in authorities.iter().enumerate() {
            if index > 0 {
                output.push_str(", ");
            }
            let _ = write!(output, "{}: {}", authority.name, authority.effect);
        }
        output.push(']');
    }
    output.push_str(" {\n");
    for statement in &function.body {
        output.push_str("  ");
        format_statement(output, statement);
        output.push('\n');
    }
    output.push_str("}\n");
}

fn format_statement(output: &mut String, statement: &Statement) {
    match statement {
        Statement::Let {
            name,
            value_type,
            information,
            value,
            ..
        } => {
            let _ = write!(output, "let {name}: {}", value_type.as_str());
            format_information_label(output, information.as_ref());
            output.push_str(" = ");
            format_expression(output, value, 0);
            output.push(';');
        }
        Statement::Return { value, .. } => {
            output.push_str("return");
            if let Some(value) = value {
                output.push(' ');
                format_expression(output, value, 0);
            }
            output.push(';');
        }
        Statement::Request {
            effect,
            authority,
            information,
            arguments,
            ..
        } => {
            let _ = write!(output, "request {effect}(");
            format_arguments(output, arguments);
            output.push(')');
            if let Some(authority) = authority {
                let _ = write!(output, " using {authority}");
            }
            format_information_label(output, information.as_ref());
            output.push(';');
        }
        Statement::Expression { expression, .. } => {
            format_expression(output, expression, 0);
            output.push(';');
        }
    }
}

fn format_information_label(output: &mut String, label: Option<&InformationLabel>) {
    match label {
        None => {}
        Some(InformationLabel::Public) => output.push_str(" flow [public]"),
        Some(InformationLabel::Secret { tenant, purpose }) => {
            let _ = write!(output, " flow [secret, tenant:{tenant}, purpose:{purpose}]");
        }
    }
}

fn format_arguments(output: &mut String, arguments: &[Expression]) {
    for (index, argument) in arguments.iter().enumerate() {
        if index > 0 {
            output.push_str(", ");
        }
        format_expression(output, argument, 0);
    }
}

fn precedence(expression: &Expression) -> u8 {
    match expression {
        Expression::Binary { operator, .. } => match operator {
            BinaryOperator::Or => 1,
            BinaryOperator::And => 2,
            BinaryOperator::Equal | BinaryOperator::NotEqual => 3,
            BinaryOperator::Less
            | BinaryOperator::LessEqual
            | BinaryOperator::Greater
            | BinaryOperator::GreaterEqual => 4,
            BinaryOperator::Add | BinaryOperator::Subtract => 5,
            BinaryOperator::Multiply | BinaryOperator::Divide | BinaryOperator::Remainder => 6,
        },
        Expression::Unary { .. } => 7,
        _ => 8,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one flat formatting dispatcher keeps every expression form's canonical spelling reviewable in one place"
)]
fn format_expression(output: &mut String, expression: &Expression, parent_precedence: u8) {
    let own_precedence = precedence(expression);
    let parenthesize = own_precedence < parent_precedence;
    if parenthesize {
        output.push('(');
    }
    match expression {
        Expression::Integer { value, .. } => {
            let _ = write!(output, "{value}");
        }
        Expression::Boolean { value, .. } => output.push_str(if *value { "true" } else { "false" }),
        Expression::String { value, .. } => format_string(output, value),
        Expression::Variable { name, .. } => output.push_str(name),
        Expression::Unary {
            operator, operand, ..
        } => {
            output.push_str(match operator {
                UnaryOperator::Negate => "-",
                UnaryOperator::Not => "!",
            });
            format_expression(output, operand, own_precedence);
        }
        Expression::Binary {
            operator,
            left,
            right,
            ..
        } => {
            format_binary_expression(output, operator, left, right, own_precedence);
        }
        Expression::Call {
            function,
            arguments,
            ..
        } => {
            let _ = write!(output, "{function}(");
            format_arguments(output, arguments);
            output.push(')');
        }
        Expression::Variant {
            enum_name,
            variant,
            arguments,
            ..
        } => {
            format_variant_construction(output, enum_name, variant, arguments);
        }
        Expression::Match {
            scrutinee, arms, ..
        } => {
            format_match_expression(output, scrutinee, arms);
        }
        Expression::If {
            condition,
            then_branch,
            else_branch,
            ..
        } => {
            format_if_expression(output, condition, then_branch, else_branch.as_deref());
        }
        Expression::While {
            condition,
            fuel,
            body,
            ..
        } => {
            format_while_expression(output, condition, *fuel, body);
        }
        Expression::For {
            variable,
            collection,
            body,
            ..
        } => {
            format_for_expression(output, variable, collection, body);
        }
        Expression::Break { .. } => output.push_str("break"),
        Expression::Continue { .. } => output.push_str("continue"),
        Expression::Record {
            record_name,
            fields,
            ..
        } => {
            format_record_construction(output, record_name, fields);
        }
        Expression::FieldAccess { base, field, .. } => {
            format_projection(output, base, field);
        }
        Expression::Tuple { elements, .. } => {
            output.push('(');
            format_arguments(output, elements);
            output.push(')');
        }
        Expression::TupleAccess { base, index, .. } => {
            format_projection(output, base, &index.to_string());
        }
        Expression::ArrayLiteral { elements, .. } => format_array_literal(output, elements),
        Expression::IndexAccess { base, index, .. } => format_index_access(output, base, index),
        Expression::SliceConstruction { .. }
        | Expression::SliceLength { .. }
        | Expression::MapLiteral { .. }
        | Expression::SetLiteral { .. }
        | Expression::MapContains { .. } => format_construction_expression(output, expression),
        Expression::BytesLiteral { .. }
        | Expression::BytesEncode { .. }
        | Expression::TextDecode { .. } => format_bytes_expression(output, expression),
    }
    if parenthesize {
        output.push(')');
    }
}

/// Format one binary operation at its own precedence: the left
/// operand at the same precedence, the right one tighter, so the
/// canonical text re-parses to the same tree.
fn format_binary_expression(
    output: &mut String,
    operator: &BinaryOperator,
    left: &Expression,
    right: &Expression,
    own_precedence: u8,
) {
    format_expression(output, left, own_precedence);
    output.push_str(match operator {
        BinaryOperator::Add => " + ",
        BinaryOperator::Subtract => " - ",
        BinaryOperator::Multiply => " * ",
        BinaryOperator::Divide => " / ",
        BinaryOperator::Remainder => " % ",
        BinaryOperator::Equal => " == ",
        BinaryOperator::NotEqual => " != ",
        BinaryOperator::Less => " < ",
        BinaryOperator::LessEqual => " <= ",
        BinaryOperator::Greater => " > ",
        BinaryOperator::GreaterEqual => " >= ",
        BinaryOperator::And => " && ",
        BinaryOperator::Or => " || ",
    });
    format_expression(output, right, own_precedence + 1);
}

/// Format one `if` expression: the condition, the then branch in
/// braces, and the else branch when present — a nested conditional in
/// the else position prints as an `else if` chain (J1 slice L03-a).
fn format_if_expression(
    output: &mut String,
    condition: &Expression,
    then_branch: &Expression,
    else_branch: Option<&Expression>,
) {
    output.push_str("if ");
    format_expression(output, condition, 0);
    output.push_str(" { ");
    format_expression(output, then_branch, 0);
    output.push_str(" }");
    if let Some(else_branch) = else_branch {
        output.push_str(" else ");
        if matches!(else_branch, Expression::If { .. }) {
            format_expression(output, else_branch, 0);
        } else {
            output.push_str("{ ");
            format_expression(output, else_branch, 0);
            output.push_str(" }");
        }
    }
}

/// Format one `while` loop: the condition, the declared fuel
/// budget, and the body in braces (J1 slice L03-b).
fn format_while_expression(
    output: &mut String,
    condition: &Expression,
    fuel: u64,
    body: &Expression,
) {
    output.push_str("while ");
    format_expression(output, condition, 0);
    let _ = write!(output, " fuel {fuel} {{ ");
    format_expression(output, body, 0);
    output.push_str(" }");
}

/// Format one `for` iteration: the variable, the collection,
/// and the body in braces (J1 slice L03-c). No fuel is written:
/// the loop bound is derived from the collection's type.
fn format_for_expression(
    output: &mut String,
    variable: &str,
    collection: &Expression,
    body: &Expression,
) {
    output.push_str("for ");
    output.push_str(variable);
    output.push_str(" in ");
    format_expression(output, collection, 0);
    output.push_str(" { ");
    format_expression(output, body, 0);
    output.push_str(" }");
}

/// Format one `match` expression: the scrutinee, then each arm as
/// `pattern => body` in source order.
fn format_match_expression(output: &mut String, scrutinee: &Expression, arms: &[MatchArm]) {
    output.push_str("match ");
    format_expression(output, scrutinee, 0);
    output.push_str(" { ");
    for (index, arm) in arms.iter().enumerate() {
        if index > 0 {
            output.push_str(", ");
        }
        format_match_pattern(output, &arm.pattern);
        output.push_str(" => ");
        format_expression(output, &arm.body, 0);
    }
    output.push_str(" }");
}

/// Format one array literal (J1 slice L02-a): `[` plus the
/// comma-separated elements plus `]`.
fn format_array_literal(output: &mut String, elements: &[Expression]) {
    output.push('[');
    format_arguments(output, elements);
    output.push(']');
}

/// Format one index access (J1 slice L02-a): the base at the tightest
/// precedence, then the index expression in brackets.
fn format_index_access(output: &mut String, base: &Expression, index: &Expression) {
    format_expression(output, base, 8);
    output.push('[');
    format_expression(output, index, 0);
    output.push(']');
}

/// Format one slice construction (J1 slice L02-b): `slice(` plus the
/// base and the length, comma-separated, plus `)`.
fn format_slice_construction(output: &mut String, base: &Expression, length: &Expression) {
    output.push_str("slice(");
    format_expression(output, base, 0);
    output.push_str(", ");
    format_expression(output, length, 0);
    output.push(')');
}

/// Format one slice length operation (J1 slice L02-b): `len(` plus
/// the base plus `)`.
fn format_slice_length(output: &mut String, base: &Expression) {
    output.push_str("len(");
    format_expression(output, base, 0);
    output.push(')');
}

/// Format one construction or access form of the L02 slices: a
/// slice construction, a length operation, a map literal or a map
/// membership operation.
fn format_construction_expression(output: &mut String, expression: &Expression) {
    match expression {
        Expression::SliceConstruction { base, length, .. } => {
            format_slice_construction(output, base, length);
        }
        Expression::SliceLength { base, .. } => format_slice_length(output, base),
        Expression::MapLiteral { entries, .. } => format_map_literal(output, entries),
        Expression::SetLiteral { elements, .. } => format_set_literal(output, elements),
        Expression::MapContains { base, key, .. } => format_map_contains(output, base, key),
        _ => {}
    }
}

/// Format one map literal (J1 slice L02-d): `{` plus the entries as
/// `key => value`, comma-separated in source order, plus `}`. The
/// canonical entry order by key is a property of map values, not of
/// the written form, so the formatter keeps the source order exactly
/// as it does for array literals.
fn format_map_literal(output: &mut String, entries: &[MapEntry]) {
    output.push('{');
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            output.push_str(", ");
        } else {
            output.push(' ');
        }
        format_expression(output, &entry.key, 0);
        output.push_str(" => ");
        format_expression(output, &entry.value, 0);
    }
    if !entries.is_empty() {
        output.push(' ');
    }
    output.push('}');
}

/// Format one set literal (J1 slice L02-e): `{` plus the elements,
/// comma-separated in source order, plus `}`. The canonical element
/// order is a property of set values, not of the written form, so
/// the formatter keeps the source order exactly as it does for map
/// literals.
fn format_set_literal(output: &mut String, elements: &[Expression]) {
    output.push('{');
    for (index, element) in elements.iter().enumerate() {
        if index > 0 {
            output.push_str(", ");
        } else {
            output.push(' ');
        }
        format_expression(output, element, 0);
    }
    if !elements.is_empty() {
        output.push(' ');
    }
    output.push('}');
}

/// Format one map membership operation (J1 slice L02-d): `contains(`
/// plus the map and the key, comma-separated, plus `)`.
fn format_map_contains(output: &mut String, base: &Expression, key: &Expression) {
    output.push_str("contains(");
    format_expression(output, base, 0);
    output.push_str(", ");
    format_expression(output, key, 0);
    output.push(')');
}

/// Format one variant construction: `Enum.Variant` plus the payload
/// argument list when the variant carries one.
fn format_variant_construction(
    output: &mut String,
    enum_name: &str,
    variant: &str,
    arguments: &[Expression],
) {
    let _ = write!(output, "{enum_name}.{variant}");
    if !arguments.is_empty() {
        output.push('(');
        format_arguments(output, arguments);
        output.push(')');
    }
}

/// Format one postfix projection (`.field` or `.0`): the base at the
/// tightest precedence, then the dot and the member spelling.
fn format_projection(output: &mut String, base: &Expression, member: &str) {
    format_expression(output, base, 8);
    let _ = write!(output, ".{member}");
}

fn format_record_construction(output: &mut String, record_name: &str, fields: &[RecordFieldValue]) {
    // The canonical form of a construction sorts its fields by name,
    // whatever order the source used.
    let mut sorted: Vec<&RecordFieldValue> = fields.iter().collect();
    sorted.sort_by(|left, right| left.name.cmp(&right.name));
    let _ = write!(output, "{record_name} {{");
    for (index, field) in sorted.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        let _ = write!(output, " {}: ", field.name);
        format_expression(output, &field.value, 0);
    }
    if !fields.is_empty() {
        output.push(' ');
    }
    output.push('}');
}

fn format_match_pattern(output: &mut String, pattern: &MatchPattern) {
    match pattern {
        MatchPattern::Variant {
            enum_name,
            variant,
            bindings,
            ..
        } => {
            let _ = write!(output, "{enum_name}.{variant}");
            if !bindings.is_empty() {
                output.push('(');
                for (index, binding) in bindings.iter().enumerate() {
                    if index > 0 {
                        output.push_str(", ");
                    }
                    output.push_str(binding);
                }
                output.push(')');
            }
        }
        MatchPattern::Wildcard { .. } => output.push('_'),
    }
}

/// Format one bytes form (J1 slice L02-c): a byte literal or one of
/// the two conversions, spelled with its target type's keyword.
fn format_bytes_expression(output: &mut String, expression: &Expression) {
    match expression {
        Expression::BytesLiteral { value, .. } => format_bytes_literal(output, value),
        Expression::BytesEncode { text, .. } => {
            output.push_str("bytes(");
            format_expression(output, text, 0);
            output.push(')');
        }
        Expression::TextDecode { bytes, .. } => {
            output.push_str("string(");
            format_expression(output, bytes, 0);
            output.push(')');
        }
        _ => {}
    }
}

/// Format one byte literal (J1 slice L02-c) in its canonical
/// spelling: `b"` plus the named escapes, printable ASCII raw, and
/// every remaining byte as `\xNN` with lowercase hex digits, plus `"`.
fn format_bytes_literal(output: &mut String, value: &[u8]) {
    output.push_str("b\"");
    for byte in value {
        match byte {
            b'\n' => output.push_str("\\n"),
            b'\r' => output.push_str("\\r"),
            b'\t' => output.push_str("\\t"),
            b'\\' => output.push_str("\\\\"),
            b'"' => output.push_str("\\\""),
            0x20..=0x7e => output.push(*byte as char),
            _ => {
                let _ = write!(output, "\\x{byte:02x}");
            }
        }
    }
    output.push('"');
}

fn format_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            _ => output.push(character),
        }
    }
    output.push('"');
}
