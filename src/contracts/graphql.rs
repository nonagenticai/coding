//! GraphQL SDL and operation-document parser/validator.
//!
//! Pure-Rust replacement for the reference `graphql-core` validation stage
//! (`src/checks/gql_schema_check.py`, `src/parsers/gql_document_parser.py`). It parses a
//! (possibly federated) SDL schema, parses operations/fragments and checks the bounded set of
//! rules the reference test suite asserts: unknown fields, unknown arguments, required
//! arguments, variable-type positions, unknown types, fragment spreads and parse errors.
//! Federation directives (`@link`, `@join__*`, `@key`, ...) are accepted and ignored.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use crate::contracts::paths::root_cause;
use crate::contracts::report::{Location, Violation};
use crate::contracts::types::{GqlDocument, has_extension};

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Name(String),
    Str(String),
    Num(String),
    Punct(char),
    Spread,
    Eof,
}

#[derive(Debug, Clone)]
struct Spanned {
    tok: Tok,
    line: u32,
}

#[derive(Debug, Clone)]
struct ParseDiag {
    line: u32,
    message: String,
}

#[allow(clippy::too_many_lines)] // reason: single-pass GraphQL tokenizer.
fn lex(source: &str) -> Result<Vec<Spanned>, ParseDiag> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    let mut line = 1u32;
    while index < chars.len() {
        let ch = chars[index];
        match ch {
            ' ' | '\t' | '\r' | ',' | '\u{feff}' => {
                index += 1;
            }
            '\n' => {
                line += 1;
                index += 1;
            }
            '#' => {
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
            }
            '!' | '$' | '&' | '(' | ')' | ':' | '=' | '@' | '[' | ']' | '{' | '}' | '|' => {
                tokens.push(Spanned {
                    tok: Tok::Punct(ch),
                    line,
                });
                index += 1;
            }
            '.' => {
                if index + 2 < chars.len() && chars[index + 1] == '.' && chars[index + 2] == '.' {
                    tokens.push(Spanned {
                        tok: Tok::Spread,
                        line,
                    });
                    index += 3;
                } else {
                    return Err(ParseDiag {
                        line,
                        message: "unexpected '.'".to_owned(),
                    });
                }
            }
            '"' => {
                if index + 2 < chars.len() && chars[index + 1] == '"' && chars[index + 2] == '"' {
                    // Block string.
                    index += 3;
                    let mut value = String::new();
                    let mut closed = false;
                    while index < chars.len() {
                        if chars[index] == '"'
                            && index + 2 < chars.len()
                            && chars[index + 1] == '"'
                            && chars[index + 2] == '"'
                        {
                            index += 3;
                            closed = true;
                            break;
                        }
                        if chars[index] == '\n' {
                            line += 1;
                        }
                        value.push(chars[index]);
                        index += 1;
                    }
                    if !closed {
                        return Err(ParseDiag {
                            line,
                            message: "unterminated block string".to_owned(),
                        });
                    }
                    tokens.push(Spanned {
                        tok: Tok::Str(value),
                        line,
                    });
                } else {
                    index += 1;
                    let mut value = String::new();
                    let mut closed = false;
                    while index < chars.len() {
                        let c = chars[index];
                        if c == '\\' && index + 1 < chars.len() {
                            value.push(chars[index + 1]);
                            index += 2;
                            continue;
                        }
                        if c == '"' {
                            index += 1;
                            closed = true;
                            break;
                        }
                        if c == '\n' {
                            return Err(ParseDiag {
                                line,
                                message: "unterminated string".to_owned(),
                            });
                        }
                        value.push(c);
                        index += 1;
                    }
                    if !closed {
                        return Err(ParseDiag {
                            line,
                            message: "unterminated string".to_owned(),
                        });
                    }
                    tokens.push(Spanned {
                        tok: Tok::Str(value),
                        line,
                    });
                }
            }
            c if c == '_' || c.is_ascii_alphabetic() => {
                let start = index;
                index += 1;
                while index < chars.len()
                    && (chars[index] == '_' || chars[index].is_ascii_alphanumeric())
                {
                    index += 1;
                }
                let name: String = chars[start..index].iter().collect();
                tokens.push(Spanned {
                    tok: Tok::Name(name),
                    line,
                });
            }
            c if c == '-' || c.is_ascii_digit() => {
                let start = index;
                index += 1;
                while index < chars.len()
                    && (chars[index].is_ascii_digit()
                        || chars[index] == '.'
                        || chars[index] == 'e'
                        || chars[index] == 'E'
                        || chars[index] == '+'
                        || chars[index] == '-')
                {
                    index += 1;
                }
                let num: String = chars[start..index].iter().collect();
                tokens.push(Spanned {
                    tok: Tok::Num(num),
                    line,
                });
            }
            other => {
                return Err(ParseDiag {
                    line,
                    message: format!("unexpected character {other:?}"),
                });
            }
        }
    }
    tokens.push(Spanned {
        tok: Tok::Eof,
        line,
    });
    Ok(tokens)
}

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum TypeRef {
    Named(String),
    List(Box<TypeRef>),
    NonNull(Box<TypeRef>),
}

impl TypeRef {
    fn display(&self) -> String {
        match self {
            Self::Named(name) => name.clone(),
            Self::List(inner) => {
                let inner = inner.display();
                format!("[{inner}]")
            }
            Self::NonNull(inner) => {
                let inner = inner.display();
                format!("{inner}!")
            }
        }
    }

    fn is_non_null(&self) -> bool {
        matches!(self, Self::NonNull(_))
    }

    fn base(&self) -> &Self {
        match self {
            Self::NonNull(inner) => inner.base(),
            other => other,
        }
    }

    fn named(&self) -> Option<&str> {
        match self {
            Self::Named(name) => Some(name),
            Self::List(inner) | Self::NonNull(inner) => inner.named(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Variable(String),
    Constant,
    List(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    fn collect_variables(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::Variable(name) => {
                out.insert(name.clone());
            }
            Self::List(items) => {
                for item in items {
                    item.collect_variables(out);
                }
            }
            Self::Object(fields) => {
                for (_, value) in fields {
                    value.collect_variables(out);
                }
            }
            Self::Constant => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeKind {
    Object,
    Interface,
    Input,
    Enum,
    Union,
    Scalar,
}

#[derive(Debug, Clone)]
struct FieldDef {
    args: BTreeMap<String, ArgDef>,
    ty: TypeRef,
}

#[derive(Debug, Clone)]
struct ArgDef {
    ty: TypeRef,
    has_default: bool,
}

#[derive(Debug, Clone)]
struct TypeDef {
    kind: TypeKind,
    fields: BTreeMap<String, FieldDef>,
    implements: Vec<String>,
    possible_types: Vec<String>,
    enum_values: Vec<String>,
}

impl TypeDef {
    fn new(kind: TypeKind) -> Self {
        Self {
            kind,
            fields: BTreeMap::new(),
            implements: Vec::new(),
            possible_types: Vec::new(),
            enum_values: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Schema {
    types: BTreeMap<String, TypeDef>,
    query: Option<String>,
    mutation: Option<String>,
    subscription: Option<String>,
}

impl Schema {
    fn field(&self, type_name: &str, field_name: &str) -> Option<&FieldDef> {
        self.types.get(type_name)?.fields.get(field_name)
    }

    fn possible_objects(&self, type_name: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let Some(def) = self.types.get(type_name) else {
            return out;
        };
        match def.kind {
            TypeKind::Object => {
                out.insert(type_name.to_owned());
            }
            TypeKind::Union => {
                for name in &def.possible_types {
                    out.insert(name.clone());
                }
            }
            TypeKind::Interface => {
                for (name, candidate) in &self.types {
                    if candidate.kind == TypeKind::Object
                        && candidate.implements.iter().any(|i| i == type_name)
                    {
                        out.insert(name.clone());
                    }
                }
            }
            _ => {}
        }
        out
    }

    fn types_overlap(&self, a: &str, b: &str) -> bool {
        if a == b {
            return true;
        }
        let pa = self.possible_objects(a);
        let pb = self.possible_objects(b);
        !pa.is_disjoint(&pb)
    }
}

#[derive(Debug, Clone)]
struct VarDef {
    ty: TypeRef,
    has_default: bool,
}

#[derive(Debug, Clone)]
struct FieldSel {
    name: String,
    args: Vec<(String, Value, u32)>,
    selection: Option<Vec<Selection>>,
    line: u32,
}

#[derive(Debug, Clone)]
enum Selection {
    Field(FieldSel),
    FragmentSpread {
        name: String,
        line: u32,
    },
    InlineFragment {
        type_condition: Option<String>,
        selection: Vec<Selection>,
        line: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperationKind {
    Query,
    Mutation,
    Subscription,
}

impl OperationKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Mutation => "mutation",
            Self::Subscription => "subscription",
        }
    }
}

#[derive(Debug, Clone)]
struct Operation {
    kind: OperationKind,
    name: Option<String>,
    variables: BTreeMap<String, VarDef>,
    selection: Vec<Selection>,
    line: u32,
}

#[derive(Debug, Clone)]
struct Fragment {
    name: String,
    type_condition: String,
    selection: Vec<Selection>,
    line: u32,
}

#[derive(Debug, Clone, Default)]
struct Document {
    operations: Vec<Operation>,
    fragments: Vec<Fragment>,
}

impl Document {
    fn fragment(&self, name: &str) -> Option<&Fragment> {
        self.fragments.iter().find(|fragment| fragment.name == name)
    }
}

// ---------------------------------------------------------------------------
// Token cursor
// ---------------------------------------------------------------------------

static EOF_TOKEN: LazyLock<Spanned> = LazyLock::new(|| Spanned {
    tok: Tok::Eof,
    line: 1,
});

struct Cursor {
    tokens: Vec<Spanned>,
    pos: usize,
}

impl Cursor {
    fn new(tokens: Vec<Spanned>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> &Spanned {
        self.tokens.get(self.pos).unwrap_or(&EOF_TOKEN)
    }

    fn line(&self) -> u32 {
        self.peek().line
    }

    fn bump(&mut self) -> Spanned {
        let token = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        token
    }

    fn is_punct(&self, ch: char) -> bool {
        matches!(&self.peek().tok, Tok::Punct(c) if *c == ch)
    }

    fn eat_punct(&mut self, ch: char) -> bool {
        if self.is_punct(ch) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, ch: char) -> Result<(), ParseDiag> {
        if self.eat_punct(ch) {
            Ok(())
        } else {
            Err(ParseDiag {
                line: self.line(),
                message: format!("expected '{ch}'"),
            })
        }
    }

    fn is_name(&self, name: &str) -> bool {
        matches!(&self.peek().tok, Tok::Name(n) if n == name)
    }

    fn eat_name(&mut self) -> Option<String> {
        if let Tok::Name(_) = &self.peek().tok
            && let Tok::Name(name) = self.bump().tok
        {
            return Some(name);
        }
        None
    }

    fn expect_name(&mut self) -> Result<String, ParseDiag> {
        self.eat_name().ok_or_else(|| ParseDiag {
            line: self.line(),
            message: "expected name".to_owned(),
        })
    }
}

fn parse_type_ref(cursor: &mut Cursor) -> Result<TypeRef, ParseDiag> {
    let mut ty = if cursor.eat_punct('[') {
        let inner = parse_type_ref(cursor)?;
        cursor.expect_punct(']')?;
        TypeRef::List(Box::new(inner))
    } else {
        TypeRef::Named(cursor.expect_name()?)
    };
    if cursor.eat_punct('!') {
        ty = TypeRef::NonNull(Box::new(ty));
    }
    Ok(ty)
}

fn skip_value(cursor: &mut Cursor) -> Result<Value, ParseDiag> {
    match &cursor.peek().tok {
        Tok::Punct('$') => {
            cursor.bump();
            let name = cursor.expect_name()?;
            Ok(Value::Variable(name))
        }
        Tok::Str(_) | Tok::Num(_) | Tok::Name(_) => {
            cursor.bump();
            Ok(Value::Constant)
        }
        Tok::Punct('[') => {
            cursor.bump();
            let mut items = Vec::new();
            while !cursor.is_punct(']') {
                if matches!(cursor.peek().tok, Tok::Eof) {
                    return Err(ParseDiag {
                        line: cursor.line(),
                        message: "unterminated list value".to_owned(),
                    });
                }
                items.push(skip_value(cursor)?);
            }
            cursor.expect_punct(']')?;
            Ok(Value::List(items))
        }
        Tok::Punct('{') => {
            cursor.bump();
            let mut fields = Vec::new();
            while !cursor.is_punct('}') {
                if matches!(cursor.peek().tok, Tok::Eof) {
                    return Err(ParseDiag {
                        line: cursor.line(),
                        message: "unterminated object value".to_owned(),
                    });
                }
                let key = cursor.expect_name()?;
                cursor.expect_punct(':')?;
                let value = skip_value(cursor)?;
                fields.push((key, value));
            }
            cursor.expect_punct('}')?;
            Ok(Value::Object(fields))
        }
        _ => Err(ParseDiag {
            line: cursor.line(),
            message: "expected value".to_owned(),
        }),
    }
}

fn skip_directives(cursor: &mut Cursor) -> Result<(), ParseDiag> {
    while cursor.eat_punct('@') {
        let _ = cursor.expect_name()?;
        if cursor.eat_punct('(') {
            while !cursor.is_punct(')') {
                if matches!(cursor.peek().tok, Tok::Eof) {
                    return Err(ParseDiag {
                        line: cursor.line(),
                        message: "unterminated directive arguments".to_owned(),
                    });
                }
                let _ = cursor.expect_name()?;
                cursor.expect_punct(':')?;
                let _ = skip_value(cursor)?;
            }
            cursor.expect_punct(')')?;
        }
    }
    Ok(())
}

fn skip_description(cursor: &mut Cursor) {
    if matches!(cursor.peek().tok, Tok::Str(_)) {
        cursor.bump();
    }
}

// ---------------------------------------------------------------------------
// SDL parser
// ---------------------------------------------------------------------------

fn get_or_insert_type<'a>(schema: &'a mut Schema, name: &str, kind: TypeKind) -> &'a mut TypeDef {
    schema
        .types
        .entry(name.to_owned())
        .or_insert_with(|| TypeDef::new(kind))
}

fn parse_arg_defs(cursor: &mut Cursor) -> Result<BTreeMap<String, ArgDef>, ParseDiag> {
    let mut args = BTreeMap::new();
    if !cursor.eat_punct('(') {
        return Ok(args);
    }
    while !cursor.is_punct(')') {
        if matches!(cursor.peek().tok, Tok::Eof) {
            return Err(ParseDiag {
                line: cursor.line(),
                message: "unterminated argument definition list".to_owned(),
            });
        }
        skip_description(cursor);
        let name = cursor.expect_name()?;
        cursor.expect_punct(':')?;
        let ty = parse_type_ref(cursor)?;
        let mut has_default = false;
        if cursor.eat_punct('=') {
            let _ = skip_value(cursor)?;
            has_default = true;
        }
        skip_directives(cursor)?;
        args.insert(name, ArgDef { ty, has_default });
    }
    cursor.expect_punct(')')?;
    Ok(args)
}

fn parse_sdl_fields(cursor: &mut Cursor, type_def: &mut TypeDef) -> Result<(), ParseDiag> {
    if !cursor.eat_punct('{') {
        return Ok(());
    }
    while !cursor.is_punct('}') {
        if matches!(cursor.peek().tok, Tok::Eof) {
            return Err(ParseDiag {
                line: cursor.line(),
                message: "unterminated field definition list".to_owned(),
            });
        }
        skip_description(cursor);
        let name = cursor.expect_name()?;
        let args = parse_arg_defs(cursor)?;
        cursor.expect_punct(':')?;
        let ty = parse_type_ref(cursor)?;
        skip_directives(cursor)?;
        type_def.fields.insert(name, FieldDef { args, ty });
    }
    cursor.expect_punct('}')?;
    Ok(())
}

fn parse_sdl_input_fields(cursor: &mut Cursor, type_def: &mut TypeDef) -> Result<(), ParseDiag> {
    if !cursor.eat_punct('{') {
        return Ok(());
    }
    while !cursor.is_punct('}') {
        if matches!(cursor.peek().tok, Tok::Eof) {
            return Err(ParseDiag {
                line: cursor.line(),
                message: "unterminated input field definition list".to_owned(),
            });
        }
        skip_description(cursor);
        let name = cursor.expect_name()?;
        cursor.expect_punct(':')?;
        let ty = parse_type_ref(cursor)?;
        if cursor.eat_punct('=') {
            let _ = skip_value(cursor)?;
        }
        skip_directives(cursor)?;
        type_def.fields.insert(
            name,
            FieldDef {
                args: BTreeMap::new(),
                ty,
            },
        );
    }
    cursor.expect_punct('}')?;
    Ok(())
}

fn parse_implements(cursor: &mut Cursor) -> Result<Vec<String>, ParseDiag> {
    let mut names = Vec::new();
    if cursor.eat_punct('&') {
        names.push(cursor.expect_name()?);
    }
    while cursor.is_name("implements") {
        cursor.bump();
        cursor.eat_punct('&');
        names.push(cursor.expect_name()?);
        while cursor.eat_punct('&') {
            names.push(cursor.expect_name()?);
        }
    }
    Ok(names)
}

#[allow(clippy::too_many_lines)] // reason: recursive-descent SDL parser covering all definition kinds.
fn parse_sdl(sdl: &str) -> Result<Schema, ParseDiag> {
    let tokens = lex(sdl)?;
    let mut cursor = Cursor::new(tokens);
    let mut schema = Schema::default();
    let mut seen_schema_block = false;
    while !matches!(cursor.peek().tok, Tok::Eof) {
        skip_description(&mut cursor);
        if matches!(cursor.peek().tok, Tok::Eof) {
            break;
        }
        let mut extend = false;
        if cursor.is_name("extend") {
            cursor.bump();
            extend = true;
        }
        let keyword = cursor.expect_name()?;
        match keyword.as_str() {
            "schema" => {
                skip_directives(&mut cursor)?;
                if cursor.eat_punct('{') {
                    seen_schema_block = true;
                    while !cursor.is_punct('}') {
                        if matches!(cursor.peek().tok, Tok::Eof) {
                            return Err(ParseDiag {
                                line: cursor.line(),
                                message: "unterminated schema block".to_owned(),
                            });
                        }
                        let op = cursor.expect_name()?;
                        cursor.expect_punct(':')?;
                        let type_name = cursor.expect_name()?;
                        match op.as_str() {
                            "query" => schema.query = Some(type_name),
                            "mutation" => schema.mutation = Some(type_name),
                            "subscription" => schema.subscription = Some(type_name),
                            _ => {
                                return Err(ParseDiag {
                                    line: cursor.line(),
                                    message: format!("unknown operation type {op}"),
                                });
                            }
                        }
                    }
                    cursor.expect_punct('}')?;
                }
            }
            "directive" => {
                cursor.expect_punct('@')?;
                let _ = cursor.expect_name()?;
                let _ = parse_arg_defs(&mut cursor)?;
                if cursor.is_name("repeatable") {
                    cursor.bump();
                }
                if cursor.is_name("on") {
                    cursor.bump();
                    cursor.eat_punct('|');
                    let _ = cursor.expect_name()?;
                    while cursor.eat_punct('|') {
                        let _ = cursor.expect_name()?;
                    }
                }
            }
            "scalar" => {
                let name = cursor.expect_name()?;
                skip_directives(&mut cursor)?;
                get_or_insert_type(&mut schema, &name, TypeKind::Scalar);
            }
            "type" | "interface" => {
                let name = cursor.expect_name()?;
                let implements = parse_implements(&mut cursor)?;
                skip_directives(&mut cursor)?;
                let kind = if keyword == "type" {
                    TypeKind::Object
                } else {
                    TypeKind::Interface
                };
                let type_def = get_or_insert_type(&mut schema, &name, kind);
                for implemented in implements {
                    if !type_def.implements.contains(&implemented) {
                        type_def.implements.push(implemented);
                    }
                }
                parse_sdl_fields(&mut cursor, type_def)?;
            }
            "union" => {
                let name = cursor.expect_name()?;
                skip_directives(&mut cursor)?;
                let mut members = Vec::new();
                if cursor.eat_punct('=') {
                    cursor.eat_punct('|');
                    members.push(cursor.expect_name()?);
                    while cursor.eat_punct('|') {
                        members.push(cursor.expect_name()?);
                    }
                }
                let type_def = get_or_insert_type(&mut schema, &name, TypeKind::Union);
                for member in members {
                    if !type_def.possible_types.contains(&member) {
                        type_def.possible_types.push(member);
                    }
                }
            }
            "enum" => {
                let name = cursor.expect_name()?;
                skip_directives(&mut cursor)?;
                let type_def = get_or_insert_type(&mut schema, &name, TypeKind::Enum);
                if cursor.eat_punct('{') {
                    while !cursor.is_punct('}') {
                        if matches!(cursor.peek().tok, Tok::Eof) {
                            return Err(ParseDiag {
                                line: cursor.line(),
                                message: "unterminated enum definition".to_owned(),
                            });
                        }
                        skip_description(&mut cursor);
                        if cursor.is_punct('}') {
                            break;
                        }
                        let value = cursor.expect_name()?;
                        skip_directives(&mut cursor)?;
                        if !type_def.enum_values.contains(&value) {
                            type_def.enum_values.push(value);
                        }
                    }
                    cursor.expect_punct('}')?;
                }
            }
            "input" => {
                let name = cursor.expect_name()?;
                skip_directives(&mut cursor)?;
                let type_def = get_or_insert_type(&mut schema, &name, TypeKind::Input);
                parse_sdl_input_fields(&mut cursor, type_def)?;
            }
            other => {
                let _ = extend;
                return Err(ParseDiag {
                    line: cursor.line(),
                    message: format!("unexpected SDL keyword '{other}'"),
                });
            }
        }
    }
    if !seen_schema_block {
        if schema.query.is_none() && schema.types.contains_key("Query") {
            schema.query = Some("Query".to_owned());
        }
        if schema.mutation.is_none() && schema.types.contains_key("Mutation") {
            schema.mutation = Some("Mutation".to_owned());
        }
        if schema.subscription.is_none() && schema.types.contains_key("Subscription") {
            schema.subscription = Some("Subscription".to_owned());
        }
    }
    if schema.types.is_empty() {
        return Err(ParseDiag {
            line: 1,
            message: "schema contains no type definitions".to_owned(),
        });
    }
    Ok(schema)
}

// ---------------------------------------------------------------------------
// Executable document parser
// ---------------------------------------------------------------------------

fn parse_selection_set(cursor: &mut Cursor) -> Result<Vec<Selection>, ParseDiag> {
    cursor.expect_punct('{')?;
    let mut selections = Vec::new();
    while !cursor.is_punct('}') {
        if matches!(cursor.peek().tok, Tok::Eof) {
            return Err(ParseDiag {
                line: cursor.line(),
                message: "unterminated selection set".to_owned(),
            });
        }
        if matches!(cursor.peek().tok, Tok::Spread) {
            let spread_line = cursor.line();
            cursor.bump();
            if cursor.is_name("on") {
                cursor.bump();
                let condition = cursor.expect_name()?;
                skip_directives(cursor)?;
                let selection = parse_selection_set(cursor)?;
                selections.push(Selection::InlineFragment {
                    type_condition: Some(condition),
                    selection,
                    line: spread_line,
                });
            } else if matches!(&cursor.peek().tok, Tok::Punct('@' | '{')) {
                skip_directives(cursor)?;
                let selection = parse_selection_set(cursor)?;
                selections.push(Selection::InlineFragment {
                    type_condition: None,
                    selection,
                    line: spread_line,
                });
            } else {
                let name = cursor.expect_name()?;
                skip_directives(cursor)?;
                selections.push(Selection::FragmentSpread {
                    name,
                    line: spread_line,
                });
            }
        } else {
            let field_line = cursor.line();
            let first = cursor.expect_name()?;
            let (alias, name) = if cursor.eat_punct(':') {
                (Some(first), cursor.expect_name()?)
            } else {
                (None, first)
            };
            let _ = alias;
            let mut args = Vec::new();
            if cursor.eat_punct('(') {
                while !cursor.is_punct(')') {
                    if matches!(cursor.peek().tok, Tok::Eof) {
                        return Err(ParseDiag {
                            line: cursor.line(),
                            message: "unterminated argument list".to_owned(),
                        });
                    }
                    let arg_line = cursor.line();
                    let arg_name = cursor.expect_name()?;
                    cursor.expect_punct(':')?;
                    let value = skip_value(cursor)?;
                    args.push((arg_name, value, arg_line));
                }
                cursor.expect_punct(')')?;
            }
            skip_directives(cursor)?;
            let selection = if cursor.is_punct('{') {
                Some(parse_selection_set(cursor)?)
            } else {
                None
            };
            selections.push(Selection::Field(FieldSel {
                name,
                args,
                selection,
                line: field_line,
            }));
        }
    }
    cursor.expect_punct('}')?;
    Ok(selections)
}

fn parse_document(text: &str) -> Result<Document, ParseDiag> {
    let tokens = lex(text)?;
    let mut cursor = Cursor::new(tokens);
    let mut document = Document::default();
    while !matches!(cursor.peek().tok, Tok::Eof) {
        if cursor.is_punct('{') {
            let line = cursor.line();
            let selection = parse_selection_set(&mut cursor)?;
            document.operations.push(Operation {
                kind: OperationKind::Query,
                name: None,
                variables: BTreeMap::new(),
                selection,
                line,
            });
            continue;
        }
        let line = cursor.line();
        let first = cursor.expect_name()?;
        match first.as_str() {
            "query" | "mutation" | "subscription" => {
                let kind = match first.as_str() {
                    "query" => OperationKind::Query,
                    "mutation" => OperationKind::Mutation,
                    _ => OperationKind::Subscription,
                };
                let name = if matches!(cursor.peek().tok, Tok::Name(_)) {
                    Some(cursor.expect_name()?)
                } else {
                    None
                };
                let mut variables = BTreeMap::new();
                if cursor.eat_punct('(') {
                    while !cursor.is_punct(')') {
                        if matches!(cursor.peek().tok, Tok::Eof) {
                            return Err(ParseDiag {
                                line: cursor.line(),
                                message: "unterminated variable definitions".to_owned(),
                            });
                        }
                        cursor.expect_punct('$')?;
                        let var_name = cursor.expect_name()?;
                        cursor.expect_punct(':')?;
                        let ty = parse_type_ref(&mut cursor)?;
                        let mut has_default = false;
                        if cursor.eat_punct('=') {
                            let _ = skip_value(&mut cursor)?;
                            has_default = true;
                        }
                        skip_directives(&mut cursor)?;
                        variables.insert(var_name, VarDef { ty, has_default });
                    }
                    cursor.expect_punct(')')?;
                }
                skip_directives(&mut cursor)?;
                let selection = parse_selection_set(&mut cursor)?;
                document.operations.push(Operation {
                    kind,
                    name,
                    variables,
                    selection,
                    line,
                });
            }
            "fragment" => {
                let name = cursor.expect_name()?;
                if !cursor.is_name("on") {
                    return Err(ParseDiag {
                        line: cursor.line(),
                        message: "expected 'on' in fragment definition".to_owned(),
                    });
                }
                cursor.bump();
                let type_condition = cursor.expect_name()?;
                skip_directives(&mut cursor)?;
                let selection = parse_selection_set(&mut cursor)?;
                document.fragments.push(Fragment {
                    name,
                    type_condition,
                    selection,
                    line,
                });
            }
            other => {
                return Err(ParseDiag {
                    line: cursor.line(),
                    message: format!("unexpected token '{other}'"),
                });
            }
        }
    }
    Ok(document)
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

struct ValidationError {
    message: String,
    line: u32,
}

struct Validator<'a> {
    schema: &'a Schema,
    document: &'a Document,
    errors: Vec<ValidationError>,
}

impl Validator<'_> {
    fn error(&mut self, line: u32, message: impl Into<String>) {
        self.errors.push(ValidationError {
            line,
            message: message.into(),
        });
    }

    fn validate_root(&mut self, operation: &Operation) {
        let root = match operation.kind {
            OperationKind::Query => self.schema.query.as_deref(),
            OperationKind::Mutation => self.schema.mutation.as_deref(),
            OperationKind::Subscription => self.schema.subscription.as_deref(),
        };
        let Some(root) = root else {
            self.error(
                operation.line,
                format!(
                    "Schema is not configured for {} operations.",
                    operation.kind.as_str()
                ),
            );
            return;
        };
        if !self.schema.types.contains_key(root) {
            self.error(operation.line, format!("Unknown type '{root}'."));
            return;
        }
        let mut used = BTreeSet::new();
        let mut visiting = BTreeSet::new();
        self.validate_selection(
            &operation.selection,
            root,
            &operation.variables,
            &mut used,
            &mut visiting,
        );
        for name in operation.variables.keys() {
            if !used.contains(name) {
                let suffix = operation
                    .name
                    .as_deref()
                    .map_or_else(String::new, |op| format!(" in operation '{op}'"));
                self.error(
                    operation.line,
                    format!("Variable '${name}' is never used{suffix}."),
                );
            }
        }
    }

    fn validate_fragments(&mut self) {
        for fragment in &self.document.fragments {
            if !self.schema.types.contains_key(&fragment.type_condition) {
                self.error(fragment.line, {
                    let condition = &fragment.type_condition;
                    format!("Unknown type '{condition}'.")
                });
                continue;
            }
            if !matches!(
                self.schema.types[&fragment.type_condition].kind,
                TypeKind::Object | TypeKind::Interface | TypeKind::Union
            ) {
                self.error(
                    fragment.line,
                    format!(
                        "Fragment '{}' cannot condition on non composite type '{}'.",
                        fragment.name, fragment.type_condition
                    ),
                );
                continue;
            }
            let empty: BTreeMap<String, VarDef> = BTreeMap::new();
            let mut used = BTreeSet::new();
            let mut visiting = BTreeSet::new();
            self.validate_selection(
                &fragment.selection,
                &fragment.type_condition,
                &empty,
                &mut used,
                &mut visiting,
            );
        }
    }

    #[allow(clippy::too_many_arguments)] // reason: recursive validator carries the selection scope.
    #[allow(clippy::too_many_lines)] // reason: validates every selection kind in one pass.
    fn validate_selection(
        &mut self,
        selections: &[Selection],
        parent: &str,
        variables: &BTreeMap<String, VarDef>,
        used: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
    ) {
        let Some(parent_def) = self.schema.types.get(parent) else {
            return;
        };
        let parent_kind = parent_def.kind;
        for selection in selections {
            match selection {
                Selection::Field(field) => {
                    if field.name == "__typename" {
                        continue;
                    }
                    if parent_kind == TypeKind::Union {
                        self.error(field.line, {
                            let name = &field.name;
                            format!("Cannot query field '{name}' on type '{parent}'.")
                        });
                        continue;
                    }
                    if parent_kind != TypeKind::Object && parent_kind != TypeKind::Interface {
                        self.error(field.line, {
                            let name = &field.name;
                            format!("Cannot query field '{name}' on type '{parent}'.")
                        });
                        continue;
                    }
                    let field_def = self.schema.field(parent, &field.name).cloned();
                    let Some(field_def) = field_def else {
                        self.error(field.line, {
                            let name = &field.name;
                            format!("Cannot query field '{name}' on type '{parent}'.")
                        });
                        continue;
                    };
                    self.validate_arguments(
                        &field.args,
                        &field_def,
                        parent,
                        &field.name,
                        variables,
                        used,
                    );
                    let Some(return_type) = field_def.ty.named() else {
                        continue;
                    };
                    let Some(return_def) = self.schema.types.get(return_type) else {
                        if is_builtin_scalar(return_type) {
                            if field.selection.is_some() {
                                self.error(
                                    field.line,
                                    format!(
                                        "Field '{}' must not have a selection since type '{return_type}' has no subfields.",
                                        field.name
                                    ),
                                );
                            }
                            continue;
                        }
                        self.error(field.line, format!("Unknown type '{return_type}'."));
                        continue;
                    };
                    let composite = matches!(
                        return_def.kind,
                        TypeKind::Object | TypeKind::Interface | TypeKind::Union
                    );
                    match (&field.selection, composite) {
                        (Some(sub), true) => {
                            let zero_args: Vec<(String, Value, u32)> = Vec::new();
                            let _ = zero_args;
                            self.validate_selection(sub, return_type, variables, used, visiting);
                        }
                        (None, true) => {
                            self.error(
                                field.line,
                                format!(
                                    "Field '{}' of type '{return_type}' must have a selection of subfields.",
                                    field.name
                                ),
                            );
                        }
                        (Some(_), false) => {
                            self.error(
                                field.line,
                                format!(
                                    "Field '{}' must not have a selection since type '{return_type}' has no subfields.",
                                    field.name
                                ),
                            );
                        }
                        (None, false) => {}
                    }
                }
                Selection::FragmentSpread { name, line } => {
                    let Some(fragment) = self.document.fragment(name) else {
                        self.error(*line, format!("Unknown fragment '{name}'."));
                        continue;
                    };
                    if !self.schema.types_overlap(parent, &fragment.type_condition) {
                        self.error(
                            *line,
                            format!(
                                "Fragment '{}' cannot be spread here as objects of type '{parent}' can never be of type '{}'.",
                                fragment.name, fragment.type_condition
                            ),
                        );
                    }
                    if visiting.insert(name.clone()) {
                        let fragment = fragment.clone();
                        collect_used_variables(&fragment.selection, used, self.document, visiting);
                        visiting.remove(name);
                    }
                }
                Selection::InlineFragment {
                    type_condition,
                    selection: sub,
                    line,
                } => {
                    let target = type_condition.as_deref().unwrap_or(parent);
                    if let Some(condition) = type_condition {
                        if !self.schema.types.contains_key(condition) {
                            self.error(*line, format!("Unknown type '{condition}'."));
                            continue;
                        }
                        if !self.schema.types_overlap(parent, condition) {
                            self.error(
                                *line,
                                format!(
                                    "Fragment cannot be spread here as objects of type '{parent}' can never be of type '{condition}'."
                                ),
                            );
                        }
                    }
                    self.validate_selection(sub, target, variables, used, visiting);
                }
            }
        }
    }

    fn validate_arguments(
        &mut self,
        provided: &[(String, Value, u32)],
        field_def: &FieldDef,
        parent: &str,
        field_name: &str,
        variables: &BTreeMap<String, VarDef>,
        used: &mut BTreeSet<String>,
    ) {
        for (arg_name, value, line) in provided {
            let Some(arg_def) = field_def.args.get(arg_name) else {
                self.error(
                    *line,
                    format!(
                        "Unknown argument '{arg_name}' on field '{field_name}' of type '{parent}'."
                    ),
                );
                self.validate_value_variables(value, variables, used, *line);
                continue;
            };
            self.validate_value_against(
                value,
                &arg_def.ty,
                arg_def.has_default,
                variables,
                used,
                *line,
            );
        }
        for (arg_name, arg_def) in &field_def.args {
            if arg_def.ty.is_non_null()
                && !arg_def.has_default
                && !provided.iter().any(|(name, _, _)| name == arg_name)
            {
                self.error(
                    provided.first().map_or(1, |(_, _, line)| *line),
                    format!(
                        "Field '{field_name}' argument '{arg_name}' of type '{}' is required, but it was not provided.",
                        arg_def.ty.display()
                    ),
                );
            }
        }
    }

    fn validate_value_variables(
        &mut self,
        value: &Value,
        variables: &BTreeMap<String, VarDef>,
        used: &mut BTreeSet<String>,
        line: u32,
    ) {
        match value {
            Value::Variable(name) => {
                used.insert(name.clone());
                if !variables.contains_key(name) {
                    self.error(line, format!("Variable '${name}' is not defined."));
                }
            }
            Value::List(items) => {
                for item in items {
                    self.validate_value_variables(item, variables, used, line);
                }
            }
            Value::Object(fields) => {
                for (_, item) in fields {
                    self.validate_value_variables(item, variables, used, line);
                }
            }
            Value::Constant => {}
        }
    }

    fn validate_value_against(
        &mut self,
        value: &Value,
        expected: &TypeRef,
        location_has_default: bool,
        variables: &BTreeMap<String, VarDef>,
        used: &mut BTreeSet<String>,
        line: u32,
    ) {
        match value {
            Value::Variable(name) => {
                used.insert(name.clone());
                let Some(var) = variables.get(name) else {
                    self.error(line, format!("Variable '${name}' is not defined."));
                    return;
                };
                if !type_allowed(&var.ty, expected, var.has_default, location_has_default) {
                    self.error(
                        line,
                        format!(
                            "Variable '${name}' of type '{}' used in position expecting type '{}'.",
                            var.ty.display(),
                            expected.display()
                        ),
                    );
                }
            }
            Value::List(items) => {
                let inner = match expected.base() {
                    TypeRef::List(inner) => inner.as_ref(),
                    other => other,
                };
                for item in items {
                    self.validate_value_against(item, inner, false, variables, used, line);
                }
            }
            Value::Object(fields) => {
                for (_, item) in fields {
                    self.validate_value_variables(item, variables, used, line);
                }
            }
            Value::Constant => {}
        }
    }
}

fn collect_used_variables(
    selections: &[Selection],
    used: &mut BTreeSet<String>,
    document: &Document,
    visiting: &mut BTreeSet<String>,
) {
    for selection in selections {
        match selection {
            Selection::Field(field) => {
                for (_, value, _) in &field.args {
                    value.collect_variables(used);
                }
                if let Some(sub) = &field.selection {
                    collect_used_variables(sub, used, document, visiting);
                }
            }
            Selection::FragmentSpread { name, .. } => {
                if visiting.insert(name.clone()) {
                    if let Some(fragment) = document.fragment(name) {
                        collect_used_variables(&fragment.selection, used, document, visiting);
                    }
                    visiting.remove(name);
                }
            }
            Selection::InlineFragment { selection, .. } => {
                collect_used_variables(selection, used, document, visiting);
            }
        }
    }
}

#[allow(clippy::match_same_arms)] // reason: explicit non-null arm documents the variable-position rule.
fn is_named_subtype(var: &TypeRef, loc: &TypeRef) -> bool {
    match (var, loc) {
        (TypeRef::NonNull(var_inner), TypeRef::NonNull(loc_inner)) => {
            is_named_subtype(var_inner, loc_inner)
        }
        (TypeRef::NonNull(var_inner), other) => is_named_subtype(var_inner, other),
        (_, TypeRef::NonNull(_)) => {
            // A nullable variable may not flow into a non-null location without a default.
            false
        }
        (TypeRef::Named(a), TypeRef::Named(b)) => a == b,
        (TypeRef::List(a), TypeRef::List(b)) => is_named_subtype(a, b),
        _ => false,
    }
}

fn is_builtin_scalar(name: &str) -> bool {
    matches!(name, "ID" | "String" | "Int" | "Float" | "Boolean")
}

fn type_allowed(
    var: &TypeRef,
    location: &TypeRef,
    var_has_default: bool,
    location_has_default: bool,
) -> bool {
    if is_named_subtype(var, location) {
        return true;
    }
    if !var.is_non_null() && location.is_non_null() && (var_has_default || location_has_default) {
        let inner = match location {
            TypeRef::NonNull(inner) => inner.as_ref(),
            other => other,
        };
        return type_allowed(var, inner, var_has_default, location_has_default);
    }
    false
}

fn map_error(message: &str) -> &'static str {
    let msg = message.to_lowercase();
    if msg.contains("cannot query field") || msg.contains("unknown field") {
        return root_cause::UNKNOWN_RESPONSE_FIELD;
    }
    if msg.contains("unknown argument") {
        return root_cause::UNKNOWN_RESPONSE_FIELD;
    }
    if msg.contains("unknown type") {
        return root_cause::MISSING_ENDPOINT;
    }
    if msg.contains("used in position expecting type") || msg.contains("type mismatch") {
        return root_cause::FLOW_TYPE_MISMATCH;
    }
    if msg.contains("is required") && msg.contains("not provided") {
        return root_cause::FLOW_REQUIRED_DROPPED;
    }
    if msg.contains("field") && msg.contains("not defined") {
        return root_cause::FLOW_FIELD_MISSING;
    }
    root_cause::MISSING_FIELD
}

/// Validate one extracted GraphQL document against an SDL schema.
///
/// Returns `(violations, sdl_error)`; `sdl_error` is the degraded marker when the schema could
/// not be built.
#[must_use]
pub fn validate_documents(schema_sdl: &str, documents: &[GqlDocument]) -> SchemaCheck {
    let schema = match parse_sdl(schema_sdl) {
        Ok(schema) => schema,
        Err(diag) => {
            return SchemaCheck {
                schema_types: 0,
                violations: Vec::new(),
                degraded: Some(diag.message.clone()),
                degraded_line: diag.line,
                parse_errors: vec![(String::new(), diag.line, diag.message)],
            };
        }
    };
    let schema_types = schema.types.len() + 5; // include built-in scalars like graphql-core's type_map
    let mut violations = Vec::new();
    let mut parse_errors = Vec::new();
    for document in documents {
        let parsed = match parse_document(&document.text) {
            Ok(parsed) => parsed,
            Err(diag) => {
                let message = {
                    let detail = &diag.message;
                    format!("parse error: {detail}")
                };
                violations.push(
                    Violation::new("FAIL", "gql_schema", message.clone())
                        .root_cause(root_cause::SYNTAX_ERROR)
                        .client(Location::client(
                            &document.file,
                            document.line + diag.line.saturating_sub(1),
                            Some(&document.name),
                        ))
                        .evidence(document.name.clone()),
                );
                parse_errors.push((
                    document.file.clone(),
                    document.line + diag.line.saturating_sub(1),
                    diag.message.clone(),
                ));
                continue;
            }
        };
        let mut validator = Validator {
            schema: &schema,
            document: &parsed,
            errors: Vec::new(),
        };
        validator.validate_fragments();
        for operation in &parsed.operations {
            validator.validate_root(operation);
        }
        let errors = validator.errors;
        for error in errors {
            let line = document.line + error.line.saturating_sub(1);
            let root = map_error(&error.message);
            violations.push(
                Violation::new("FAIL", "gql_schema", error.message.clone())
                    .root_cause(root)
                    .client(Location::client(&document.file, line, Some(&document.name)))
                    .evidence({
                        let name = &document.name;
                        let file = &document.file;
                        format!("document {name} in {file}")
                    }),
            );
        }
    }
    SchemaCheck {
        schema_types,
        violations,
        degraded: None,
        degraded_line: 0,
        parse_errors,
    }
}

/// Outcome of validating documents against an SDL schema.
#[derive(Debug, Clone, Default)]
pub struct SchemaCheck {
    /// Types loaded (including built-in scalars).
    pub schema_types: usize,
    /// GraphQL validation failures.
    pub violations: Vec<Violation>,
    /// Set when the schema could not be built (degraded stage).
    pub degraded: Option<String>,
    /// Line of the schema parse error.
    pub degraded_line: u32,
    /// Document parse errors as `(file, line, message)`.
    pub parse_errors: Vec<(String, u32, String)>,
}

/// Run the `graphql` mode over the loaded source tree.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one linear schema discovery, document parse and validation pipeline.
pub fn run_mode(tree: &crate::contracts::scan::LoadedTree) -> crate::contracts::report::Report {
    use crate::contracts::report::{Location, Report, Violation};
    use crate::contracts::ts;

    let mut report = Report::new("graphql");
    report.summary.files_scanned = tree.texts.len();
    report.summary.files_skipped = tree.skipped;
    if !tree.complete {
        report.complete = false;
        report.note(tree.incomplete_reason());
    }

    // Discover schema SDL: prefer supergraph.graphql, else merge SDL files.
    let mut schema_files: Vec<String> = tree
        .texts
        .keys()
        .filter(|file| {
            (has_extension(file, "graphql") || has_extension(file, "gql"))
                && tree.texts.get(*file).is_some_and(|text| {
                    text.contains("type Query")
                        || text.contains("type Mutation")
                        || text.contains("schema {")
                        || text.contains("extend type")
                        || text.contains("extend schema")
                })
        })
        .cloned()
        .collect();
    schema_files.sort();
    let supergraph_first: Vec<String> = schema_files
        .iter()
        .filter(|file| file.ends_with("supergraph.graphql"))
        .cloned()
        .collect();
    if !supergraph_first.is_empty() {
        for file in &supergraph_first {
            schema_files.retain(|candidate| candidate != file);
        }
        let mut ordered = supergraph_first;
        ordered.extend(schema_files);
        schema_files = ordered;
    }
    if schema_files.is_empty() {
        let message = "no GraphQL schema file (SDL/supergraph.graphql) found in the scanned paths";
        report.parse_error("graphql_schema", "<schema>", None, message);
        report.fail(
            Violation::new(
                "FAIL",
                "gql_schema_unavailable",
                format!(
                    "GraphQL stage SKIPPED (degraded): 0 GraphQL document(s) were NOT validated. This result is NOT a pass. Reason: {message}"
                ),
            )
            .root_cause(root_cause::GRAPHQL_SCHEMA_UNAVAILABLE)
            .suggestion("Provide a GraphQL SDL schema file or supergraph.graphql"),
        );
        report.finish();
        return report;
    }
    let mut sdl_parts = Vec::new();
    for file in &schema_files {
        if let Some(text) = tree.texts.get(file) {
            sdl_parts.push(text.clone());
        }
    }
    let schema_sdl = sdl_parts.join("\n");

    // Extract GraphQL documents from TS/JS/Svelte templates and .graphql files.
    let mut documents = Vec::new();
    for (file, text) in &tree.texts {
        if has_extension(file, "graphql") || has_extension(file, "gql") {
            if schema_files.iter().any(|schema| schema == file) {
                continue;
            }
            let lower = text.to_lowercase();
            if lower.contains("query")
                || lower.contains("mutation")
                || lower.contains("subscription")
                || lower.contains("fragment")
            {
                let name = file
                    .rsplit('/')
                    .next()
                    .unwrap_or(file)
                    .trim_end_matches(".graphql")
                    .trim_end_matches(".gql")
                    .to_owned();
                documents.push(crate::contracts::types::GqlDocument {
                    name,
                    text: text.clone(),
                    file: file.clone(),
                    line: 1,
                });
            }
            continue;
        }
        let ts_like = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".svelte"]
            .iter()
            .any(|suffix| file.ends_with(suffix))
            && !file.ends_with(".d.ts");
        if !ts_like {
            continue;
        }
        if (text.contains("gql") || text.contains("graphql"))
            && let Some((line, message)) = ts::syntax_error(text, file)
        {
            report.parse_error("typescript", file, Some(line), &message);
            report.fail(
                Violation::new(
                    "FAIL",
                    "typescript_syntax",
                    format!("SyntaxError in {file} line {line}: {message}"),
                )
                .root_cause(root_cause::SYNTAX_ERROR)
                .server(Location::client(file, line, None))
                .evidence(message),
            );
        }
        documents.extend(ts::parse_gql_documents(text, file));
    }
    report.summary.gql_documents = documents.len();
    if documents.is_empty() {
        report.note("no GraphQL documents were discovered in the scanned paths");
        report.complete = false;
    }

    let check = validate_documents(&schema_sdl, &documents);
    report.summary.schema_types = check.schema_types;
    for (file, line, message) in &check.parse_errors {
        if file.is_empty() {
            report.parse_error("graphql_schema", &schema_files[0], Some(*line), message);
        } else {
            report.parse_error("graphql", file, Some(*line), message);
        }
    }
    if let Some(reason) = &check.degraded {
        report.note("GraphQL stage SKIPPED (degraded)");
        report.fail(
            Violation::new(
                "FAIL",
                "gql_schema_unavailable",
                format!(
                    "GraphQL stage SKIPPED (degraded): {} GraphQL document(s) were NOT validated. This result is NOT a pass. Reason: {reason}",
                    documents.len()
                ),
            )
            .root_cause(root_cause::GRAPHQL_SCHEMA_UNAVAILABLE)
            .suggestion(
                "Check that the schema SDL is complete and valid GraphQL (federation directives \
                 are accepted and ignored)",
            )
            .evidence(reason.clone()),
        );
        report.complete = false;
    } else {
        for violation in check.violations {
            if violation.severity == "FAIL" {
                report.fail(violation);
            } else {
                report.warn(violation);
            }
        }
    }
    report.finish();
    report
}

fn format_diag(diag: ParseDiag) -> String {
    let line = diag.line;
    let message = diag.message;
    format!("line {line}: {message}")
}

/// Parse an SDL document (exposed for unit tests).
///
/// # Errors
///
/// A diagnostic when the SDL is malformed.
pub fn parse_sdl_for_test(sdl: &str) -> Result<usize, String> {
    parse_sdl(sdl)
        .map(|schema| schema.types.len())
        .map_err(format_diag)
}

/// Parse an executable GraphQL document and return its operation count (for unit tests).
///
/// # Errors
///
/// A diagnostic when the document is malformed.
pub fn parse_document_for_test(text: &str) -> Result<usize, String> {
    parse_document(text)
        .map(|document| document.operations.len())
        .map_err(format_diag)
}
