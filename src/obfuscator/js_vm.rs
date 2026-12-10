use super::{
    compute_entropy_bytes, format_hex_preview, rand_inclusive, random_hex, shuffle_vec,
    ObfuscateBundleMode, ObfuscateResult, ObfuscateStats,
};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
enum JsTokKind {
    Eof,
    Ident,
    Number,
    Str,
    Template,
    Regex,
    Punct,
}

#[derive(Debug, Clone)]
struct JsToken {
    kind: JsTokKind,
    val: String,
    regex_flags: String,
    num: Option<f64>,
}

fn is_js_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}

fn is_js_ident_part(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn can_precede_regex(prev: Option<&JsToken>) -> bool {
    let Some(p) = prev else {
        return true;
    };
    match p.kind {
        JsTokKind::Punct => !matches!(p.val.as_str(), ")" | "]" | "}" | "++" | "--"),
        JsTokKind::Ident => matches!(
            p.val.as_str(),
            "return"
                | "throw"
                | "case"
                | "delete"
                | "void"
                | "typeof"
                | "instanceof"
                | "in"
                | "of"
                | "new"
                | "else"
                | "do"
                | "await"
                | "yield"
        ),
        _ => false,
    }
}

fn tokenize_js(source: &str) -> Result<Vec<JsToken>, String> {
    let chars: Vec<char> = source.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut tokens: Vec<JsToken> = Vec::new();

    if source.starts_with("#!") {
        while i < len && chars[i] != '\n' {
            i += 1;
        }
    }

    while i < len {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }

        // Line comment
        if ch == '/' && i + 1 < len && chars[i + 1] == '/' {
            i += 2;
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        // Block comment
        if ch == '/' && i + 1 < len && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < len && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }

        // Regex literal
        if ch == '/' && can_precede_regex(tokens.last()) {
            i += 1;
            let mut pattern = String::new();
            let mut in_class = false;
            while i < len {
                let c = chars[i];
                if c == '\\' && i + 1 < len {
                    pattern.push(c);
                    pattern.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if c == '[' {
                    in_class = true;
                } else if c == ']' {
                    in_class = false;
                } else if c == '/' && !in_class {
                    break;
                } else if c == '\n' || c == '\r' {
                    return Err("Unterminated regex literal".to_string());
                }
                pattern.push(c);
                i += 1;
            }
            if i >= len || chars[i] != '/' {
                return Err("Unterminated regex literal".to_string());
            }
            i += 1;
            let mut flags = String::new();
            while i < len && chars[i].is_ascii_alphabetic() {
                flags.push(chars[i]);
                i += 1;
            }
            tokens.push(JsToken {
                kind: JsTokKind::Regex,
                val: pattern,
                regex_flags: flags,
                num: None,
            });
            continue;
        }

        // String literal
        if ch == '"' || ch == '\'' {
            let quote = ch;
            i += 1;
            let mut out = String::new();
            while i < len && chars[i] != quote {
                if chars[i] == '\\' {
                    i += 1;
                    if i >= len {
                        return Err("Unterminated escape in string".to_string());
                    }
                    let esc = chars[i];
                    i += 1;
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\x08'),
                        'f' => out.push('\x0c'),
                        '0' => out.push('\0'),
                        '\\' | '"' | '\'' => out.push(esc),
                        'x' => {
                            if i + 2 <= len {
                                let hx: String = chars[i..i + 2].iter().collect();
                                if let Ok(v) = u8::from_str_radix(&hx, 16) {
                                    out.push(v as char);
                                    i += 2;
                                    continue;
                                }
                            }
                            out.push('x');
                        }
                        'u' => {
                            if i < len && chars[i] == '{' {
                                if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '}')
                                {
                                    let hx: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                                    if let Ok(cp) = u32::from_str_radix(&hx, 16) {
                                        if let Some(uc) = char::from_u32(cp) {
                                            out.push(uc);
                                            i += rel_end + 2;
                                            continue;
                                        }
                                    }
                                }
                            } else if i + 4 <= len {
                                let hx: String = chars[i..i + 4].iter().collect();
                                if let Ok(cp) = u32::from_str_radix(&hx, 16) {
                                    if let Some(uc) = char::from_u32(cp) {
                                        out.push(uc);
                                        i += 4;
                                        continue;
                                    }
                                }
                            }
                            out.push('u');
                        }
                        '\n' => {}
                        '\r' => {
                            if i < len && chars[i] == '\n' {
                                i += 1;
                            }
                        }
                        other => out.push(other),
                    }
                } else {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            if i >= len {
                return Err("Unterminated JS string literal".to_string());
            }
            i += 1;
            tokens.push(JsToken {
                kind: JsTokKind::Str,
                val: out,
                regex_flags: String::new(),
                num: None,
            });
            continue;
        }

        // Template literal (raw representation processed in parser if needed, only simple here -> delegate complex ${} cleanly)
        if ch == '`' {
            i += 1;
            let mut raw = String::new();
            let mut has_interp = false;
            let mut depth = 0usize;
            while i < len {
                let c = chars[i];
                if c == '\\' && i + 1 < len {
                    raw.push(c);
                    raw.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if c == '$' && i + 1 < len && chars[i + 1] == '{' && depth == 0 {
                    has_interp = true;
                    depth = 1;
                    raw.push_str("${");
                    i += 2;
                    continue;
                }
                if depth > 0 {
                    if c == '{' {
                        depth += 1;
                    } else if c == '}' {
                        depth -= 1;
                    }
                    raw.push(c);
                    i += 1;
                    continue;
                }
                if c == '`' {
                    break;
                }
                raw.push(c);
                i += 1;
            }
            if i >= len || chars[i] != '`' {
                return Err("Unterminated template literal".to_string());
            }
            i += 1;
            if !has_interp {
                let unescaped = raw
                    .replace("\\n", "\n")
                    .replace("\\r", "\r")
                    .replace("\\t", "\t")
                    .replace("\\`", "`")
                    .replace("\\\\", "\\");
                tokens.push(JsToken {
                    kind: JsTokKind::Str,
                    val: unescaped,
                    regex_flags: String::new(),
                    num: None,
                });
            } else {
                tokens.push(JsToken {
                    kind: JsTokKind::Template,
                    val: raw,
                    regex_flags: String::new(),
                    num: None,
                });
            }
            continue;
        }

        // Number
        if ch.is_ascii_digit() || (ch == '.' && i + 1 < len && chars[i + 1].is_ascii_digit()) {
            let start = i;
            if ch == '0' && i + 1 < len && matches!(chars[i + 1], 'x' | 'X' | 'b' | 'B' | 'o' | 'O')
            {
                let base_ch = chars[i + 1];
                i += 2;
                let radix = match base_ch {
                    'x' | 'X' => 16,
                    'b' | 'B' => 2,
                    _ => 8,
                };
                while i < len && (chars[i].is_digit(radix) || chars[i] == '_') {
                    i += 1;
                }
                let digits: String = chars[start + 2..i].iter().filter(|&&c| c != '_').collect();
                let n = u64::from_str_radix(&digits, radix).unwrap_or(0) as f64;
                tokens.push(JsToken {
                    kind: JsTokKind::Number,
                    val: chars[start..i].iter().collect(),
                    regex_flags: String::new(),
                    num: Some(n),
                });
                continue;
            }
            while i < len && (chars[i].is_ascii_digit() || chars[i] == '_') {
                i += 1;
            }
            if i < len && chars[i] == '.' {
                i += 1;
                while i < len && (chars[i].is_ascii_digit() || chars[i] == '_') {
                    i += 1;
                }
            }
            if i < len && (chars[i] == 'e' || chars[i] == 'E') {
                i += 1;
                if i < len && (chars[i] == '+' || chars[i] == '-') {
                    i += 1;
                }
                while i < len && (chars[i].is_ascii_digit() || chars[i] == '_') {
                    i += 1;
                }
            }
            let cleaned: String = chars[start..i].iter().filter(|&&c| c != '_').collect();
            let n = cleaned.parse::<f64>().unwrap_or(0.0);
            tokens.push(JsToken {
                kind: JsTokKind::Number,
                val: cleaned,
                regex_flags: String::new(),
                num: Some(n),
            });
            continue;
        }

        // Identifier / keyword
        if is_js_ident_start(ch) {
            let start = i;
            i += 1;
            while i < len && is_js_ident_part(chars[i]) {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            tokens.push(JsToken {
                kind: JsTokKind::Ident,
                val: ident,
                regex_flags: String::new(),
                num: None,
            });
            continue;
        }

        // Multi-char punctuators
        let rem: String = chars[i..len.min(i + 4)].iter().collect();
        let mut matched: Option<&'static str> = None;
        for op in [
            ">>>=", ">>>", "===", "!==", "**=", "<<=", ">>=", "&&=", "||=", "??=", "...", "=>",
            "**", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=",
            "^=", "<<", ">>", "<=", ">=", "==", "!=",
        ] {
            if rem.starts_with(op) {
                matched = Some(op);
                break;
            }
        }
        if let Some(op) = matched {
            tokens.push(JsToken {
                kind: JsTokKind::Punct,
                val: op.to_string(),
                regex_flags: String::new(),
                num: None,
            });
            i += op.len();
            continue;
        }

        tokens.push(JsToken {
            kind: JsTokKind::Punct,
            val: ch.to_string(),
            regex_flags: String::new(),
            num: None,
        });
        i += 1;
    }

    tokens.push(JsToken {
        kind: JsTokKind::Eof,
        val: String::new(),
        regex_flags: String::new(),
        num: None,
    });
    Ok(tokens)
}

#[derive(Debug, Clone)]
enum JsExpr {
    Undef,
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Regex(String, String),
    This,
    Ident(String),
    Array(Vec<JsArrayElem>),
    Object(Vec<JsObjProp>),
    Member { obj: Box<JsExpr>, prop: String },
    Index { obj: Box<JsExpr>, key: Box<JsExpr> },
    Call { callee: Box<JsExpr>, args: Vec<JsExpr> },
    MethodCall { obj: Box<JsExpr>, prop: String, args: Vec<JsExpr> },
    MethodIndexCall { obj: Box<JsExpr>, key: Box<JsExpr>, args: Vec<JsExpr> },
    New { callee: Box<JsExpr>, args: Vec<JsExpr> },
    Unary { op: String, arg: Box<JsExpr> },
    Update { op: String, arg: Box<JsExpr>, prefix: bool },
    Binary { op: String, left: Box<JsExpr>, right: Box<JsExpr> },
    Logical { op: String, left: Box<JsExpr>, right: Box<JsExpr> },
    Ternary { test: Box<JsExpr>, cons: Box<JsExpr>, alt: Box<JsExpr> },
    Assign { op: String, left: Box<JsExpr>, right: Box<JsExpr> },
    Sequence(Vec<JsExpr>),
    FnExpr { params: Vec<String>, rest: Option<String>, body: Vec<JsStmt>, is_async: bool },
    Await(Box<JsExpr>),
}

#[derive(Debug, Clone)]
enum JsArrayElem {
    Item(JsExpr),
    Spread(JsExpr),
}

#[derive(Debug, Clone)]
enum JsObjProp {
    KV { key: JsExpr, val: JsExpr },
    Spread(JsExpr),
}

#[derive(Debug, Clone)]
enum JsStmt {
    Block(Vec<JsStmt>),
    VarDecl(Vec<(String, Option<JsExpr>)>),
    FnDecl { name: String, params: Vec<String>, rest: Option<String>, body: Vec<JsStmt>, is_async: bool },
    Expr(JsExpr),
    Return(Option<JsExpr>),
    Throw(JsExpr),
    Break,
    Continue,
    Empty,
    If { test: JsExpr, cons: Box<JsStmt>, alt: Option<Box<JsStmt>> },
    While { test: JsExpr, body: Box<JsStmt> },
    DoWhile { body: Box<JsStmt>, test: JsExpr },
    For { init: Option<Box<JsStmt>>, test: Option<JsExpr>, update: Option<JsExpr>, body: Box<JsStmt> },
    ForIter { is_of: bool, is_decl: bool, var: String, iter: JsExpr, body: Box<JsStmt> },
    Try { block: Vec<JsStmt>, catch_var: Option<String>, catch_body: Option<Vec<JsStmt>>, finally_body: Option<Vec<JsStmt>> },
    Switch { disc: JsExpr, cases: Vec<(Option<JsExpr>, Vec<JsStmt>)> },
}

struct JsParser {
    toks: Vec<JsToken>,
    pos: usize,
}

impl JsParser {
    fn new(toks: Vec<JsToken>) -> Self {
        Self { toks, pos: 0 }
    }

    fn peek(&self) -> &JsToken {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }

    fn peek_at(&self, offset: usize) -> &JsToken {
        &self.toks[(self.pos + offset).min(self.toks.len() - 1)]
    }

    fn next(&mut self) -> JsToken {
        let t = self.peek().clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn is_punct(&self, p: &str) -> bool {
        let t = self.peek();
        t.kind == JsTokKind::Punct && t.val == p
    }

    fn is_kw(&self, w: &str) -> bool {
        let t = self.peek();
        t.kind == JsTokKind::Ident && t.val == w
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        if self.is_punct(p) {
            self.next();
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, p: &str) -> Result<(), String> {
        if self.eat_punct(p) {
            Ok(())
        } else {
            Err(format!("Expected '{p}', got '{}'", self.peek().val))
        }
    }

    fn eat_semi(&mut self) {
        self.eat_punct(";");
    }

    fn parse_program(&mut self) -> Result<Vec<JsStmt>, String> {
        let mut body = Vec::new();
        while self.peek().kind != JsTokKind::Eof {
            body.push(self.parse_stmt()?);
        }
        Ok(body)
    }

    fn parse_block(&mut self) -> Result<Vec<JsStmt>, String> {
        self.expect_punct("{")?;
        let mut body = Vec::new();
        while !self.is_punct("}") && self.peek().kind != JsTokKind::Eof {
            body.push(self.parse_stmt()?);
        }
        self.expect_punct("}")?;
        Ok(body)
    }

    fn parse_params(&mut self) -> Result<(Vec<String>, Option<String>), String> {
        self.expect_punct("(")?;
        let mut params = Vec::new();
        let mut rest = None;
        while !self.is_punct(")") && self.peek().kind != JsTokKind::Eof {
            if self.eat_punct("...") {
                let t = self.next();
                if t.kind != JsTokKind::Ident {
                    return Err("Expected rest parameter identifier".to_string());
                }
                rest = Some(t.val);
                let _ = self.eat_punct(",");
                break;
            }
            let t = self.next();
            if t.kind != JsTokKind::Ident {
                return Err(format!("Unsupported parameter pattern '{}'", t.val));
            }
            params.push(t.val);
            if self.eat_punct("=") {
                // default value not lowered -> fallback safely
                return Err("Default parameter syntax triggers safe JS fallback".to_string());
            }
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct(")")?;
        Ok((params, rest))
    }

    fn parse_stmt(&mut self) -> Result<JsStmt, String> {
        if self.eat_punct(";") {
            return Ok(JsStmt::Empty);
        }
        if self.is_punct("{") {
            return Ok(JsStmt::Block(self.parse_block()?));
        }
        if self.is_kw("const") || self.is_kw("let") || self.is_kw("var") {
            self.next();
            let decls = self.parse_var_declarators(false)?;
            self.eat_semi();
            return Ok(JsStmt::VarDecl(decls));
        }
        if self.is_kw("async") && self.peek_at(1).kind == JsTokKind::Ident && self.peek_at(1).val == "function" {
            self.next();
            self.next();
            return self.parse_fn_decl(true);
        }
        if self.is_kw("function") {
            self.next();
            return self.parse_fn_decl(false);
        }
        if self.is_kw("return") {
            self.next();
            if self.is_punct(";") || self.is_punct("}") || self.peek().kind == JsTokKind::Eof {
                self.eat_semi();
                return Ok(JsStmt::Return(None));
            }
            let e = self.parse_expr()?;
            self.eat_semi();
            return Ok(JsStmt::Return(Some(e)));
        }
        if self.is_kw("throw") {
            self.next();
            let e = self.parse_expr()?;
            self.eat_semi();
            return Ok(JsStmt::Throw(e));
        }
        if self.is_kw("break") {
            self.next();
            self.eat_semi();
            return Ok(JsStmt::Break);
        }
        if self.is_kw("continue") {
            self.next();
            self.eat_semi();
            return Ok(JsStmt::Continue);
        }
        if self.is_kw("if") {
            self.next();
            self.expect_punct("(")?;
            let test = self.parse_expr()?;
            self.expect_punct(")")?;
            let cons = Box::new(self.parse_stmt()?);
            let alt = if self.is_kw("else") {
                self.next();
                Some(Box::new(self.parse_stmt()?))
            } else {
                None
            };
            return Ok(JsStmt::If { test, cons, alt });
        }
        if self.is_kw("while") {
            self.next();
            self.expect_punct("(")?;
            let test = self.parse_expr()?;
            self.expect_punct(")")?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(JsStmt::While { test, body });
        }
        if self.is_kw("do") {
            self.next();
            let body = Box::new(self.parse_stmt()?);
            if !self.is_kw("while") {
                return Err("Expected 'while' after do block".to_string());
            }
            self.next();
            self.expect_punct("(")?;
            let test = self.parse_expr()?;
            self.expect_punct(")")?;
            self.eat_semi();
            return Ok(JsStmt::DoWhile { body, test });
        }
        if self.is_kw("for") {
            self.next();
            self.expect_punct("(")?;
            if self.is_kw("const") || self.is_kw("let") || self.is_kw("var") {
                self.next();
                if self.peek().kind == JsTokKind::Ident
                    && self.peek_at(1).kind == JsTokKind::Ident
                    && (self.peek_at(1).val == "in" || self.peek_at(1).val == "of")
                {
                    let var = self.next().val;
                    let kind = self.next().val;
                    let iter = self.parse_expr()?;
                    self.expect_punct(")")?;
                    let body = Box::new(self.parse_stmt()?);
                    return Ok(JsStmt::ForIter {
                        is_of: kind == "of",
                        is_decl: true,
                        var,
                        iter,
                        body,
                    });
                }
                let decls = self.parse_var_declarators(true)?;
                self.expect_punct(";")?;
                let test = if self.is_punct(";") {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect_punct(";")?;
                let update = if self.is_punct(")") {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect_punct(")")?;
                let body = Box::new(self.parse_stmt()?);
                return Ok(JsStmt::For {
                    init: Some(Box::new(JsStmt::VarDecl(decls))),
                    test,
                    update,
                    body,
                });
            }
            if self.peek().kind == JsTokKind::Ident
                && self.peek_at(1).kind == JsTokKind::Ident
                && (self.peek_at(1).val == "in" || self.peek_at(1).val == "of")
            {
                let var = self.next().val;
                let kind = self.next().val;
                let iter = self.parse_expr()?;
                self.expect_punct(")")?;
                let body = Box::new(self.parse_stmt()?);
                return Ok(JsStmt::ForIter {
                    is_of: kind == "of",
                    is_decl: false,
                    var,
                    iter,
                    body,
                });
            }
            let init = if self.is_punct(";") {
                None
            } else {
                Some(Box::new(JsStmt::Expr(self.parse_expr()?)))
            };
            self.expect_punct(";")?;
            let test = if self.is_punct(";") {
                None
            } else {
                Some(self.parse_expr()?)
            };
            self.expect_punct(";")?;
            let update = if self.is_punct(")") {
                None
            } else {
                Some(self.parse_expr()?)
            };
            self.expect_punct(")")?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(JsStmt::For {
                init,
                test,
                update,
                body,
            });
        }
        if self.is_kw("try") {
            self.next();
            let block = self.parse_block()?;
            let mut catch_var = None;
            let mut catch_body = None;
            let mut finally_body = None;
            if self.is_kw("catch") {
                self.next();
                if self.eat_punct("(") {
                    let t = self.next();
                    if t.kind != JsTokKind::Ident {
                        return Err("Expected catch identifier".to_string());
                    }
                    catch_var = Some(t.val);
                    self.expect_punct(")")?;
                }
                catch_body = Some(self.parse_block()?);
            }
            if self.is_kw("finally") {
                self.next();
                finally_body = Some(self.parse_block()?);
            }
            return Ok(JsStmt::Try {
                block,
                catch_var,
                catch_body,
                finally_body,
            });
        }
        if self.is_kw("switch") {
            self.next();
            self.expect_punct("(")?;
            let disc = self.parse_expr()?;
            self.expect_punct(")")?;
            self.expect_punct("{")?;
            let mut cases = Vec::new();
            while !self.is_punct("}") && self.peek().kind != JsTokKind::Eof {
                let test = if self.is_kw("case") {
                    self.next();
                    let e = self.parse_expr()?;
                    self.expect_punct(":")?;
                    Some(e)
                } else if self.is_kw("default") {
                    self.next();
                    self.expect_punct(":")?;
                    None
                } else {
                    return Err("Expected case/default in switch".to_string());
                };
                let mut cstmts = Vec::new();
                while !self.is_punct("}")
                    && !self.is_kw("case")
                    && !self.is_kw("default")
                    && self.peek().kind != JsTokKind::Eof
                {
                    cstmts.push(self.parse_stmt()?);
                }
                cases.push((test, cstmts));
            }
            self.expect_punct("}")?;
            return Ok(JsStmt::Switch { disc, cases });
        }
        if self.is_kw("class") {
            return Err("Class syntax triggers safe JS fallback".to_string());
        }

        let expr = self.parse_expr()?;
        self.eat_semi();
        Ok(JsStmt::Expr(expr))
    }

    fn parse_fn_decl(&mut self, is_async: bool) -> Result<JsStmt, String> {
        let name_tok = self.next();
        if name_tok.kind != JsTokKind::Ident {
            return Err("Expected function name".to_string());
        }
        let (params, rest) = self.parse_params()?;
        let body = self.parse_block()?;
        Ok(JsStmt::FnDecl {
            name: name_tok.val,
            params,
            rest,
            body,
            is_async,
        })
    }

    fn parse_var_declarators(&mut self, no_in: bool) -> Result<Vec<(String, Option<JsExpr>)>, String> {
        let mut out = Vec::new();
        loop {
            let t = self.next();
            if t.kind != JsTokKind::Ident {
                return Err(format!("Unsupported destructuring '{}' -> safe fallback", t.val));
            }
            let init = if self.eat_punct("=") {
                Some(self.parse_assign(no_in)?)
            } else {
                None
            };
            out.push((t.val, init));
            if !self.eat_punct(",") {
                break;
            }
        }
        Ok(out)
    }

    fn parse_expr(&mut self) -> Result<JsExpr, String> {
        let first = self.parse_assign(false)?;
        if !self.is_punct(",") {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.eat_punct(",") {
            items.push(self.parse_assign(false)?);
        }
        Ok(JsExpr::Sequence(items))
    }

    fn try_parse_arrow_fn(&mut self, is_async: bool) -> Option<Result<JsExpr, String>> {
        let saved = self.pos;
        if self.peek().kind == JsTokKind::Ident
            && self.peek_at(1).kind == JsTokKind::Punct
            && self.peek_at(1).val == "=>"
        {
            let param = self.next().val;
            self.next();
            return Some(self.parse_arrow_body(vec![param], None, is_async));
        }
        if self.is_punct("(") {
            if let Ok((params, rest)) = self.parse_params() {
                if self.eat_punct("=>") {
                    return Some(self.parse_arrow_body(params, rest, is_async));
                }
            }
            self.pos = saved;
        }
        None
    }

    fn parse_arrow_body(
        &mut self,
        params: Vec<String>,
        rest: Option<String>,
        is_async: bool,
    ) -> Result<JsExpr, String> {
        let body = if self.is_punct("{") {
            self.parse_block()?
        } else {
            let e = self.parse_assign(false)?;
            vec![JsStmt::Return(Some(e))]
        };
        Ok(JsExpr::FnExpr {
            params,
            rest,
            body,
            is_async,
        })
    }

    fn parse_assign(&mut self, no_in: bool) -> Result<JsExpr, String> {
        if self.is_kw("async") {
            let saved = self.pos;
            self.next();
            if let Some(res) = self.try_parse_arrow_fn(true) {
                return res;
            }
            self.pos = saved;
        }
        if let Some(res) = self.try_parse_arrow_fn(false) {
            return res;
        }

        let left = self.parse_ternary(no_in)?;
        let op = match self.peek() {
            t if t.kind == JsTokKind::Punct
                && matches!(
                    t.val.as_str(),
                    "=" | "+="
                        | "-="
                        | "*="
                        | "/="
                        | "%="
                        | "**="
                        | "<<="
                        | ">>="
                        | ">>>="
                        | "&="
                        | "|="
                        | "^="
                        | "&&="
                        | "||="
                        | "??="
                ) =>
            {
                t.val.clone()
            }
            _ => return Ok(left),
        };
        self.next();
        let right = self.parse_assign(no_in)?;
        Ok(JsExpr::Assign {
            op,
            left: Box::new(left),
            right: Box::new(right),
        })
    }

    fn parse_ternary(&mut self, no_in: bool) -> Result<JsExpr, String> {
        let test = self.parse_nullish(no_in)?;
        if self.eat_punct("?") {
            let cons = self.parse_assign(false)?;
            self.expect_punct(":")?;
            let alt = self.parse_assign(no_in)?;
            Ok(JsExpr::Ternary {
                test: Box::new(test),
                cons: Box::new(cons),
                alt: Box::new(alt),
            })
        } else {
            Ok(test)
        }
    }

    fn parse_nullish(&mut self, no_in: bool) -> Result<JsExpr, String> {
        let mut left = self.parse_or(no_in)?;
        while self.eat_punct("??") {
            let right = self.parse_or(no_in)?;
            left = JsExpr::Logical {
                op: "??".to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_or(&mut self, no_in: bool) -> Result<JsExpr, String> {
        let mut left = self.parse_and(no_in)?;
        while self.eat_punct("||") {
            let right = self.parse_and(no_in)?;
            left = JsExpr::Logical {
                op: "||".to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self, no_in: bool) -> Result<JsExpr, String> {
        let mut left = self.parse_bitor(no_in)?;
        while self.eat_punct("&&") {
            let right = self.parse_bitor(no_in)?;
            left = JsExpr::Logical {
                op: "&&".to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_bitor(&mut self, no_in: bool) -> Result<JsExpr, String> {
        let mut left = self.parse_bitxor(no_in)?;
        while self.eat_punct("|") {
            let right = self.parse_bitxor(no_in)?;
            left = JsExpr::Binary {
                op: "|".to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_bitxor(&mut self, no_in: bool) -> Result<JsExpr, String> {
        let mut left = self.parse_bitand(no_in)?;
        while self.eat_punct("^") {
            let right = self.parse_bitand(no_in)?;
            left = JsExpr::Binary {
                op: "^".to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_bitand(&mut self, no_in: bool) -> Result<JsExpr, String> {
        let mut left = self.parse_eq(no_in)?;
        while self.eat_punct("&") {
            let right = self.parse_eq(no_in)?;
            left = JsExpr::Binary {
                op: "&".to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_eq(&mut self, no_in: bool) -> Result<JsExpr, String> {
        let mut left = self.parse_rel(no_in)?;
        while self.is_punct("==")
            || self.is_punct("!=")
            || self.is_punct("===")
            || self.is_punct("!==")
        {
            let op = self.next().val;
            let right = self.parse_rel(no_in)?;
            left = JsExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_rel(&mut self, no_in: bool) -> Result<JsExpr, String> {
        let mut left = self.parse_shift()?;
        loop {
            if self.is_punct("<")
                || self.is_punct(">")
                || self.is_punct("<=")
                || self.is_punct(">=")
            {
                let op = self.next().val;
                let right = self.parse_shift()?;
                left = JsExpr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            } else if self.is_kw("instanceof") || (!no_in && self.is_kw("in")) {
                let op = self.next().val;
                let right = self.parse_shift()?;
                left = JsExpr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_shift(&mut self) -> Result<JsExpr, String> {
        let mut left = self.parse_add()?;
        while self.is_punct("<<") || self.is_punct(">>") || self.is_punct(">>>") {
            let op = self.next().val;
            let right = self.parse_add()?;
            left = JsExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_add(&mut self) -> Result<JsExpr, String> {
        let mut left = self.parse_mul()?;
        while self.is_punct("+") || self.is_punct("-") {
            let op = self.next().val;
            let right = self.parse_mul()?;
            left = JsExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<JsExpr, String> {
        let mut left = self.parse_pow()?;
        while self.is_punct("*") || self.is_punct("/") || self.is_punct("%") {
            let op = self.next().val;
            let right = self.parse_pow()?;
            left = JsExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_pow(&mut self) -> Result<JsExpr, String> {
        let left = self.parse_unary()?;
        if self.eat_punct("**") {
            let right = self.parse_pow()?;
            Ok(JsExpr::Binary {
                op: "**".to_string(),
                left: Box::new(left),
                right: Box::new(right),
            })
        } else {
            Ok(left)
        }
    }

    fn parse_unary(&mut self) -> Result<JsExpr, String> {
        if self.is_punct("++") || self.is_punct("--") {
            let op = self.next().val;
            let arg = self.parse_unary()?;
            return Ok(JsExpr::Update {
                op,
                arg: Box::new(arg),
                prefix: true,
            });
        }
        if self.is_punct("!")
            || self.is_punct("-")
            || self.is_punct("+")
            || self.is_punct("~")
            || self.is_kw("typeof")
            || self.is_kw("void")
            || self.is_kw("delete")
        {
            let op = self.next().val;
            let arg = self.parse_unary()?;
            return Ok(JsExpr::Unary {
                op,
                arg: Box::new(arg),
            });
        }
        if self.is_kw("await") {
            self.next();
            let arg = self.parse_unary()?;
            return Ok(JsExpr::Await(Box::new(arg)));
        }
        self.parse_postfix()
    }

    fn parse_args(&mut self) -> Result<Vec<JsExpr>, String> {
        self.expect_punct("(")?;
        let mut args = Vec::new();
        while !self.is_punct(")") && self.peek().kind != JsTokKind::Eof {
            if self.is_punct("...") {
                return Err("Spread call args trigger safe JS fallback".to_string());
            }
            args.push(self.parse_assign(false)?);
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct(")")?;
        Ok(args)
    }

    fn parse_postfix(&mut self) -> Result<JsExpr, String> {
        let mut expr = if self.is_kw("new") {
            self.next();
            let callee = self.parse_member_only()?;
            let args = if self.is_punct("(") {
                self.parse_args()?
            } else {
                Vec::new()
            };
            JsExpr::New {
                callee: Box::new(callee),
                args,
            }
        } else {
            self.parse_primary()?
        };

        loop {
            if self.eat_punct(".") {
                let prop = self.next().val;
                if self.is_punct("(") {
                    let args = self.parse_args()?;
                    expr = JsExpr::MethodCall {
                        obj: Box::new(expr),
                        prop,
                        args,
                    };
                } else {
                    expr = JsExpr::Member {
                        obj: Box::new(expr),
                        prop,
                    };
                }
            } else if self.eat_punct("[") {
                let key = self.parse_expr()?;
                self.expect_punct("]")?;
                if self.is_punct("(") {
                    let args = self.parse_args()?;
                    expr = JsExpr::MethodIndexCall {
                        obj: Box::new(expr),
                        key: Box::new(key),
                        args,
                    };
                } else {
                    expr = JsExpr::Index {
                        obj: Box::new(expr),
                        key: Box::new(key),
                    };
                }
            } else if self.is_punct("(") {
                let args = self.parse_args()?;
                expr = JsExpr::Call {
                    callee: Box::new(expr),
                    args,
                };
            } else if self.is_punct("++") || self.is_punct("--") {
                let op = self.next().val;
                expr = JsExpr::Update {
                    op,
                    arg: Box::new(expr),
                    prefix: false,
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_member_only(&mut self) -> Result<JsExpr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            if self.eat_punct(".") {
                let prop = self.next().val;
                expr = JsExpr::Member {
                    obj: Box::new(expr),
                    prop,
                };
            } else if self.eat_punct("[") {
                let key = self.parse_expr()?;
                self.expect_punct("]")?;
                expr = JsExpr::Index {
                    obj: Box::new(expr),
                    key: Box::new(key),
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<JsExpr, String> {
        if self.eat_punct("(") {
            let e = self.parse_expr()?;
            self.expect_punct(")")?;
            return Ok(e);
        }
        if self.eat_punct("[") {
            let mut elems = Vec::new();
            while !self.is_punct("]") && self.peek().kind != JsTokKind::Eof {
                if self.eat_punct(",") {
                    elems.push(JsArrayElem::Item(JsExpr::Undef));
                    continue;
                }
                if self.eat_punct("...") {
                    elems.push(JsArrayElem::Spread(self.parse_assign(false)?));
                } else {
                    elems.push(JsArrayElem::Item(self.parse_assign(false)?));
                }
                if !self.eat_punct(",") {
                    break;
                }
            }
            self.expect_punct("]")?;
            return Ok(JsExpr::Array(elems));
        }
        if self.eat_punct("{") {
            let mut props = Vec::new();
            while !self.is_punct("}") && self.peek().kind != JsTokKind::Eof {
                if self.eat_punct("...") {
                    props.push(JsObjProp::Spread(self.parse_assign(false)?));
                } else if self.eat_punct("[") {
                    let key = self.parse_expr()?;
                    self.expect_punct("]")?;
                    self.expect_punct(":")?;
                    let val = self.parse_assign(false)?;
                    props.push(JsObjProp::KV { key, val });
                } else {
                    let kt = self.next();
                    let kname = match kt.kind {
                        JsTokKind::Ident | JsTokKind::Str => kt.val.clone(),
                        JsTokKind::Number => kt.val.clone(),
                        _ => return Err("Unsupported object literal key".to_string()),
                    };
                    if self.eat_punct(":") {
                        let val = self.parse_assign(false)?;
                        props.push(JsObjProp::KV {
                            key: JsExpr::Str(kname),
                            val,
                        });
                    } else if self.is_punct("(") {
                        let (params, rest) = self.parse_params()?;
                        let body = self.parse_block()?;
                        props.push(JsObjProp::KV {
                            key: JsExpr::Str(kname),
                            val: JsExpr::FnExpr {
                                params,
                                rest,
                                body,
                                is_async: false,
                            },
                        });
                    } else {
                        props.push(JsObjProp::KV {
                            key: JsExpr::Str(kname.clone()),
                            val: JsExpr::Ident(kname),
                        });
                    }
                }
                if !self.eat_punct(",") {
                    break;
                }
            }
            self.expect_punct("}")?;
            return Ok(JsExpr::Object(props));
        }

        if self.is_kw("async") && self.peek_at(1).kind == JsTokKind::Ident && self.peek_at(1).val == "function" {
            self.next();
            self.next();
            if self.peek().kind == JsTokKind::Ident {
                self.next();
            }
            let (params, rest) = self.parse_params()?;
            let body = self.parse_block()?;
            return Ok(JsExpr::FnExpr {
                params,
                rest,
                body,
                is_async: true,
            });
        }

        if self.is_kw("function") {
            self.next();
            if self.peek().kind == JsTokKind::Ident {
                self.next();
            }
            let (params, rest) = self.parse_params()?;
            let body = self.parse_block()?;
            return Ok(JsExpr::FnExpr {
                params,
                rest,
                body,
                is_async: false,
            });
        }

        let t = self.next();
        match t.kind {
            JsTokKind::Number => Ok(JsExpr::Num(t.num.unwrap_or(0.0))),
            JsTokKind::Str => Ok(JsExpr::Str(t.val)),
            JsTokKind::Regex => Ok(JsExpr::Regex(t.val, t.regex_flags)),
            JsTokKind::Template => Err("Interpolated template literal triggers safe JS fallback".to_string()),
            JsTokKind::Ident => match t.val.as_str() {
                "true" => Ok(JsExpr::Bool(true)),
                "false" => Ok(JsExpr::Bool(false)),
                "null" => Ok(JsExpr::Null),
                "undefined" => Ok(JsExpr::Undef),
                "this" => Ok(JsExpr::This),
                _ => Ok(JsExpr::Ident(t.val)),
            },
            _ => Err(format!("Unexpected token '{}'", t.val)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum JsOp {
    Const,
    Undef,
    Null,
    True,
    False,
    Pop,
    Dup,
    Dup2,
    DefVar,
    GetVar,
    SetVar,
    GetProp,
    SetProp,
    DelProp,
    MakeArray,
    SpreadArray,
    MakeObject,
    AssignObject,
    Call,
    CallMethod,
    New,
    MakeClosure,
    Binop,
    Unop,
    Jmp,
    JmpFalse,
    JmpTrue,
    JmpFalsePeek,
    JmpTruePeek,
    JmpNotNullishPeek,
    Return,
    Throw,
    TryPush,
    TryPop,
    ForInKeys,
    GetThis,
    Await,
}

#[derive(Debug, Clone)]
enum JsConst {
    Str(String),
    Num(f64),
    Regex(String, String),
}

struct JsProto {
    is_async: bool,
    param_ids: Vec<u16>,
    rest_id: Option<u16>,
    code: Vec<u8>,
}

struct JsLoopCtx {
    is_switch: bool,
    break_patches: Vec<usize>,
    continue_patches: Vec<usize>,
}

struct JsCompiler {
    consts: Vec<JsConst>,
    const_map: HashMap<String, u16>,
    protos: Vec<JsProto>,
    opcodes: HashMap<JsOp, u8>,
    binop_ids: HashMap<&'static str, u8>,
    unop_ids: HashMap<&'static str, u8>,
    identifiers_mangled: usize,
    strings_encrypted: usize,
    control_blocks: usize,
}

impl JsCompiler {
    fn new() -> Self {
        let mut pool = shuffle_vec((1u8..=254u8).collect::<Vec<_>>());
        let all_ops = [
            JsOp::Const,
            JsOp::Undef,
            JsOp::Null,
            JsOp::True,
            JsOp::False,
            JsOp::Pop,
            JsOp::Dup,
            JsOp::Dup2,
            JsOp::DefVar,
            JsOp::GetVar,
            JsOp::SetVar,
            JsOp::GetProp,
            JsOp::SetProp,
            JsOp::DelProp,
            JsOp::MakeArray,
            JsOp::SpreadArray,
            JsOp::MakeObject,
            JsOp::AssignObject,
            JsOp::Call,
            JsOp::CallMethod,
            JsOp::New,
            JsOp::MakeClosure,
            JsOp::Binop,
            JsOp::Unop,
            JsOp::Jmp,
            JsOp::JmpFalse,
            JsOp::JmpTrue,
            JsOp::JmpFalsePeek,
            JsOp::JmpTruePeek,
            JsOp::JmpNotNullishPeek,
            JsOp::Return,
            JsOp::Throw,
            JsOp::TryPush,
            JsOp::TryPop,
            JsOp::ForInKeys,
            JsOp::GetThis,
            JsOp::Await,
        ];
        let mut opcodes = HashMap::new();
        for op in all_ops {
            opcodes.insert(op, pool.pop().unwrap());
        }

        let binops = [
            "+", "-", "*", "/", "%", "**", "===", "!==", "==", "!=", "<", "<=", ">", ">=",
            "<<", ">>", ">>>", "&", "|", "^", "in", "instanceof",
        ];
        let mut bpool = shuffle_vec((0u8..binops.len() as u8).collect::<Vec<_>>());
        let mut binop_ids = HashMap::new();
        for b in binops {
            binop_ids.insert(b, bpool.pop().unwrap());
        }

        let unops = ["!", "-", "+", "~", "typeof", "void"];
        let mut upool = shuffle_vec((0u8..unops.len() as u8).collect::<Vec<_>>());
        let mut unop_ids = HashMap::new();
        for u in unops {
            unop_ids.insert(u, upool.pop().unwrap());
        }

        Self {
            consts: Vec::new(),
            const_map: HashMap::new(),
            protos: Vec::new(),
            opcodes,
            binop_ids,
            unop_ids,
            identifiers_mangled: 0,
            strings_encrypted: 0,
            control_blocks: 0,
        }
    }

    fn add_str(&mut self, s: &str) -> u16 {
        let key = format!("S:{s}");
        if let Some(&idx) = self.const_map.get(&key) {
            return idx;
        }
        let idx = self.consts.len() as u16;
        self.consts.push(JsConst::Str(s.to_string()));
        self.const_map.insert(key, idx);
        self.strings_encrypted += 1;
        idx
    }

    fn add_num(&mut self, n: f64) -> u16 {
        let key = format!("N:{n:?}");
        if let Some(&idx) = self.const_map.get(&key) {
            return idx;
        }
        let idx = self.consts.len() as u16;
        self.consts.push(JsConst::Num(n));
        self.const_map.insert(key, idx);
        idx
    }

    fn add_regex(&mut self, pat: &str, flags: &str) -> u16 {
        let key = format!("R:{pat}:{flags}");
        if let Some(&idx) = self.const_map.get(&key) {
            return idx;
        }
        let idx = self.consts.len() as u16;
        self.consts.push(JsConst::Regex(pat.to_string(), flags.to_string()));
        self.const_map.insert(key, idx);
        idx
    }

    fn emit(&self, code: &mut Vec<u8>, op: JsOp) {
        code.push(self.opcodes[&op]);
    }

    fn emit_u16(code: &mut Vec<u8>, v: u16) {
        code.extend_from_slice(&v.to_be_bytes());
    }

    fn emit_jmp(&self, code: &mut Vec<u8>, op: JsOp) -> usize {
        self.emit(code, op);
        let pos = code.len();
        code.extend_from_slice(&[0u8; 4]);
        pos
    }

    fn patch_jmp(code: &mut [u8], pos: usize, target: usize) {
        let rel = (target as i32) - ((pos + 4) as i32);
        code[pos..pos + 4].copy_from_slice(&rel.to_be_bytes());
    }

    fn compile_program(&mut self, stmts: &[JsStmt]) -> Result<u16, String> {
        let mut code = Vec::new();
        self.hoist_decls(stmts, &mut code)?;
        let mut loops = Vec::new();
        for s in stmts {
            self.compile_stmt(s, &mut code, &mut loops)?;
        }
        self.emit(&mut code, JsOp::Undef);
        self.emit(&mut code, JsOp::Return);
        let idx = self.protos.len() as u16;
        self.protos.push(JsProto {
            is_async: false,
            param_ids: Vec::new(),
            rest_id: None,
            code,
        });
        Ok(idx)
    }

    fn hoist_decls(&mut self, stmts: &[JsStmt], code: &mut Vec<u8>) -> Result<(), String> {
        for s in stmts {
            if let JsStmt::FnDecl {
                name,
                params,
                rest,
                body,
                is_async,
            } = s
            {
                self.identifiers_mangled += 1;
                let pid = self.compile_fn(params, rest.as_deref(), body, *is_async)?;
                let nidx = self.add_str(name);
                self.emit(code, JsOp::MakeClosure);
                Self::emit_u16(code, pid);
                self.emit(code, JsOp::DefVar);
                Self::emit_u16(code, nidx);
            }
        }
        Ok(())
    }

    fn compile_fn(
        &mut self,
        params: &[String],
        rest: Option<&str>,
        body: &[JsStmt],
        is_async: bool,
    ) -> Result<u16, String> {
        self.control_blocks += 1;
        let param_ids: Vec<u16> = params.iter().map(|p| self.add_str(p)).collect();
        let rest_id = rest.map(|r| self.add_str(r));
        self.identifiers_mangled += param_ids.len() + usize::from(rest_id.is_some());

        let mut code = Vec::new();
        self.hoist_decls(body, &mut code)?;
        let mut loops = Vec::new();
        for s in body {
            self.compile_stmt(s, &mut code, &mut loops)?;
        }
        self.emit(&mut code, JsOp::Undef);
        self.emit(&mut code, JsOp::Return);

        let idx = self.protos.len() as u16;
        self.protos.push(JsProto {
            is_async,
            param_ids,
            rest_id,
            code,
        });
        Ok(idx)
    }

    fn compile_stmt(
        &mut self,
        st: &JsStmt,
        code: &mut Vec<u8>,
        loops: &mut Vec<JsLoopCtx>,
    ) -> Result<(), String> {
        match st {
            JsStmt::Empty | JsStmt::FnDecl { .. } => {}
            JsStmt::Block(stmts) => {
                for s in stmts {
                    self.compile_stmt(s, code, loops)?;
                }
            }
            JsStmt::VarDecl(decls) => {
                for (name, init) in decls {
                    self.identifiers_mangled += 1;
                    if let Some(e) = init {
                        self.compile_expr(e, code)?;
                    } else {
                        self.emit(code, JsOp::Undef);
                    }
                    let idx = self.add_str(name);
                    self.emit(code, JsOp::DefVar);
                    Self::emit_u16(code, idx);
                }
            }
            JsStmt::Expr(e) => {
                self.compile_expr(e, code)?;
                self.emit(code, JsOp::Pop);
            }
            JsStmt::Return(opt) => {
                if let Some(e) = opt {
                    self.compile_expr(e, code)?;
                } else {
                    self.emit(code, JsOp::Undef);
                }
                self.emit(code, JsOp::Return);
            }
            JsStmt::Throw(e) => {
                self.compile_expr(e, code)?;
                self.emit(code, JsOp::Throw);
            }
            JsStmt::Break => {
                let top = loops.last_mut().ok_or("break outside loop/switch")?;
                let j = self.emit_jmp(code, JsOp::Jmp);
                top.break_patches.push(j);
            }
            JsStmt::Continue => {
                let top = loops
                    .iter_mut()
                    .rev()
                    .find(|l| !l.is_switch)
                    .ok_or("continue outside loop")?;
                let j = self.emit_jmp(code, JsOp::Jmp);
                top.continue_patches.push(j);
            }
            JsStmt::If { test, cons, alt } => {
                self.control_blocks += 1;
                self.compile_expr(test, code)?;
                let jf = self.emit_jmp(code, JsOp::JmpFalse);
                self.compile_stmt(cons, code, loops)?;
                if let Some(a) = alt {
                    let je = self.emit_jmp(code, JsOp::Jmp);
                    let else_ip = code.len();
                    Self::patch_jmp(code, jf, else_ip);
                    self.compile_stmt(a, code, loops)?;
                    let end_ip = code.len();
                    Self::patch_jmp(code, je, end_ip);
                } else {
                    let end_ip = code.len();
                    Self::patch_jmp(code, jf, end_ip);
                }
            }
            JsStmt::While { test, body } => {
                self.control_blocks += 1;
                let loop_top = code.len();
                self.compile_expr(test, code)?;
                let exit_j = self.emit_jmp(code, JsOp::JmpFalse);
                loops.push(JsLoopCtx {
                    is_switch: false,
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                });
                self.compile_stmt(body, code, loops)?;
                let info = loops.pop().unwrap();
                let back = self.emit_jmp(code, JsOp::Jmp);
                Self::patch_jmp(code, back, loop_top);
                let end_ip = code.len();
                Self::patch_jmp(code, exit_j, end_ip);
                for bp in info.break_patches {
                    Self::patch_jmp(code, bp, end_ip);
                }
                for cp in info.continue_patches {
                    Self::patch_jmp(code, cp, loop_top);
                }
            }
            JsStmt::DoWhile { body, test } => {
                self.control_blocks += 1;
                let loop_top = code.len();
                loops.push(JsLoopCtx {
                    is_switch: false,
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                });
                self.compile_stmt(body, code, loops)?;
                let info = loops.pop().unwrap();
                let test_ip = code.len();
                for cp in info.continue_patches {
                    Self::patch_jmp(code, cp, test_ip);
                }
                self.compile_expr(test, code)?;
                let back = self.emit_jmp(code, JsOp::JmpTrue);
                Self::patch_jmp(code, back, loop_top);
                let end_ip = code.len();
                for bp in info.break_patches {
                    Self::patch_jmp(code, bp, end_ip);
                }
            }
            JsStmt::For {
                init,
                test,
                update,
                body,
            } => {
                self.control_blocks += 1;
                if let Some(i) = init {
                    self.compile_stmt(i, code, loops)?;
                }
                let loop_top = code.len();
                let exit_j = if let Some(t) = test {
                    self.compile_expr(t, code)?;
                    Some(self.emit_jmp(code, JsOp::JmpFalse))
                } else {
                    None
                };
                loops.push(JsLoopCtx {
                    is_switch: false,
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                });
                self.compile_stmt(body, code, loops)?;
                let info = loops.pop().unwrap();
                let upd_ip = code.len();
                for cp in info.continue_patches {
                    Self::patch_jmp(code, cp, upd_ip);
                }
                if let Some(u) = update {
                    self.compile_expr(u, code)?;
                    self.emit(code, JsOp::Pop);
                }
                let back = self.emit_jmp(code, JsOp::Jmp);
                Self::patch_jmp(code, back, loop_top);
                let end_ip = code.len();
                if let Some(ej) = exit_j {
                    Self::patch_jmp(code, ej, end_ip);
                }
                for bp in info.break_patches {
                    Self::patch_jmp(code, bp, end_ip);
                }
            }
            JsStmt::ForIter {
                is_of,
                is_decl,
                var,
                iter,
                body,
            } => {
                self.control_blocks += 1;
                self.compile_expr(iter, code)?;
                self.emit(code, JsOp::ForInKeys);
                code.push(if *is_of { 1 } else { 0 });
                let arr_v = format!("__fi_{}", random_hex(3));
                let idx_v = format!("__fx_{}", random_hex(3));
                let aidx = self.add_str(&arr_v);
                let iidx = self.add_str(&idx_v);
                self.emit(code, JsOp::DefVar);
                Self::emit_u16(code, aidx);
                let z = self.add_num(0.0);
                self.emit(code, JsOp::Const);
                Self::emit_u16(code, z);
                self.emit(code, JsOp::DefVar);
                Self::emit_u16(code, iidx);

                let loop_top = code.len();
                self.emit(code, JsOp::GetVar);
                Self::emit_u16(code, iidx);
                self.emit(code, JsOp::GetVar);
                Self::emit_u16(code, aidx);
                let lprop = self.add_str("length");
                self.emit(code, JsOp::Const);
                Self::emit_u16(code, lprop);
                self.emit(code, JsOp::GetProp);
                self.emit(code, JsOp::Binop);
                code.push(self.binop_ids["<"]);
                let exit_j = self.emit_jmp(code, JsOp::JmpFalse);

                self.emit(code, JsOp::GetVar);
                Self::emit_u16(code, aidx);
                self.emit(code, JsOp::GetVar);
                Self::emit_u16(code, iidx);
                self.emit(code, JsOp::GetProp);
                let vidx = self.add_str(var);
                self.emit(code, if *is_decl { JsOp::DefVar } else { JsOp::SetVar });
                Self::emit_u16(code, vidx);

                loops.push(JsLoopCtx {
                    is_switch: false,
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                });
                self.compile_stmt(body, code, loops)?;
                let info = loops.pop().unwrap();

                let upd_ip = code.len();
                for cp in info.continue_patches {
                    Self::patch_jmp(code, cp, upd_ip);
                }
                self.emit(code, JsOp::GetVar);
                Self::emit_u16(code, iidx);
                let one = self.add_num(1.0);
                self.emit(code, JsOp::Const);
                Self::emit_u16(code, one);
                self.emit(code, JsOp::Binop);
                code.push(self.binop_ids["+"]);
                self.emit(code, JsOp::SetVar);
                Self::emit_u16(code, iidx);
                let back = self.emit_jmp(code, JsOp::Jmp);
                Self::patch_jmp(code, back, loop_top);

                let end_ip = code.len();
                Self::patch_jmp(code, exit_j, end_ip);
                for bp in info.break_patches {
                    Self::patch_jmp(code, bp, end_ip);
                }
            }
            JsStmt::Switch { disc, cases } => {
                self.control_blocks += 1;
                let disc_v = format!("__sw_{}", random_hex(3));
                let didx = self.add_str(&disc_v);
                self.compile_expr(disc, code)?;
                self.emit(code, JsOp::DefVar);
                Self::emit_u16(code, didx);

                let mut case_jmps = Vec::new();
                let mut default_jmp: Option<usize> = None;
                for (test, _) in cases {
                    if let Some(te) = test {
                        self.emit(code, JsOp::GetVar);
                        Self::emit_u16(code, didx);
                        self.compile_expr(te, code)?;
                        self.emit(code, JsOp::Binop);
                        code.push(self.binop_ids["==="]);
                        case_jmps.push(Some(self.emit_jmp(code, JsOp::JmpTrue)));
                    } else {
                        case_jmps.push(None);
                    }
                }
                let def_skip = self.emit_jmp(code, JsOp::Jmp);
                loops.push(JsLoopCtx {
                    is_switch: true,
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                });
                for (idx, (test, stmts)) in cases.iter().enumerate() {
                    let start_ip = code.len();
                    if let Some(j) = case_jmps[idx] {
                        Self::patch_jmp(code, j, start_ip);
                    } else if test.is_none() {
                        default_jmp = Some(start_ip);
                    }
                    for s in stmts {
                        self.compile_stmt(s, code, loops)?;
                    }
                }
                let end_ip = code.len();
                Self::patch_jmp(code, def_skip, default_jmp.unwrap_or(end_ip));
                let info = loops.pop().unwrap();
                for bp in info.break_patches {
                    Self::patch_jmp(code, bp, end_ip);
                }
            }
            JsStmt::Try {
                block,
                catch_var,
                catch_body,
                finally_body,
            } => {
                self.control_blocks += 1;
                let try_p = self.emit_jmp(code, JsOp::TryPush);
                for s in block {
                    self.compile_stmt(s, code, loops)?;
                }
                self.emit(code, JsOp::TryPop);
                let after_catch = self.emit_jmp(code, JsOp::Jmp);

                let catch_ip = code.len();
                Self::patch_jmp(code, try_p, catch_ip);
                if let Some(cv) = catch_var {
                    let cidx = self.add_str(cv);
                    self.emit(code, JsOp::DefVar);
                    Self::emit_u16(code, cidx);
                } else {
                    self.emit(code, JsOp::Pop);
                }
                if let Some(cb) = catch_body {
                    for s in cb {
                        self.compile_stmt(s, code, loops)?;
                    }
                }
                let after_ip = code.len();
                Self::patch_jmp(code, after_catch, after_ip);
                if let Some(fb) = finally_body {
                    for s in fb {
                        self.compile_stmt(s, code, loops)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn compile_expr(&mut self, e: &JsExpr, code: &mut Vec<u8>) -> Result<(), String> {
        match e {
            JsExpr::Undef => self.emit(code, JsOp::Undef),
            JsExpr::Null => self.emit(code, JsOp::Null),
            JsExpr::Bool(true) => self.emit(code, JsOp::True),
            JsExpr::Bool(false) => self.emit(code, JsOp::False),
            JsExpr::This => self.emit(code, JsOp::GetThis),
            JsExpr::Num(n) => {
                let idx = self.add_num(*n);
                self.emit(code, JsOp::Const);
                Self::emit_u16(code, idx);
            }
            JsExpr::Str(s) => {
                let idx = self.add_str(s);
                self.emit(code, JsOp::Const);
                Self::emit_u16(code, idx);
            }
            JsExpr::Regex(p, f) => {
                let idx = self.add_regex(p, f);
                self.emit(code, JsOp::Const);
                Self::emit_u16(code, idx);
            }
            JsExpr::Ident(n) => {
                let idx = self.add_str(n);
                self.emit(code, JsOp::GetVar);
                Self::emit_u16(code, idx);
            }
            JsExpr::Sequence(items) => {
                for (idx, it) in items.iter().enumerate() {
                    self.compile_expr(it, code)?;
                    if idx + 1 < items.len() {
                        self.emit(code, JsOp::Pop);
                    }
                }
            }
            JsExpr::Array(elems) => {
                if elems.iter().any(|x| matches!(x, JsArrayElem::Spread(_))) {
                    self.emit(code, JsOp::MakeArray);
                    Self::emit_u16(code, 0);
                    for el in elems {
                        match el {
                            JsArrayElem::Item(ex) => {
                                self.compile_expr(ex, code)?;
                                self.emit(code, JsOp::SpreadArray);
                                code.push(0);
                            }
                            JsArrayElem::Spread(ex) => {
                                self.compile_expr(ex, code)?;
                                self.emit(code, JsOp::SpreadArray);
                                code.push(1);
                            }
                        }
                    }
                } else {
                    for el in elems {
                        if let JsArrayElem::Item(ex) = el {
                            self.compile_expr(ex, code)?;
                        }
                    }
                    self.emit(code, JsOp::MakeArray);
                    Self::emit_u16(code, elems.len() as u16);
                }
            }
            JsExpr::Object(props) => {
                if props.iter().any(|x| matches!(x, JsObjProp::Spread(_))) {
                    self.emit(code, JsOp::MakeObject);
                    Self::emit_u16(code, 0);
                    for pr in props {
                        match pr {
                            JsObjProp::KV { key, val } => {
                                self.compile_expr(key, code)?;
                                self.compile_expr(val, code)?;
                                self.emit(code, JsOp::AssignObject);
                                code.push(0);
                            }
                            JsObjProp::Spread(ex) => {
                                self.compile_expr(ex, code)?;
                                self.emit(code, JsOp::AssignObject);
                                code.push(1);
                            }
                        }
                    }
                } else {
                    for pr in props {
                        if let JsObjProp::KV { key, val } = pr {
                            self.compile_expr(key, code)?;
                            self.compile_expr(val, code)?;
                        }
                    }
                    self.emit(code, JsOp::MakeObject);
                    Self::emit_u16(code, props.len() as u16);
                }
            }
            JsExpr::Member { obj, prop } => {
                self.compile_expr(obj, code)?;
                let idx = self.add_str(prop);
                self.emit(code, JsOp::Const);
                Self::emit_u16(code, idx);
                self.emit(code, JsOp::GetProp);
            }
            JsExpr::Index { obj, key } => {
                self.compile_expr(obj, code)?;
                self.compile_expr(key, code)?;
                self.emit(code, JsOp::GetProp);
            }
            JsExpr::Call { callee, args } => {
                self.compile_expr(callee, code)?;
                for a in args {
                    self.compile_expr(a, code)?;
                }
                self.emit(code, JsOp::Call);
                code.push(args.len() as u8);
            }
            JsExpr::MethodCall { obj, prop, args } => {
                self.compile_expr(obj, code)?;
                let idx = self.add_str(prop);
                self.emit(code, JsOp::Const);
                Self::emit_u16(code, idx);
                for a in args {
                    self.compile_expr(a, code)?;
                }
                self.emit(code, JsOp::CallMethod);
                code.push(args.len() as u8);
            }
            JsExpr::MethodIndexCall { obj, key, args } => {
                self.compile_expr(obj, code)?;
                self.compile_expr(key, code)?;
                for a in args {
                    self.compile_expr(a, code)?;
                }
                self.emit(code, JsOp::CallMethod);
                code.push(args.len() as u8);
            }
            JsExpr::New { callee, args } => {
                self.compile_expr(callee, code)?;
                for a in args {
                    self.compile_expr(a, code)?;
                }
                self.emit(code, JsOp::New);
                code.push(args.len() as u8);
            }
            JsExpr::Unary { op, arg } => {
                if op == "delete" {
                    match &**arg {
                        JsExpr::Member { obj, prop } => {
                            self.compile_expr(obj, code)?;
                            let idx = self.add_str(prop);
                            self.emit(code, JsOp::Const);
                            Self::emit_u16(code, idx);
                            self.emit(code, JsOp::DelProp);
                        }
                        JsExpr::Index { obj, key } => {
                            self.compile_expr(obj, code)?;
                            self.compile_expr(key, code)?;
                            self.emit(code, JsOp::DelProp);
                        }
                        _ => {
                            self.emit(code, JsOp::True);
                        }
                    }
                } else {
                    self.compile_expr(arg, code)?;
                    self.emit(code, JsOp::Unop);
                    code.push(self.unop_ids[op.as_str()]);
                }
            }
            JsExpr::Await(inner) => {
                self.compile_expr(inner, code)?;
                self.emit(code, JsOp::Await);
            }
            JsExpr::Binary { op, left, right } => {
                self.compile_expr(left, code)?;
                self.compile_expr(right, code)?;
                self.emit(code, JsOp::Binop);
                code.push(self.binop_ids[op.as_str()]);
            }
            JsExpr::Logical { op, left, right } => {
                self.compile_expr(left, code)?;
                let jmp = match op.as_str() {
                    "&&" => self.emit_jmp(code, JsOp::JmpFalsePeek),
                    "||" => self.emit_jmp(code, JsOp::JmpTruePeek),
                    _ => self.emit_jmp(code, JsOp::JmpNotNullishPeek),
                };
                self.emit(code, JsOp::Pop);
                self.compile_expr(right, code)?;
                let end_ip = code.len();
                Self::patch_jmp(code, jmp, end_ip);
            }
            JsExpr::Ternary { test, cons, alt } => {
                self.compile_expr(test, code)?;
                let jf = self.emit_jmp(code, JsOp::JmpFalse);
                self.compile_expr(cons, code)?;
                let je = self.emit_jmp(code, JsOp::Jmp);
                let alt_ip = code.len();
                Self::patch_jmp(code, jf, alt_ip);
                self.compile_expr(alt, code)?;
                let end_ip = code.len();
                Self::patch_jmp(code, je, end_ip);
            }
            JsExpr::Assign { op, left, right } => {
                let base_op = op.strip_suffix('=');
                match (&**left, base_op) {
                    (JsExpr::Ident(name), Some("")) => {
                        self.compile_expr(right, code)?;
                        let idx = self.add_str(name);
                        self.emit(code, JsOp::SetVar);
                        Self::emit_u16(code, idx);
                    }
                    (JsExpr::Ident(name), Some(bop)) => {
                        let &bid = self
                            .binop_ids
                            .get(bop)
                            .ok_or_else(|| "Unsupported compound assignment triggers fallback".to_string())?;
                        let idx = self.add_str(name);
                        self.emit(code, JsOp::GetVar);
                        Self::emit_u16(code, idx);
                        self.compile_expr(right, code)?;
                        self.emit(code, JsOp::Binop);
                        code.push(bid);
                        self.emit(code, JsOp::SetVar);
                        Self::emit_u16(code, idx);
                    }
                    (JsExpr::Member { obj, prop }, Some("")) => {
                        self.compile_expr(obj, code)?;
                        let pidx = self.add_str(prop);
                        self.emit(code, JsOp::Const);
                        Self::emit_u16(code, pidx);
                        self.compile_expr(right, code)?;
                        self.emit(code, JsOp::SetProp);
                    }
                    (JsExpr::Member { obj, prop }, Some(bop)) => {
                        let &bid = self
                            .binop_ids
                            .get(bop)
                            .ok_or_else(|| "Unsupported compound assignment triggers fallback".to_string())?;
                        self.compile_expr(obj, code)?;
                        let pidx = self.add_str(prop);
                        self.emit(code, JsOp::Const);
                        Self::emit_u16(code, pidx);
                        self.emit(code, JsOp::Dup2);
                        self.emit(code, JsOp::GetProp);
                        self.compile_expr(right, code)?;
                        self.emit(code, JsOp::Binop);
                        code.push(bid);
                        self.emit(code, JsOp::SetProp);
                    }
                    (JsExpr::Index { obj, key }, Some("")) => {
                        self.compile_expr(obj, code)?;
                        self.compile_expr(key, code)?;
                        self.compile_expr(right, code)?;
                        self.emit(code, JsOp::SetProp);
                    }
                    (JsExpr::Index { obj, key }, Some(bop)) => {
                        let &bid = self
                            .binop_ids
                            .get(bop)
                            .ok_or_else(|| "Unsupported compound assignment triggers fallback".to_string())?;
                        self.compile_expr(obj, code)?;
                        self.compile_expr(key, code)?;
                        self.emit(code, JsOp::Dup2);
                        self.emit(code, JsOp::GetProp);
                        self.compile_expr(right, code)?;
                        self.emit(code, JsOp::Binop);
                        code.push(bid);
                        self.emit(code, JsOp::SetProp);
                    }
                    _ => return Err("Unsupported assignment target".to_string()),
                }
            }
            JsExpr::Update { op, arg, prefix } => {
                let bop = if op == "++" { "+" } else { "-" };
                match &**arg {
                    JsExpr::Ident(name) => {
                        let idx = self.add_str(name);
                        self.emit(code, JsOp::GetVar);
                        Self::emit_u16(code, idx);
                        let tmp_old = format!("__uo_{}", random_hex(3));
                        let tidx = self.add_str(&tmp_old);
                        if !*prefix {
                            self.emit(code, JsOp::DefVar);
                            Self::emit_u16(code, tidx);
                            self.emit(code, JsOp::GetVar);
                            Self::emit_u16(code, tidx);
                        }
                        let one = self.add_num(1.0);
                        self.emit(code, JsOp::Const);
                        Self::emit_u16(code, one);
                        self.emit(code, JsOp::Binop);
                        code.push(self.binop_ids[bop]);
                        self.emit(code, JsOp::SetVar);
                        Self::emit_u16(code, idx);
                        if !*prefix {
                            self.emit(code, JsOp::Pop);
                            self.emit(code, JsOp::GetVar);
                            Self::emit_u16(code, tidx);
                        }
                    }
                    _ => return Err("Member update triggers safe fallback".to_string()),
                }
            }
            JsExpr::FnExpr {
                params,
                rest,
                body,
                is_async,
            } => {
                let pid = self.compile_fn(params, rest.as_deref(), body, *is_async)?;
                self.emit(code, JsOp::MakeClosure);
                Self::emit_u16(code, pid);
            }
        }
        Ok(())
    }

    fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.consts.len() as u16).to_be_bytes());
        for c in &self.consts {
            match c {
                JsConst::Str(s) => {
                    out.push(1);
                    let b = s.as_bytes();
                    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                    out.extend_from_slice(b);
                }
                JsConst::Num(n) => {
                    out.push(2);
                    out.extend_from_slice(&n.to_be_bytes());
                }
                JsConst::Regex(pat, flags) => {
                    out.push(3);
                    let pb = pat.as_bytes();
                    let fb = flags.as_bytes();
                    out.extend_from_slice(&(pb.len() as u16).to_be_bytes());
                    out.extend_from_slice(pb);
                    out.push(fb.len() as u8);
                    out.extend_from_slice(fb);
                }
            }
        }
        out.extend_from_slice(&(self.protos.len() as u16).to_be_bytes());
        for p in &self.protos {
            out.push(if p.is_async { 1 } else { 0 });
            out.extend_from_slice(&(p.param_ids.len() as u16).to_be_bytes());
            for &pid in &p.param_ids {
                out.extend_from_slice(&pid.to_be_bytes());
            }
            match p.rest_id {
                Some(r) => {
                    out.push(1);
                    out.extend_from_slice(&r.to_be_bytes());
                }
                None => out.push(0),
            }
            out.extend_from_slice(&(p.code.len() as u32).to_be_bytes());
            out.extend_from_slice(&p.code);
        }
        out
    }
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn lcg_stream_encrypt(plain: &[u8], key_half_a: u32, salt_half_b: u32) -> Vec<u8> {
    let mut state = (key_half_a ^ salt_half_b) | 1;
    let mut cipher = Vec::with_capacity(plain.len());
    for (i, &b) in plain.iter().enumerate() {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let k = (((state >> 16) & 0xff) as u8) ^ (((i.wrapping_mul(131)) & 0xff) as u8);
        cipher.push(b ^ k);
    }
    let tag = fnv1a_32(plain) ^ key_half_a;

    let mut packet = Vec::with_capacity(17 + cipher.len());
    packet.extend_from_slice(b"MYST");
    packet.push(0x01); // mode 1: coupled stream cipher
    packet.extend_from_slice(&(key_half_a ^ 0xa55a_1337).to_be_bytes());
    packet.extend_from_slice(&salt_half_b.to_be_bytes());
    packet.extend_from_slice(&tag.to_be_bytes());
    packet.extend_from_slice(&cipher);
    packet
}

fn aes_gcm_js_packet(plain: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, 150_000, &mut key);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&iv), plain)
        .map_err(|_| "AES-GCM failed".to_string())?;

    let mut packet = Vec::with_capacity(5 + 16 + 12 + encrypted.len());
    packet.extend_from_slice(b"MYST");
    packet.push(0x02); // mode 2: AES-256-GCM
    packet.extend_from_slice(&salt);
    packet.extend_from_slice(&iv);
    packet.extend_from_slice(&encrypted);
    Ok(packet)
}

fn rand_js_id(used: &mut HashSet<String>) -> String {
    loop {
        let s = format!("_0x{}", random_hex(3));
        if used.insert(s.clone()) {
            return s;
        }
    }
}

fn build_js_vm_runtime(
    comp: &JsCompiler,
    root_proto: u16,
    bundle_mode: ObfuscateBundleMode,
    packet: &[u8],
    is_locked: bool,
    salt_half_b: u32,
) -> String {
    let mut u = HashSet::new();
    let (v_buf, v_const, v_proto, v_exec, v_env, v_dec, v_run, v_key, v_b64) = (
        rand_js_id(&mut u),
        rand_js_id(&mut u),
        rand_js_id(&mut u),
        rand_js_id(&mut u),
        rand_js_id(&mut u),
        rand_js_id(&mut u),
        rand_js_id(&mut u),
        rand_js_id(&mut u),
        rand_js_id(&mut u),
    );

    let o = &comp.opcodes;
    let b = &comp.binop_ids;
    let uo = &comp.unop_ids;

    let payload_loader = match bundle_mode {
        ObfuscateBundleMode::Split => format!(
            r#"const _fs=require('fs'),_pt=require('path');
const _p=process.env.MYSTIFY_PAYLOAD||_pt.join(__dirname,'mystify_payload.bin');
const {v_buf}=new Uint8Array(_fs.readFileSync(_p));"#
        ),
        ObfuscateBundleMode::Single => {
            let b64 = STANDARD.encode(packet);
            format!(
                r#"const _d="{b64}";
const {v_buf}=(typeof Buffer!=='undefined')?new Uint8Array(Buffer.from(_d,'base64')):Uint8Array.from(atob(_d),c=>c.charCodeAt(0));"#
            )
        }
    };

    let decrypt_block = if is_locked {
        format!(
            r#"const _cr=require('crypto'),_rl=require('readline');
async function {v_dec}(_raw){{
  if(_raw[0]!==0x4d||_raw[1]!==0x59||_raw[2]!==0x53||_raw[3]!==0x54||_raw[4]!==0x02)throw new Error('Bad MYST container');
  let _pw=process.env.MYSTIFY_KEY||'';
  if(!_pw){{
    const _r=_rl.createInterface({{input:process.stdin,output:process.stdout}});
    _pw=await new Promise(_rs=>_r.question('Enter decryption key: ',_a=>{{_r.close();_rs(_a);}}));
  }}
  const _salt=_raw.slice(5,21),_iv=_raw.slice(21,33),_rest=_raw.slice(33);
  const _ct=_rest.slice(0,_rest.length-16),_tag=_rest.slice(_rest.length-16);
  const {v_key}=_cr.pbkdf2Sync(_pw,_salt,150000,32,'sha256');
  const _dc=_cr.createDecipheriv('aes-256-gcm',{v_key},_iv);
  _dc.setAuthTag(_tag);
  return new Uint8Array(Buffer.concat([_dc.update(_ct),_dc.final()]));
}}"#
        )
    } else {
        format!(
            r#"async function {v_dec}(_raw){{
  if(_raw[0]!==0x4d||_raw[1]!==0x59||_raw[2]!==0x53||_raw[3]!==0x54||_raw[4]!==0x01)throw new Error('Bad MYST container');
  const _dv=new DataView(_raw.buffer,_raw.byteOffset,_raw.byteLength);
  const _kA=(_dv.getUint32(5)^0xa55a1337)>>>0;
  const _sB=({salt_half_b}>>>0);
  const _tag=_dv.getUint32(13)>>>0;
  const _ct=_raw.subarray(17);
  const _out=new Uint8Array(_ct.length);
  let _st=((_kA^_sB)|1)>>>0,_h=0x811c9dc5>>>0;
  for(let _i=0;_i<_ct.length;_i++){{
    _st=(Math.imul(_st,1664525)+1013904223)>>>0;
    const _k=((_st>>>16)&0xff)^((_i*131)&0xff);
    const _p=_ct[_i]^_k;
    _out[_i]=_p;
    _h^=_p;_h=Math.imul(_h,0x01000193)>>>0;
  }}
  if(((_h^_kA)>>>0)!==_tag)throw new Error('Payload integrity verification failed');
  return _out;
}}"#
        )
    };

    format!(
        r#"// Mystify v1.3.0 Custom JS Bytecode VM
(async function(){{
"use strict";
{payload_loader}
{decrypt_block}
const {v_b64}=await {v_dec}({v_buf});
const _dv=new DataView({v_b64}.buffer,{v_b64}.byteOffset,{v_b64}.byteLength);
let _p=0;
const _u8=()=>({v_b64}[_p++]);
const _u16=()=>{{const x=_dv.getUint16(_p);_p+=2;return x;}};
const _u32=()=>{{const x=_dv.getUint32(_p);_p+=4;return x;}};
const _i32=()=>{{const x=_dv.getInt32(_p);_p+=4;return x;}};
const _f64=()=>{{const x=_dv.getFloat64(_p);_p+=8;return x;}};
const _td=new TextDecoder('utf-8');
const _kc=_u16(),{v_const}=[];
for(let _i=0;_i<_kc;_i++){{
  const _t=_u8();
  if(_t===1){{const _l=_u32();{v_const}.push(_td.decode({v_b64}.subarray(_p,_p+_l)));_p+=_l;}}
  else if(_t===2){{{v_const}.push(_f64());}}
  else{{const _pl=_u16(),_pt=_td.decode({v_b64}.subarray(_p,_p+_pl));_p+=_pl;const _fl=_u8(),_fg=_td.decode({v_b64}.subarray(_p,_p+_fl));_p+=_fl;{v_const}.push(new RegExp(_pt,_fg));}}
}}
const _pc=_u16(),{v_proto}=[];
for(let _i=0;_i<_pc;_i++){{
  const _as=_u8()===1,_np=_u16(),_ps=[];
  for(let _j=0;_j<_np;_j++)_ps.push({v_const}[_u16()]);
  const _hasr=_u8()===1,_rs=_hasr?{v_const}[_u16()]:null,_cl=_u32();
  const _cd={v_b64}.subarray(_p,_p+_cl);_p+=_cl;
  {v_proto}.push({{isAsync:_as,params:_ps,rest:_rs,code:_cd,dv:new DataView(_cd.buffer,_cd.byteOffset,_cd.byteLength)}});
}}
const _G=globalThis;
function {v_env}(par){{return {{p:par,v:{{}}}};}}
function _get(e,n){{let c=e;while(c){{if(Object.prototype.hasOwnProperty.call(c.v,n))return c.v[n];c=c.p;}}return _G[n];}}
function _set(e,n,val){{let c=e;while(c){{if(Object.prototype.hasOwnProperty.call(c.v,n)){{c.v[n]=val;return val;}}c=c.p;}}return (_G[n]=val);}}
function _mk(pid,pEnv){{
  const pr={v_proto}[pid];
  const fn=pr.isAsync?async function(...args){{return await {v_exec}(pr,pEnv,this,args,true);}}:function(...args){{return {v_exec}(pr,pEnv,this,args,false);}};
  return fn;
}}
function {v_exec}(pr,pEnv,th,args,isAs){{
  const env={v_env}(pEnv);
  for(let i=0;i<pr.params.length;i++)env.v[pr.params[i]]=args[i];
  if(pr.rest)env.v[pr.rest]=args.slice(pr.params.length);
  const st=[],tries=[],cd=pr.code,dv=pr.dv;
  let ip=0;
  const ru16=()=>{{const x=dv.getUint16(ip);ip+=2;return x;}};
  const ri32=()=>{{const x=dv.getInt32(ip);ip+=4;return x;}};
  const step=async()=>{{
    while(ip<cd.length){{
      try{{
        const op=cd[ip++];
        if(op==={c_const})st.push({v_const}[ru16()]);
        else if(op==={c_undef})st.push(undefined);
        else if(op==={c_null})st.push(null);
        else if(op==={c_true})st.push(true);
        else if(op==={c_false})st.push(false);
        else if(op==={c_pop})st.pop();
        else if(op==={c_dup})st.push(st[st.length-1]);
        else if(op==={c_dup2}){{const b=st[st.length-1],a=st[st.length-2];st.push(a,b);}}
        else if(op==={c_def})env.v[{v_const}[ru16()]]=st.pop();
        else if(op==={c_getv})st.push(_get(env,{v_const}[ru16()]));
        else if(op==={c_setv}){{const v=st[st.length-1];_set(env,{v_const}[ru16()],v);}}
        else if(op==={c_getp}){{const k=st.pop(),o=st.pop();st.push(o[k]);}}
        else if(op==={c_setp}){{const v=st.pop(),k=st.pop(),o=st.pop();o[k]=v;st.push(v);}}
        else if(op==={c_delp}){{const k=st.pop(),o=st.pop();st.push(delete o[k]);}}
        else if(op==={c_mkarr}){{const n=ru16(),a=new Array(n);for(let i=n-1;i>=0;i--)a[i]=st.pop();st.push(a);}}
        else if(op==={c_sparr}){{const sp=cd[ip++],v=st.pop(),a=st[st.length-1];if(sp)a.push(...v);else a.push(v);}}
        else if(op==={c_mkobj}){{const n=ru16(),p=[];for(let i=0;i<n;i++){{const v=st.pop(),k=st.pop();p.push([k,v]);}}const o={{}};for(let i=n-1;i>=0;i--)o[p[i][0]]=p[i][1];st.push(o);}}
        else if(op==={c_asobj}){{const sp=cd[ip++];if(sp){{const s=st.pop(),o=st[st.length-1];Object.assign(o,s);}}else{{const v=st.pop(),k=st.pop(),o=st[st.length-1];o[k]=v;}}}}
        else if(op==={c_call}){{const ac=cd[ip++],av=new Array(ac);for(let i=ac-1;i>=0;i--)av[i]=st.pop();const fn=st.pop();st.push(fn(...av));}}
        else if(op==={c_callm}){{const ac=cd[ip++],av=new Array(ac);for(let i=ac-1;i>=0;i--)av[i]=st.pop();const k=st.pop(),o=st.pop();st.push(o[k](...av));}}
        else if(op==={c_new}){{const ac=cd[ip++],av=new Array(ac);for(let i=ac-1;i>=0;i--)av[i]=st.pop();const fn=st.pop();st.push(new fn(...av));}}
        else if(op==={c_mkfn})st.push(_mk(ru16(),env));
        else if(op==={c_bin}){{
          const bi=cd[ip++],r=st.pop(),l=st.pop();
          if(bi==={b_add})st.push(l+r);else if(bi==={b_sub})st.push(l-r);else if(bi==={b_mul})st.push(l*r);
          else if(bi==={b_div})st.push(l/r);else if(bi==={b_mod})st.push(l%r);else if(bi==={b_pow})st.push(l**r);
          else if(bi==={b_seq})st.push(l===r);else if(bi==={b_sne})st.push(l!==r);else if(bi==={b_eq})st.push(l==r);
          else if(bi==={b_ne})st.push(l!=r);else if(bi==={b_lt})st.push(l<r);else if(bi==={b_le})st.push(l<=r);
          else if(bi==={b_gt})st.push(l>r);else if(bi==={b_ge})st.push(l>=r);else if(bi==={b_shl})st.push(l<<r);
          else if(bi==={b_shr})st.push(l>>r);else if(bi==={b_ushr})st.push(l>>>r);else if(bi==={b_band})st.push(l&r);
          else if(bi==={b_bor})st.push(l|r);else if(bi==={b_bxor})st.push(l^r);else if(bi==={b_in})st.push(l in r);
          else if(bi==={b_iof})st.push(l instanceof r);
        }}
        else if(op==={c_un}){{
          const ui=cd[ip++],a=st.pop();
          if(ui==={u_not})st.push(!a);else if(ui==={u_neg})st.push(-a);else if(ui==={u_pos})st.push(+a);
          else if(ui==={u_bnot})st.push(~a);else if(ui==={u_to})st.push(typeof a);else if(ui==={u_vd})st.push(undefined);
        }}
        else if(op==={c_jmp}){{const o=ri32();ip+=o;}}
        else if(op==={c_jf}){{const o=ri32();if(!st.pop())ip+=o;}}
        else if(op==={c_jt}){{const o=ri32();if(st.pop())ip+=o;}}
        else if(op==={c_jfp}){{const o=ri32();if(!st[st.length-1])ip+=o;}}
        else if(op==={c_jtp}){{const o=ri32();if(st[st.length-1])ip+=o;}}
        else if(op==={c_jnn}){{const o=ri32(),v=st[st.length-1];if(v!==null&&v!==undefined)ip+=o;}}
        else if(op==={c_ret})return st.pop();
        else if(op==={c_thr})throw st.pop();
        else if(op==={c_tryp}){{const o=ri32();tries.push({{ip:ip+o,sp:st.length}});}}
        else if(op==={c_trypo})tries.pop();
        else if(op==={c_fik}){{const isOf=cd[ip++],v=st.pop();st.push(isOf?Array.from(v):Object.keys(v));}}
        else if(op==={c_this})st.push(th);
        else if(op==={c_aw}){{const v=st.pop();st.push(isAs?await v:v);}}
      }}catch(_err){{
        if(tries.length){{const t=tries.pop();st.length=t.sp;st.push(_err);ip=t.ip;}}
        else throw _err;
      }}
    }}
  }};
  if(isAs)return step();
  while(ip<cd.length){{
    try{{
      const op=cd[ip++];
      if(op==={c_const})st.push({v_const}[ru16()]);
      else if(op==={c_undef})st.push(undefined);
      else if(op==={c_null})st.push(null);
      else if(op==={c_true})st.push(true);
      else if(op==={c_false})st.push(false);
      else if(op==={c_pop})st.pop();
      else if(op==={c_dup})st.push(st[st.length-1]);
      else if(op==={c_dup2}){{const b=st[st.length-1],a=st[st.length-2];st.push(a,b);}}
      else if(op==={c_def})env.v[{v_const}[ru16()]]=st.pop();
      else if(op==={c_getv})st.push(_get(env,{v_const}[ru16()]));
      else if(op==={c_setv}){{const v=st[st.length-1];_set(env,{v_const}[ru16()],v);}}
      else if(op==={c_getp}){{const k=st.pop(),o=st.pop();st.push(o[k]);}}
      else if(op==={c_setp}){{const v=st.pop(),k=st.pop(),o=st.pop();o[k]=v;st.push(v);}}
      else if(op==={c_delp}){{const k=st.pop(),o=st.pop();st.push(delete o[k]);}}
      else if(op==={c_mkarr}){{const n=ru16(),a=new Array(n);for(let i=n-1;i>=0;i--)a[i]=st.pop();st.push(a);}}
      else if(op==={c_sparr}){{const sp=cd[ip++],v=st.pop(),a=st[st.length-1];if(sp)a.push(...v);else a.push(v);}}
      else if(op==={c_mkobj}){{const n=ru16(),p=[];for(let i=0;i<n;i++){{const v=st.pop(),k=st.pop();p.push([k,v]);}}const o={{}};for(let i=n-1;i>=0;i--)o[p[i][0]]=p[i][1];st.push(o);}}
      else if(op==={c_asobj}){{const sp=cd[ip++];if(sp){{const s=st.pop(),o=st[st.length-1];Object.assign(o,s);}}else{{const v=st.pop(),k=st.pop(),o=st[st.length-1];o[k]=v;}}}}
      else if(op==={c_call}){{const ac=cd[ip++],av=new Array(ac);for(let i=ac-1;i>=0;i--)av[i]=st.pop();const fn=st.pop();st.push(fn(...av));}}
      else if(op==={c_callm}){{const ac=cd[ip++],av=new Array(ac);for(let i=ac-1;i>=0;i--)av[i]=st.pop();const k=st.pop(),o=st.pop();st.push(o[k](...av));}}
      else if(op==={c_new}){{const ac=cd[ip++],av=new Array(ac);for(let i=ac-1;i>=0;i--)av[i]=st.pop();const fn=st.pop();st.push(new fn(...av));}}
      else if(op==={c_mkfn})st.push(_mk(ru16(),env));
      else if(op==={c_bin}){{
        const bi=cd[ip++],r=st.pop(),l=st.pop();
        if(bi==={b_add})st.push(l+r);else if(bi==={b_sub})st.push(l-r);else if(bi==={b_mul})st.push(l*r);
        else if(bi==={b_div})st.push(l/r);else if(bi==={b_mod})st.push(l%r);else if(bi==={b_pow})st.push(l**r);
        else if(bi==={b_seq})st.push(l===r);else if(bi==={b_sne})st.push(l!==r);else if(bi==={b_eq})st.push(l==r);
        else if(bi==={b_ne})st.push(l!=r);else if(bi==={b_lt})st.push(l<r);else if(bi==={b_le})st.push(l<=r);
        else if(bi==={b_gt})st.push(l>r);else if(bi==={b_ge})st.push(l>=r);else if(bi==={b_shl})st.push(l<<r);
        else if(bi==={b_shr})st.push(l>>r);else if(bi==={b_ushr})st.push(l>>>r);else if(bi==={b_band})st.push(l&r);
        else if(bi==={b_bor})st.push(l|r);else if(bi==={b_bxor})st.push(l^r);else if(bi==={b_in})st.push(l in r);
        else if(bi==={b_iof})st.push(l instanceof r);
      }}
      else if(op==={c_un}){{
        const ui=cd[ip++],a=st.pop();
        if(ui==={u_not})st.push(!a);else if(ui==={u_neg})st.push(-a);else if(ui==={u_pos})st.push(+a);
        else if(ui==={u_bnot})st.push(~a);else if(ui==={u_to})st.push(typeof a);else if(ui==={u_vd})st.push(undefined);
      }}
      else if(op==={c_jmp}){{const o=ri32();ip+=o;}}
      else if(op==={c_jf}){{const o=ri32();if(!st.pop())ip+=o;}}
      else if(op==={c_jt}){{const o=ri32();if(st.pop())ip+=o;}}
      else if(op==={c_jfp}){{const o=ri32();if(!st[st.length-1])ip+=o;}}
      else if(op==={c_jtp}){{const o=ri32();if(st[st.length-1])ip+=o;}}
      else if(op==={c_jnn}){{const o=ri32(),v=st[st.length-1];if(v!==null&&v!==undefined)ip+=o;}}
      else if(op==={c_ret})return st.pop();
      else if(op==={c_thr})throw st.pop();
      else if(op==={c_tryp}){{const o=ri32();tries.push({{ip:ip+o,sp:st.length}});}}
      else if(op==={c_trypo})tries.pop();
      else if(op==={c_fik}){{const isOf=cd[ip++],v=st.pop();st.push(isOf?Array.from(v):Object.keys(v));}}
      else if(op==={c_this})st.push(th);
    }}catch(_err){{
      if(tries.length){{const t=tries.pop();st.length=t.sp;st.push(_err);ip=t.ip;}}
      else throw _err;
    }}
  }}
}}
const {v_run}=_mk({root_proto},null);
{v_run}();
}})();"#,
        c_const = o[&JsOp::Const],
        c_undef = o[&JsOp::Undef],
        c_null = o[&JsOp::Null],
        c_true = o[&JsOp::True],
        c_false = o[&JsOp::False],
        c_pop = o[&JsOp::Pop],
        c_dup = o[&JsOp::Dup],
        c_dup2 = o[&JsOp::Dup2],
        c_def = o[&JsOp::DefVar],
        c_getv = o[&JsOp::GetVar],
        c_setv = o[&JsOp::SetVar],
        c_getp = o[&JsOp::GetProp],
        c_setp = o[&JsOp::SetProp],
        c_delp = o[&JsOp::DelProp],
        c_mkarr = o[&JsOp::MakeArray],
        c_sparr = o[&JsOp::SpreadArray],
        c_mkobj = o[&JsOp::MakeObject],
        c_asobj = o[&JsOp::AssignObject],
        c_call = o[&JsOp::Call],
        c_callm = o[&JsOp::CallMethod],
        c_new = o[&JsOp::New],
        c_mkfn = o[&JsOp::MakeClosure],
        c_bin = o[&JsOp::Binop],
        c_un = o[&JsOp::Unop],
        c_jmp = o[&JsOp::Jmp],
        c_jf = o[&JsOp::JmpFalse],
        c_jt = o[&JsOp::JmpTrue],
        c_jfp = o[&JsOp::JmpFalsePeek],
        c_jtp = o[&JsOp::JmpTruePeek],
        c_jnn = o[&JsOp::JmpNotNullishPeek],
        c_ret = o[&JsOp::Return],
        c_thr = o[&JsOp::Throw],
        c_tryp = o[&JsOp::TryPush],
        c_trypo = o[&JsOp::TryPop],
        c_fik = o[&JsOp::ForInKeys],
        c_this = o[&JsOp::GetThis],
        c_aw = o[&JsOp::Await],
        b_add = b["+"],
        b_sub = b["-"],
        b_mul = b["*"],
        b_div = b["/"],
        b_mod = b["%"],
        b_pow = b["**"],
        b_seq = b["==="],
        b_sne = b["!=="],
        b_eq = b["=="],
        b_ne = b["!="],
        b_lt = b["<"],
        b_le = b["<="],
        b_gt = b[">"],
        b_ge = b[">="],
        b_shl = b["<<"],
        b_shr = b[">>"],
        b_ushr = b[">>>"],
        b_band = b["&"],
        b_bor = b["|"],
        b_bxor = b["^"],
        b_in = b["in"],
        b_iof = b["instanceof"],
        u_not = uo["!"],
        u_neg = uo["-"],
        u_pos = uo["+"],
        u_bnot = uo["~"],
        u_to = uo["typeof"],
        u_vd = uo["void"],
    )
}

fn fallback_js_obfuscation(
    source: &str,
    bundle_mode: ObfuscateBundleMode,
    passphrase: Option<&str>,
) -> Result<ObfuscateResult, String> {
    let key = rand_inclusive(23, 231) as u8;
    let enc_bytes: Vec<u8> = source
        .as_bytes()
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ key.wrapping_add((i * 19) as u8))
        .collect();

    let mut packet = Vec::with_capacity(6 + enc_bytes.len());
    packet.extend_from_slice(b"MYSTFB");
    packet.push(key);
    packet.extend_from_slice(&enc_bytes);

    let pass = passphrase.unwrap_or("").trim();
    let is_locked = !pass.is_empty();
    let final_packet = if is_locked {
        aes_gcm_js_packet(source.as_bytes(), pass)?
    } else {
        packet
    };

    let code = if is_locked {
        let loader_src = match bundle_mode {
            ObfuscateBundleMode::Split => "const _fs=require('fs'),_pt=require('path');const _raw=new Uint8Array(_fs.readFileSync(process.env.MYSTIFY_PAYLOAD||_pt.join(__dirname,'mystify_payload.bin')));".to_string(),
            ObfuscateBundleMode::Single => format!("const _raw=new Uint8Array(Buffer.from('{}','base64'));", STANDARD.encode(&final_packet)),
        };
        format!(
            r#"// Mystify v1.3.0 AES-256-GCM Protected JS Wrapper
(async function(){{
const _cr=require('crypto'),_rl=require('readline');
{loader_src}
let _pw=process.env.MYSTIFY_KEY||'';
if(!_pw){{const _r=_rl.createInterface({{input:process.stdin,output:process.stdout}});_pw=await new Promise(_rs=>_r.question('Enter decryption key: ',_a=>{{_r.close();_rs(_a);}}));}}
const _s=_raw.slice(5,21),_iv=_raw.slice(21,33),_rest=_raw.slice(33),_ct=_rest.slice(0,_rest.length-16),_tag=_rest.slice(_rest.length-16);
const _k=_cr.pbkdf2Sync(_pw,_s,150000,32,'sha256'),_dc=_cr.createDecipheriv('aes-256-gcm',_k,_iv);_dc.setAuthTag(_tag);
const _src=Buffer.concat([_dc.update(_ct),_dc.final()]).toString('utf8');
new Function('require','__filename','__dirname','module','exports',_src)(require,__filename,__dirname,module,exports);
}})();"#
        )
    } else {
        let loader_src = match bundle_mode {
            ObfuscateBundleMode::Split => "const _fs=require('fs'),_pt=require('path');const _raw=new Uint8Array(_fs.readFileSync(process.env.MYSTIFY_PAYLOAD||_pt.join(__dirname,'mystify_payload.bin')));".to_string(),
            ObfuscateBundleMode::Single => format!("const _raw=new Uint8Array(Buffer.from('{}','base64'));", STANDARD.encode(&final_packet)),
        };
        format!(
            r#"// Mystify v1.3.0 Hardened JS Wrapper
(function(){{
{loader_src}
const _k=_raw[6],_d=new Uint8Array(_raw.length-7);
for(let _i=7;_i<_raw.length;_i++)_d[_i-7]=_raw[_i]^((_k+((_i-7)*19))&0xff);
const _s=(typeof TextDecoder!=='undefined')?new TextDecoder().decode(_d):Buffer.from(_d).toString('utf8');
(0,eval)(_s);
}})();"#
        )
    };

    let (payload_bytes, payload_filename, payload_hex_preview, payload_ent) =
        if bundle_mode == ObfuscateBundleMode::Split {
            (
                Some(final_packet.clone()),
                Some("mystify_payload.bin".to_string()),
                Some(format_hex_preview(&final_packet, 256)),
                Some(compute_entropy_bytes(&final_packet)),
            )
        } else {
            (None, None, None, None)
        };

    let mut passes = vec![
        "Rotating-Key Binary Payload Encryption".to_string(),
        match bundle_mode {
            ObfuscateBundleMode::Split => "Split Binary Payload Container (mystify_payload.bin)".to_string(),
            ObfuscateBundleMode::Single => "Single-File Self-Decrypting Wrapper".to_string(),
        },
    ];
    if is_locked {
        passes.push("AES-256-GCM Key Lock (Node.js PBKDF2-SHA256)".to_string());
    }

    Ok(ObfuscateResult {
        stats: ObfuscateStats {
            original_bytes: source.len(),
            output_bytes: code.len(),
            payload_bytes: payload_bytes.as_ref().map(|p| p.len()),
            payload_entropy_bits: payload_ent,
            entropy_bits: compute_entropy_bytes(code.as_bytes()),
            identifiers_mangled: 6,
            strings_encrypted: 1,
            control_blocks: 2,
            passes_applied: passes,
        },
        obfuscated: code,
        payload_bytes,
        payload_filename,
        payload_hex_preview,
    })
}

pub fn obfuscate_js_via_vm(
    source: &str,
    bundle_mode: ObfuscateBundleMode,
    passphrase: Option<&str>,
) -> Result<ObfuscateResult, String> {
    let tokens = match tokenize_js(source) {
        Ok(t) => t,
        Err(_) => return fallback_js_obfuscation(source, bundle_mode, passphrase),
    };
    let mut parser = JsParser::new(tokens);
    let ast = match parser.parse_program() {
        Ok(a) => a,
        Err(_) => return fallback_js_obfuscation(source, bundle_mode, passphrase),
    };

    let mut comp = JsCompiler::new();
    let root_proto = match comp.compile_program(&ast) {
        Ok(p) => p,
        Err(_) => return fallback_js_obfuscation(source, bundle_mode, passphrase),
    };

    let plain_bytecode = comp.serialize();
    let pass = passphrase.unwrap_or("").trim();
    let is_locked = !pass.is_empty();

    let mut rbuf = [0u8; 8];
    OsRng.fill_bytes(&mut rbuf);
    let key_half_a = u32::from_be_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) | 1;
    let salt_half_b = u32::from_be_bytes([rbuf[4], rbuf[5], rbuf[6], rbuf[7]]) | 1;

    let packet = if is_locked {
        aes_gcm_js_packet(&plain_bytecode, pass)?
    } else {
        lcg_stream_encrypt(&plain_bytecode, key_half_a, salt_half_b)
    };

    let vm_js = build_js_vm_runtime(
        &comp,
        root_proto,
        bundle_mode,
        &packet,
        is_locked,
        salt_half_b,
    );

    let (payload_bytes, payload_filename, payload_hex_preview, payload_ent) =
        if bundle_mode == ObfuscateBundleMode::Split {
            (
                Some(packet.clone()),
                Some("mystify_payload.bin".to_string()),
                Some(format_hex_preview(&packet, 256)),
                Some(compute_entropy_bytes(&packet)),
            )
        } else {
            (None, None, None, None)
        };

    let mut passes = vec![
        "AST Compilation to Custom Randomized JS Bytecode".to_string(),
        "LCG-Stream Cipher + FNV-1a Runtime Integrity Lock".to_string(),
        match bundle_mode {
            ObfuscateBundleMode::Split => "Split VM Bundle (mystify_vm.js + mystify_payload.bin)".to_string(),
            ObfuscateBundleMode::Single => "Single-File Self-Contained JS Bytecode VM".to_string(),
        },
    ];
    if is_locked {
        passes.push("AES-256-GCM + PBKDF2-SHA256 Node Key Lock".to_string());
    }

    Ok(ObfuscateResult {
        stats: ObfuscateStats {
            original_bytes: source.len(),
            output_bytes: vm_js.len(),
            payload_bytes: payload_bytes.as_ref().map(|p| p.len()),
            payload_entropy_bits: payload_ent,
            entropy_bits: compute_entropy_bytes(vm_js.as_bytes()),
            identifiers_mangled: comp.identifiers_mangled,
            strings_encrypted: comp.strings_encrypted,
            control_blocks: comp.control_blocks,
            passes_applied: passes,
        },
        obfuscated: vm_js,
        payload_bytes,
        payload_filename,
        payload_hex_preview,
    })
}
