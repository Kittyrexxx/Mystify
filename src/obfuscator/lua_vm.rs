use super::{
    compute_entropy_bytes, rand_inclusive, random_hex, shuffle_vec, ObfuscateResult,
    ObfuscateStats,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
enum TokKind {
    Eof,
    Ident,
    Number,
    Str,
    Keyword,
    Op,
    Punct,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    value: String,
    num_value: Option<f64>,
}

fn is_lua_keyword(w: &str) -> bool {
    matches!(
        w,
        "and" | "break" | "do" | "else" | "elseif" | "end" | "false" | "for" | "function"
            | "goto" | "if" | "in" | "local" | "nil" | "not" | "or" | "repeat" | "return"
            | "then" | "true" | "until" | "while"
    )
}

fn read_long_bracket_level(bytes: &[u8], pos: usize) -> Option<usize> {
    if pos >= bytes.len() || bytes[pos] != b'[' {
        return None;
    }
    let mut p = pos + 1;
    let mut eq = 0usize;
    while p < bytes.len() && bytes[p] == b'=' {
        eq += 1;
        p += 1;
    }
    if p < bytes.len() && bytes[p] == b'[' {
        Some(eq)
    } else {
        None
    }
}

fn read_long_string(source: &str, i: &mut usize, level: usize) -> Result<String, String> {
    let bytes = source.as_bytes();
    *i += 2 + level;
    if *i + 1 < bytes.len() && bytes[*i] == b'\r' && bytes[*i + 1] == b'\n' {
        *i += 2;
    } else if *i < bytes.len() && bytes[*i] == b'\n' {
        *i += 1;
    }
    let closing = format!("]{}]", "=".repeat(level));
    if let Some(rel_end) = source[*i..].find(&closing) {
        let content = source[*i..*i + rel_end].to_string();
        *i += rel_end + closing.len();
        Ok(content)
    } else {
        Err("Unterminated Lua long string.".to_string())
    }
}

fn tokenize_lua(source: &str) -> Result<Vec<Token>, String> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    if source.starts_with("#!") {
        while i < len && bytes[i] != b'\n' {
            i += 1;
        }
    }

    while i < len {
        let ch = bytes[i];
        if (ch as char).is_ascii_whitespace() {
            i += 1;
            continue;
        }

        if ch == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            if let Some(lvl) = read_long_bracket_level(bytes, i) {
                let _ = read_long_string(source, &mut i, lvl)?;
            } else {
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }

        if ch == b'[' {
            if let Some(lvl) = read_long_bracket_level(bytes, i) {
                let s = read_long_string(source, &mut i, lvl)?;
                tokens.push(Token {
                    kind: TokKind::Str,
                    value: s,
                    num_value: None,
                });
                continue;
            }
        }

        if ch == b'"' || ch == b'\'' {
            let quote = ch;
            i += 1;
            let mut out = String::new();
            while i < len && bytes[i] != quote {
                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    return Err("Unterminated Lua string literal.".to_string());
                }
                if bytes[i] == b'\\' {
                    i += 1;
                    if i >= len {
                        return Err("Unterminated escape in Lua string.".to_string());
                    }
                    let esc = bytes[i];
                    i += 1;
                    match esc {
                        b'a' => out.push('\x07'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'v' => out.push('\x0b'),
                        b'\\' | b'"' | b'\'' | b'\n' => out.push(esc as char),
                        b'z' => {
                            while i < len && (bytes[i] as char).is_ascii_whitespace() {
                                i += 1;
                            }
                        }
                        b'x' => {
                            if i + 2 > len {
                                return Err("Invalid hex escape in Lua string.".to_string());
                            }
                            let hx = std::str::from_utf8(&bytes[i..i + 2]).unwrap_or("");
                            let val = u8::from_str_radix(hx, 16)
                                .map_err(|_| "Invalid hex escape in Lua string.".to_string())?;
                            out.push(val as char);
                            i += 2;
                        }
                        d if d.is_ascii_digit() => {
                            let mut digits = vec![d];
                            if i < len && bytes[i].is_ascii_digit() {
                                digits.push(bytes[i]);
                                i += 1;
                            }
                            if i < len && bytes[i].is_ascii_digit() {
                                digits.push(bytes[i]);
                                i += 1;
                            }
                            let ds = std::str::from_utf8(&digits).unwrap_or("0");
                            let val = (ds.parse::<u16>().unwrap_or(0) & 0xff) as u8;
                            out.push(val as char);
                        }
                        other => out.push(other as char),
                    }
                } else {
                    let rest = &source[i..];
                    let c = rest.chars().next().ok_or("Invalid UTF-8 in Lua string")?;
                    out.push(c);
                    i += c.len_utf8();
                }
            }
            if i >= len {
                return Err("Unterminated Lua string literal.".to_string());
            }
            i += 1;
            tokens.push(Token {
                kind: TokKind::Str,
                value: out,
                num_value: None,
            });
            continue;
        }

        if ch.is_ascii_digit() || (ch == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit()) {
            let start = i;
            if ch == b'0' && i + 1 < len && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                while i < len && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
                let raw: String = source[start + 2..i].chars().filter(|&c| c != '_').collect();
                let n = u64::from_str_radix(&raw, 16).unwrap_or(0) as f64;
                tokens.push(Token {
                    kind: TokKind::Number,
                    value: format!("0x{raw}"),
                    num_value: Some(n),
                });
            } else {
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
                if i < len && bytes[i] == b'.' && bytes.get(i + 1).copied() != Some(b'.') {
                    i += 1;
                    while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                        i += 1;
                    }
                }
                if i < len && (bytes[i] == b'e' || bytes[i] == b'E') {
                    i += 1;
                    if i < len && (bytes[i] == b'+' || bytes[i] == b'-') {
                        i += 1;
                    }
                    while i < len && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let raw: String = source[start..i].chars().filter(|&c| c != '_').collect();
                let n = raw.parse::<f64>().unwrap_or(0.0);
                tokens.push(Token {
                    kind: TokKind::Number,
                    value: raw,
                    num_value: Some(n),
                });
            }
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &source[start..i];
            tokens.push(Token {
                kind: if is_lua_keyword(word) {
                    TokKind::Keyword
                } else {
                    TokKind::Ident
                },
                value: word.to_string(),
                num_value: None,
            });
            continue;
        }

        if i + 3 <= len {
            let three = &source[i..i + 3];
            if three == "..." || three == "..=" {
                tokens.push(Token {
                    kind: TokKind::Op,
                    value: three.to_string(),
                    num_value: None,
                });
                i += 3;
                continue;
            }
        }

        if i + 2 <= len {
            let two = &source[i..i + 2];
            if matches!(
                two,
                ".." | "==" | "~=" | "<=" | ">=" | "//" | "::" | "+=" | "-=" | "*=" | "/=" | "%="
            ) {
                tokens.push(Token {
                    kind: TokKind::Op,
                    value: two.to_string(),
                    num_value: None,
                });
                i += 2;
                continue;
            }
        }

        let c = ch as char;
        if "+-*/%^#<>=".contains(c) {
            tokens.push(Token {
                kind: TokKind::Op,
                value: c.to_string(),
                num_value: None,
            });
            i += 1;
            continue;
        }
        if "(){}[];,.:".contains(c) {
            tokens.push(Token {
                kind: TokKind::Punct,
                value: c.to_string(),
                num_value: None,
            });
            i += 1;
            continue;
        }

        return Err(format!("Unexpected character in Lua source: '{c}'"));
    }

    tokens.push(Token {
        kind: TokKind::Eof,
        value: String::new(),
        num_value: None,
    });
    Ok(tokens)
}

#[derive(Debug, Clone)]
enum LuaStmt {
    LocalDecl {
        names: Vec<String>,
        values: Vec<LuaExpr>,
    },
    LocalFunction {
        name: String,
        params: Vec<String>,
        is_vararg: bool,
        body: Vec<LuaStmt>,
    },
    FuncDecl {
        path: Vec<String>,
        method_name: Option<String>,
        params: Vec<String>,
        is_vararg: bool,
        body: Vec<LuaStmt>,
    },
    Assign {
        targets: Vec<LuaExpr>,
        values: Vec<LuaExpr>,
    },
    CompoundAssign {
        target: LuaExpr,
        op: String,
        value: LuaExpr,
    },
    ExprStmt {
        expr: LuaExpr,
    },
    DoBlock {
        body: Vec<LuaStmt>,
    },
    If {
        branches: Vec<(LuaExpr, Vec<LuaStmt>)>,
        else_body: Option<Vec<LuaStmt>>,
    },
    While {
        test: LuaExpr,
        body: Vec<LuaStmt>,
    },
    Repeat {
        body: Vec<LuaStmt>,
        test: LuaExpr,
    },
    NumericFor {
        var_name: String,
        start: LuaExpr,
        limit: LuaExpr,
        step: Option<LuaExpr>,
        body: Vec<LuaStmt>,
    },
    GenericFor {
        names: Vec<String>,
        iters: Vec<LuaExpr>,
        body: Vec<LuaStmt>,
    },
    Return {
        values: Vec<LuaExpr>,
    },
    Break,
}

#[derive(Debug, Clone)]
enum LuaExpr {
    Nil,
    Bool(bool),
    Number(f64),
    Str(String),
    Vararg,
    Ident(String),
    Paren(Box<LuaExpr>),
    Table(Vec<(Option<LuaExpr>, LuaExpr)>),
    FunctionExpr {
        params: Vec<String>,
        is_vararg: bool,
        body: Vec<LuaStmt>,
    },
    Unary {
        op: String,
        arg: Box<LuaExpr>,
    },
    Binary {
        op: String,
        left: Box<LuaExpr>,
        right: Box<LuaExpr>,
    },
    Member {
        object: Box<LuaExpr>,
        prop: String,
    },
    Index {
        object: Box<LuaExpr>,
        index: Box<LuaExpr>,
    },
    Call {
        callee: Box<LuaExpr>,
        args: Vec<LuaExpr>,
    },
    MethodCall {
        object: Box<LuaExpr>,
        method: String,
        args: Vec<LuaExpr>,
    },
}

struct LuaParser {
    tokens: Vec<Token>,
    pos: usize,
}

impl LuaParser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self, offset: usize) -> &Token {
        let idx = (self.pos + offset).min(self.tokens.len() - 1);
        &self.tokens[idx]
    }

    fn consume(&mut self) -> Token {
        let t = self.peek(0).clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn match_tok(&mut self, kind: TokKind, val: Option<&str>) -> bool {
        let t = self.peek(0);
        if t.kind != kind {
            return false;
        }
        if let Some(v) = val {
            if t.value != v {
                return false;
            }
        }
        self.pos += 1;
        true
    }

    fn expect(&mut self, kind: TokKind, val: Option<&str>) -> Result<Token, String> {
        let t = self.peek(0).clone();
        if t.kind != kind || val.is_some_and(|v| t.value != v) {
            return Err(format!(
                "Lua syntax error: expected '{}' near '{}'",
                val.unwrap_or("token"),
                if t.value.is_empty() { "EOF" } else { &t.value }
            ));
        }
        self.pos += 1;
        Ok(t)
    }

    fn is_block_end(&self) -> bool {
        let t = self.peek(0);
        t.kind == TokKind::Eof
            || (t.kind == TokKind::Keyword
                && matches!(t.value.as_str(), "end" | "else" | "elseif" | "until"))
    }

    fn parse_program(&mut self) -> Result<Vec<LuaStmt>, String> {
        let body = self.parse_block()?;
        self.expect(TokKind::Eof, None)?;
        Ok(body)
    }

    fn parse_block(&mut self) -> Result<Vec<LuaStmt>, String> {
        let mut stmts = Vec::new();
        while !self.is_block_end() {
            while self.match_tok(TokKind::Punct, Some(";")) {}
            if self.is_block_end() {
                break;
            }
            let st = self.parse_stmt()?;
            let is_ret = matches!(st, LuaStmt::Return { .. });
            stmts.push(st);
            if is_ret {
                while self.match_tok(TokKind::Punct, Some(";")) {}
                break;
            }
        }
        Ok(stmts)
    }

    fn parse_param_list(&mut self) -> Result<(Vec<String>, bool), String> {
        self.expect(TokKind::Punct, Some("("))?;
        let mut params = Vec::new();
        let mut is_vararg = false;
        if !self.match_tok(TokKind::Punct, Some(")")) {
            loop {
                if self.match_tok(TokKind::Op, Some("...")) {
                    is_vararg = true;
                    self.expect(TokKind::Punct, Some(")"))?;
                    break;
                }
                let id = self.expect(TokKind::Ident, None)?.value;
                params.push(id);
                if self.match_tok(TokKind::Punct, Some(",")) {
                    continue;
                }
                self.expect(TokKind::Punct, Some(")"))?;
                break;
            }
        }
        Ok((params, is_vararg))
    }

    fn parse_stmt(&mut self) -> Result<LuaStmt, String> {
        let t = self.peek(0).clone();
        if t.kind == TokKind::Keyword {
            match t.value.as_str() {
                "local" => {
                    self.consume();
                    if self.match_tok(TokKind::Keyword, Some("function")) {
                        let name = self.expect(TokKind::Ident, None)?.value;
                        let (params, is_vararg) = self.parse_param_list()?;
                        let body = self.parse_block()?;
                        self.expect(TokKind::Keyword, Some("end"))?;
                        return Ok(LuaStmt::LocalFunction {
                            name,
                            params,
                            is_vararg,
                            body,
                        });
                    }
                    let mut names = vec![self.expect(TokKind::Ident, None)?.value];
                    while self.match_tok(TokKind::Punct, Some(",")) {
                        names.push(self.expect(TokKind::Ident, None)?.value);
                    }
                    let values = if self.match_tok(TokKind::Op, Some("=")) {
                        self.parse_expr_list()?
                    } else {
                        Vec::new()
                    };
                    return Ok(LuaStmt::LocalDecl { names, values });
                }
                "function" => {
                    self.consume();
                    let mut path = vec![self.expect(TokKind::Ident, None)?.value];
                    while self.match_tok(TokKind::Punct, Some(".")) {
                        path.push(self.expect(TokKind::Ident, None)?.value);
                    }
                    let method_name = if self.match_tok(TokKind::Punct, Some(":")) {
                        Some(self.expect(TokKind::Ident, None)?.value)
                    } else {
                        None
                    };
                    let (params, is_vararg) = self.parse_param_list()?;
                    let body = self.parse_block()?;
                    self.expect(TokKind::Keyword, Some("end"))?;
                    return Ok(LuaStmt::FuncDecl {
                        path,
                        method_name,
                        params,
                        is_vararg,
                        body,
                    });
                }
                "do" => {
                    self.consume();
                    let body = self.parse_block()?;
                    self.expect(TokKind::Keyword, Some("end"))?;
                    return Ok(LuaStmt::DoBlock { body });
                }
                "if" => {
                    self.consume();
                    let mut branches = Vec::new();
                    let test = self.parse_expr(1)?;
                    self.expect(TokKind::Keyword, Some("then"))?;
                    branches.push((test, self.parse_block()?));
                    while self.match_tok(TokKind::Keyword, Some("elseif")) {
                        let t2 = self.parse_expr(1)?;
                        self.expect(TokKind::Keyword, Some("then"))?;
                        branches.push((t2, self.parse_block()?));
                    }
                    let else_body = if self.match_tok(TokKind::Keyword, Some("else")) {
                        Some(self.parse_block()?)
                    } else {
                        None
                    };
                    self.expect(TokKind::Keyword, Some("end"))?;
                    return Ok(LuaStmt::If { branches, else_body });
                }
                "while" => {
                    self.consume();
                    let test = self.parse_expr(1)?;
                    self.expect(TokKind::Keyword, Some("do"))?;
                    let body = self.parse_block()?;
                    self.expect(TokKind::Keyword, Some("end"))?;
                    return Ok(LuaStmt::While { test, body });
                }
                "repeat" => {
                    self.consume();
                    let body = self.parse_block()?;
                    self.expect(TokKind::Keyword, Some("until"))?;
                    let test = self.parse_expr(1)?;
                    return Ok(LuaStmt::Repeat { body, test });
                }
                "for" => {
                    self.consume();
                    let first_var = self.expect(TokKind::Ident, None)?.value;
                    if self.match_tok(TokKind::Op, Some("=")) {
                        let start = self.parse_expr(1)?;
                        self.expect(TokKind::Punct, Some(","))?;
                        let limit = self.parse_expr(1)?;
                        let step = if self.match_tok(TokKind::Punct, Some(",")) {
                            Some(self.parse_expr(1)?)
                        } else {
                            None
                        };
                        self.expect(TokKind::Keyword, Some("do"))?;
                        let body = self.parse_block()?;
                        self.expect(TokKind::Keyword, Some("end"))?;
                        return Ok(LuaStmt::NumericFor {
                            var_name: first_var,
                            start,
                            limit,
                            step,
                            body,
                        });
                    }
                    let mut names = vec![first_var];
                    while self.match_tok(TokKind::Punct, Some(",")) {
                        names.push(self.expect(TokKind::Ident, None)?.value);
                    }
                    self.expect(TokKind::Keyword, Some("in"))?;
                    let iters = self.parse_expr_list()?;
                    self.expect(TokKind::Keyword, Some("do"))?;
                    let body = self.parse_block()?;
                    self.expect(TokKind::Keyword, Some("end"))?;
                    return Ok(LuaStmt::GenericFor { names, iters, body });
                }
                "return" => {
                    self.consume();
                    let values = if !self.is_block_end() && self.peek(0).value != ";" {
                        self.parse_expr_list()?
                    } else {
                        Vec::new()
                    };
                    return Ok(LuaStmt::Return { values });
                }
                "break" => {
                    self.consume();
                    return Ok(LuaStmt::Break);
                }
                _ => {}
            }
        }

        let first = self.parse_suffixed_expr()?;
        let pk = self.peek(0).clone();
        if pk.kind == TokKind::Op
            && matches!(pk.value.as_str(), "+=" | "-=" | "*=" | "/=" | "%=" | "..=")
        {
            self.consume();
            let op = pk.value[..pk.value.len() - 1].to_string();
            let value = self.parse_expr(1)?;
            return Ok(LuaStmt::CompoundAssign {
                target: first,
                op,
                value,
            });
        }

        if self.match_tok(TokKind::Punct, Some(",")) {
            let mut targets = vec![first];
            loop {
                targets.push(self.parse_suffixed_expr()?);
                if !self.match_tok(TokKind::Punct, Some(",")) {
                    break;
                }
            }
            self.expect(TokKind::Op, Some("="))?;
            let values = self.parse_expr_list()?;
            return Ok(LuaStmt::Assign { targets, values });
        }

        if self.match_tok(TokKind::Op, Some("=")) {
            let values = self.parse_expr_list()?;
            return Ok(LuaStmt::Assign {
                targets: vec![first],
                values,
            });
        }

        match first {
            LuaExpr::Call { .. } | LuaExpr::MethodCall { .. } => {
                Ok(LuaStmt::ExprStmt { expr: first })
            }
            _ => Err("Lua syntax error: unexpected expression statement.".to_string()),
        }
    }

    fn parse_expr_list(&mut self) -> Result<Vec<LuaExpr>, String> {
        let mut list = vec![self.parse_expr(1)?];
        while self.match_tok(TokKind::Punct, Some(",")) {
            list.push(self.parse_expr(1)?);
        }
        Ok(list)
    }

    fn get_binop_info(t: &Token) -> Option<(&'static str, u8, bool)> {
        if t.kind == TokKind::Keyword {
            return match t.value.as_str() {
                "or" => Some(("or", 1, false)),
                "and" => Some(("and", 2, false)),
                _ => None,
            };
        }
        if t.kind != TokKind::Op {
            return None;
        }
        match t.value.as_str() {
            "<" => Some(("<", 3, false)),
            ">" => Some((">", 3, false)),
            "<=" => Some(("<=", 3, false)),
            ">=" => Some((">=", 3, false)),
            "~=" => Some(("~=", 3, false)),
            "==" => Some(("==", 3, false)),
            ".." => Some(("..", 4, true)),
            "+" => Some(("+", 5, false)),
            "-" => Some(("-", 5, false)),
            "*" => Some(("*", 6, false)),
            "/" => Some(("/", 6, false)),
            "//" => Some(("//", 6, false)),
            "%" => Some(("%", 6, false)),
            "^" => Some(("^", 8, true)),
            _ => None,
        }
    }

    fn parse_expr(&mut self, min_prec: u8) -> Result<LuaExpr, String> {
        let mut left = self.parse_unary_or_primary()?;
        loop {
            let t = self.peek(0).clone();
            let Some((op, prec, right_assoc)) = Self::get_binop_info(&t) else {
                break;
            };
            if prec < min_prec {
                break;
            }
            self.consume();
            let next_min = if right_assoc { prec } else { prec + 1 };
            let right = self.parse_expr(next_min)?;
            left = LuaExpr::Binary {
                op: op.to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary_or_primary(&mut self) -> Result<LuaExpr, String> {
        let t = self.peek(0).clone();
        if (t.kind == TokKind::Keyword && t.value == "not")
            || (t.kind == TokKind::Op && (t.value == "-" || t.value == "#"))
        {
            let op = self.consume().value;
            let arg = self.parse_expr(7)?;
            return Ok(LuaExpr::Unary {
                op,
                arg: Box::new(arg),
            });
        }
        self.parse_suffixed_expr()
    }

    fn parse_primary_expr(&mut self) -> Result<LuaExpr, String> {
        let t = self.peek(0).clone();
        match t.kind {
            TokKind::Punct if t.value == "(" => {
                self.consume();
                let inner = self.parse_expr(1)?;
                self.expect(TokKind::Punct, Some(")"))?;
                Ok(LuaExpr::Paren(Box::new(inner)))
            }
            TokKind::Ident => {
                self.consume();
                Ok(LuaExpr::Ident(t.value))
            }
            TokKind::Keyword => match t.value.as_str() {
                "nil" => {
                    self.consume();
                    Ok(LuaExpr::Nil)
                }
                "true" => {
                    self.consume();
                    Ok(LuaExpr::Bool(true))
                }
                "false" => {
                    self.consume();
                    Ok(LuaExpr::Bool(false))
                }
                "function" => {
                    self.consume();
                    let (params, is_vararg) = self.parse_param_list()?;
                    let body = self.parse_block()?;
                    self.expect(TokKind::Keyword, Some("end"))?;
                    Ok(LuaExpr::FunctionExpr {
                        params,
                        is_vararg,
                        body,
                    })
                }
                _ => Err(format!("Lua syntax error: unexpected keyword '{}'", t.value)),
            },
            TokKind::Number => {
                self.consume();
                Ok(LuaExpr::Number(t.num_value.unwrap_or(0.0)))
            }
            TokKind::Str => {
                self.consume();
                Ok(LuaExpr::Str(t.value))
            }
            TokKind::Op if t.value == "..." => {
                self.consume();
                Ok(LuaExpr::Vararg)
            }
            TokKind::Punct if t.value == "{" => self.parse_table_constructor(),
            _ => Err(format!("Lua syntax error: unexpected token '{}'", t.value)),
        }
    }

    fn parse_suffixed_expr(&mut self) -> Result<LuaExpr, String> {
        let mut expr = self.parse_primary_expr()?;
        loop {
            let t = self.peek(0).clone();
            if t.kind == TokKind::Punct && t.value == "." {
                self.consume();
                let prop = self.expect(TokKind::Ident, None)?.value;
                expr = LuaExpr::Member {
                    object: Box::new(expr),
                    prop,
                };
            } else if t.kind == TokKind::Punct && t.value == "[" {
                self.consume();
                let index = self.parse_expr(1)?;
                self.expect(TokKind::Punct, Some("]"))?;
                expr = LuaExpr::Index {
                    object: Box::new(expr),
                    index: Box::new(index),
                };
            } else if t.kind == TokKind::Punct && t.value == ":" {
                self.consume();
                let method = self.expect(TokKind::Ident, None)?.value;
                let args = self.parse_call_args()?;
                expr = LuaExpr::MethodCall {
                    object: Box::new(expr),
                    method,
                    args,
                };
            } else if (t.kind == TokKind::Punct && (t.value == "(" || t.value == "{"))
                || t.kind == TokKind::Str
            {
                let args = self.parse_call_args()?;
                expr = LuaExpr::Call {
                    callee: Box::new(expr),
                    args,
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_call_args(&mut self) -> Result<Vec<LuaExpr>, String> {
        let t = self.peek(0).clone();
        if t.kind == TokKind::Punct && t.value == "(" {
            self.consume();
            if self.match_tok(TokKind::Punct, Some(")")) {
                return Ok(Vec::new());
            }
            let args = self.parse_expr_list()?;
            self.expect(TokKind::Punct, Some(")"))?;
            return Ok(args);
        }
        if t.kind == TokKind::Punct && t.value == "{" {
            return Ok(vec![self.parse_table_constructor()?]);
        }
        if t.kind == TokKind::Str {
            self.consume();
            return Ok(vec![LuaExpr::Str(t.value)]);
        }
        Err(format!("Lua syntax error: expected function arguments near '{}'", t.value))
    }

    fn parse_table_constructor(&mut self) -> Result<LuaExpr, String> {
        self.expect(TokKind::Punct, Some("{"))?;
        let mut fields = Vec::new();
        while !self.match_tok(TokKind::Punct, Some("}")) {
            if self.peek(0).kind == TokKind::Punct && self.peek(0).value == "[" {
                self.consume();
                let key = self.parse_expr(1)?;
                self.expect(TokKind::Punct, Some("]"))?;
                self.expect(TokKind::Op, Some("="))?;
                let val = self.parse_expr(1)?;
                fields.push((Some(key), val));
            } else if self.peek(0).kind == TokKind::Ident
                && self.peek(1).kind == TokKind::Op
                && self.peek(1).value == "="
            {
                let key_str = self.consume().value;
                self.consume();
                let val = self.parse_expr(1)?;
                fields.push((Some(LuaExpr::Str(key_str)), val));
            } else {
                let val = self.parse_expr(1)?;
                fields.push((None, val));
            }

            if self.match_tok(TokKind::Punct, Some(","))
                || self.match_tok(TokKind::Punct, Some(";"))
            {
                continue;
            }
            self.expect(TokKind::Punct, Some("}"))?;
            break;
        }
        Ok(LuaExpr::Table(fields))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LuaOp {
    Const,
    Nil,
    True,
    False,
    Pop,
    Dup,
    GetLocal,
    SetLocal,
    DefLocal,
    GetGlobal,
    SetGlobal,
    GetIndex,
    SetIndex,
    NewTable,
    SetTableAppendTail,
    Call,
    CallMethod,
    TailCall,
    TailCallMethod,
    MakeClosure,
    GetVarargPack,
    Binop,
    Unop,
    Jmp,
    JmpFalse,
    JmpTrue,
    JmpFalsePeek,
    JmpTruePeek,
    Return,
    ForPrepAdd,
    ForLoopChk,
    EnterScope,
    ExitScope,
}

const ALL_LUA_OPS: &[LuaOp] = &[
    LuaOp::Const,
    LuaOp::Nil,
    LuaOp::True,
    LuaOp::False,
    LuaOp::Pop,
    LuaOp::Dup,
    LuaOp::GetLocal,
    LuaOp::SetLocal,
    LuaOp::DefLocal,
    LuaOp::GetGlobal,
    LuaOp::SetGlobal,
    LuaOp::GetIndex,
    LuaOp::SetIndex,
    LuaOp::NewTable,
    LuaOp::SetTableAppendTail,
    LuaOp::Call,
    LuaOp::CallMethod,
    LuaOp::TailCall,
    LuaOp::TailCallMethod,
    LuaOp::MakeClosure,
    LuaOp::GetVarargPack,
    LuaOp::Binop,
    LuaOp::Unop,
    LuaOp::Jmp,
    LuaOp::JmpFalse,
    LuaOp::JmpTrue,
    LuaOp::JmpFalsePeek,
    LuaOp::JmpTruePeek,
    LuaOp::Return,
    LuaOp::ForPrepAdd,
    LuaOp::ForLoopChk,
    LuaOp::EnterScope,
    LuaOp::ExitScope,
];

const LUA_BINOPS: &[&str] = &[
    "+", "-", "*", "/", "//", "%", "^", "..", "==", "~=", "<", "<=", ">", ">=",
];
const LUA_UNOPS: &[&str] = &["-", "not", "#"];

#[derive(Debug, Clone)]
enum LuaConst {
    Str(String),
    Num(f64),
}

struct LuaProto {
    param_ids: Vec<u16>,
    is_vararg: bool,
    code: Vec<u8>,
}

struct LoopInfo {
    break_patches: Vec<usize>,
    scope_depth: usize,
}

struct LuaCompiler {
    opcodes: HashMap<LuaOp, u8>,
    binop_ids: HashMap<&'static str, u8>,
    unop_ids: HashMap<&'static str, u8>,
    decoys: [u8; 3],
    consts: Vec<LuaConst>,
    str_map: HashMap<String, u16>,
    num_map: HashMap<u64, u16>,
    protos: Vec<LuaProto>,
    identifiers_mangled: usize,
    control_blocks: usize,
}

impl LuaCompiler {
    fn new() -> Self {
        let mut pool: Vec<u8> = (8u8..=247u8).collect();
        pool = shuffle_vec(pool);
        let mut opcodes = HashMap::new();
        for (i, &op) in ALL_LUA_OPS.iter().enumerate() {
            opcodes.insert(op, pool[i]);
        }
        let n = ALL_LUA_OPS.len();
        let decoys = [pool[n], pool[n + 1], pool[n + 2]];

        let mut bin_nums: Vec<u8> = (11u8..(11 + LUA_BINOPS.len() as u8)).collect();
        bin_nums = shuffle_vec(bin_nums);
        let mut binop_ids = HashMap::new();
        for (i, &op) in LUA_BINOPS.iter().enumerate() {
            binop_ids.insert(op, bin_nums[i]);
        }

        let un_nums = shuffle_vec(vec![3u8, 7u8, 13u8]);
        let mut unop_ids = HashMap::new();
        for (i, &op) in LUA_UNOPS.iter().enumerate() {
            unop_ids.insert(op, un_nums[i]);
        }

        Self {
            opcodes,
            binop_ids,
            unop_ids,
            decoys,
            consts: Vec::new(),
            str_map: HashMap::new(),
            num_map: HashMap::new(),
            protos: Vec::new(),
            identifiers_mangled: 0,
            control_blocks: 0,
        }
    }

    fn add_str(&mut self, s: &str) -> u16 {
        if let Some(&idx) = self.str_map.get(s) {
            return idx;
        }
        let idx = self.consts.len() as u16;
        self.consts.push(LuaConst::Str(s.to_string()));
        self.str_map.insert(s.to_string(), idx);
        idx
    }

    fn add_num(&mut self, mut n: f64) -> u16 {
        if n == 0.0 {
            n = 0.0;
        }
        let bits = n.to_bits();
        if let Some(&idx) = self.num_map.get(&bits) {
            return idx;
        }
        let idx = self.consts.len() as u16;
        self.consts.push(LuaConst::Num(n));
        self.num_map.insert(bits, idx);
        idx
    }

    fn compile_program(&mut self, source: &str) -> Result<(), String> {
        let tokens = tokenize_lua(source)?;
        let mut parser = LuaParser::new(tokens);
        let body = parser.parse_program()?;
        self.compile_proto(&[], true, &body, HashSet::new())?;
        Ok(())
    }

    fn compile_proto(
        &mut self,
        params: &[String],
        is_vararg: bool,
        body: &[LuaStmt],
        outer_locals: HashSet<String>,
    ) -> Result<u16, String> {
        let proto_idx = self.protos.len() as u16;
        let param_ids: Vec<u16> = params.iter().map(|p| self.add_str(p)).collect();
        self.protos.push(LuaProto {
            param_ids,
            is_vararg,
            code: Vec::new(),
        });

        let mut initial_scope = outer_locals;
        for p in params {
            initial_scope.insert(p.clone());
        }
        let mut scope_stack = vec![initial_scope];
        let mut loops: Vec<LoopInfo> = Vec::new();
        let mut code = Vec::new();

        self.compile_block_list(body, &mut code, &mut scope_stack, &mut loops)?;
        code.push(self.opcodes[&LuaOp::Return]);
        code.push(0);
        code.push(0);

        self.protos[proto_idx as usize].code = code;
        Ok(proto_idx)
    }

    fn is_local(scope_stack: &[HashSet<String>], name: &str) -> bool {
        scope_stack.iter().rev().any(|s| s.contains(name))
    }

    fn all_known_locals(scope_stack: &[HashSet<String>]) -> HashSet<String> {
        let mut merged = HashSet::new();
        for s in scope_stack {
            for n in s {
                merged.insert(n.clone());
            }
        }
        merged
    }

    fn emit_op(&self, code: &mut Vec<u8>, op: LuaOp) {
        code.push(self.opcodes[&op]);
    }

    fn emit_u16(code: &mut Vec<u8>, v: u16) {
        code.extend_from_slice(&v.to_be_bytes());
    }

    fn emit_jmp_placeholder(&self, code: &mut Vec<u8>, op: LuaOp) -> usize {
        self.emit_op(code, op);
        let pos = code.len();
        code.extend_from_slice(&[0, 0, 0, 0]);
        pos
    }

    fn patch_jmp(code: &mut [u8], pos: usize, target_ip: usize) {
        let rel = (target_ip as isize - (pos as isize + 4)) as i32;
        code[pos..pos + 4].copy_from_slice(&rel.to_be_bytes());
    }

    fn can_multi_return(e: &LuaExpr) -> bool {
        matches!(
            e,
            LuaExpr::Call { .. } | LuaExpr::MethodCall { .. } | LuaExpr::Vararg
        )
    }

    fn compile_expr_single(
        &mut self,
        e: &LuaExpr,
        code: &mut Vec<u8>,
        scope_stack: &[HashSet<String>],
    ) -> Result<(), String> {
        self.compile_expr_internal(e, 1, code, scope_stack)
    }

    fn compile_expr_list_expanded(
        &mut self,
        exprs: &[LuaExpr],
        exact: Option<usize>,
        code: &mut Vec<u8>,
        scope_stack: &[HashSet<String>],
    ) -> Result<(), String> {
        if let Some(exact_cnt) = exact {
            if exprs.is_empty() {
                for _ in 0..exact_cnt {
                    self.emit_op(code, LuaOp::Nil);
                }
                return Ok(());
            }
            let fixed = (exprs.len() - 1).min(exact_cnt);
            for e in &exprs[..fixed] {
                self.compile_expr_single(e, code, scope_stack)?;
            }
            let remaining = exact_cnt - fixed;
            if exprs.len() > exact_cnt {
                for e in &exprs[fixed..] {
                    self.compile_expr_single(e, code, scope_stack)?;
                    self.emit_op(code, LuaOp::Pop);
                }
            } else {
                let last = &exprs[exprs.len() - 1];
                if Self::can_multi_return(last) && remaining > 1 {
                    self.compile_expr_internal(last, remaining as isize, code, scope_stack)?;
                } else {
                    self.compile_expr_single(last, code, scope_stack)?;
                    for _ in 1..remaining {
                        self.emit_op(code, LuaOp::Nil);
                    }
                }
            }
            return Ok(());
        }

        if exprs.is_empty() {
            return Ok(());
        }
        for e in &exprs[..exprs.len() - 1] {
            self.compile_expr_single(e, code, scope_stack)?;
        }
        self.compile_expr_internal(&exprs[exprs.len() - 1], -1, code, scope_stack)
    }

    fn compile_expr_internal(
        &mut self,
        e: &LuaExpr,
        n_ret: isize,
        code: &mut Vec<u8>,
        scope_stack: &[HashSet<String>],
    ) -> Result<(), String> {
        let nret_byte = if n_ret == -1 {
            255u8
        } else {
            n_ret.clamp(0, 254) as u8
        };

        match e {
            LuaExpr::Nil => self.emit_op(code, LuaOp::Nil),
            LuaExpr::Bool(b) => self.emit_op(code, if *b { LuaOp::True } else { LuaOp::False }),
            LuaExpr::Number(n) => {
                let idx = self.add_num(*n);
                self.emit_op(code, LuaOp::Const);
                Self::emit_u16(code, idx);
            }
            LuaExpr::Str(s) => {
                let idx = self.add_str(s);
                self.emit_op(code, LuaOp::Const);
                Self::emit_u16(code, idx);
            }
            LuaExpr::Paren(inner) => self.compile_expr_internal(inner, 1, code, scope_stack)?,
            LuaExpr::Vararg => {
                self.emit_op(code, LuaOp::GetVarargPack);
                code.push(nret_byte);
            }
            LuaExpr::Ident(name) => {
                let idx = self.add_str(name);
                if Self::is_local(scope_stack, name) {
                    self.emit_op(code, LuaOp::GetLocal);
                } else {
                    self.emit_op(code, LuaOp::GetGlobal);
                }
                Self::emit_u16(code, idx);
            }
            LuaExpr::Member { object, prop } => {
                self.compile_expr_single(object, code, scope_stack)?;
                let idx = self.add_str(prop);
                self.emit_op(code, LuaOp::Const);
                Self::emit_u16(code, idx);
                self.emit_op(code, LuaOp::GetIndex);
            }
            LuaExpr::Index { object, index } => {
                self.compile_expr_single(object, code, scope_stack)?;
                self.compile_expr_single(index, code, scope_stack)?;
                self.emit_op(code, LuaOp::GetIndex);
            }
            LuaExpr::Unary { op, arg } => {
                self.compile_expr_single(arg, code, scope_stack)?;
                self.emit_op(code, LuaOp::Unop);
                code.push(self.unop_ids[op.as_str()]);
            }
            LuaExpr::Binary { op, left, right } => {
                if op == "and" {
                    self.compile_expr_single(left, code, scope_stack)?;
                    let skip = self.emit_jmp_placeholder(code, LuaOp::JmpFalsePeek);
                    self.emit_op(code, LuaOp::Pop);
                    self.compile_expr_single(right, code, scope_stack)?;
                    let target = code.len();
                    Self::patch_jmp(code, skip, target);
                } else if op == "or" {
                    self.compile_expr_single(left, code, scope_stack)?;
                    let skip = self.emit_jmp_placeholder(code, LuaOp::JmpTruePeek);
                    self.emit_op(code, LuaOp::Pop);
                    self.compile_expr_single(right, code, scope_stack)?;
                    let target = code.len();
                    Self::patch_jmp(code, skip, target);
                } else {
                    self.compile_expr_single(left, code, scope_stack)?;
                    self.compile_expr_single(right, code, scope_stack)?;
                    self.emit_op(code, LuaOp::Binop);
                    code.push(self.binop_ids[op.as_str()]);
                }
            }
            LuaExpr::Table(fields) => {
                self.emit_op(code, LuaOp::NewTable);
                let mut next_arr_idx = 1u64;
                for (fi, (k_opt, val)) in fields.iter().enumerate() {
                    let is_last = fi + 1 == fields.len();
                    if let Some(key) = k_opt {
                        self.emit_op(code, LuaOp::Dup);
                        self.compile_expr_single(key, code, scope_stack)?;
                        self.compile_expr_single(val, code, scope_stack)?;
                        self.emit_op(code, LuaOp::SetIndex);
                    } else if is_last && Self::can_multi_return(val) {
                        self.emit_op(code, LuaOp::Dup);
                        self.compile_expr_internal(val, -1, code, scope_stack)?;
                        self.emit_op(code, LuaOp::SetTableAppendTail);
                        Self::emit_u16(code, (next_arr_idx - 1) as u16);
                    } else {
                        self.emit_op(code, LuaOp::Dup);
                        let num_idx = self.add_num(next_arr_idx as f64);
                        next_arr_idx += 1;
                        self.emit_op(code, LuaOp::Const);
                        Self::emit_u16(code, num_idx);
                        self.compile_expr_single(val, code, scope_stack)?;
                        self.emit_op(code, LuaOp::SetIndex);
                    }
                }
            }
            LuaExpr::FunctionExpr {
                params,
                is_vararg,
                body,
            } => {
                let child_idx =
                    self.compile_proto(params, *is_vararg, body, Self::all_known_locals(scope_stack))?;
                self.emit_op(code, LuaOp::MakeClosure);
                Self::emit_u16(code, child_idx);
            }
            LuaExpr::Call { callee, args } => {
                self.compile_expr_single(callee, code, scope_stack)?;
                let has_var_tail = args.last().is_some_and(Self::can_multi_return);
                if has_var_tail {
                    self.compile_expr_list_expanded(args, None, code, scope_stack)?;
                } else {
                    for a in args {
                        self.compile_expr_single(a, code, scope_stack)?;
                    }
                }
                self.emit_op(code, LuaOp::Call);
                code.push(args.len() as u8);
                code.push(if has_var_tail { 1 } else { 0 });
                code.push(nret_byte);
            }
            LuaExpr::MethodCall {
                object,
                method,
                args,
            } => {
                self.compile_expr_single(object, code, scope_stack)?;
                let m_idx = self.add_str(method);
                self.emit_op(code, LuaOp::Const);
                Self::emit_u16(code, m_idx);
                let has_var_tail = args.last().is_some_and(Self::can_multi_return);
                if has_var_tail {
                    self.compile_expr_list_expanded(args, None, code, scope_stack)?;
                } else {
                    for a in args {
                        self.compile_expr_single(a, code, scope_stack)?;
                    }
                }
                self.emit_op(code, LuaOp::CallMethod);
                code.push(args.len() as u8);
                code.push(if has_var_tail { 1 } else { 0 });
                code.push(nret_byte);
            }
        }
        Ok(())
    }

    fn assign_to_target(
        &mut self,
        target: &LuaExpr,
        code: &mut Vec<u8>,
        scope_stack: &[HashSet<String>],
    ) -> Result<(), String> {
        match target {
            LuaExpr::Ident(name) => {
                let idx = self.add_str(name);
                if Self::is_local(scope_stack, name) {
                    self.emit_op(code, LuaOp::SetLocal);
                } else {
                    self.emit_op(code, LuaOp::SetGlobal);
                }
                Self::emit_u16(code, idx);
                Ok(())
            }
            LuaExpr::Member { object, prop } => {
                let tmp = self.add_str(&format!("__v_{}", random_hex(3)));
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, tmp);
                self.compile_expr_single(object, code, scope_stack)?;
                let pidx = self.add_str(prop);
                self.emit_op(code, LuaOp::Const);
                Self::emit_u16(code, pidx);
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, tmp);
                self.emit_op(code, LuaOp::SetIndex);
                Ok(())
            }
            LuaExpr::Index { object, index } => {
                let tmp = self.add_str(&format!("__v_{}", random_hex(3)));
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, tmp);
                self.compile_expr_single(object, code, scope_stack)?;
                self.compile_expr_single(index, code, scope_stack)?;
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, tmp);
                self.emit_op(code, LuaOp::SetIndex);
                Ok(())
            }
            _ => Err("Invalid assignment target in Lua.".to_string()),
        }
    }

    fn compile_block_scoped(
        &mut self,
        stmts: &[LuaStmt],
        code: &mut Vec<u8>,
        scope_stack: &mut Vec<HashSet<String>>,
        loops: &mut Vec<LoopInfo>,
    ) -> Result<(), String> {
        self.emit_op(code, LuaOp::EnterScope);
        scope_stack.push(HashSet::new());
        self.compile_block_list(stmts, code, scope_stack, loops)?;
        scope_stack.pop();
        self.emit_op(code, LuaOp::ExitScope);
        Ok(())
    }

    fn compile_block_list(
        &mut self,
        stmts: &[LuaStmt],
        code: &mut Vec<u8>,
        scope_stack: &mut Vec<HashSet<String>>,
        loops: &mut Vec<LoopInfo>,
    ) -> Result<(), String> {
        for s in stmts {
            self.compile_stmt(s, code, scope_stack, loops)?;
        }
        Ok(())
    }

    fn compile_stmt(
        &mut self,
        st: &LuaStmt,
        code: &mut Vec<u8>,
        scope_stack: &mut Vec<HashSet<String>>,
        loops: &mut Vec<LoopInfo>,
    ) -> Result<(), String> {
        match st {
            LuaStmt::LocalDecl { names, values } => {
                self.identifiers_mangled += names.len();
                self.compile_expr_list_expanded(values, Some(names.len()), code, scope_stack)?;
                for name in names.iter().rev() {
                    if let Some(top) = scope_stack.last_mut() {
                        top.insert(name.clone());
                    }
                    let idx = self.add_str(name);
                    self.emit_op(code, LuaOp::DefLocal);
                    Self::emit_u16(code, idx);
                }
            }
            LuaStmt::LocalFunction {
                name,
                params,
                is_vararg,
                body,
            } => {
                self.identifiers_mangled += 1;
                self.control_blocks += 1;
                if let Some(top) = scope_stack.last_mut() {
                    top.insert(name.clone());
                }
                let idx = self.add_str(name);
                self.emit_op(code, LuaOp::Nil);
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, idx);
                let child = self.compile_proto(
                    params,
                    *is_vararg,
                    body,
                    Self::all_known_locals(scope_stack),
                )?;
                self.emit_op(code, LuaOp::MakeClosure);
                Self::emit_u16(code, child);
                self.emit_op(code, LuaOp::SetLocal);
                Self::emit_u16(code, idx);
            }
            LuaStmt::FuncDecl {
                path,
                method_name,
                params,
                is_vararg,
                body,
            } => {
                self.control_blocks += 1;
                let mut full_params = Vec::new();
                if method_name.is_some() {
                    full_params.push("self".to_string());
                }
                full_params.extend(params.iter().cloned());
                let child = self.compile_proto(
                    &full_params,
                    *is_vararg,
                    body,
                    Self::all_known_locals(scope_stack),
                )?;
                if path.len() == 1 && method_name.is_none() {
                    self.emit_op(code, LuaOp::MakeClosure);
                    Self::emit_u16(code, child);
                    let idx = self.add_str(&path[0]);
                    if Self::is_local(scope_stack, &path[0]) {
                        self.emit_op(code, LuaOp::SetLocal);
                    } else {
                        self.emit_op(code, LuaOp::SetGlobal);
                    }
                    Self::emit_u16(code, idx);
                } else {
                    let root = &path[0];
                    let ridx = self.add_str(root);
                    if Self::is_local(scope_stack, root) {
                        self.emit_op(code, LuaOp::GetLocal);
                    } else {
                        self.emit_op(code, LuaOp::GetGlobal);
                    }
                    Self::emit_u16(code, ridx);
                    let limit = if method_name.is_some() {
                        path.len()
                    } else {
                        path.len() - 1
                    };
                    for seg in &path[1..limit] {
                        let sidx = self.add_str(seg);
                        self.emit_op(code, LuaOp::Const);
                        Self::emit_u16(code, sidx);
                        self.emit_op(code, LuaOp::GetIndex);
                    }
                    let field = method_name
                        .as_deref()
                        .unwrap_or_else(|| path.last().unwrap().as_str());
                    let fidx = self.add_str(field);
                    self.emit_op(code, LuaOp::Const);
                    Self::emit_u16(code, fidx);
                    self.emit_op(code, LuaOp::MakeClosure);
                    Self::emit_u16(code, child);
                    self.emit_op(code, LuaOp::SetIndex);
                }
            }
            LuaStmt::Assign { targets, values } => {
                self.compile_expr_list_expanded(values, Some(targets.len()), code, scope_stack)?;
                for t in targets.iter().rev() {
                    self.assign_to_target(t, code, scope_stack)?;
                }
            }
            LuaStmt::CompoundAssign { target, op, value } => {
                self.compile_expr_single(target, code, scope_stack)?;
                self.compile_expr_single(value, code, scope_stack)?;
                self.emit_op(code, LuaOp::Binop);
                code.push(self.binop_ids[op.as_str()]);
                self.assign_to_target(target, code, scope_stack)?;
            }
            LuaStmt::ExprStmt { expr } => {
                self.compile_expr_internal(expr, 0, code, scope_stack)?;
            }
            LuaStmt::DoBlock { body } => {
                self.compile_block_scoped(body, code, scope_stack, loops)?;
            }
            LuaStmt::If {
                branches,
                else_body,
            } => {
                self.control_blocks += 1;
                let mut end_jmps = Vec::new();
                for (test, b) in branches {
                    self.compile_expr_single(test, code, scope_stack)?;
                    let false_jmp = self.emit_jmp_placeholder(code, LuaOp::JmpFalse);
                    self.compile_block_scoped(b, code, scope_stack, loops)?;
                    end_jmps.push(self.emit_jmp_placeholder(code, LuaOp::Jmp));
                    let target = code.len();
                    Self::patch_jmp(code, false_jmp, target);
                }
                if let Some(eb) = else_body {
                    self.compile_block_scoped(eb, code, scope_stack, loops)?;
                }
                let end_ip = code.len();
                for ej in end_jmps {
                    Self::patch_jmp(code, ej, end_ip);
                }
            }
            LuaStmt::While { test, body } => {
                self.control_blocks += 1;
                let loop_start = code.len();
                self.compile_expr_single(test, code, scope_stack)?;
                let exit_jmp = self.emit_jmp_placeholder(code, LuaOp::JmpFalse);
                loops.push(LoopInfo {
                    break_patches: Vec::new(),
                    scope_depth: scope_stack.len(),
                });
                self.compile_block_scoped(body, code, scope_stack, loops)?;
                let info = loops.pop().unwrap();
                let back_jmp = self.emit_jmp_placeholder(code, LuaOp::Jmp);
                Self::patch_jmp(code, back_jmp, loop_start);
                let end_ip = code.len();
                Self::patch_jmp(code, exit_jmp, end_ip);
                for bp in info.break_patches {
                    Self::patch_jmp(code, bp, end_ip);
                }
            }
            LuaStmt::Repeat { body, test } => {
                self.control_blocks += 1;
                let loop_start = code.len();
                self.emit_op(code, LuaOp::EnterScope);
                scope_stack.push(HashSet::new());
                loops.push(LoopInfo {
                    break_patches: Vec::new(),
                    scope_depth: scope_stack.len() - 1,
                });
                self.compile_block_list(body, code, scope_stack, loops)?;
                let info = loops.pop().unwrap();
                self.compile_expr_single(test, code, scope_stack)?;
                scope_stack.pop();
                self.emit_op(code, LuaOp::ExitScope);
                let back_jmp = self.emit_jmp_placeholder(code, LuaOp::JmpFalse);
                Self::patch_jmp(code, back_jmp, loop_start);
                let end_ip = code.len();
                for bp in info.break_patches {
                    Self::patch_jmp(code, bp, end_ip);
                }
            }
            LuaStmt::NumericFor {
                var_name,
                start,
                limit,
                step,
                body,
            } => {
                self.control_blocks += 1;
                self.identifiers_mangled += 1;
                let iv = self.add_str(&format!("__fi_{}", random_hex(3)));
                let lv = self.add_str(&format!("__fl_{}", random_hex(3)));
                let sv = self.add_str(&format!("__fs_{}", random_hex(3)));

                self.emit_op(code, LuaOp::EnterScope);
                scope_stack.push(HashSet::new());
                self.compile_expr_single(start, code, scope_stack)?;
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, iv);
                self.compile_expr_single(limit, code, scope_stack)?;
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, lv);
                if let Some(st) = step {
                    self.compile_expr_single(st, code, scope_stack)?;
                } else {
                    let one = self.add_num(1.0);
                    self.emit_op(code, LuaOp::Const);
                    Self::emit_u16(code, one);
                }
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, sv);

                let loop_start = code.len();
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, iv);
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, lv);
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, sv);
                self.emit_op(code, LuaOp::ForLoopChk);
                let exit_jmp = self.emit_jmp_placeholder(code, LuaOp::JmpFalse);

                self.emit_op(code, LuaOp::EnterScope);
                let mut inner_set = HashSet::new();
                inner_set.insert(var_name.clone());
                scope_stack.push(inner_set);
                let v_idx = self.add_str(var_name);
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, iv);
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, v_idx);

                loops.push(LoopInfo {
                    break_patches: Vec::new(),
                    scope_depth: scope_stack.len() - 2,
                });
                self.compile_block_list(body, code, scope_stack, loops)?;
                let info = loops.pop().unwrap();

                scope_stack.pop();
                self.emit_op(code, LuaOp::ExitScope);

                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, iv);
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, sv);
                self.emit_op(code, LuaOp::ForPrepAdd);
                self.emit_op(code, LuaOp::SetLocal);
                Self::emit_u16(code, iv);

                let back_jmp = self.emit_jmp_placeholder(code, LuaOp::Jmp);
                Self::patch_jmp(code, back_jmp, loop_start);
                let target = code.len();
                Self::patch_jmp(code, exit_jmp, target);
                scope_stack.pop();
                self.emit_op(code, LuaOp::ExitScope);
                let end_ip = code.len();
                for bp in info.break_patches {
                    Self::patch_jmp(code, bp, end_ip);
                }
            }
            LuaStmt::GenericFor { names, iters, body } => {
                self.control_blocks += 1;
                self.identifiers_mangled += names.len();
                let fv = self.add_str(&format!("__gf_{}", random_hex(3)));
                let sv = self.add_str(&format!("__gs_{}", random_hex(3)));
                let vv = self.add_str(&format!("__gv_{}", random_hex(3)));

                self.emit_op(code, LuaOp::EnterScope);
                scope_stack.push(HashSet::new());
                self.compile_expr_list_expanded(iters, Some(3), code, scope_stack)?;
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, vv);
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, sv);
                self.emit_op(code, LuaOp::DefLocal);
                Self::emit_u16(code, fv);

                let loop_start = code.len();
                self.emit_op(code, LuaOp::EnterScope);
                let iter_set: HashSet<String> = names.iter().cloned().collect();
                scope_stack.push(iter_set);

                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, fv);
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, sv);
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, vv);
                self.emit_op(code, LuaOp::Call);
                code.push(2);
                code.push(0);
                code.push(names.len() as u8);

                for name in names.iter().rev() {
                    let nidx = self.add_str(name);
                    self.emit_op(code, LuaOp::DefLocal);
                    Self::emit_u16(code, nidx);
                }

                let first_idx = self.add_str(&names[0]);
                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, first_idx);
                self.emit_op(code, LuaOp::Nil);
                self.emit_op(code, LuaOp::Binop);
                code.push(self.binop_ids["=="]);
                let exit_jmp = self.emit_jmp_placeholder(code, LuaOp::JmpTrue);

                self.emit_op(code, LuaOp::GetLocal);
                Self::emit_u16(code, first_idx);
                self.emit_op(code, LuaOp::SetLocal);
                Self::emit_u16(code, vv);

                loops.push(LoopInfo {
                    break_patches: Vec::new(),
                    scope_depth: scope_stack.len() - 2,
                });
                self.compile_block_list(body, code, scope_stack, loops)?;
                let info = loops.pop().unwrap();

                scope_stack.pop();
                self.emit_op(code, LuaOp::ExitScope);
                let back_jmp = self.emit_jmp_placeholder(code, LuaOp::Jmp);
                Self::patch_jmp(code, back_jmp, loop_start);

                let target = code.len();
                Self::patch_jmp(code, exit_jmp, target);
                self.emit_op(code, LuaOp::ExitScope);
                scope_stack.pop();
                self.emit_op(code, LuaOp::ExitScope);
                let end_ip = code.len();
                for bp in info.break_patches {
                    Self::patch_jmp(code, bp, end_ip);
                }
            }
            LuaStmt::Break => {
                let top = loops
                    .last_mut()
                    .ok_or_else(|| "Lua break statement outside loop.".to_string())?;
                let scopes_to_pop = scope_stack.len().saturating_sub(top.scope_depth);
                let op_exit = self.opcodes[&LuaOp::ExitScope];
                for _ in 0..scopes_to_pop {
                    code.push(op_exit);
                }
                let pos = self.emit_jmp_placeholder(code, LuaOp::Jmp);
                if let Some(top_mut) = loops.last_mut() {
                    top_mut.break_patches.push(pos);
                }
            }
            LuaStmt::Return { values } => {
                if values.len() == 1 {
                    match &values[0] {
                        LuaExpr::Call { callee, args } => {
                            self.compile_expr_single(callee, code, scope_stack)?;
                            let has_vt = args.last().is_some_and(Self::can_multi_return);
                            if has_vt {
                                self.compile_expr_list_expanded(args, None, code, scope_stack)?;
                            } else {
                                for a in args {
                                    self.compile_expr_single(a, code, scope_stack)?;
                                }
                            }
                            self.emit_op(code, LuaOp::TailCall);
                            code.push(args.len() as u8);
                            code.push(if has_vt { 1 } else { 0 });
                            return Ok(());
                        }
                        LuaExpr::MethodCall {
                            object,
                            method,
                            args,
                        } => {
                            self.compile_expr_single(object, code, scope_stack)?;
                            let midx = self.add_str(method);
                            self.emit_op(code, LuaOp::Const);
                            Self::emit_u16(code, midx);
                            let has_vt = args.last().is_some_and(Self::can_multi_return);
                            if has_vt {
                                self.compile_expr_list_expanded(args, None, code, scope_stack)?;
                            } else {
                                for a in args {
                                    self.compile_expr_single(a, code, scope_stack)?;
                                }
                            }
                            self.emit_op(code, LuaOp::TailCallMethod);
                            code.push(args.len() as u8);
                            code.push(if has_vt { 1 } else { 0 });
                            return Ok(());
                        }
                        _ => {}
                    }
                }
                if values.is_empty() {
                    self.emit_op(code, LuaOp::Return);
                    code.push(0);
                    code.push(0);
                } else {
                    let has_tail = values.last().is_some_and(Self::can_multi_return);
                    if has_tail {
                        self.compile_expr_list_expanded(values, None, code, scope_stack)?;
                    } else {
                        for v in values {
                            self.compile_expr_single(v, code, scope_stack)?;
                        }
                    }
                    self.emit_op(code, LuaOp::Return);
                    code.push(values.len() as u8);
                    code.push(if has_tail { 1 } else { 0 });
                }
            }
        }
        Ok(())
    }

    fn serialize_raw_bytes(
        &self,
        sbox: &[u8; 256],
        kc_key: u32,
        c_mul: u32,
        c_add: u32,
        pm_mul: u32,
        pm_add: u32,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let push_enc_const = |buf: &mut Vec<u8>, s: &str, one_idx: usize| {
            let b = s.as_bytes();
            buf.extend_from_slice(&(b.len() as u16).to_be_bytes());
            let mut rk = (kc_key + (one_idx as u32) * c_mul + c_add) & 0xffff;
            for (j, &byte) in b.iter().enumerate() {
                rk = (rk.wrapping_mul(251) + 73 + j as u32) & 0xffff;
                let km = (((rk >> 8) ^ (rk & 0xff)) & 0xff) as u8;
                buf.push(sbox[(byte ^ km) as usize]);
            }
        };

        out.extend_from_slice(&(self.consts.len() as u16).to_be_bytes());
        for (i, c) in self.consts.iter().enumerate() {
            match c {
                LuaConst::Str(s) => {
                    out.push(1);
                    push_enc_const(&mut out, s, i + 1);
                }
                LuaConst::Num(n) => {
                    out.push(2);
                    push_enc_const(&mut out, &n.to_string(), i + 1);
                }
            }
        }

        out.extend_from_slice(&(self.protos.len() as u16).to_be_bytes());
        for (pi, p) in self.protos.iter().enumerate() {
            let p_mask = (((pi + 1) as u32 * pm_mul + pm_add) & 0xff) as u8;
            out.push(if p.is_vararg { 1 } else { 0 });
            out.extend_from_slice(&(p.param_ids.len() as u16).to_be_bytes());
            for &pid in &p.param_ids {
                out.extend_from_slice(&pid.to_be_bytes());
            }
            out.extend_from_slice(&(p.code.len() as u32).to_be_bytes());
            for (ci, &b) in p.code.iter().enumerate() {
                let mask = p_mask.wrapping_add(((ci * 17) & 0xff) as u8);
                out.push(b ^ mask);
            }
        }
        out
    }
}

fn encode_custom_b64(bytes: &[u8], alphabet: &[u8; 64]) -> String {
    let mut out = String::with_capacity((bytes.len() * 4 + 2) / 3);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let has1 = chunk.len() > 1;
        let has2 = chunk.len() > 2;
        let b1 = if has1 { chunk[1] as usize } else { 0 };
        let b2 = if has2 { chunk[2] as usize } else { 0 };
        let tri = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[(tri >> 18) & 63] as char);
        out.push(alphabet[(tri >> 12) & 63] as char);
        out.push(if has1 { alphabet[(tri >> 6) & 63] as char } else { '=' });
        out.push(if has2 { alphabet[tri & 63] as char } else { '=' });
    }
    out
}

fn sha256_encrypt_stream(raw: &[u8], passphrase: &str, salt_hex: &str) -> (Vec<u8>, String) {
    let mut key_hex = hex::encode(Sha256::digest(format!("{salt_hex}:{passphrase}").as_bytes()));
    for _ in 0..512 {
        key_hex = hex::encode(Sha256::digest(key_hex.as_bytes()));
    }
    let mut cipher = Vec::with_capacity(raw.len());
    let mut block_counter = 0usize;
    let mut key_block = [0u8; 32];
    let mut block_off = 32usize;

    for &b in raw {
        if block_off >= 32 {
            let d = Sha256::digest(format!("{key_hex}:{block_counter}").as_bytes());
            key_block.copy_from_slice(&d);
            block_counter += 1;
            block_off = 0;
        }
        cipher.push(b ^ key_block[block_off]);
        block_off += 1;
    }

    let plain_hash = hex::encode(Sha256::digest(raw));
    let auth = hex::encode(Sha256::digest(format!("TAG:{key_hex}:{plain_hash}").as_bytes()));
    (cipher, auth[..16].to_string())
}

fn rand_lua_id(used: &mut HashSet<String>) -> String {
    let heads = ["_0x", "_l", "_I", "_O"];
    loop {
        let head = heads[rand_inclusive(0, heads.len() - 1)];
        let id = format!("{head}{}", random_hex(3));
        if used.insert(id.clone()) {
            return id;
        }
    }
}

fn make_pure_lua_sha256(fn_sha: &str, bx: &str) -> String {
    let mut u = HashSet::new();
    u.insert(fn_sha.to_string());
    u.insert(bx.to_string());
    let ktbl = rand_lua_id(&mut u);
    let rotr = rand_lua_id(&mut u);
    let u32_fn = rand_lua_id(&mut u);
    let k_dec = [
        1116352408u32, 1899447441, 3049323471, 3921009573, 961987163, 1508970993, 2453635748,
        2870763221, 3624381080, 310598401, 607225278, 1426881987, 1925078388, 2162078206,
        2614888103, 3248222580, 3835390401, 4022224774, 264347078, 604807628, 770255983,
        1249150122, 1555081692, 1996064986, 2554220882, 2821834349, 2952996808, 3210313671,
        3336571891, 3584528711, 113926993, 338241895, 666307205, 773529912, 1294757372,
        1396182291, 1695183700, 1986661051, 2177026350, 2456956037, 2730485921, 2820302411,
        3259730800, 3345764771, 3516065817, 3600352804, 4094571909, 275423344, 430227734,
        506948616, 659060556, 883997877, 958139571, 1322822218, 1537002063, 1747873779,
        1955562222, 2024104815, 2227730452, 2361852424, 2428436474, 2756734187, 3204031479,
        3329325298,
    ]
    .iter()
    .map(|x| format!("{x}.0"))
    .collect::<Vec<_>>()
    .join(",");

    format!(
        r#"local {ktbl}={{{k_dec}}}
local function {u32_fn}(n) return ((n%4294967296.0)+4294967296.0)%4294967296.0 end
local function {rotr}(n,b) local p=2.0^b local lo=n%p return (n-lo)/p + lo*(2.0^(32-b)) end
local function {bx}(a,b)
  local r,p=0.0,1.0
  for _=1,32 do
    local x,y=a%2.0,b%2.0
    if x~=y then r=r+p end
    a=(a-x)/2.0 b=(b-y)/2.0 p=p*2.0
  end
  return r
end
local function _band(a,b)
  local r,p=0.0,1.0
  for _=1,32 do
    local x,y=a%2.0,b%2.0
    if x==1.0 and y==1.0 then r=r+p end
    a=(a-x)/2.0 b=(b-y)/2.0 p=p*2.0
  end
  return r
end
local function _bnot(a) return 4294967295.0-a end
local function {fn_sha}(msg)
  local n=#msg
  local b={{}}
  for i=1,n do b[i]=string.byte(msg,i)+0.0 end
  b[n+1]=128.0
  while (#b%64)~=56 do b[#b+1]=0.0 end
  local bl=n*8.0
  for s=56,0,-8 do b[#b+1]=math.floor(bl/(2.0^s))%256.0 end
  local H={{1779033703.0,3144134277.0,1013904242.0,2773480762.0,1359893119.0,2600822924.0,528734635.0,1541459225.0}}
  for off=1,#b,64 do
    local w={{}}
    for j=1,16 do
      local k=off+(j-1)*4
      w[j]=b[k]*16777216.0+b[k+1]*65536.0+b[k+2]*256.0+b[k+3]
    end
    for j=17,64 do
      local s0={bx}({bx}({rotr}(w[j-15],7),{rotr}(w[j-15],18)),math.floor(w[j-15]/8.0))
      local s1={bx}({bx}({rotr}(w[j-2],17),{rotr}(w[j-2],19)),math.floor(w[j-2]/1024.0))
      w[j]={u32_fn}(w[j-16]+s0+w[j-7]+s1)
    end
    local a,bv,c,d,e,f,g,h=H[1],H[2],H[3],H[4],H[5],H[6],H[7],H[8]
    for j=1,64 do
      local S1={bx}({bx}({rotr}(e,6),{rotr}(e,11)),{rotr}(e,25))
      local ch={bx}(_band(e,f),_band(_bnot(e),g))
      local t1={u32_fn}(h+S1+ch+{ktbl}[j]+w[j])
      local S0={bx}({bx}({rotr}(a,2),{rotr}(a,13)),{rotr}(a,22))
      local maj={bx}({bx}(_band(a,bv),_band(a,c)),_band(bv,c))
      local t2={u32_fn}(S0+maj)
      h=g g=f f=e e={u32_fn}(d+t1) d=c c=bv bv=a a={u32_fn}(t1+t2)
    end
    H[1]={u32_fn}(H[1]+a) H[2]={u32_fn}(H[2]+bv) H[3]={u32_fn}(H[3]+c) H[4]={u32_fn}(H[4]+d)
    H[5]={u32_fn}(H[5]+e) H[6]={u32_fn}(H[6]+f) H[7]={u32_fn}(H[7]+g) H[8]={u32_fn}(H[8]+h)
  end
  local out={{}}
  local _hx="0123456789abcdef"
  for j=1,8 do
    local v=math.floor(H[j])%4294967296.0
    local buf={{}}
    for k=8,1,-1 do
      local nib=v%16
      buf[k]=string.sub(_hx,nib+1,nib+1)
      v=(v-nib)/16.0
    end
    out[j]=table.concat(buf)
  end
  return table.concat(out)
end"#
    )
}

pub fn obfuscate_lua_via_vm(
    source: &str,
    passphrase: Option<&str>,
) -> Result<ObfuscateResult, String> {
    let mut compiler = LuaCompiler::new();
    compiler.compile_program(source)?;

    let sbox_vec = shuffle_vec((0u8..=255u8).collect::<Vec<_>>());
    let mut sbox = [0u8; 256];
    let mut inv_sbox = [0u8; 256];
    for (i, &val) in sbox_vec.iter().enumerate() {
        sbox[i] = val;
        inv_sbox[val as usize] = i as u8;
    }

    let sbox_mask = rand_inclusive(17, 239) as u8;
    let op_mul = (rand_inclusive(2, 120) * 2 + 1) as u32;
    let op_add = rand_inclusive(11, 249) as u32;
    let pm_mul = (rand_inclusive(1, 60) * 2 + 1) as u32;
    let pm_add = rand_inclusive(13, 241) as u32;
    let c_mul = (rand_inclusive(6, 125) * 2 + 1) as u32;
    let c_add = rand_inclusive(101, 65000) as u32;
    let kc_key = ((compiler.opcodes[&LuaOp::Const] as u32) * 131071
        + (compiler.opcodes[&LuaOp::Call] as u32) * 4099
        + (compiler.opcodes[&LuaOp::Binop] as u32) * 257
        + (compiler.binop_ids["+"] as u32) * 17
        + (compiler.unop_ids["not"] as u32))
        % 65536;

    let raw = compiler.serialize_raw_bytes(&sbox, kc_key, c_mul, c_add, pm_mul, pm_add);

    let mut vm_sig = ((op_mul as u64) * 65537 + (op_add as u64) * 257) % 4294967296;
    for &b in &inv_sbox {
        vm_sig = (vm_sig * 33 + b as u64) % 4294967296;
    }

    let mut used = HashSet::new();
    let mut mk = || rand_lua_id(&mut used);
    let (v_env, v_unpack, v_mtag, v_bxor8, v_pstr, v_pay, v_alpha, v_invsbox, v_vmsig, v_raw) =
        (mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk());
    let (v_k, v_kc, v_getconst, v_pr, v_exec, v_makefn, v_makeenv, v_resolve, v_pack) =
        (mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk());
    let (v_vmreg, v_dumpreg, v_vmdump, v_vmstr, v_vmload, v_getglob, v_u16, v_i32) =
        (mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk());
    let (v_ru8, v_ru16, v_ru32, v_rc, v_rp, v_kcnt, v_pcnt, v_rl, v_rd, v_ok, v_stobj, v_bin) =
        (mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk());
    let (f_n, f_d, f_p, f_g, f_v, f_va, f_pm, f_bc, f_pmk) =
        (mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk());
    let (v_pm, v_opvar, v_aop, v_ce, v_ge, v_prvar, v_bcvar, v_ip, v_st, v_sp) =
        (mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk());
    let (v_vargs, v_vn, v_idxa, v_outa, v_enva, v_ina, v_b64map, v_rawsbox, v_kckey) =
        (mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk());

    let alpha_chars = shuffle_vec(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            .as_bytes()
            .to_vec(),
    );
    let mut alpha_arr = [0u8; 64];
    alpha_arr.copy_from_slice(&alpha_chars);
    let alphabet_str = std::str::from_utf8(&alpha_arr).unwrap().to_string();

    let masked_inv_sbox = format!(
        "{{{}}}",
        inv_sbox
            .iter()
            .enumerate()
            .map(|(i, &val)| (val ^ sbox_mask.wrapping_add((i * 7) as u8)).to_string())
            .collect::<Vec<_>>()
            .join(",")
    );

    let pass = passphrase.unwrap_or("").trim();
    let is_locked = !pass.is_empty();
    let (decrypt_prelude, encoded_payload) = if is_locked {
        let mut salt_b = [0u8; 16];
        OsRng.fill_bytes(&mut salt_b);
        let salt_hex = hex::encode(salt_b);
        let (cipher, auth_hex) = sha256_encrypt_stream(&raw, pass, &salt_hex);
        let enc_b64 = encode_custom_b64(&cipher, &alpha_arr);

        let v_sha = mk();
        let bx32 = mk();
        let sha_fn = make_pure_lua_sha256(&v_sha, &bx32);
        let (v_pass, v_kh, v_blk, v_bc, v_bo, v_pstr_arr, v_ph, v_tag) =
            (mk(), mk(), mk(), mk(), mk(), mk(), mk(), mk());

        let prelude = format!(
            r#"{sha_fn}
local {v_pass}=(os and os.getenv and os.getenv("MYSTIFY_KEY")) or ""
if {v_pass}=="" and io and io.write and io.read then
  io.write("Enter decryption key: ")
  if io.flush then io.flush() end
  {v_pass}=io.read("*l") or ""
end
if {v_pass}=="" then error("Decryption key required (set MYSTIFY_KEY).") end
local {v_kh}={v_sha}("{salt_hex}:"..{v_pass})
for _=1,512 do {v_kh}={v_sha}({v_kh}) end
local {v_raw}={{}}
local {v_bc}=0
local {v_blk}=""
local {v_bo}=33
local {v_pstr_arr}={{}}
for _i=1,#{v_pay} do
  if {v_bo}>32 then
    {v_blk}={v_sha}({v_kh}..":"..{v_bc})
    {v_bc}={v_bc}+1
    {v_bo}=1
  end
  local _kb=tonumber(string.sub({v_blk},{v_bo}*2-1,{v_bo}*2),16)
  {v_bo}={v_bo}+1
  local _db={v_bxor8}({v_pay}[_i],_kb)
  {v_raw}[_i]=math.floor(_db)
  {v_pstr_arr}[_i]=string.char(math.floor(_db))
end
local {v_ph}={v_sha}(table.concat({v_pstr_arr}))
local {v_tag}=string.sub({v_sha}("TAG:"..{v_kh}..":"..{v_ph}),1,16)
if {v_tag}~="{auth_hex}" then error("Invalid decryption key or corrupted payload.") end"#
        );
        (prelude, enc_b64)
    } else {
        let seed1 = rand_inclusive(100_000, 0x7fff_ffff) as u64;
        let seed2 = rand_inclusive(100_000, 0x7fff_ffff) as u64;
        let mul1 = (rand_inclusive(50_000, 499_999) * 2 + 1) as u64;
        let add1 = rand_inclusive(100_001, 9_999_999) as u64;
        let weyl = (rand_inclusive(0x10_0001, 0x7ff_ffff) * 2 + 1) as u64;
        let cbc_mul = (rand_inclusive(2, 120) * 2 + 1) as u64;
        let init_prev = rand_inclusive(1, 254) as u64;
        let stride = rand_inclusive(37, 251);

        let mut s1 = (seed1 + vm_sig) % 4294967296;
        let mut s2 = (seed2 + vm_sig * 3) % 4294967296;
        let mut prev = init_prev;
        let mut enc = Vec::with_capacity(raw.len());
        for (i, &rb) in raw.iter().enumerate() {
            s1 = (s1 * mul1 + add1) % 4294967296;
            s2 = (s2 + weyl + prev * cbc_mul) % 4294967296;
            let k = (((s1 / 65536) % 256) as u8)
                ^ (((s2 / 256) % 256) as u8)
                ^ (((i * stride) % 256) as u8);
            let cb = sbox[rb as usize] ^ k;
            enc.push(cb);
            prev = cb as u64;
        }
        let enc_b64 = encode_custom_b64(&enc, &alpha_arr);
        let (v_s1, v_s2, v_prv) = (mk(), mk(), mk());

        let prelude = format!(
            r#"local {v_s1}=({seed1}.0+{v_vmsig})%4294967296.0
local {v_s2}=({seed2}.0+{v_vmsig}*3.0)%4294967296.0
local {v_prv}={init_prev}
local {v_raw}={{}}
for _i=1,#{v_pay} do
  {v_s1}=({v_s1}*{mul1}.0+{add1}.0)%4294967296.0
  {v_s2}=({v_s2}+{weyl}.0+{v_prv}*{cbc_mul}.0)%4294967296.0
  local _k1=math.floor({v_s1}/65536.0)%256
  local _k2=math.floor({v_s2}/256.0)%256
  local _k={v_bxor8}(_k1,{v_bxor8}(_k2,((_i-1)*{stride})%256))
  local _cb={v_pay}[_i]
  local _sb={v_bxor8}(_cb,_k)
  {v_raw}[_i]={v_invsbox}[math.floor(_sb)+1]
  {v_prv}=_cb
end"#
        );
        (prelude, enc_b64)
    };

    let aff = |op: LuaOp| -> u32 { ((compiler.opcodes[&op] as u32) * op_mul + op_add) % 256 };
    let aff_raw = |b: u8| -> u32 { ((b as u32) * op_mul + op_add) % 256 };
    let b = &compiler.binop_ids;
    let u = &compiler.unop_ids;

    let mut cases = vec![
        format!("if {v_aop}=={} then {v_sp}={v_sp}+1 {v_st}[{v_sp}]={v_getconst}({v_u16}())", aff(LuaOp::Const)),
        format!("if {v_aop}=={} then {v_sp}={v_sp}+1 {v_st}[{v_sp}]=nil", aff(LuaOp::Nil)),
        format!("if {v_aop}=={} then {v_sp}={v_sp}+1 {v_st}[{v_sp}]=true", aff(LuaOp::True)),
        format!("if {v_aop}=={} then {v_sp}={v_sp}+1 {v_st}[{v_sp}]=false", aff(LuaOp::False)),
        format!("if {v_aop}=={} then {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1", aff(LuaOp::Pop)),
        format!("if {v_aop}=={} then {v_sp}={v_sp}+1 {v_st}[{v_sp}]={v_st}[{v_sp}-1]", aff(LuaOp::Dup)),
        format!("if {v_aop}=={} then local _n={v_getconst}({v_u16}()) local _c={v_resolve}({v_ce},_n) {v_sp}={v_sp}+1 if _c then {v_st}[{v_sp}]=_c[1] else {v_st}[{v_sp}]={v_getglob}({v_ge},_n) end", aff(LuaOp::GetLocal)),
        format!("if {v_aop}=={} then local _n={v_getconst}({v_u16}()) local _v={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _c={v_resolve}({v_ce},_n) if _c then _c[1]=_v else {v_ge}[_n]=_v end", aff(LuaOp::SetLocal)),
        format!("if {v_aop}=={} then local _n={v_getconst}({v_u16}()) local _v={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 {v_ce}.{f_v}[_n]={{_v}}", aff(LuaOp::DefLocal)),
        format!("if {v_aop}=={} then local _n={v_getconst}({v_u16}()) {v_sp}={v_sp}+1 {v_st}[{v_sp}]={v_getglob}({v_ge},_n)", aff(LuaOp::GetGlobal)),
        format!("if {v_aop}=={} then local _n={v_getconst}({v_u16}()) local _v={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 {v_ge}[_n]=_v", aff(LuaOp::SetGlobal)),
        format!("if {v_aop}=={} then local _k={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _o={v_st}[{v_sp}] {v_st}[{v_sp}]=_o[_k]", aff(LuaOp::GetIndex)),
        format!("if {v_aop}=={} then local _v={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _k={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _o={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 _o[_k]=_v", aff(LuaOp::SetIndex)),
        format!("if {v_aop}=={} then {v_sp}={v_sp}+1 {v_st}[{v_sp}]={{}}", aff(LuaOp::NewTable)),
        format!("if {v_aop}=={} then local _ix={v_u16}() local _tv={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _tb={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 if type(_tv)==\"table\" and _tv[{v_mtag}] then for _j=1,_tv.{f_n} do _tb[_ix+_j-1]=_tv.{f_d}[_j] end else _tb[_ix]=_tv end", aff(LuaOp::SetTableAppendTail)),
        format!("if {v_aop}=={} then local _ci={v_u16}() {v_sp}={v_sp}+1 {v_st}[{v_sp}]={v_makefn}(_ci,{v_ce},{v_ge})", aff(LuaOp::MakeClosure)),
        format!("if {v_aop}=={} then {v_ce}={v_makeenv}({v_ce},{v_ge})", aff(LuaOp::EnterScope)),
        format!("if {v_aop}=={} then {v_ce}={v_ce}.{f_p} or {v_ce}", aff(LuaOp::ExitScope)),
        format!("if {v_aop}=={} then local _nr={v_bxor8}({v_bcvar}[{v_ip}],({v_prvar}.{f_pmk}+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 if _nr==255 then {v_sp}={v_sp}+1 {v_st}[{v_sp}]={{[{v_mtag}]=true,{f_d}={v_vargs},{f_n}={v_vn}}} else for _j=1,_nr do {v_sp}={v_sp}+1 {v_st}[{v_sp}]={v_vargs}[_j] end end", aff(LuaOp::GetVarargPack)),
        format!("if {v_aop}=={} then local _s={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _l={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _v={v_st}[{v_sp}] {v_st}[{v_sp}]=((_s>=0 and _v<=_l) or (_s<0 and _v>=_l))", aff(LuaOp::ForLoopChk)),
        format!("if {v_aop}=={} then local _s={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 {v_st}[{v_sp}]={v_st}[{v_sp}]+_s", aff(LuaOp::ForPrepAdd)),
        format!("if {v_aop}=={} then local _off={v_i32}() {v_ip}={v_ip}+_off", aff(LuaOp::Jmp)),
        format!("if {v_aop}=={} then local _off={v_i32}() local _v={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 if not _v then {v_ip}={v_ip}+_off end", aff(LuaOp::JmpFalse)),
        format!("if {v_aop}=={} then local _off={v_i32}() local _v={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 if _v then {v_ip}={v_ip}+_off end", aff(LuaOp::JmpTrue)),
        format!("if {v_aop}=={} then local _off={v_i32}() if not {v_st}[{v_sp}] then {v_ip}={v_ip}+_off end", aff(LuaOp::JmpFalsePeek)),
        format!("if {v_aop}=={} then local _off={v_i32}() if {v_st}[{v_sp}] then {v_ip}={v_ip}+_off end", aff(LuaOp::JmpTruePeek)),
        format!("if {v_aop}=={} then local _bi={v_bxor8}({v_bcvar}[{v_ip}],({v_prvar}.{f_pmk}+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _b={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _a={v_st}[{v_sp}] if _bi=={} then {v_st}[{v_sp}]=_a+_b elseif _bi=={} then {v_st}[{v_sp}]=_a-_b elseif _bi=={} then {v_st}[{v_sp}]=_a*_b elseif _bi=={} then {v_st}[{v_sp}]=_a/_b elseif _bi=={} then {v_st}[{v_sp}]=math.floor(_a/_b) elseif _bi=={} then {v_st}[{v_sp}]=_a%_b elseif _bi=={} then {v_st}[{v_sp}]=_a^_b elseif _bi=={} then {v_st}[{v_sp}]=_a.._b elseif _bi=={} then {v_st}[{v_sp}]=(_a==_b) elseif _bi=={} then {v_st}[{v_sp}]=(_a~=_b) elseif _bi=={} then {v_st}[{v_sp}]=(_a<_b) elseif _bi=={} then {v_st}[{v_sp}]=(_a<=_b) elseif _bi=={} then {v_st}[{v_sp}]=(_a>_b) elseif _bi=={} then {v_st}[{v_sp}]=(_a>=_b) end",
            aff(LuaOp::Binop), b["+"], b["-"], b["*"], b["/"], b["//"], b["%"], b["^"], b[".."], b["=="], b["~="], b["<"], b["<="], b[">"], b[">="]),
        format!("if {v_aop}=={} then local _ui={v_bxor8}({v_bcvar}[{v_ip}],({v_prvar}.{f_pmk}+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _a={v_st}[{v_sp}] if _ui=={} then {v_st}[{v_sp}]=-_a elseif _ui=={} then {v_st}[{v_sp}]=(not _a) elseif _ui=={} then {v_st}[{v_sp}]=#_a end",
            aff(LuaOp::Unop), u["-"], u["not"], u["#"]),
        format!("if {v_aop}=={} then local _p0={v_prvar}.{f_pmk} local _ac={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _vt={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _nr={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _av={{}} local _an=0 local _tmp={{}} for _j=_ac,1,-1 do _tmp[_j]={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 end local _fn={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 for _j=1,_ac do if _j==_ac and _vt==1 and type(_tmp[_j])==\"table\" and _tmp[_j][{v_mtag}] then for _m=1,_tmp[_j].{f_n} do _an=_an+1 _av[_an]=_tmp[_j].{f_d}[_m] end else _an=_an+1 _av[_an]=_tmp[_j] end end local _res={v_pack}(_fn({v_unpack}(_av,1,_an))) if _nr==255 then {v_sp}={v_sp}+1 {v_st}[{v_sp}]={{[{v_mtag}]=true,{f_d}=_res,{f_n}=_res.{f_n}}} elseif _nr>0 then for _j=1,_nr do {v_sp}={v_sp}+1 {v_st}[{v_sp}]=_res[_j] end end", aff(LuaOp::Call)),
        format!("if {v_aop}=={} then local _p0={v_prvar}.{f_pmk} local _ac={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _vt={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _nr={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _tmp={{}} for _j=_ac,1,-1 do _tmp[_j]={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 end local _mn={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _obj={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _av={{_obj}} local _an=1 for _j=1,_ac do if _j==_ac and _vt==1 and type(_tmp[_j])==\"table\" and _tmp[_j][{v_mtag}] then for _m=1,_tmp[_j].{f_n} do _an=_an+1 _av[_an]=_tmp[_j].{f_d}[_m] end else _an=_an+1 _av[_an]=_tmp[_j] end end local _res={v_pack}(_obj[_mn]({v_unpack}(_av,1,_an))) if _nr==255 then {v_sp}={v_sp}+1 {v_st}[{v_sp}]={{[{v_mtag}]=true,{f_d}=_res,{f_n}=_res.{f_n}}} elseif _nr>0 then for _j=1,_nr do {v_sp}={v_sp}+1 {v_st}[{v_sp}]=_res[_j] end end", aff(LuaOp::CallMethod)),
        format!("if {v_aop}=={} then local _p0={v_prvar}.{f_pmk} local _ac={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _vt={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _av={{}} local _an=0 local _tmp={{}} for _j=_ac,1,-1 do _tmp[_j]={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 end local _fn={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 for _j=1,_ac do if _j==_ac and _vt==1 and type(_tmp[_j])==\"table\" and _tmp[_j][{v_mtag}] then for _m=1,_tmp[_j].{f_n} do _an=_an+1 _av[_an]=_tmp[_j].{f_d}[_m] end else _an=_an+1 _av[_an]=_tmp[_j] end end local _mt={v_vmreg}[_fn] if _mt then {v_prvar}={v_pr}[_mt[1]] {v_bcvar}={v_prvar}.{f_bc} {v_ge}=_mt[3] or {v_env} {v_ce}={v_makeenv}(_mt[2],{v_ge}) local _pm2={v_prvar}.{f_pm} for _i=1,#_pm2 do {v_ce}.{f_v}[{v_getconst}(_pm2[_i])]={{_av[_i]}} end {v_vargs}={{}} {v_vn}=0 if {v_prvar}.{f_va} then for _i=#_pm2+1,_an do {v_vn}={v_vn}+1 {v_vargs}[{v_vn}]=_av[_i] end end {v_ip}=1 {v_st}={{}} {v_sp}=0 else return _fn({v_unpack}(_av,1,_an)) end", aff(LuaOp::TailCall)),
        format!("if {v_aop}=={} then local _p0={v_prvar}.{f_pmk} local _ac={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _vt={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _tmp={{}} for _j=_ac,1,-1 do _tmp[_j]={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 end local _mn={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _obj={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 local _fn=_obj[_mn] local _av={{_obj}} local _an=1 for _j=1,_ac do if _j==_ac and _vt==1 and type(_tmp[_j])==\"table\" and _tmp[_j][{v_mtag}] then for _m=1,_tmp[_j].{f_n} do _an=_an+1 _av[_an]=_tmp[_j].{f_d}[_m] end else _an=_an+1 _av[_an]=_tmp[_j] end end local _mt={v_vmreg}[_fn] if _mt then {v_prvar}={v_pr}[_mt[1]] {v_bcvar}={v_prvar}.{f_bc} {v_ge}=_mt[3] or {v_env} {v_ce}={v_makeenv}(_mt[2],{v_ge}) local _pm2={v_prvar}.{f_pm} for _i=1,#_pm2 do {v_ce}.{f_v}[{v_getconst}(_pm2[_i])]={{_av[_i]}} end {v_vargs}={{}} {v_vn}=0 if {v_prvar}.{f_va} then for _i=#_pm2+1,_an do {v_vn}={v_vn}+1 {v_vargs}[{v_vn}]=_av[_i] end end {v_ip}=1 {v_st}={{}} {v_sp}=0 else return _fn({v_unpack}(_av,1,_an)) end", aff(LuaOp::TailCallMethod)),
        format!("if {v_aop}=={} then local _p0={v_prvar}.{f_pmk} local _rc={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 local _vt={v_bxor8}({v_bcvar}[{v_ip}],(_p0+(({v_ip}-1)*17))%256) {v_ip}={v_ip}+1 if _rc==0 then return end local _tmp={{}} for _j=_rc,1,-1 do _tmp[_j]={v_st}[{v_sp}] {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1 end local _rv={{}} local _rn=0 for _j=1,_rc do if _j==_rc and _vt==1 and type(_tmp[_j])==\"table\" and _tmp[_j][{v_mtag}] then for _m=1,_tmp[_j].{f_n} do _rn=_rn+1 _rv[_rn]=_tmp[_j].{f_d}[_m] end else _rn=_rn+1 _rv[_rn]=_tmp[_j] end end return {v_unpack}(_rv,1,_rn)", aff(LuaOp::Return)),
        format!("if {v_aop}=={} then local _d1={} {v_sp}={v_sp}+1 {v_st}[{v_sp}]=_d1 {v_st}[{v_sp}]=nil {v_sp}={v_sp}-1", aff_raw(compiler.decoys[0]), rand_inclusive(10, 999)),
        format!("if {v_aop}=={} then local _d2=\"{}\" {v_sp}={v_sp}+0", aff_raw(compiler.decoys[1]), random_hex(4)),
        format!("if {v_aop}=={} then if (({v_sp}*{v_sp}+{v_sp})%2)~=0 then {v_ip}={v_ip}+1 end", aff_raw(compiler.decoys[2])),
    ];
    cases = shuffle_vec(cases);
    let dispatch_chain = cases
        .iter()
        .enumerate()
        .map(|(i, c)| if i == 0 { c.clone() } else { format!("else{c}") })
        .collect::<Vec<_>>()
        .join("\n      ")
        + "\n      end";

    let lua_script = format!(
        r##"return (function({v_env})
  local {v_unpack}=table.unpack or unpack
  local {v_mtag}={{}}
  local function {v_pack}(...)
    return {{{f_n}=select("#",...),...}}
  end
  local function {v_bxor8}(a,b)
    local r,p=0,1
    for _=1,8 do
      local x,y=a%2,b%2
      if x~=y then r=r+p end
      a=(a-x)/2 b=(b-y)/2 p=p*2
    end
    return r
  end
  local {v_alpha}="{alphabet_str}"
  local {v_b64map}={{}}
  for _i=1,64 do {v_b64map}[string.byte({v_alpha},_i)]=_i-1 end
  local {v_pstr}="{encoded_payload}"
  local {v_pay}={{}}
  local _pl=1
  local _slen=#{v_pstr}
  while _pl<=_slen do
    local _c1={v_b64map}[string.byte({v_pstr},_pl)] or 0
    local _c2={v_b64map}[string.byte({v_pstr},_pl+1)] or 0
    local _b3=string.byte({v_pstr},_pl+2)
    local _b4=string.byte({v_pstr},_pl+3)
    local _c3={v_b64map}[_b3] or 0
    local _c4={v_b64map}[_b4] or 0
    local _tri=_c1*262144+_c2*4096+_c3*64+_c4
    {v_pay}[#{v_pay}+1]=math.floor(_tri/65536)%256
    if _b3~=61 then {v_pay}[#{v_pay}+1]=math.floor(_tri/256)%256 end
    if _b4~=61 then {v_pay}[#{v_pay}+1]=_tri%256 end
    _pl=_pl+4
  end
  local {v_rawsbox}={masked_inv_sbox}
  local {v_invsbox}={{}}
  local {v_vmsig}=({op_mul}*65537.0+{op_add}*257.0)%4294967296.0
  for _i=1,256 do
    local _dv={v_bxor8}({v_rawsbox}[_i],({sbox_mask}+(_i-1)*7)%256)
    {v_invsbox}[_i]=_dv
    {v_vmsig}=({v_vmsig}*33.0+_dv)%4294967296.0
  end
  {decrypt_prelude}
  local {v_rp}=1
  local function {v_ru8}() local _v={v_raw}[{v_rp}] {v_rp}={v_rp}+1 return _v end
  local function {v_ru16}() local _hi={v_ru8}() local _lo={v_ru8}() return _hi*256+_lo end
  local function {v_ru32}() local _a={v_ru8}() local _b={v_ru8}() local _c={v_ru8}() local _d={v_ru8}() return _a*16777216+_b*65536+_c*256+_d end
  local function {v_rc}() local _n={v_ru16}() local _t={{}} for _i=1,_n do _t[_i]={v_ru8}() end return _t end
  local {v_k}={{}}
  local {v_kcnt}={v_ru16}()
  for _i=1,{v_kcnt} do
    local _kt={v_ru8}()
    {v_k}[_i]={{_kt,{v_rc}()}}
  end
  local {v_kckey}=({}*131071+{}*4099+{}*257+{}*17+{})%65536
  local {v_kc}={{}}
  local function {v_getconst}(_idx)
    local _hit={v_kc}[_idx]
    if _hit~=nil then return _hit end
    local _ent={v_k}[_idx]
    local _eb=_ent[2]
    local _rk=({v_kckey}+_idx*{c_mul}+{c_add})%65536
    local _ch={{}}
    for _j=1,#_eb do
      _rk=(_rk*251+73+(_j-1))%65536
      local _sb={v_invsbox}[_eb[_j]+1]
      local _km={v_bxor8}(math.floor(_rk/256)%256,_rk%256)
      _ch[_j]=string.char(math.floor({v_bxor8}(_sb,_km)))
    end
    local _str=table.concat(_ch)
    local _val=(_ent[1]==1) and _str or tonumber(_str)
    {v_kc}[_idx]=_val
    return _val
  end
  local {v_pr}={{}}
  local {v_pcnt}={v_ru16}()
  for _i=1,{v_pcnt} do
    local _va=({v_ru8}()==1)
    local _pn={v_ru16}()
    local {v_pm}={{}}
    for _j=1,_pn do {v_pm}[_j]={v_ru16}()+1 end
    local _cl={v_ru32}()
    local _bcs={{}}
    for _j=1,_cl do _bcs[_j]={v_ru8}() end
    {v_pr}[_i]={{{f_va}=_va,{f_pm}={v_pm},{f_bc}=_bcs,{f_pmk}=(_i*{pm_mul}+{pm_add})%256}}
  end
  local function {v_makeenv}(_p,_g) return {{{f_p}=_p,{f_g}=_g or (_p and _p.{f_g}) or {v_env},{f_v}={{}}}} end
  local function {v_resolve}(_e,_n)
    local _c=_e
    while _c do
      if _c.{f_v}[_n]~=nil then return _c.{f_v}[_n] end
      _c=_c.{f_p}
    end
    return nil
  end
  local {v_vmreg}=setmetatable({{}},{{__mode="k"}})
  local {v_dumpreg}={{}}
  local {v_exec}
  local function {v_makefn}(_idx,_outer,_cenv)
    local _fn=function(...)
      return {v_exec}(_idx,_outer,_cenv,...)
    end
    {v_vmreg}[_fn]={{_idx,_outer,_cenv}}
    return _fn
  end
  local function {v_vmdump}(_f,_s)
    local _m={v_vmreg}[_f]
    if _m then
      local {v_rl}={v_env}.load or {v_env}.loadstring
      local {v_rd}={v_env}.string and {v_env}.string.dump
      if {v_rl} and {v_rd} then
        local {v_ok},{v_stobj}=pcall({v_rl},"return "..tostring(_m[1]))
        if {v_ok} and {v_stobj} then
          local {v_bin}=_s~=nil and {v_rd}({v_stobj},_s) or {v_rd}({v_stobj})
          {v_dumpreg}[{v_bin}]=_m[1]
          return {v_bin}
        end
      end
    end
    if {v_env}.string and {v_env}.string.dump then
      return _s~=nil and {v_env}.string.dump(_f,_s) or {v_env}.string.dump(_f)
    end
    error("string.dump unavailable")
  end
  local {v_vmstr}={v_env}.string and setmetatable({{dump={v_vmdump}}},{{__index={v_env}.string,__newindex={v_env}.string}}) or nil
  local function {v_vmload}(_ch,_cn,_md,_ev)
    if type(_ch)=="string" and {v_dumpreg}[_ch] then
      if type(_md)=="string" and not string.find(_md,"b",1,true) then
        return nil,"attempt to load a binary chunk"
      end
      return {v_makefn}({v_dumpreg}[_ch],nil,_ev)
    end
    local {v_rl}={v_env}.load or {v_env}.loadstring
    if not {v_rl} then return nil,"load unavailable" end
    if _ev~=nil then return {v_rl}(_ch,_cn,_md,_ev) end
    if _md~=nil then return {v_rl}(_ch,_cn,_md) end
    if _cn~=nil then return {v_rl}(_ch,_cn) end
    return {v_rl}(_ch)
  end
  local function {v_getglob}(_ge,_n)
    if _n=="string" and {v_vmstr} and _ge=={v_env} then return {v_vmstr} end
    if (_n=="load" or _n=="loadstring") and _ge=={v_env} then return {v_vmload} end
    return _ge[_n]
  end
  {v_exec}=function({v_idxa},{v_outa},{v_enva},...)
    local {v_prvar}={v_pr}[{v_idxa}]
    local {v_bcvar}={v_prvar}.{f_bc}
    local {v_ge}={v_enva} or ({v_outa} and {v_outa}.{f_g}) or {v_env}
    local {v_ce}={v_makeenv}({v_outa},{v_ge})
    local {v_ina}={v_pack}(...)
    local _pm0={v_prvar}.{f_pm}
    for _i=1,#_pm0 do {v_ce}.{f_v}[{v_getconst}(_pm0[_i])]={{{v_ina}[_i]}} end
    local {v_vargs}={{}}
    local {v_vn}=0
    if {v_prvar}.{f_va} then
      for _i=#_pm0+1,{v_ina}.{f_n} do {v_vn}={v_vn}+1 {v_vargs}[{v_vn}]={v_ina}[_i] end
    end
    local {v_ip}=1
    local {v_st}={{}}
    local {v_sp}=0
    local function {v_u16}()
      local _m0={v_prvar}.{f_pmk}
      local _hi={v_bxor8}({v_bcvar}[{v_ip}],(_m0+(({v_ip}-1)*17))%256)
      local _lo={v_bxor8}({v_bcvar}[{v_ip}+1],(_m0+({v_ip}*17))%256)
      {v_ip}={v_ip}+2
      return _hi*256+_lo+1
    end
    local function {v_i32}()
      local _m0={v_prvar}.{f_pmk}
      local _a={v_bxor8}({v_bcvar}[{v_ip}],(_m0+(({v_ip}-1)*17))%256)
      local _b={v_bxor8}({v_bcvar}[{v_ip}+1],(_m0+({v_ip}*17))%256)
      local _c={v_bxor8}({v_bcvar}[{v_ip}+2],(_m0+(({v_ip}+1)*17))%256)
      local _d={v_bxor8}({v_bcvar}[{v_ip}+3],(_m0+(({v_ip}+2)*17))%256)
      {v_ip}={v_ip}+4
      local _v=_a*16777216+_b*65536+_c*256+_d
      if _v>=2147483648 then _v=_v-4294967296 end
      return _v
    end
    while {v_ip}<=#{v_bcvar} do
      local {v_opvar}={v_bxor8}({v_bcvar}[{v_ip}],({v_prvar}.{f_pmk}+(({v_ip}-1)*17))%256)
      {v_ip}={v_ip}+1
      local {v_aop}=({v_opvar}*{op_mul}+{op_add})%256
      {dispatch_chain}
    end
  end
  return {v_exec}(1,nil,{v_env})
end)(_ENV or _G or (getfenv and getfenv(0)) or {{}})"##,
        compiler.opcodes[&LuaOp::Const],
        compiler.opcodes[&LuaOp::Call],
        compiler.opcodes[&LuaOp::Binop],
        b["+"],
        u["not"],
    );

    let mut passes = vec![
        "Custom Randomized Opcode Lua Bytecode VM".to_string(),
        "Encrypted Constant & Closure Prototype Pool".to_string(),
        "Lexical Scope & Local Symbol Virtualization".to_string(),
    ];
    if is_locked {
        passes.push("Pure-Lua SHA-256 + Stream Key-Lock (No load/eval)".to_string());
    } else {
        passes.push("S-Box + LCG + Weyl Stream Cipher & Decoy Opcodes".to_string());
    }

    Ok(ObfuscateResult {
        stats: ObfuscateStats {
            original_bytes: source.len(),
            output_bytes: lua_script.len(),
            payload_bytes: None,
            payload_entropy_bits: None,
            entropy_bits: compute_entropy_bytes(lua_script.as_bytes()),
            identifiers_mangled: (compiler.identifiers_mangled + 32).max(1),
            strings_encrypted: compiler.consts.len(),
            control_blocks: (compiler.control_blocks + compiler.protos.len()).max(1),
            passes_applied: passes,
        },
        obfuscated: lua_script,
        payload_bytes: None,
        payload_filename: None,
        payload_hex_preview: None,
    })
}
