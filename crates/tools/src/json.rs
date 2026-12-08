// SPDX-License-Identifier: LGPL-3.0-or-later
//! A small JSON reader and writer. tnlockd's requests and answers are one
//! JSON object per line. Numbers keep their text, so 64-bit ids pass
//! through exactly. Written strings escape anything that could end their
//! line or steer a terminal.

use std::fmt::Write;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Obj(members) => members.iter().find(|(n, _)| n == name).map(|(_, x)| x),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(text) => Some(text),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Num(text) => text.parse().ok(),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(flag) => Some(*flag),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> &[Value] {
        match self {
            Value::Arr(items) => items,
            _ => &[],
        }
    }
}

/// The deepest nesting the parser takes. It is deep enough for any value a
/// server stores and shallow enough for the stack.
const MAX_DEPTH: usize = 64;

pub fn parse(text: &str) -> Result<Value, String> {
    let mut parser = Parser { bytes: text.as_bytes(), pos: 0 };
    let parsed = parser.value(0)?;
    parser.ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("text after the value at byte {}", parser.pos));
    }
    Ok(parsed)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

/// The high UTF-16 surrogates, one of which comes first in the pair of \u
/// escapes that gives a character above U+FFFF (RFC 8259 section 7).
const HIGH_SURROGATES: std::ops::Range<u16> = 0xd800..0xdc00;
/// The control characters, which a JSON string holds only as escapes (RFC 8259
/// section 7).
const CONTROLS: std::ops::RangeTo<u8> = ..0x20;

impl Parser<'_> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn err<T>(&self, message: &str) -> Result<T, String> {
        Err(format!("{} at byte {}", message, self.pos))
    }

    fn lit(&mut self, word: &str, value: Value) -> Result<Value, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            self.err("bad literal")
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return self.err("nested too deep");
        }
        self.ws();
        match self.bytes.get(self.pos) {
            None => self.err("no value"),
            Some(b'n') => self.lit("null", Value::Null),
            Some(b't') => self.lit("true", Value::Bool(true)),
            Some(b'f') => self.lit("false", Value::Bool(false)),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(Value::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Value::Arr(items));
                        }
                        _ => return self.err("expected , or ]"),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(Value::Obj(items));
                }
                loop {
                    self.ws();
                    if self.bytes.get(self.pos) != Some(&b'"') {
                        return self.err("expected a key");
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return self.err("expected :");
                    }
                    self.pos += 1;
                    items.push((key, self.value(depth + 1)?));
                    self.ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Value::Obj(items));
                        }
                        _ => return self.err("expected , or }"),
                    }
                }
            }
            Some(_) => self.number(),
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits = |parser: &mut Self| {
            let begin = parser.pos;
            while parser.pos < parser.bytes.len() && parser.bytes[parser.pos].is_ascii_digit() {
                parser.pos += 1;
            }
            parser.pos > begin
        };
        if !digits(self) {
            return self.err("bad number");
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !digits(self) {
                return self.err("bad number");
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !digits(self) {
                return self.err("bad number");
            }
        }
        Ok(Value::Num(String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned()))
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let code = self
            .bytes
            .get(self.pos..self.pos + 4)
            .and_then(|code| std::str::from_utf8(code).ok())
            .and_then(|code| u16::from_str_radix(code, 16).ok());
        match code {
            Some(value) => {
                self.pos += 4;
                Ok(value)
            }
            None => self.err("bad \\u escape"),
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return self.err("unterminated string");
            };
            self.pos += 1;
            match byte {
                b'"' => break,
                b'\\' => {
                    let Some(&escape) = self.bytes.get(self.pos) else {
                        return self.err("unterminated string");
                    };
                    self.pos += 1;
                    let decoded = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let code = self.hex4()?;
                            if HIGH_SURROGATES.contains(&code)
                                && self.bytes[self.pos..].starts_with(b"\\u")
                            {
                                self.pos += 2;
                                let low = self.hex4()?;
                                match char::decode_utf16([code, low]).next() {
                                    Some(Ok(decoded)) => decoded,
                                    _ => return self.err("bad surrogate pair"),
                                }
                            } else {
                                match char::from_u32(code.into()) {
                                    Some(decoded) => decoded,
                                    None => return self.err("bad \\u escape"),
                                }
                            }
                        }
                        _ => return self.err("bad escape"),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(decoded.encode_utf8(&mut buf).as_bytes());
                }
                byte if CONTROLS.contains(&byte) => {
                    return self.err("control character in a string")
                }
                byte => out.push(byte),
            }
        }
        String::from_utf8(out)
            .map_err(|_| format!("a string that is not UTF-8 before byte {}", self.pos))
    }
}

/// Characters a terminal acts on rather than shows. These are controls, the
/// line and paragraph separators, and the marks that reorder text.
pub fn hidden(character: char) -> bool {
    matches!(character,
        '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{61c}' | '\u{200e}' | '\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Appends `text` as a JSON string.
pub fn str_to(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if hidden(other) => {
                let _ = write!(out, "\\u{:04x}", other as u32);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// The value as JSON on one line, without white space.
impl std::fmt::Display for Value {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Null => formatter.write_str("null"),
            Value::Bool(flag) => write!(formatter, "{}", flag),
            Value::Num(number) => formatter.write_str(number),
            Value::Str(text) => {
                let mut out = String::new();
                str_to(&mut out, text);
                formatter.write_str(&out)
            }
            Value::Arr(items) => {
                formatter.write_str(&array(&items.iter().map(Value::to_string).collect::<Vec<_>>()))
            }
            Value::Obj(members) => {
                let mut out = Obj::new();
                for (key, value) in members {
                    out.raw(key, &value.to_string());
                }
                formatter.write_str(&out.done())
            }
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{:02x}", byte);
    }
    out
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

/// Builds one JSON object, with keys and values in the order appended.
pub struct Obj {
    pub text: String,
    first: bool,
}

impl Default for Obj {
    fn default() -> Self {
        Self::new()
    }
}

impl Obj {
    pub fn new() -> Obj {
        Obj { text: String::from("{"), first: true }
    }

    fn key(&mut self, name: &str) -> &mut String {
        if !self.first {
            self.text.push(',');
        }
        self.first = false;
        str_to(&mut self.text, name);
        self.text.push(':');
        &mut self.text
    }

    pub fn num(&mut self, name: &str, value: impl std::fmt::Display) -> &mut Obj {
        let _ = write!(self.key(name), "{}", value);
        self
    }

    pub fn str(&mut self, name: &str, value: &str) -> &mut Obj {
        let text = self.key(name);
        str_to(text, value);
        self
    }

    pub fn bool(&mut self, name: &str, value: bool) -> &mut Obj {
        self.key(name).push_str(if value { "true" } else { "false" });
        self
    }

    pub fn null(&mut self, name: &str) -> &mut Obj {
        self.key(name).push_str("null");
        self
    }

    /// Appends `value` under `name`, where `value` is JSON text already.
    pub fn raw(&mut self, name: &str, value: &str) -> &mut Obj {
        self.key(name).push_str(value);
        self
    }

    /// Appends bytes as a string under `name` when they are UTF-8, or else in
    /// hex under `name` + "_hex".
    pub fn bytes(&mut self, name: &str, value: &[u8]) -> &mut Obj {
        match std::str::from_utf8(value) {
            Ok(text) => self.str(name, text),
            Err(_) => self.str(&format!("{}_hex", name), &hex(value)),
        }
    }

    pub fn done(&mut self) -> String {
        self.text.push('}');
        std::mem::take(&mut self.text)
    }
}

/// A JSON array of the given JSON texts.
pub fn array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(item);
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let value = parse(r#" {"a": [1, -2.5e3, "x\"é😀", true, null], "b": {}} "#).unwrap();
        assert_eq!(value.get("a").unwrap().as_arr()[0].as_u64(), Some(1));
        assert_eq!(value.get("a").unwrap().as_arr()[2].as_str(), Some("x\"\u{e9}\u{1f600}"));
        let mut object = Obj::new();
        object.str("k", "a\nb\u{1}").num("n", 18446744073709551615u64).bytes("t", b"\xff\x00");
        let text = object.done();
        assert_eq!(text, r#"{"k":"a\nb\u0001","n":18446744073709551615,"t_hex":"ff00"}"#);
        assert_eq!(parse(&text).unwrap().get("n").unwrap().as_u64(), Some(u64::MAX));
        assert!(parse("[1,]").is_err());
        assert!(parse(&"[".repeat(100)).is_err());
        assert_eq!(unhex("00ff10"), Some(vec![0, 255, 16]));
    }
}
