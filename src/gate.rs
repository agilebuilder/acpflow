//! A bounded, side-effect-free expression language. Unknown/null values stay unknown
//! through negation so missing data can never accidentally authorize a branch.
use crate::{Error, Result};
use num_cmp::NumCmp;
use serde_json::Value;
use std::cmp::Ordering;

#[derive(Debug, Clone)]
pub struct Expression(Expr);

#[derive(Debug, Clone)]
enum Expr {
    Bool(Operand),
    Compare(Operand, Op, Operand),
    In(Operand, Vec<Value>),
    Exists(Vec<String>),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone)]
enum Operand {
    Path(Vec<String>),
    Literal(Value),
}
#[derive(Debug, Clone, Copy)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}
#[derive(Debug, Clone, PartialEq)]
enum Token {
    Path(String),
    Literal(Value),
    Op(String),
    And,
    Or,
    Not,
    In,
    Exists,
    Lp,
    Rp,
    Lb,
    Rb,
    Comma,
}

fn lex(input: &str) -> Result<Vec<Token>> {
    if input.len() > 16_384 {
        return Err(Error::Expression(0));
    }
    let mut result = Vec::new();
    let mut pos = 0;
    let bytes = input.as_bytes();
    while pos < bytes.len() {
        let c = bytes[pos];
        if c.is_ascii_whitespace() {
            pos += 1;
            continue;
        }
        let token = match c {
            b'(' => {
                pos += 1;
                Token::Lp
            }
            b')' => {
                pos += 1;
                Token::Rp
            }
            b'[' => {
                pos += 1;
                Token::Lb
            }
            b']' => {
                pos += 1;
                Token::Rb
            }
            b',' => {
                pos += 1;
                Token::Comma
            }
            b'"' => {
                let start = pos;
                pos += 1;
                while pos < bytes.len() {
                    if bytes[pos] == b'\\' {
                        pos += 2;
                        continue;
                    }
                    if bytes[pos] == b'"' {
                        break;
                    }
                    pos += 1;
                }
                if pos >= bytes.len() {
                    return Err(Error::Expression(result.len()));
                }
                pos += 1;
                Token::Literal(
                    serde_json::from_str(&input[start..pos])
                        .map_err(|_| Error::Expression(result.len()))?,
                )
            }
            b'=' | b'!' | b'<' | b'>' => {
                let start = pos;
                pos += 1;
                if bytes.get(pos) == Some(&b'=') {
                    pos += 1;
                }
                let op = &input[start..pos];
                if !["==", "!=", "<", "<=", ">", ">="].contains(&op) {
                    return Err(Error::Expression(result.len()));
                }
                Token::Op(op.into())
            }
            b'-' | b'0'..=b'9' => {
                let start = pos;
                pos += 1;
                while bytes
                    .get(pos)
                    .is_some_and(|b| b.is_ascii_digit() || b".eE+-".contains(b))
                {
                    pos += 1;
                }
                let v: Value = serde_json::from_str(&input[start..pos])
                    .map_err(|_| Error::Expression(result.len()))?;
                if !v.is_number() {
                    return Err(Error::Expression(result.len()));
                }
                Token::Literal(v)
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = pos;
                pos += 1;
                while bytes
                    .get(pos)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
                {
                    pos += 1;
                }
                match &input[start..pos] {
                    "and" => Token::And,
                    "or" => Token::Or,
                    "not" => Token::Not,
                    "in" => Token::In,
                    "exists" => Token::Exists,
                    "true" => Token::Literal(Value::Bool(true)),
                    "false" => Token::Literal(Value::Bool(false)),
                    "null" => Token::Literal(Value::Null),
                    p => {
                        if p.split('.').any(str::is_empty) {
                            return Err(Error::Expression(result.len()));
                        }
                        Token::Path(p.into())
                    }
                }
            }
            _ => return Err(Error::Expression(result.len())),
        };
        result.push(token);
        if result.len() > 1024 {
            return Err(Error::Expression(result.len()));
        }
    }
    Ok(result)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}
impl Parser {
    fn eat(&mut self, t: &Token) -> bool {
        if self.tokens.get(self.pos) == Some(t) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn operand(&mut self) -> Result<Operand> {
        let operand = match self.tokens.get(self.pos) {
            Some(Token::Path(p)) => Operand::Path(p.split('.').map(String::from).collect()),
            Some(Token::Literal(v)) => Operand::Literal(v.clone()),
            _ => return Err(Error::Expression(self.pos)),
        };
        self.pos += 1;
        Ok(operand)
    }
    fn or(&mut self) -> Result<Expr> {
        let mut e = self.and()?;
        while self.eat(&Token::Or) {
            e = Expr::Or(Box::new(e), Box::new(self.and()?));
        }
        Ok(e)
    }
    fn and(&mut self) -> Result<Expr> {
        let mut e = self.unary()?;
        while self.eat(&Token::And) {
            e = Expr::And(Box::new(e), Box::new(self.unary()?));
        }
        Ok(e)
    }
    fn unary(&mut self) -> Result<Expr> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(Error::Expression(self.pos));
        }
        let result = if self.eat(&Token::Not) {
            Ok(Expr::Not(Box::new(self.unary()?)))
        } else if self.eat(&Token::Lp) {
            let e = self.or()?;
            if !self.eat(&Token::Rp) {
                return Err(Error::Expression(self.pos));
            }
            Ok(e)
        } else if self.eat(&Token::Exists) {
            let paren = self.eat(&Token::Lp);
            let Operand::Path(p) = self.operand()? else {
                return Err(Error::Expression(self.pos));
            };
            if paren && !self.eat(&Token::Rp) {
                return Err(Error::Expression(self.pos));
            }
            Ok(Expr::Exists(p))
        } else {
            let lhs = self.operand()?;
            if self.eat(&Token::In) {
                if !self.eat(&Token::Lb) {
                    return Err(Error::Expression(self.pos));
                }
                let mut values = Vec::new();
                if !self.eat(&Token::Rb) {
                    loop {
                        let Operand::Literal(v) = self.operand()? else {
                            return Err(Error::Expression(self.pos));
                        };
                        values.push(v);
                        if self.eat(&Token::Rb) {
                            break;
                        }
                        if !self.eat(&Token::Comma) {
                            return Err(Error::Expression(self.pos));
                        }
                    }
                }
                Ok(Expr::In(lhs, values))
            } else if let Some(Token::Op(op)) = self.tokens.get(self.pos) {
                let op = match op.as_str() {
                    "==" => Op::Eq,
                    "!=" => Op::Ne,
                    "<" => Op::Lt,
                    "<=" => Op::Le,
                    ">" => Op::Gt,
                    ">=" => Op::Ge,
                    _ => unreachable!(),
                };
                self.pos += 1;
                Ok(Expr::Compare(lhs, op, self.operand()?))
            } else {
                Ok(Expr::Bool(lhs))
            }
        };
        self.depth -= 1;
        result
    }
}

impl Operand {
    fn value<'a>(&'a self, source: &'a Value) -> Option<&'a Value> {
        let value = match self {
            Self::Literal(v) => Some(v),
            Self::Path(p) => crate::template::lookup(source, p),
        };
        value.filter(|v| !v.is_null())
    }
}

fn compare(a: &Value, b: &Value) -> Option<Ordering> {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => {
            let integer = |n: &serde_json::Number| {
                n.as_i64()
                    .map(i128::from)
                    .or_else(|| n.as_u64().map(i128::from))
            };
            match (integer(a), integer(b)) {
                (Some(a), Some(b)) => Some(a.cmp(&b)),
                (Some(_), None) => {
                    if let Some(n) = a.as_i64() {
                        n.num_cmp(b.as_f64()?)
                    } else {
                        a.as_u64()?.num_cmp(b.as_f64()?)
                    }
                }
                (None, Some(_)) => {
                    if let Some(n) = b.as_i64() {
                        a.as_f64()?.num_cmp(n)
                    } else {
                        a.as_f64()?.num_cmp(b.as_u64()?)
                    }
                }
                (None, None) => a.as_f64()?.partial_cmp(&b.as_f64()?),
            }
        }
        (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
        (Value::Bool(a), Value::Bool(b)) => Some(a.cmp(b)),
        _ => None,
    }
}

impl Expr {
    fn eval(&self, source: &Value) -> Option<bool> {
        match self {
            Self::Bool(o) => o.value(source)?.as_bool(),
            Self::Exists(p) => {
                Some(crate::template::lookup(source, p).is_some_and(|v| !v.is_null()))
            }
            Self::Not(e) => e.eval(source).map(|b| !b),
            Self::And(a, b) => match a.eval(source) {
                Some(false) => Some(false),
                Some(true) => b.eval(source),
                None => {
                    if b.eval(source) == Some(false) {
                        Some(false)
                    } else {
                        None
                    }
                }
            },
            Self::Or(a, b) => match a.eval(source) {
                Some(true) => Some(true),
                Some(false) => b.eval(source),
                None => {
                    if b.eval(source) == Some(true) {
                        Some(true)
                    } else {
                        None
                    }
                }
            },
            Self::In(o, values) => {
                let a = o.value(source)?;
                if values.is_empty() {
                    return Some(false);
                }
                let mut comparable = false;
                for b in values {
                    if let Some(ordering) = compare(a, b) {
                        comparable = true;
                        if ordering == Ordering::Equal {
                            return Some(true);
                        }
                    }
                }
                comparable.then_some(false)
            }
            Self::Compare(a, op, b) => {
                let ord = compare(a.value(source)?, b.value(source)?)?;
                Some(match op {
                    Op::Eq => ord == Ordering::Equal,
                    Op::Ne => ord != Ordering::Equal,
                    Op::Lt => ord == Ordering::Less,
                    Op::Le => ord != Ordering::Greater,
                    Op::Gt => ord == Ordering::Greater,
                    Op::Ge => ord != Ordering::Less,
                })
            }
        }
    }
}

impl Expression {
    pub fn parse(input: &str) -> Result<Self> {
        let mut p = Parser {
            tokens: lex(input)?,
            pos: 0,
            depth: 0,
        };
        let expr = p.or()?;
        if p.pos != p.tokens.len() {
            return Err(Error::Expression(p.pos));
        }
        Ok(Self(expr))
    }
    pub(crate) fn paths(&self) -> Vec<Vec<String>> {
        fn operand(value: &Operand, out: &mut Vec<Vec<String>>) {
            if let Operand::Path(p) = value {
                out.push(p.clone());
            }
        }
        fn walk(expr: &Expr, out: &mut Vec<Vec<String>>) {
            match expr {
                Expr::Bool(value) | Expr::In(value, _) => operand(value, out),
                Expr::Compare(a, _, b) => {
                    operand(a, out);
                    operand(b, out);
                }
                Expr::Exists(p) => out.push(p.clone()),
                Expr::Not(e) => walk(e, out),
                Expr::And(a, b) | Expr::Or(a, b) => {
                    walk(a, out);
                    walk(b, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.0, &mut out);
        out
    }
    pub(crate) fn evaluate(&self, source: &Value) -> Option<bool> {
        self.0.eval(source)
    }
    pub fn matches(&self, source: &Value) -> bool {
        self.0.eval(source) == Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn precedence_membership_existence_and_unicode_literals() {
        let v = json!({"structured":{"verdict":"ready","conditions_met":true},"stop_reason":"end_turn","label":"中文"});
        for e in [
            "structured.verdict == \"ready\" and structured.conditions_met == true and stop_reason == \"end_turn\"",
            "false or true and true",
            "label in [\"英文\", \"中文\"]",
            "exists(structured.verdict)",
            "not exists missing",
        ] {
            assert!(Expression::parse(e).unwrap().matches(&v), "{e}");
        }
    }
    #[test]
    fn missing_null_and_wrong_types_cannot_be_negated_into_authorization() {
        let v = json!({"empty":null,"count":"1"});
        for e in [
            "missing != true",
            "not (missing == true)",
            "empty == null",
            "not empty",
            "count == 1",
            "not (count == 1)",
            "not (count in [1, 2])",
            "exists empty",
        ] {
            assert!(!Expression::parse(e).unwrap().matches(&v), "{e}");
        }
    }
    #[test]
    fn rejects_calls_io_assignments_and_excessive_nesting() {
        for e in [
            "run(\"anything\")",
            "x = 1",
            "x; true",
            "x..y == 1",
            "x in [other]",
        ] {
            assert!(Expression::parse(e).is_err());
        }
        assert!(Expression::parse(&format!("{}true{}", "(".repeat(65), ")".repeat(65))).is_err());
    }
    #[test]
    fn large_integers_are_not_rounded() {
        let v = json!({"n":9007199254740993_u64});
        assert!(
            !Expression::parse("n == 9007199254740992.0")
                .unwrap()
                .matches(&v)
        );
        assert!(
            Expression::parse("n > 9007199254740992.0")
                .unwrap()
                .matches(&v)
        );
        assert!(
            Expression::parse("9007199254740992.0 < n")
                .unwrap()
                .matches(&v)
        );
        assert!(
            !Expression::parse("n == 9007199254740992")
                .unwrap()
                .matches(&v)
        );
        assert!(
            Expression::parse("n > 9007199254740992")
                .unwrap()
                .matches(&v)
        );
    }
}
