use crate::PacketSummaryRow;

/// Wireshark-inspired display filter AST supporting boolean expressions (`and`, `or`, `!`, `()`)
/// and field predicates (`ip`, `src`, `dst`, `proto`, `port`, `src_port`, `dst_port`, `len`,
/// `dns`, `device`, `info`, `encrypted`, or bare protocol names like `tls`, `dns`, `tcp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterExpr {
    And(Box<FilterExpr>, Box<FilterExpr>),
    Or(Box<FilterExpr>, Box<FilterExpr>),
    Not(Box<FilterExpr>),
    Protocol(String),
    Ip(CmpOp, String),
    Src(CmpOp, String),
    Dst(CmpOp, String),
    Device(CmpOp, String),
    Port(CmpOp, u16),
    SrcPort(CmpOp, u16),
    DstPort(CmpOp, u16),
    Len(CmpOp, u32),
    Dns(CmpOp, String),
    Info(CmpOp, String),
    Encrypted(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Contains,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Op(CmpOp),
    Ident(String),
}

pub fn parse_display_filter(input: &str) -> Result<Option<FilterExpr>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let tokens = tokenize(trimmed)?;
    if tokens.is_empty() {
        return Ok(None);
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
    };
    let expr = parser.parse_or()?;
    if parser.pos < parser.tokens.len() {
        return Err(format!(
            "Unexpected trailing filter token {:?}",
            parser.tokens[parser.pos]
        ));
    }
    Ok(Some(expr))
}

impl FilterExpr {
    pub fn matches(&self, pkt: &PacketSummaryRow) -> bool {
        match self {
            Self::And(a, b) => a.matches(pkt) && b.matches(pkt),
            Self::Or(a, b) => a.matches(pkt) || b.matches(pkt),
            Self::Not(inner) => !inner.matches(pkt),
            Self::Protocol(p) => pkt.protocol.eq_ignore_ascii_case(p),
            Self::Ip(op, val) => {
                match_str_op(*op, &pkt.src_ip, val) || match_str_op(*op, &pkt.dst_ip, val)
            }
            Self::Src(op, val) => match_str_op(*op, &pkt.src_ip, val),
            Self::Dst(op, val) => match_str_op(*op, &pkt.dst_ip, val),
            Self::Device(op, val) => {
                match_str_op(*op, &pkt.src_ip, val)
                    || match_str_op(*op, &pkt.dst_ip, val)
                    || pkt
                        .src_mac
                        .as_deref()
                        .is_some_and(|m| match_str_op(*op, m, val))
                    || pkt
                        .dst_mac
                        .as_deref()
                        .is_some_and(|m| match_str_op(*op, m, val))
            }
            Self::Port(op, p) => {
                pkt.src_port.is_some_and(|sp| match_ord(*op, sp, *p))
                    || pkt.dst_port.is_some_and(|dp| match_ord(*op, dp, *p))
            }
            Self::SrcPort(op, p) => pkt.src_port.is_some_and(|sp| match_ord(*op, sp, *p)),
            Self::DstPort(op, p) => pkt.dst_port.is_some_and(|dp| match_ord(*op, dp, *p)),
            Self::Len(op, n) => match_ord(*op, pkt.length, *n),
            Self::Dns(op, val) => pkt
                .dns_query
                .as_deref()
                .is_some_and(|d| match_str_op(*op, d, val)),
            Self::Info(op, val) => match_str_op(*op, &pkt.info, val),
            Self::Encrypted(flag) => pkt.is_encrypted == *flag,
        }
    }
}

fn match_str_op(op: CmpOp, haystack: &str, needle: &str) -> bool {
    match op {
        CmpOp::Eq => haystack.eq_ignore_ascii_case(needle),
        CmpOp::Ne => !haystack.eq_ignore_ascii_case(needle),
        CmpOp::Contains => haystack
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase()),
        _ => false,
    }
}

fn match_ord<T: Ord>(op: CmpOp, left: T, right: T) -> bool {
    match op {
        CmpOp::Eq => left == right,
        CmpOp::Ne => left != right,
        CmpOp::Gt => left > right,
        CmpOp::Ge => left >= right,
        CmpOp::Lt => left < right,
        CmpOp::Le => left <= right,
        CmpOp::Contains => left == right,
    }
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            tokens.push(Token::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            tokens.push(Token::RParen);
            i += 1;
            continue;
        }
        if b == b'!' && bytes.get(i + 1) != Some(&b'=') {
            tokens.push(Token::Not);
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() {
            let two = &input[i..i + 2];
            match two {
                "&&" => {
                    tokens.push(Token::And);
                    i += 2;
                    continue;
                }
                "||" => {
                    tokens.push(Token::Or);
                    i += 2;
                    continue;
                }
                "==" => {
                    tokens.push(Token::Op(CmpOp::Eq));
                    i += 2;
                    continue;
                }
                "!=" => {
                    tokens.push(Token::Op(CmpOp::Ne));
                    i += 2;
                    continue;
                }
                ">=" => {
                    tokens.push(Token::Op(CmpOp::Ge));
                    i += 2;
                    continue;
                }
                "<=" => {
                    tokens.push(Token::Op(CmpOp::Le));
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if b == b'>' {
            tokens.push(Token::Op(CmpOp::Gt));
            i += 1;
            continue;
        }
        if b == b'<' {
            tokens.push(Token::Op(CmpOp::Lt));
            i += 1;
            continue;
        }
        if b == b'=' {
            tokens.push(Token::Op(CmpOp::Eq));
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i >= bytes.len() {
                return Err("Unterminated quoted string in display filter".into());
            }
            tokens.push(Token::Ident(input[start..i].to_string()));
            i += 1;
            continue;
        }

        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(
                bytes[i],
                b'(' | b')' | b'=' | b'!' | b'<' | b'>' | b'&' | b'|'
            )
        {
            i += 1;
        }
        let word = &input[start..i];
        match word.to_ascii_lowercase().as_str() {
            "and" => tokens.push(Token::And),
            "or" => tokens.push(Token::Or),
            "not" => tokens.push(Token::Not),
            "contains" => tokens.push(Token::Op(CmpOp::Contains)),
            _ => tokens.push(Token::Ident(word.to_string())),
        }
    }
    Ok(tokens)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn parse_or(&mut self) -> Result<FilterExpr, String> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            let right = self.parse_and()?;
            left = FilterExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<FilterExpr, String> {
        let mut left = self.parse_unary()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            let right = self.parse_unary()?;
            left = FilterExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<FilterExpr, String> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            return Ok(FilterExpr::Not(Box::new(self.parse_unary()?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<FilterExpr, String> {
        match self.next() {
            Some(Token::LParen) => {
                let expr = self.parse_or()?;
                if !matches!(self.next(), Some(Token::RParen)) {
                    return Err("Expected closing ')' in display filter".into());
                }
                Ok(expr)
            }
            Some(Token::Ident(field)) => {
                if let Some(Token::Op(op)) = self.peek().cloned() {
                    self.next();
                    let Some(Token::Ident(val)) = self.next() else {
                        return Err(format!("Expected value after operator for '{field}'"));
                    };
                    build_comparison(&field, op, val)
                } else if field.eq_ignore_ascii_case("encrypted") {
                    Ok(FilterExpr::Encrypted(true))
                } else {
                    Ok(FilterExpr::Protocol(field))
                }
            }
            other => Err(format!("Unexpected token in display filter: {other:?}")),
        }
    }
}

fn build_comparison(field: &str, op: CmpOp, val: String) -> Result<FilterExpr, String> {
    match field.to_ascii_lowercase().as_str() {
        "proto" | "protocol" => Ok(FilterExpr::Protocol(val)),
        "ip" | "addr" | "ip.addr" => Ok(FilterExpr::Ip(op, val)),
        "src" | "ip.src" => Ok(FilterExpr::Src(op, val)),
        "dst" | "ip.dst" => Ok(FilterExpr::Dst(op, val)),
        "device" | "mac" => Ok(FilterExpr::Device(op, val)),
        "port" | "tcp.port" | "udp.port" => {
            let p = val
                .parse::<u16>()
                .map_err(|_| format!("Invalid port '{val}'"))?;
            Ok(FilterExpr::Port(op, p))
        }
        "src_port" | "sport" => {
            let p = val
                .parse::<u16>()
                .map_err(|_| format!("Invalid src_port '{val}'"))?;
            Ok(FilterExpr::SrcPort(op, p))
        }
        "dst_port" | "dport" => {
            let p = val
                .parse::<u16>()
                .map_err(|_| format!("Invalid dst_port '{val}'"))?;
            Ok(FilterExpr::DstPort(op, p))
        }
        "len" | "length" | "frame.len" => {
            let n = val
                .parse::<u32>()
                .map_err(|_| format!("Invalid packet length '{val}'"))?;
            Ok(FilterExpr::Len(op, n))
        }
        "dns" | "domain" => Ok(FilterExpr::Dns(op, val)),
        "info" => Ok(FilterExpr::Info(op, val)),
        "encrypted" => {
            let flag = val
                .parse::<bool>()
                .map_err(|_| "Expected 'true' or 'false' for encrypted".to_string())?;
            Ok(FilterExpr::Encrypted(flag))
        }
        other => Err(format!("Unsupported display filter field '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row() -> PacketSummaryRow {
        PacketSummaryRow {
            capture_id: 1,
            packet_no: 1,
            timestamp_ns: 1_000_000,
            src_ip: "192.168.1.5".into(),
            dst_ip: "8.8.8.8".into(),
            src_mac: Some("02:00:00:00:00:01".into()),
            dst_mac: Some("02:00:00:00:00:02".into()),
            src_port: Some(54123),
            dst_port: Some(53),
            protocol: "DNS".into(),
            length: 78,
            info: "Standard query 0x1234 A example.com".into(),
            dns_query: Some("example.com".into()),
            is_encrypted: false,
        }
    }

    #[test]
    fn evaluates_compound_display_filters() {
        let pkt = sample_row();
        let f1 = parse_display_filter("(dns and port == 53) and len > 60")
            .unwrap()
            .unwrap();
        assert!(f1.matches(&pkt));

        let f2 = parse_display_filter("ip == 192.168.1.5 and !(proto == tls)")
            .unwrap()
            .unwrap();
        assert!(f2.matches(&pkt));

        let f3 = parse_display_filter("dns contains nonexistent.org")
            .unwrap()
            .unwrap();
        assert!(!f3.matches(&pkt));
    }
}
