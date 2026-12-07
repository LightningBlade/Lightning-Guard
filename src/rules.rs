//! Our own simple rule format.
//!
//! ```text
//! # comment
//! rule Example-Rule
//! match any            # or: match all   (default: any)
//! string "some text"   # escapes: \\ \" \n \r \t \xNN
//! hex 4d 5a 90         # raw bytes
//! end
//! ```

/// One detection rule: a set of byte patterns and how to combine them.
#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub patterns: Vec<Vec<u8>>,
    pub require_all: bool,
}

impl Rule {
    pub fn matches(&self, data: &[u8]) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        if self.require_all {
            self.patterns.iter().all(|p| contains(data, p))
        } else {
            self.patterns.iter().any(|p| contains(data, p))
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let first = needle[0];
    let last_start = hay.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        if hay[i] == first && &hay[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

fn parse_string_literal(s: &str) -> Result<Vec<u8>, String> {
    if s.len() < 2 || !s.starts_with('"') || !s.ends_with('"') {
        return Err("string must be inside double quotes".to_string());
    }
    let inner = &s.as_bytes()[1..s.len() - 1];
    let mut out = Vec::new();
    let mut i = 0;
    while i < inner.len() {
        let b = inner[i];
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        i += 1;
        let e = match inner.get(i) {
            Some(&e) => e,
            None => return Err("string ends with a lone backslash".to_string()),
        };
        i += 1;
        match e {
            b'\\' => out.push(b'\\'),
            b'"' => out.push(b'"'),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'x' => {
                if i + 2 > inner.len() {
                    return Err("\\x needs two hex digits".to_string());
                }
                let pair = &inner[i..i + 2];
                if !pair.iter().all(|c| c.is_ascii_hexdigit()) {
                    return Err("\\x needs two hex digits".to_string());
                }
                let text = std::str::from_utf8(pair).map_err(|_| "bad hex escape".to_string())?;
                out.push(u8::from_str_radix(text, 16).map_err(|_| "bad hex escape".to_string())?);
                i += 2;
            }
            other => return Err(format!("unknown escape \\{}", other as char)),
        }
    }
    if out.is_empty() {
        return Err("empty string pattern".to_string());
    }
    Ok(out)
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for token in s.split_whitespace() {
        if token.len() != 2 || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("'{}' is not a two-digit hex byte", token));
        }
        out.push(u8::from_str_radix(token, 16).map_err(|_| "bad hex byte".to_string())?);
    }
    if out.is_empty() {
        return Err("hex pattern is empty".to_string());
    }
    Ok(out)
}

/// Parse a rules file. Returns a readable error with the line number on failure.
pub fn parse_rules(text: &str) -> Result<Vec<Rule>, String> {
    let mut rules = Vec::new();
    let mut current: Option<Rule> = None;

    for (idx, raw) in text.lines().enumerate() {
        let ln = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (keyword, rest) = match line.split_once(char::is_whitespace) {
            Some((k, r)) => (k, r.trim()),
            None => (line, ""),
        };
        match keyword {
            "rule" => {
                if current.is_some() {
                    return Err(format!("line {}: 'rule' before the previous rule's 'end'", ln));
                }
                if rest.is_empty() {
                    return Err(format!("line {}: rule needs a name", ln));
                }
                current = Some(Rule {
                    name: rest.to_string(),
                    patterns: Vec::new(),
                    require_all: false,
                });
            }
            "match" => {
                let rule = current
                    .as_mut()
                    .ok_or_else(|| format!("line {}: 'match' outside a rule", ln))?;
                rule.require_all = match rest {
                    "any" => false,
                    "all" => true,
                    _ => return Err(format!("line {}: use 'match any' or 'match all'", ln)),
                };
            }
            "string" => {
                let rule = current
                    .as_mut()
                    .ok_or_else(|| format!("line {}: 'string' outside a rule", ln))?;
                let bytes = parse_string_literal(rest).map_err(|e| format!("line {}: {}", ln, e))?;
                rule.patterns.push(bytes);
            }
            "hex" => {
                let rule = current
                    .as_mut()
                    .ok_or_else(|| format!("line {}: 'hex' outside a rule", ln))?;
                let bytes = parse_hex(rest).map_err(|e| format!("line {}: {}", ln, e))?;
                rule.patterns.push(bytes);
            }
            "end" => {
                let rule = current
                    .take()
                    .ok_or_else(|| format!("line {}: 'end' without a rule", ln))?;
                if rule.patterns.is_empty() {
                    return Err(format!("line {}: rule '{}' has no patterns", ln, rule.name));
                }
                rules.push(rule);
            }
            other => return Err(format!("line {}: unknown keyword '{}'", ln, other)),
        }
    }
    if current.is_some() {
        return Err("a rule is missing its 'end' line".to_string());
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_string_and_hex() {
        let rules = parse_rules("# note\nrule A\nstring \"abc\"\nhex 64 65\nend\n").unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "A");
        assert_eq!(rules[0].patterns[0], b"abc".to_vec());
        assert_eq!(rules[0].patterns[1], vec![0x64, 0x65]);
    }

    #[test]
    fn parses_escapes() {
        let rules = parse_rules("rule A\nstring \"a\\x41\\n\"\nend\n").unwrap();
        assert_eq!(rules[0].patterns[0], vec![b'a', b'A', b'\n']);
    }

    #[test]
    fn any_and_all() {
        let any = parse_rules("rule A\nstring \"foo\"\nstring \"bar\"\nend\n").unwrap();
        assert!(any[0].matches(b"only foo here"));
        let all = parse_rules("rule A\nmatch all\nstring \"foo\"\nstring \"bar\"\nend\n").unwrap();
        assert!(all[0].matches(b"foo and bar"));
        assert!(!all[0].matches(b"foo alone"));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse_rules("rule A\nstring \"x\"\n").is_err()); // missing end
        assert!(parse_rules("rule A\nend\n").is_err()); // no patterns
        assert!(parse_rules("string \"x\"\n").is_err()); // outside rule
        assert!(parse_rules("rule A\nhex zz\nend\n").is_err());
        assert!(parse_rules("rule A\nfoo bar\nend\n").is_err());
        assert!(parse_rules("rule A\nstring \"\"\nend\n").is_err());
    }

    #[test]
    fn empty_file_is_ok() {
        assert!(parse_rules("").unwrap().is_empty());
    }

    #[test]
    fn contains_edges() {
        assert!(contains(b"abc", b"abc"));
        assert!(contains(b"xxabc", b"abc"));
        assert!(!contains(b"ab", b"abc"));
        assert!(!contains(b"abc", b""));
    }
}
