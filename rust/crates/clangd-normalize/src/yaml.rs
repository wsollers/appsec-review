//! The indentation/scalar subset emitted by clangd. No tag constructors, aliases or implicit types.
use kernel_protocol::Value;
use serde_json::Map;

type Parsed<T> = std::result::Result<T, String>;

fn closes_single(body: &str) -> bool {
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' && chars.next_if_eq(&'\'').is_none() {
            return true;
        }
    }
    false
}

fn scalar(text: &str) -> Parsed<String> {
    if let Some(body) = text.strip_prefix('\'') {
        let mut chars = body.chars().peekable();
        let mut out = String::new();
        while let Some(c) = chars.next() {
            if c == '\'' && chars.next_if_eq(&'\'').is_none() {
                return if chars.next().is_none() {
                    Ok(out)
                } else {
                    Err("content after the closing single quote".into())
                };
            }
            out.push(c);
        }
        return Err("unterminated single-quoted scalar".into());
    }
    let Some(body) = text.strip_prefix('"') else {
        return Ok(text.to_owned());
    };
    let mut chars = body.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '"' {
            return if chars.next().is_none() {
                Ok(out)
            } else {
                Err("content after the closing double quote".into())
            };
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(escape) = chars.next() else { break };
        out.push(match escape {
            '0' => '\0',
            'a' => '\x07',
            'b' => '\x08',
            't' | '\t' => '\t',
            'n' => '\n',
            'v' => '\x0b',
            'f' => '\x0c',
            'r' => '\r',
            'e' => '\x1b',
            ' ' | '"' | '/' | '\\' => escape,
            'N' => '\u{85}',
            '_' => '\u{a0}',
            'L' => '\u{2028}',
            'P' => '\u{2029}',
            'x' | 'u' | 'U' => {
                let mut code = 0;
                for _ in 0..match escape {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                } {
                    code = (code << 4)
                        + chars.next().and_then(|c| c.to_digit(16)).ok_or_else(|| {
                            format!("malformed \\{escape} escape in double-quoted scalar")
                        })?;
                }
                char::from_u32(code).ok_or_else(|| {
                    format!("invalid code point in double-quoted scalar: U+{code:X}")
                })?
            }
            _ => {
                return Err(format!(
                    "unsupported escape in double-quoted scalar: \\{escape}"
                ))
            }
        });
    }
    Err("unterminated double-quoted scalar".into())
}

#[derive(Default)]
pub(super) struct Document {
    lines: Vec<(usize, String)>,
    folding: bool,
}

impl Document {
    pub fn push(&mut self, raw: &str) {
        let content = raw.trim();
        if self.folding {
            let last = &mut self.lines.last_mut().unwrap().1;
            last.push(' ');
            last.push_str(content);
            self.folding = !closes_single(content);
        } else if !content.is_empty() {
            let mut indent = raw.len() - raw.trim_start_matches(' ').len();
            let mut field = content;
            // A sequence marker opens a child two columns deeper (including nested sequences).
            while let Some(rest) = field.strip_prefix("- ") {
                self.lines.push((indent, String::new()));
                field = rest;
                indent += 2;
            }
            if let Some((_, rest)) = field.split_once(':') {
                self.folding = rest
                    .trim()
                    .strip_prefix('\'')
                    .is_some_and(|s| !closes_single(s));
            }
            self.lines.push((indent, field.to_owned()));
        }
    }

    pub fn finish(self, tag: &str) -> Parsed<Value> {
        if self.folding {
            return Err("unterminated multi-line scalar".into());
        }
        let mut i = 0;
        let value = block(&self.lines, &mut i, 0, 0)?;
        if i != self.lines.len() || !value.is_object() {
            return Err(format!("malformed !{tag} document"));
        }
        Ok(value)
    }
}

fn block(lines: &[(usize, String)], i: &mut usize, indent: usize, depth: usize) -> Parsed<Value> {
    if depth > 64 {
        return Err("clangd document nesting limit reached".into());
    }
    if lines
        .get(*i)
        .is_some_and(|(n, s)| *n == indent && s.is_empty())
    {
        let mut list = Vec::new();
        while lines
            .get(*i)
            .is_some_and(|(n, s)| *n == indent && s.is_empty())
        {
            *i += 1;
            list.push(block(lines, i, indent + 2, depth + 1)?);
            if lines.get(*i).is_some_and(|(n, _)| *n > indent) {
                return Err("sequence item has inconsistent indentation".into());
            }
        }
        return Ok(Value::Array(list));
    }
    let mut map = Map::new();
    while let Some((n, content)) = lines.get(*i) {
        if *n > indent {
            return Err("unexpected indentation".into());
        }
        if *n < indent || content.is_empty() {
            break;
        }
        let (key, rest) = content
            .split_once(':')
            .filter(|(k, _)| !k.is_empty() && *k == k.trim())
            .ok_or("expected a mapping key")?;
        if map.contains_key(key) {
            return Err(format!(
                "duplicate mapping key: {}",
                key.chars().take(80).collect::<String>()
            ));
        }
        *i += 1;
        let rest = rest.trim();
        let value = if !rest.is_empty() {
            Value::String(scalar(rest)?)
        } else if let Some((child, _)) = lines
            .get(*i)
            .filter(|(n, s)| *n > indent || (*n == indent && s.is_empty()))
        {
            block(lines, i, *child, depth + 1)?
        } else {
            Value::String(String::new())
        };
        map.insert(key.to_owned(), value);
    }
    Ok(Value::Object(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scalar_escapes_only_unicode_scalars() {
        assert_eq!(
            scalar(r#""\0\a\b\t\n\v\f\r\e\ \"\/\\\N\_\L\P\x41\u20ac\U0001f600""#).unwrap(),
            "\0\x07\x08\t\n\x0b\x0c\r\x1b \"/\\\u{85}\u{a0}\u{2028}\u{2029}A\u{20ac}\u{1f600}"
        );
        for bad in [
            r#""\uD800""#,
            r#""\U00110000""#,
            r#""\q""#,
            r#""\xZ1""#,
            r#""tail"x"#,
            r#""unfinished"#,
        ] {
            assert!(scalar(bad).is_err());
        }
    }
    #[test]
    fn indentless_lists_and_folded_scalars() {
        let mut doc = Document::default();
        for line in [
            "Items:",
            "- Name: 'one",
            "  two''s'",
            "  Location:",
            "    Column: 0",
            "- Name: two",
            "End: yes",
        ] {
            doc.push(line);
        }
        assert_eq!(
            doc.finish("Refs").unwrap(),
            serde_json::json!({"Items":[{"Name":"one two's","Location":{"Column":"0"}},{"Name":"two"}],"End":"yes"})
        );
    }
}
