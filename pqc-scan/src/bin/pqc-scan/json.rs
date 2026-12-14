//! Minimal JSON writer.
//!
//! Hand-written rather than serde. The workspace has no serialisation
//! dependency yet and ADR-004 defers that decision to the reporters of
//! `pqc-compliance`, which will need SARIF, HTML and XML from the same data.
//! Taking serde now for one fixed, flat shape would settle that question by
//! accident.
//!
//! The scope is deliberately small: emit a document the writer's own calls
//! describe. There is no parsing, no reflection, no `Value` type. The only part
//! that can be wrong in a way a test would not catch is string escaping, so
//! that is where the tests are.
//!
//! Output is compact. A report is read by `jq` or by a pipeline, and pretty
//! printing would be indentation logic for no reader.

/// Accumulates a JSON document.
///
/// Structure is the caller's responsibility: an unbalanced `begin_object` /
/// `end_object` pair produces invalid JSON and is a bug at the call site, not
/// something this type reports. It stays private to the binary for that reason.
pub(crate) struct Json {
    out: String,
    /// No separator is due: the container just opened.
    fresh: bool,
    /// The next value belongs to a key that was just written.
    after_key: bool,
}

impl Json {
    pub(crate) fn new() -> Self {
        Self {
            out: String::new(),
            fresh: true,
            after_key: false,
        }
    }

    pub(crate) fn begin_object(&mut self) {
        self.separator();
        self.out.push('{');
        self.fresh = true;
    }

    pub(crate) fn end_object(&mut self) {
        self.out.push('}');
        self.fresh = false;
    }

    pub(crate) fn begin_array(&mut self) {
        self.separator();
        self.out.push('[');
        self.fresh = true;
    }

    pub(crate) fn end_array(&mut self) {
        self.out.push(']');
        self.fresh = false;
    }

    pub(crate) fn key(&mut self, name: &str) {
        self.separator();
        escape_into(name, &mut self.out);
        self.out.push(':');
        self.after_key = true;
    }

    pub(crate) fn string(&mut self, value: &str) {
        self.separator();
        escape_into(value, &mut self.out);
    }

    pub(crate) fn number(&mut self, value: u64) {
        self.separator();
        self.out.push_str(&value.to_string());
    }

    pub(crate) fn boolean(&mut self, value: bool) {
        self.separator();
        self.out.push_str(if value { "true" } else { "false" });
    }

    pub(crate) fn signed(&mut self, value: i64) {
        self.separator();
        self.out.push_str(&value.to_string());
    }

    pub(crate) fn null(&mut self) {
        self.separator();
        self.out.push_str("null");
    }

    /// Write `value` as a string, or `null` when absent.
    pub(crate) fn optional_string(&mut self, value: Option<&str>) {
        match value {
            Some(text) => self.string(text),
            None => self.null(),
        }
    }

    pub(crate) fn finish(self) -> String {
        self.out
    }

    fn separator(&mut self) {
        if self.after_key {
            self.after_key = false;
        } else if !self.fresh {
            self.out.push(',');
        }
        self.fresh = false;
    }
}

/// Append `value` as a quoted JSON string.
///
/// Escapes what RFC 8259 section 7 requires and nothing else. Characters above
/// U+001F pass through as UTF-8, including non-ASCII: the output is declared
/// UTF-8 and `\u` escaping them would only make a report harder to read.
fn escape_into(value: &str, out: &mut String) {
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            control if control < '\u{20}' => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::Json;

    #[test]
    fn writes_a_nested_document() {
        let mut json = Json::new();
        json.begin_object();
        json.key("tool");
        json.string("pqc-scan");
        json.key("findings");
        json.begin_array();
        json.begin_object();
        json.key("score");
        json.number(70);
        json.key("evidence");
        json.null();
        json.end_object();
        json.end_array();
        json.end_object();

        assert_eq!(
            json.finish(),
            r#"{"tool":"pqc-scan","findings":[{"score":70,"evidence":null}]}"#
        );
    }

    #[test]
    fn an_empty_container_is_still_valid() {
        let mut json = Json::new();
        json.begin_array();
        json.end_array();
        assert_eq!(json.finish(), "[]");
    }

    #[test]
    fn escapes_quotes_and_backslashes() {
        let mut json = Json::new();
        json.string(r#"a "b" \ c"#);
        assert_eq!(json.finish(), r#""a \"b\" \\ c""#);
    }

    #[test]
    fn escapes_control_characters() {
        // A source excerpt is user data. A raw control byte in a report would
        // produce a document no parser accepts.
        let mut json = Json::new();
        json.string("line\nnext\ttab\u{1}bell");
        assert_eq!(json.finish(), r#""line\nnext\ttab\u0001bell""#);
    }

    #[test]
    fn leaves_non_ascii_alone() {
        let mut json = Json::new();
        json.string("clé - ✓");
        assert_eq!(json.finish(), "\"clé - ✓\"");
    }
}
