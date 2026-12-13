//! JavaScript and TypeScript: grammar hooks and API table.
//!
//! Both grammars share the node kinds this module touches - `call_expression`,
//! `member_expression`, `string` - so they share the extraction functions and
//! the table. They stay two specs because they claim different extensions and
//! parse with different grammars: a `.ts` file parsed as JavaScript produces
//! error nodes around every type annotation.

use super::{parse_integer, ApiEntry, LanguageSpec, Literal, Resolution, Size};
use tree_sitter::Node;

const GENERATION_CAVEAT: &str =
    "key generation does not state the usage; confirm against the signing or wrapping call";

pub(crate) static JAVASCRIPT: LanguageSpec = LanguageSpec {
    name: "JavaScript",
    id_prefix: "JS",
    extensions: &["js", "mjs", "cjs", "jsx"],
    language: || tree_sitter_javascript::LANGUAGE.into(),
    api: API,
    callee_at,
    string_argument,
    named_literal,
    positional_integer,
};

pub(crate) static TYPESCRIPT: LanguageSpec = LanguageSpec {
    name: "TypeScript",
    id_prefix: "TS",
    extensions: &["ts", "mts", "cts", "tsx"],
    // TSX rather than TYPESCRIPT: it is a superset for the constructs this
    // detector reads, and one grammar covers both extensions.
    language: || tree_sitter_typescript::LANGUAGE_TSX.into(),
    api: API,
    callee_at,
    string_argument,
    named_literal,
    positional_integer,
};

static API: &[ApiEntry] = &[
    // node:crypto. The digest is a string at every one of these call sites,
    // which is what makes them readable statically.
    ApiEntry {
        callee: "crypto.createHash",
        algorithm: Resolution::Argument { index: 0 },
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "createHash",
        algorithm: Resolution::Argument { index: 0 },
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "crypto.createDiffieHellman",
        algorithm: Resolution::Fixed("DH"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "crypto.createECDH",
        algorithm: Resolution::Fixed("ECDH"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "crypto.generateKeyPair",
        algorithm: Resolution::Argument { index: 0 },
        strength: Some(Size::Named("modulusLength")),
        caveat: Some(GENERATION_CAVEAT),
    },
    ApiEntry {
        callee: "crypto.generateKeyPairSync",
        algorithm: Resolution::Argument { index: 0 },
        strength: Some(Size::Named("modulusLength")),
        caveat: Some(GENERATION_CAVEAT),
    },
    // WebCrypto. `subtle.generateKey` and `subtle.importKey` take an object
    // literal rather than a string, so they are absent: reading the `name`
    // property out of an object expression is a different job, and guessing
    // from the callee alone would report an algorithm nobody wrote.
    ApiEntry {
        callee: "crypto.subtle.digest",
        algorithm: Resolution::Argument { index: 0 },
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "subtle.digest",
        algorithm: Resolution::Argument { index: 0 },
        strength: None,
        caveat: None,
    },
    // node-forge, still common in browser bundles.
    ApiEntry {
        callee: "forge.md.sha1.create",
        algorithm: Resolution::Fixed("SHA-1"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "forge.md.sha256.create",
        algorithm: Resolution::Fixed("SHA-256"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "forge.pki.rsa.generateKeyPair",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: None,
        caveat: Some(GENERATION_CAVEAT),
    },
    // Cipher strings name primitive, key length and mode: aes-128-cbc, des-ede3-cbc, rc4.
    ApiEntry {
        callee: "crypto.createCipheriv",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "createCipheriv",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "crypto.createDecipheriv",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "createDecipheriv",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    // Signature digests such as RSA-SHA256. A bare digest name (sha256) resolves to the hash, which is what the site literally names.
    ApiEntry {
        callee: "crypto.createSign",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "createSign",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "crypto.createVerify",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "createVerify",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    // Destructured node:crypto, and jose generateKeyPair(alg).
    ApiEntry {
        callee: "generateKeyPair",
        algorithm: Resolution::Argument { index: 0 },
        caveat: Some(GENERATION_CAVEAT),
        strength: Some(Size::Named("modulusLength")),
    },
    ApiEntry {
        callee: "generateKeyPairSync",
        algorithm: Resolution::Argument { index: 0 },
        caveat: Some(GENERATION_CAVEAT),
        strength: Some(Size::Named("modulusLength")),
    },
    // jsonwebtoken: the algorithm is a property of the options object.
    ApiEntry {
        callee: "jwt.sign",
        algorithm: Resolution::Named { name: "algorithm" },
        caveat: None,
        strength: None,
    },
    // jose: the JWS algorithm is the second argument.
    ApiEntry {
        callee: "importPKCS8",
        algorithm: Resolution::Argument { index: 1 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "importSPKI",
        algorithm: Resolution::Argument { index: 1 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "importX509",
        algorithm: Resolution::Argument { index: 1 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "jose.importPKCS8",
        algorithm: Resolution::Argument { index: 1 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "jose.importSPKI",
        algorithm: Resolution::Argument { index: 1 },
        caveat: None,
        strength: None,
    },
];

fn callee_at(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "call_expression" {
        return None;
    }
    dotted_path(node.child_by_field_name("function")?, source)
}

/// `a.b.c` when every link is an identifier or a dotted member access.
///
/// Optional chaining and computed access (`a?.b`, `a["b"]`) are left out: the
/// first would need the same treatment as a plain access but appears rarely on
/// these APIs, the second is a runtime value.
fn dotted_path(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" => node.utf8_text(source).ok().map(str::to_owned),
        "member_expression" => {
            let object = dotted_path(node.child_by_field_name("object")?, source)?;
            let property = node.child_by_field_name("property")?;
            if property.kind() != "property_identifier" {
                return None;
            }
            let name = property.utf8_text(source).ok()?;
            Some(format!("{object}.{name}"))
        }
        _ => None,
    }
}

fn string_argument(call: Node<'_>, index: usize, source: &[u8]) -> Option<String> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let argument = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .nth(index)?;
    string_content(argument, source)
}

/// Text of a string literal, quotes removed.
///
/// Template literals are excluded even when they hold no substitution: the
/// grammar treats them as one kind, and accepting them would mean accepting
/// interpolated ones too.
fn string_content(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let mut cursor = node.walk();
    let text: String = node
        .children(&mut cursor)
        .filter(|child| child.kind() == "string_fragment")
        .filter_map(|child| child.utf8_text(source).ok())
        .collect();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Literal held by property `name` of an object literal passed as an argument.
///
/// Only object literals written at the call site are read; a spread or a
/// variable holding the options yields nothing.
fn named_literal(call: Node<'_>, name: &str, source: &[u8]) -> Option<Literal> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let objects: Vec<Node<'_>> = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "object")
        .collect();
    for object in objects {
        let mut inner = object.walk();
        let pairs: Vec<Node<'_>> = object
            .named_children(&mut inner)
            .filter(|child| child.kind() == "pair")
            .collect();
        for pair in pairs {
            let Some(property) = pair.child_by_field_name("key") else {
                continue;
            };
            let property_name = match property.kind() {
                "property_identifier" => property.utf8_text(source).ok().map(str::to_owned),
                _ => string_content(property, source),
            };
            if property_name.as_deref() != Some(name) {
                continue;
            }
            let value = pair.child_by_field_name("value")?;
            return match value.kind() {
                "number" => parse_integer(value.utf8_text(source).ok()?).map(Literal::Integer),
                _ => string_content(value, source).map(Literal::Text),
            };
        }
    }
    None
}

/// Integer literal at the nth positional argument.
fn positional_integer(call: Node<'_>, index: usize, source: &[u8]) -> Option<u32> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let argument = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .nth(index)?;
    if argument.kind() != "number" {
        return None;
    }
    parse_integer(argument.utf8_text(source).ok()?)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{JAVASCRIPT, TYPESCRIPT};
    use crate::source::testing::first_call;

    #[test]
    fn reads_a_nested_member_path() {
        let found = first_call(
            &JAVASCRIPT,
            "crypto.subtle.digest('SHA-1', d)",
            |node, b| (JAVASCRIPT.callee_at)(node, b),
        );
        assert_eq!(found.as_deref(), Some("crypto.subtle.digest"));
    }

    #[test]
    fn a_computed_property_yields_nothing() {
        let found = first_call(&JAVASCRIPT, "crypto['createHash']('sha1')", |node, b| {
            (JAVASCRIPT.callee_at)(node, b)
        });
        assert_eq!(found, None);
    }

    #[test]
    fn reads_a_literal_argument() {
        let found = first_call(&JAVASCRIPT, "crypto.createHash('sha1')", |node, b| {
            (JAVASCRIPT.string_argument)(node, 0, b)
        });
        assert_eq!(found.as_deref(), Some("sha1"));
    }

    #[test]
    fn a_template_literal_yields_nothing() {
        let found = first_call(&JAVASCRIPT, "crypto.createHash(`sha${n}`)", |node, b| {
            (JAVASCRIPT.string_argument)(node, 0, b)
        });
        assert_eq!(found, None);
    }

    #[test]
    fn the_typescript_grammar_reads_the_same_call_through_annotations() {
        let source = "const h: Hash = crypto.createHash('sha1');";
        let found = first_call(&TYPESCRIPT, source, |node, b| {
            (TYPESCRIPT.callee_at)(node, b)
        });
        assert_eq!(found.as_deref(), Some("crypto.createHash"));
    }
}
