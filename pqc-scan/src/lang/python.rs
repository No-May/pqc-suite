//! Python: grammar hooks and API table.

use super::{parse_integer, ApiEntry, LanguageSpec, Literal, Resolution, Size};
use tree_sitter::Node;

/// Ambiguity shared by the asymmetric key generation entries.
const GENERATION_CAVEAT: &str =
    "key generation does not state the usage; confirm against the padding or the signature call";

pub(crate) static PYTHON: LanguageSpec = LanguageSpec {
    name: "Python",
    id_prefix: "PY",
    extensions: &["py", "pyi"],
    language: || tree_sitter_python::LANGUAGE.into(),
    api: API,
    callee_at,
    string_argument,
    named_literal,
    positional_integer,
};

static API: &[ApiEntry] = &[
    // hashlib, standard library.
    ApiEntry {
        callee: "hashlib.sha1",
        algorithm: Resolution::Fixed("SHA-1"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "sha1",
        algorithm: Resolution::Fixed("SHA-1"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "hashlib.sha256",
        algorithm: Resolution::Fixed("SHA-256"),
        strength: None,
        caveat: None,
    },
    // hashlib.new takes the digest name as a string.
    ApiEntry {
        callee: "hashlib.new",
        algorithm: Resolution::Argument { index: 0 },
        strength: None,
        caveat: None,
    },
    // cryptography, hazmat primitives.
    ApiEntry {
        callee: "hashes.SHA1",
        algorithm: Resolution::Fixed("SHA-1"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "hashes.SHA256",
        algorithm: Resolution::Fixed("SHA-256"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "hashes.SHA3_256",
        algorithm: Resolution::Fixed("SHA3-256"),
        strength: None,
        caveat: None,
    },
    // OAEP is encryption only, PSS is signature only: both are unambiguous.
    // PKCS1v15 covers both, hence the caveat.
    ApiEntry {
        callee: "padding.OAEP",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "padding.PSS",
        algorithm: Resolution::Fixed("RSA-SIGNATURE"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "padding.PKCS1v15",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: None,
        caveat: Some("PKCS1v15 pads both encryption and signature; confirm the calling operation"),
    },
    ApiEntry {
        callee: "rsa.generate_private_key",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: Some(Size::Named("key_size")),
        caveat: Some(GENERATION_CAVEAT),
    },
    ApiEntry {
        callee: "ec.generate_private_key",
        algorithm: Resolution::Fixed("ECDH"),
        strength: None,
        caveat: Some(GENERATION_CAVEAT),
    },
    ApiEntry {
        callee: "ec.ECDSA",
        algorithm: Resolution::Fixed("ECDSA"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "ec.ECDH",
        algorithm: Resolution::Fixed("ECDH"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "dsa.generate_private_key",
        algorithm: Resolution::Fixed("DSA"),
        strength: Some(Size::Named("key_size")),
        caveat: None,
    },
    ApiEntry {
        callee: "dh.generate_parameters",
        algorithm: Resolution::Fixed("DH"),
        strength: Some(Size::Named("key_size")),
        caveat: None,
    },
    // Legacy digests and the remaining SHA-2/SHA-3 constructors.
    ApiEntry {
        callee: "hashlib.md5",
        algorithm: Resolution::Fixed("MD5"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "hashlib.sha384",
        algorithm: Resolution::Fixed("SHA-384"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "hashlib.sha512",
        algorithm: Resolution::Fixed("SHA-512"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "hashlib.sha3_256",
        algorithm: Resolution::Fixed("SHA3-256"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "hashes.MD5",
        algorithm: Resolution::Fixed("MD5"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "hashes.SHA384",
        algorithm: Resolution::Fixed("SHA-384"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "hashes.SHA512",
        algorithm: Resolution::Fixed("SHA-512"),
        caveat: None,
        strength: None,
    },
    // cryptography: X25519/X448 are key agreement only, Ed25519/Ed448 signature only.
    ApiEntry {
        callee: "x25519.X25519PrivateKey.generate",
        algorithm: Resolution::Fixed("ECDH"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "x448.X448PrivateKey.generate",
        algorithm: Resolution::Fixed("ECDH"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "ed25519.Ed25519PrivateKey.generate",
        algorithm: Resolution::Fixed("ED25519"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "ed448.Ed448PrivateKey.generate",
        algorithm: Resolution::Fixed("ED448"),
        caveat: None,
        strength: None,
    },
    // cryptography ciphers whose name fixes the primitive (unlike algorithms.AES).
    ApiEntry {
        callee: "algorithms.TripleDES",
        algorithm: Resolution::Fixed("3DES"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "algorithms.ARC4",
        algorithm: Resolution::Fixed("RC4"),
        caveat: None,
        strength: None,
    },
    // PyCryptodome (Crypto.*): module objects named after the primitive.
    ApiEntry {
        callee: "RSA.generate",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        caveat: Some(GENERATION_CAVEAT),
        strength: Some(Size::Positional(0)),
    },
    ApiEntry {
        callee: "DSA.generate",
        algorithm: Resolution::Fixed("DSA"),
        caveat: None,
        strength: Some(Size::Positional(0)),
    },
    ApiEntry {
        callee: "DES.new",
        algorithm: Resolution::Fixed("DES"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "DES3.new",
        algorithm: Resolution::Fixed("3DES"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "ARC4.new",
        algorithm: Resolution::Fixed("RC4"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "MD5.new",
        algorithm: Resolution::Fixed("MD5"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "SHA1.new",
        algorithm: Resolution::Fixed("SHA-1"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "PKCS1_OAEP.new",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "pss.new",
        algorithm: Resolution::Fixed("RSA-SIGNATURE"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "pkcs1_15.new",
        algorithm: Resolution::Fixed("RSA-SIGNATURE"),
        caveat: None,
        strength: None,
    },
    // PyJWT: the algorithm is a keyword argument. HS256 resolves to nothing (HMAC is not in the registry).
    ApiEntry {
        callee: "jwt.encode",
        algorithm: Resolution::Named { name: "algorithm" },
        caveat: None,
        strength: None,
    },
    // liboqs-python: adoption of post-quantum mechanisms, reported as informational findings.
    ApiEntry {
        callee: "oqs.KeyEncapsulation",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "oqs.Signature",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
];

fn callee_at(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "call" {
        return None;
    }
    dotted_path(node.child_by_field_name("function")?, source)
}

/// `a.b.c` when every link is an identifier or an attribute access.
///
/// Anything else - a call result, a subscript, a parenthesised expression - is
/// not a path we can name, so it yields nothing. Falling back to the bare
/// method name would match unrelated code that happens to share it.
fn dotted_path(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" => node.utf8_text(source).ok().map(str::to_owned),
        "attribute" => {
            let object = dotted_path(node.child_by_field_name("object")?, source)?;
            let name = node
                .child_by_field_name("attribute")?
                .utf8_text(source)
                .ok()?;
            Some(format!("{object}.{name}"))
        }
        _ => None,
    }
}

fn string_argument(call: Node<'_>, index: usize, source: &[u8]) -> Option<String> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let positional = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "keyword_argument" && child.kind() != "comment")
        .nth(index)?;
    string_content(positional, source)
}

/// Text of a string literal, quotes and prefix removed.
///
/// f-strings interleave `interpolation` nodes; they are skipped, so an
/// interpolated name never resolves to a primitive by accident.
fn string_content(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let mut cursor = node.walk();
    let mut text = String::new();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "string_content" => text.push_str(child.utf8_text(source).ok()?),
            "interpolation" => return None,
            _ => {}
        }
    }
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Literal passed as the keyword argument `name`.
fn named_literal(call: Node<'_>, name: &str, source: &[u8]) -> Option<Literal> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let value = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "keyword_argument")
        .find(|child| {
            child
                .child_by_field_name("name")
                .and_then(|node| node.utf8_text(source).ok())
                == Some(name)
        })?
        .child_by_field_name("value")?;
    match value.kind() {
        "integer" => parse_integer(value.utf8_text(source).ok()?).map(Literal::Integer),
        _ => string_content(value, source).map(Literal::Text),
    }
}

/// Integer literal at the nth positional argument.
fn positional_integer(call: Node<'_>, index: usize, source: &[u8]) -> Option<u32> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let positional = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "keyword_argument" && child.kind() != "comment")
        .nth(index)?;
    if positional.kind() != "integer" {
        return None;
    }
    parse_integer(positional.utf8_text(source).ok()?)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::PYTHON;
    use crate::source::testing::first_call;

    fn callee(source: &str) -> Option<String> {
        first_call(&PYTHON, source, |node, bytes| {
            (PYTHON.callee_at)(node, bytes)
        })
    }

    #[test]
    fn reads_a_qualified_call() {
        assert_eq!(callee("hashlib.sha1(x)").as_deref(), Some("hashlib.sha1"));
    }

    #[test]
    fn reads_a_bare_call() {
        assert_eq!(callee("sha1(x)").as_deref(), Some("sha1"));
    }

    #[test]
    fn reads_a_three_segment_path() {
        assert_eq!(
            callee("a.b.c(x)").as_deref(),
            Some("a.b.c"),
            "a nested attribute must keep its full path"
        );
    }

    #[test]
    fn a_computed_receiver_yields_nothing() {
        // key.public_key().encrypt(...) must not degrade to "encrypt". The walk
        // then reaches the inner call, which is a path and does resolve; what
        // matters is that the outer one contributed nothing.
        let found = callee("obj.method().encrypt(p)");
        assert_eq!(found.as_deref(), Some("obj.method"));
    }

    #[test]
    fn reads_a_literal_argument() {
        let found = first_call(&PYTHON, "hashlib.new('sha1')", |node, bytes| {
            (PYTHON.string_argument)(node, 0, bytes)
        });
        assert_eq!(found.as_deref(), Some("sha1"));
    }

    #[test]
    fn keyword_arguments_do_not_occupy_a_position() {
        let source = "hashlib.new('sha1', usedforsecurity=False)";
        let first = first_call(&PYTHON, source, |node, bytes| {
            (PYTHON.string_argument)(node, 0, bytes)
        });
        assert_eq!(first.as_deref(), Some("sha1"));

        let second = first_call(&PYTHON, source, |node, bytes| {
            (PYTHON.string_argument)(node, 1, bytes)
        });
        assert_eq!(second, None, "the keyword argument was counted");
    }

    #[test]
    fn an_interpolated_argument_yields_nothing() {
        let found = first_call(&PYTHON, "hashlib.new(f'sha{n}')", |node, bytes| {
            (PYTHON.string_argument)(node, 0, bytes)
        });
        assert_eq!(found, None);
    }

    #[test]
    fn a_variable_argument_yields_nothing() {
        let found = first_call(&PYTHON, "hashlib.new(algorithm)", |node, bytes| {
            (PYTHON.string_argument)(node, 0, bytes)
        });
        assert_eq!(found, None);
    }
}
