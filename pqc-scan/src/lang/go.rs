//! Go: grammar hooks and API table.
//!
//! Go's standard library names its primitives in the import path and in the
//! package qualifier, so a call site reads `sha1.New()` rather than naming an
//! algorithm in a string. The table therefore keys on the qualified selector.
//!
//! Node kinds and field names below were read from a parse of real Go, not
//! taken from the grammar's documentation: `call_expression` carries `function`
//! and `arguments`, and a qualified callee is a `selector_expression` with
//! `operand` and `field`.

use super::{no_named_literal, parse_integer, ApiEntry, LanguageSpec, Resolution, Size};
use tree_sitter::Node;

/// Ambiguity shared by the asymmetric key generation entries.
///
/// `rsa.GenerateKey` produces a key the caller may then use to sign or to
/// decrypt. The call site does not say which, and guessing would put a
/// migration target in the report that the code contradicts.
const GENERATION_CAVEAT: &str =
    "key generation does not state the usage; confirm against the signing or decryption call";

pub(crate) static GO: LanguageSpec = LanguageSpec {
    name: "Go",
    id_prefix: "GO",
    extensions: &["go"],
    language: || tree_sitter_go::LANGUAGE.into(),
    api: API,
    callee_at,
    string_argument,
    named_literal: no_named_literal,
    positional_integer,
};

static API: &[ApiEntry] = &[
    // crypto/sha1 and crypto/md5, standard library. Both are broken for
    // collision resistance independently of any quantum consideration.
    ApiEntry {
        callee: "sha1.New",
        algorithm: Resolution::Fixed("SHA-1"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "sha1.Sum",
        algorithm: Resolution::Fixed("SHA-1"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "sha256.New",
        algorithm: Resolution::Fixed("SHA-256"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "sha256.Sum256",
        algorithm: Resolution::Fixed("SHA-256"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "sha3.New256",
        algorithm: Resolution::Fixed("SHA3-256"),
        strength: None,
        caveat: None,
    },
    // crypto/rsa.
    ApiEntry {
        callee: "rsa.GenerateKey",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: Some(Size::Positional(1)),
        caveat: Some(GENERATION_CAVEAT),
    },
    // OAEP is encryption only and PSS signature only, so both are unambiguous
    // where GenerateKey is not.
    ApiEntry {
        callee: "rsa.EncryptOAEP",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "rsa.DecryptOAEP",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "rsa.SignPSS",
        algorithm: Resolution::Fixed("RSA-SIGNATURE"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "rsa.VerifyPSS",
        algorithm: Resolution::Fixed("RSA-SIGNATURE"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "rsa.SignPKCS1v15",
        algorithm: Resolution::Fixed("RSA-SIGNATURE"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "rsa.VerifyPKCS1v15",
        algorithm: Resolution::Fixed("RSA-SIGNATURE"),
        strength: None,
        caveat: None,
    },
    // crypto/ecdsa and crypto/ed25519.
    ApiEntry {
        callee: "ecdsa.GenerateKey",
        algorithm: Resolution::Fixed("ECDSA"),
        strength: None,
        caveat: Some(GENERATION_CAVEAT),
    },
    ApiEntry {
        callee: "ecdsa.Sign",
        algorithm: Resolution::Fixed("ECDSA"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "ecdsa.SignASN1",
        algorithm: Resolution::Fixed("ECDSA"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "ecdsa.Verify",
        algorithm: Resolution::Fixed("ECDSA"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "ecdsa.VerifyASN1",
        algorithm: Resolution::Fixed("ECDSA"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "ed25519.GenerateKey",
        algorithm: Resolution::Fixed("ED25519"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "ed25519.Sign",
        algorithm: Resolution::Fixed("ED25519"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "ed25519.Verify",
        algorithm: Resolution::Fixed("ED25519"),
        strength: None,
        caveat: None,
    },
    // crypto/ecdh and crypto/elliptic. The curve constructors are the site an
    // operator recognises when auditing a TLS configuration.
    ApiEntry {
        callee: "ecdh.P256",
        algorithm: Resolution::Fixed("ECDH"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "ecdh.X25519",
        algorithm: Resolution::Fixed("ECDH"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "elliptic.P256",
        algorithm: Resolution::Fixed("ECDSA"),
        strength: None,
        caveat: Some("the curve alone does not state the usage; confirm against the key type"),
    },
    ApiEntry {
        callee: "elliptic.P384",
        algorithm: Resolution::Fixed("ECDSA"),
        strength: None,
        caveat: Some("the curve alone does not state the usage; confirm against the key type"),
    },
    // crypto/aes is deliberately absent. `aes.NewCipher` states neither the key
    // length nor the mode - both are carried by the slice passed to it and by
    // the wrapper built around it - and an entry would have to invent one of
    // the registry's sized identifiers to exist at all.
    // crypto/md5, crypto/des, crypto/rc4: legacy primitives named by their package.
    ApiEntry {
        callee: "md5.New",
        algorithm: Resolution::Fixed("MD5"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "md5.Sum",
        algorithm: Resolution::Fixed("MD5"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "des.NewCipher",
        algorithm: Resolution::Fixed("DES"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "des.NewTripleDESCipher",
        algorithm: Resolution::Fixed("3DES"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "rc4.NewCipher",
        algorithm: Resolution::Fixed("RC4"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "sha512.New",
        algorithm: Resolution::Fixed("SHA-512"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "sha512.Sum512",
        algorithm: Resolution::Fixed("SHA-512"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "sha512.New384",
        algorithm: Resolution::Fixed("SHA-384"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "sha512.Sum384",
        algorithm: Resolution::Fixed("SHA-384"),
        caveat: None,
        strength: None,
    },
    // crypto/mlkem (Go 1.24): post-quantum adoption, reported as informational.
    ApiEntry {
        callee: "mlkem.GenerateKey768",
        algorithm: Resolution::Fixed("ML-KEM-768"),
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "mlkem.GenerateKey1024",
        algorithm: Resolution::Fixed("ML-KEM-1024"),
        caveat: None,
        strength: None,
    },
];

/// Qualified name of the function a `call_expression` invokes.
fn callee_at(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "call_expression" {
        return None;
    }
    selector_path(node.child_by_field_name("function")?, source)
}

/// `pkg.Name`, or `pkg.Type.Name`, when every link is a plain identifier.
///
/// Anything else - a call result, an index expression, a type assertion - is
/// not a path that can be named, so it yields nothing. Matching on the bare
/// method name instead would flag any `New()` in the tree.
fn selector_path(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" | "field_identifier" | "package_identifier" => {
            node.utf8_text(source).ok().map(str::to_owned)
        }
        "selector_expression" => {
            let operand = selector_path(node.child_by_field_name("operand")?, source)?;
            let field = node.child_by_field_name("field")?.utf8_text(source).ok()?;
            Some(format!("{operand}.{field}"))
        }
        _ => None,
    }
}

/// Text of the `index`-th positional argument, when it is a string literal.
fn string_argument(call: Node<'_>, index: usize, source: &[u8]) -> Option<String> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let positional = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .nth(index)?;
    string_content(positional, source)
}

/// Integer literal at the nth positional argument.
fn positional_integer(call: Node<'_>, index: usize, source: &[u8]) -> Option<u32> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let positional = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .nth(index)?;
    if positional.kind() != "int_literal" {
        return None;
    }
    parse_integer(positional.utf8_text(source).ok()?)
}

/// Content of a Go string literal, quotes removed.
///
/// Raw strings use backticks and a different node; both are handled, because a
/// digest name written in a raw string is the same evidence as one written in
/// a quoted string.
fn string_content(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "interpreted_string_literal" => {
            let mut cursor = node.walk();
            let text: String = node
                .children(&mut cursor)
                .filter(|child| child.kind() == "interpreted_string_literal_content")
                .filter_map(|child| child.utf8_text(source).ok())
                .collect();
            (!text.is_empty()).then_some(text)
        }
        "raw_string_literal" => {
            let text = node.utf8_text(source).ok()?.trim_matches('`');
            (!text.is_empty()).then(|| text.to_owned())
        }
        _ => None,
    }
}
