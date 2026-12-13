//! Rust: grammar hooks and API table.
//!
//! Rust has no standard-library cryptography, so every entry here names a
//! third-party crate. The consequence for the table is that a call site is
//! usually a type-qualified associated function - `Sha1::new()` - rather than
//! a module path, and that the same type name can come from more than one
//! crate. Entries are kept to names that are unambiguous in practice within the
//! RustCrypto and `ring` ecosystems.
//!
//! Node kinds and field names below were read from a parse of real Rust:
//! `call_expression` carries `function` and `arguments`, a path callee is a
//! `scoped_identifier` with `path` and `name`, and a method call is a
//! `field_expression` with `value` and `field`.

use super::{no_named_literal, no_positional_integer, ApiEntry, LanguageSpec, Resolution};
use tree_sitter::Node;

/// Ambiguity shared by the asymmetric key generation entries.
const GENERATION_CAVEAT: &str =
    "key generation does not state the usage; confirm against the signing or decryption call";

pub(crate) static RUST: LanguageSpec = LanguageSpec {
    name: "Rust",
    id_prefix: "RS",
    extensions: &["rs"],
    language: || tree_sitter_rust::LANGUAGE.into(),
    api: API,
    callee_at,
    string_argument,
    named_literal: no_named_literal,
    positional_integer: no_positional_integer,
};

static API: &[ApiEntry] = &[
    // RustCrypto digest crates. The type name is the primitive.
    ApiEntry {
        callee: "Sha1::new",
        algorithm: Resolution::Fixed("SHA-1"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "sha1::Sha1::new",
        algorithm: Resolution::Fixed("SHA-1"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "Sha1::digest",
        algorithm: Resolution::Fixed("SHA-1"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "Sha256::new",
        algorithm: Resolution::Fixed("SHA-256"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "sha2::Sha256::new",
        algorithm: Resolution::Fixed("SHA-256"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "Sha256::digest",
        algorithm: Resolution::Fixed("SHA-256"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "Sha3_256::new",
        algorithm: Resolution::Fixed("SHA3-256"),
        strength: None,
        caveat: None,
    },
    // MD5 is deliberately absent: the rule base carries no row for it, and a
    // detector that names a primitive the registry cannot resolve produces a
    // finding no profile can evaluate.
    // RustCrypto RSA.
    ApiEntry {
        callee: "RsaPrivateKey::new",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: None,
        caveat: Some(GENERATION_CAVEAT),
    },
    ApiEntry {
        callee: "rsa::RsaPrivateKey::new",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: None,
        caveat: Some(GENERATION_CAVEAT),
    },
    ApiEntry {
        callee: "Oaep::new",
        algorithm: Resolution::Fixed("RSA-KEY-TRANSPORT"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "Pkcs1v15Sign::new",
        algorithm: Resolution::Fixed("RSA-SIGNATURE"),
        strength: None,
        caveat: None,
    },
    // Elliptic curve signature and exchange.
    ApiEntry {
        callee: "SigningKey::random",
        algorithm: Resolution::Fixed("ECDSA"),
        strength: None,
        caveat: Some("the curve comes from the crate in scope; confirm the import"),
    },
    ApiEntry {
        callee: "ed25519_dalek::SigningKey::generate",
        algorithm: Resolution::Fixed("ED25519"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "EphemeralSecret::random",
        algorithm: Resolution::Fixed("ECDH"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "x25519_dalek::EphemeralSecret::random",
        algorithm: Resolution::Fixed("ECDH"),
        strength: None,
        caveat: None,
    },
    // ring exposes its digests through one function taking an algorithm
    // constant, so the primitive is in the argument rather than in the callee.
    // The engine reads a literal only; a constant passed through a variable
    // resolves to nothing, which is the honest outcome.
    ApiEntry {
        callee: "ring::digest::digest",
        algorithm: Resolution::Argument { index: 0 },
        strength: None,
        caveat: Some("ring names the digest by constant; only a literal argument resolves here"),
    },
    // AEAD. Quantum-resistant at 256 bits, recorded for inventory completeness.
    ApiEntry {
        callee: "Aes256Gcm::new",
        algorithm: Resolution::Fixed("AES-256-GCM"),
        strength: None,
        caveat: None,
    },
    ApiEntry {
        callee: "Aes128Gcm::new",
        algorithm: Resolution::Fixed("AES-128-GCM"),
        strength: None,
        caveat: None,
    },
];

/// Qualified name of the function a `call_expression` invokes.
fn callee_at(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "call_expression" {
        return None;
    }
    path_of(node.child_by_field_name("function")?, source)
}

/// `a::b::c`, or `receiver.method`, when every link is a plain identifier.
///
/// A generic call - `Sha256::<T>::new` - carries a `generic_function` node and
/// yields nothing rather than a truncated path. Under-reporting is the
/// intended failure here: a wrong callee name would attach a primitive to code
/// that does not use it.
fn path_of(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" | "field_identifier" | "type_identifier" | "primitive_type" => {
            node.utf8_text(source).ok().map(str::to_owned)
        }
        "scoped_identifier" => {
            let name = node.child_by_field_name("name")?.utf8_text(source).ok()?;
            match node.child_by_field_name("path") {
                Some(path) => Some(format!("{}::{name}", path_of(path, source)?)),
                // `::name` at the crate root.
                None => Some(name.to_owned()),
            }
        }
        "field_expression" => {
            let value = path_of(node.child_by_field_name("value")?, source)?;
            let field = node.child_by_field_name("field")?.utf8_text(source).ok()?;
            Some(format!("{value}.{field}"))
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
        .filter(|child| child.kind() != "line_comment" && child.kind() != "block_comment")
        .nth(index)?;
    string_content(positional, source)
}

/// Content of a Rust string literal, quotes removed.
///
/// A byte string (`b"..."`) uses the same node with a different prefix, and its
/// content is read the same way.
fn string_content(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string_literal" {
        return None;
    }
    let mut cursor = node.walk();
    let text: String = node
        .children(&mut cursor)
        .filter(|child| child.kind() == "string_content")
        .filter_map(|child| child.utf8_text(source).ok())
        .collect();
    (!text.is_empty()).then_some(text)
}
