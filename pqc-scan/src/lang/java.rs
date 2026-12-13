//! Java: grammar hooks and API table.
//!
//! Java is the language this scanner reads most directly, and the reason is the
//! shape of the JCA. `MessageDigest`, `Cipher`, `Signature`, `KeyPairGenerator`
//! and `KeyAgreement` are all reached through a `getInstance` factory that takes
//! the algorithm as a string. The primitive is therefore written at the call
//! site, in a literal, which is exactly what [`Resolution::Argument`] was built
//! for - where Go and Rust need one table row per function, Java needs one row
//! per factory.
//!
//! The consequence is the usual one for this project: a factory called with a
//! variable (`Cipher.getInstance(config.getTransformation())`) produces nothing.
//! That is the whole surface Java hides from a static reader, and it is large in
//! configuration-driven code.
//!
//! Node kinds and field names below were read from a parse of real Java:
//! `method_invocation` carries `object`, `name` and `arguments`, a qualified
//! receiver is a `field_access` with `object` and `field`, and a string literal
//! holds its text in a `string_fragment` child.

use super::{no_named_literal, no_positional_integer, ApiEntry, LanguageSpec, Resolution};
use tree_sitter::Node;

/// Ambiguity shared by the key generation factories.
///
/// `KeyPairGenerator.getInstance("RSA")` yields a key the caller may then use to
/// sign or to decrypt. The call site does not say which, and the registry has
/// two distinct rows for those two uses.
const GENERATION_CAVEAT: &str =
    "key generation does not state the usage; confirm against the signing or decryption call";

pub(crate) static JAVA: LanguageSpec = LanguageSpec {
    name: "Java",
    id_prefix: "JAVA",
    extensions: &["java"],
    language: || tree_sitter_java::LANGUAGE.into(),
    api: API,
    callee_at,
    string_argument,
    named_literal: no_named_literal,
    positional_integer: no_positional_integer,
};

static API: &[ApiEntry] = &[
    // java.security.MessageDigest. The argument is a JCA standard name -
    // "SHA-1", "SHA-256", "SHA3-256" - which the registry resolves directly.
    ApiEntry {
        callee: "MessageDigest.getInstance",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "java.security.MessageDigest.getInstance",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    // java.security.Signature. The JCA name folds the digest and the signature
    // scheme into one token - "SHA256withRSA" - and the registry carries those
    // spellings as aliases of the signature row.
    ApiEntry {
        callee: "Signature.getInstance",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "java.security.Signature.getInstance",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    // javax.crypto.Cipher. The argument is a transformation, not a bare
    // algorithm: "RSA/ECB/OAEPPadding", "AES/GCM/NoPadding". Only the first
    // segment names the primitive.
    //
    // "AES/..." deliberately resolves to nothing: the registry has AES-128-GCM
    // and AES-256-GCM, and the key length is a property of the SecretKey passed
    // to init(), not of the transformation. Reporting either would be the
    // invention this project refuses.
    ApiEntry {
        callee: "Cipher.getInstance",
        algorithm: Resolution::Transformation { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "javax.crypto.Cipher.getInstance",
        algorithm: Resolution::Transformation { index: 0 },
        caveat: None,
        strength: None,
    },
    // java.security.KeyPairGenerator and KeyFactory. Asymmetric key material
    // whose eventual use the site does not state.
    ApiEntry {
        callee: "KeyPairGenerator.getInstance",
        algorithm: Resolution::Argument { index: 0 },
        caveat: Some(GENERATION_CAVEAT),
        strength: None,
    },
    ApiEntry {
        callee: "java.security.KeyPairGenerator.getInstance",
        algorithm: Resolution::Argument { index: 0 },
        caveat: Some(GENERATION_CAVEAT),
        strength: None,
    },
    ApiEntry {
        callee: "KeyFactory.getInstance",
        algorithm: Resolution::Argument { index: 0 },
        caveat: Some(GENERATION_CAVEAT),
        strength: None,
    },
    // javax.crypto.KeyAgreement. "ECDH", "DH", "X25519" - unambiguous, the
    // factory exists only for key establishment.
    ApiEntry {
        callee: "KeyAgreement.getInstance",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    ApiEntry {
        callee: "javax.crypto.KeyAgreement.getInstance",
        algorithm: Resolution::Argument { index: 0 },
        caveat: None,
        strength: None,
    },
    // javax.crypto.KeyGenerator is absent for the same reason as
    // `Cipher.getInstance("AES/...")`: "AES" names no key length, and the
    // registry has no parameterless AES row to land on.
    //
    // javax.net.ssl and java.security.KeyStore are absent too: they name
    // protocols and containers, not primitives.
];

/// Qualified name of the method a `method_invocation` calls.
fn callee_at(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "method_invocation" {
        return None;
    }
    let name = node.child_by_field_name("name")?.utf8_text(source).ok()?;

    // A call with no receiver - `getInstance(...)` inside the class that
    // declares it - has no `object` field. It yields nothing rather than a bare
    // method name, which would match any `getInstance` in the tree.
    let object = node.child_by_field_name("object")?;
    let receiver = path_of(object, source)?;
    Some(format!("{receiver}.{name}"))
}

/// `a.b.C`, when every link is a plain identifier.
///
/// Anything else - a call result, an array access, `this` - is not a path that
/// can be named, so it yields nothing.
fn path_of(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" | "type_identifier" | "scoped_identifier" => {
            node.utf8_text(source).ok().map(str::to_owned)
        }
        "field_access" => {
            let object = path_of(node.child_by_field_name("object")?, source)?;
            let field = node.child_by_field_name("field")?.utf8_text(source).ok()?;
            Some(format!("{object}.{field}"))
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
        .filter(|child| !matches!(child.kind(), "line_comment" | "block_comment"))
        .nth(index)?;
    string_content(positional, source)
}

/// Content of a Java string literal, quotes removed.
fn string_content(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string_literal" {
        return None;
    }
    let mut cursor = node.walk();
    let text: String = node
        .children(&mut cursor)
        .filter(|child| child.kind() == "string_fragment")
        .filter_map(|child| child.utf8_text(source).ok())
        .collect();
    (!text.is_empty()).then_some(text)
}
