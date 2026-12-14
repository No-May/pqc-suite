//! Rendering of the library inventory (ADR-035), shared by the formats.
//!
//! Every sentence states a fact about a library, sourced, and the version the
//! file names. None says that the scanned application uses post-quantum
//! cryptography: a lockfile cannot show which group a connection negotiates.

use crate::json::Json;
use pqc_core::component::{Component, ReadinessStatus};
use std::fmt::Write as _;

/// One sentence per readiness fact, phrased as a fact about the library.
pub(crate) fn sentence(component: &Component, index: usize) -> Option<String> {
    let fact = component.readiness.get(index)?;
    let comparison = match fact.status {
        ReadinessStatus::AtOrAbove => format!(
            "the version named ({}) is at or above {}",
            component.version.as_deref().unwrap_or("-"),
            fact.since
        ),
        ReadinessStatus::Below => format!(
            "the version named ({}) is below {}",
            component.version.as_deref().unwrap_or("-"),
            fact.since
        ),
        _ => "the version named is not a plain version and was not compared".to_owned(),
    };
    Some(format!(
        "library supports {} since version {}; {comparison}",
        fact.capability, fact.since
    ))
}

pub(crate) fn write_text(out: &mut String, components: &[Component]) {
    if components.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "cryptographic libraries named by dependency files (library table {}):",
        pqc_rules::libraries::TABLE_VERSION
    );
    for component in components {
        let _ = writeln!(
            out,
            "{}: dependency: {} ({}, {}, from {})",
            component.location,
            component.label(),
            component.ecosystem,
            component.category,
            component.source_format
        );
        for (index, fact) in component.readiness.iter().enumerate() {
            if let Some(line) = sentence(component, index) {
                let _ = writeln!(out, "  {line}");
            }
            if let Some(condition) = &fact.condition {
                let _ = writeln!(out, "  condition: {condition}");
            }
            let published = fact
                .published
                .as_deref()
                .map(|date| format!("published {date}, "))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  source: {} ({published}retrieved {})",
                fact.source, fact.retrieved
            );
        }
    }
    let _ = writeln!(
        out,
        "note: a library fact says what the library can do, not what this application negotiates"
    );
}

pub(crate) fn write_json(json: &mut Json, components: &[Component]) {
    json.begin_object();
    json.key("libraryTable");
    json.string(pqc_rules::libraries::TABLE_VERSION);
    json.key("items");
    json.begin_array();
    for component in components {
        json.begin_object();
        json.key("id");
        json.string(component.id.as_str());
        json.key("ecosystem");
        json.string(&component.ecosystem);
        json.key("name");
        json.string(&component.name);
        json.key("version");
        json.optional_string(component.version.as_deref());
        json.key("category");
        json.string(&component.category);
        json.key("sourceFormat");
        json.string(&component.source_format);
        json.key("path");
        json.string(&component.location.path.display().to_string());
        json.key("line");
        match component.location.line {
            Some(line) => json.number(u64::from(line.get())),
            None => json.null(),
        }
        json.key("readiness");
        json.begin_array();
        for fact in &component.readiness {
            json.begin_object();
            json.key("capability");
            json.string(&fact.capability);
            json.key("since");
            json.string(&fact.since);
            json.key("status");
            json.string(fact.status.as_str());
            json.key("statement");
            json.string(&fact.statement);
            json.key("condition");
            json.optional_string(fact.condition.as_deref());
            json.key("source");
            json.string(&fact.source);
            json.key("published");
            json.optional_string(fact.published.as_deref());
            json.key("retrieved");
            json.string(&fact.retrieved);
            json.end_object();
        }
        json.end_array();
        json.end_object();
    }
    json.end_array();
    json.end_object();
}

/// Package URL, only when the version is a plain version: a purl with a range
/// or a property in its version field would name a package that does not exist.
pub(crate) fn purl(component: &Component) -> Option<String> {
    let version = component.version.as_deref()?;
    pqc_core::component::compare_versions(version, version)?;
    let kind = match component.ecosystem.as_str() {
        "cargo" | "npm" | "pypi" | "golang" => component.ecosystem.as_str(),
        "maven" => "maven",
        _ => return None,
    };
    let name = match kind {
        "maven" => component.name.replacen(':', "/", 1),
        "npm" => component.name.replacen('@', "%40", 1),
        _ => component.name.clone(),
    };
    Some(format!("pkg:{kind}/{name}@{version}"))
}

#[cfg(test)]
mod tests {
    use super::{purl, sentence};
    use pqc_core::component::{Component, Readiness, ReadinessStatus};
    use pqc_core::finding::{FindingId, Location};
    use std::path::PathBuf;

    fn rustls(version: &str) -> Component {
        Component {
            id: FindingId::new("DEP-0000-cargo-rustls"),
            ecosystem: "cargo".into(),
            name: "rustls".into(),
            version: Some(version.into()),
            source_format: "Cargo.lock".into(),
            category: "TLS library".into(),
            location: Location {
                path: PathBuf::from("Cargo.lock"),
                line: None,
                column: None,
            },
            readiness: vec![Readiness {
                capability: "X25519MLKEM768".into(),
                since: "0.23.22".into(),
                status: ReadinessStatus::AtOrAbove,
                statement: String::new(),
                condition: None,
                source: "https://example.invalid".into(),
                published: None,
                retrieved: "2026-12-14".into(),
            }],
        }
    }

    #[test]
    fn a_fact_is_about_the_library_never_about_the_application() {
        let line = sentence(&rustls("0.23.27"), 0).unwrap_or_default();
        assert!(line.starts_with("library supports X25519MLKEM768 since version 0.23.22"));
        assert!(!line.contains("uses"), "{line}");
    }

    #[test]
    fn a_purl_is_written_only_for_a_plain_version() {
        assert_eq!(
            purl(&rustls("0.23.27")).as_deref(),
            Some("pkg:cargo/rustls@0.23.27")
        );
        assert_eq!(purl(&rustls("^0.23")), None);
    }
}
