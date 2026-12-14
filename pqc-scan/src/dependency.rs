//! Dependency files: lockfiles, manifests and SBOMs.
//!
//! Reports the cryptographic libraries a file names, with the version it
//! names, verbatim. Nothing is resolved: a version range stays a range, a Maven
//! property stays `${...}`, and no registry is queried - the scan is offline
//! and a version the file does not state is not invented (ADR-035).
//!
//! Every format is machine-written, so a line- or document-level reader per
//! format is enough; JSON formats go through `serde_json`, never a pattern.

use crate::walk::collect_matching;
use pqc_core::component::{compare_versions, Component, Readiness, ReadinessStatus};
use pqc_core::detector::ScanRequest;
use pqc_core::error::CoreError;
use pqc_core::finding::{FindingId, Location};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

/// Prefix of the identifiers and anonymised labels this reader produces.
const ID_PREFIX: &str = "DEP";

/// File names claimed exactly.
pub(crate) const NAMES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "go.sum",
    "requirements.txt",
    "poetry.lock",
    "Pipfile.lock",
    "pom.xml",
    "gradle.lockfile",
    "buildscript-gradle.lockfile",
];

/// SBOM file name suffixes claimed, lowercase.
pub(crate) const SBOM_SUFFIXES: &[&str] = &[
    ".cdx.json",
    ".cyclonedx.json",
    ".spdx.json",
    "bom.json",
    "sbom.json",
];

/// Whether this reader claims `path`, from its name alone.
pub(crate) fn claims(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    if NAMES.contains(&name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    SBOM_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

/// One package as a file names it, before the library table is consulted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Named {
    ecosystem: String,
    name: String,
    version: Option<String>,
    line: Option<NonZeroU32>,
}

impl Named {
    fn new(ecosystem: &str, name: &str, version: Option<&str>, line: Option<usize>) -> Self {
        Self {
            ecosystem: ecosystem.to_owned(),
            name: name.trim().to_owned(),
            version: version
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            line: line
                .and_then(|value| u32::try_from(value + 1).ok())
                .and_then(NonZeroU32::new),
        }
    }
}

/// Reads dependency files under the request root.
#[derive(Debug, Default, Clone, Copy)]
pub struct DependencyReader;

impl DependencyReader {
    /// A reader over the compiled-in library table.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Cryptographic libraries named by every claimed file, in file order.
    ///
    /// # Errors
    ///
    /// Same as the other detectors: only an unreachable root is an error. A
    /// file that cannot be read or parsed contributes nothing.
    pub fn scan(&self, request: &ScanRequest) -> Result<Vec<Component>, CoreError> {
        let files = collect_matching(request, claims)?;
        let mut components = Vec::new();
        for (index, path) in files.iter().enumerate() {
            if !crate::within_size_limit(path) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            let (format, named) = parse(path, &text);
            let display = if request.anonymize {
                PathBuf::from(format!("file-{ID_PREFIX}-{index:04}"))
            } else {
                path.clone()
            };
            let mut seen = BTreeSet::new();
            for package in named {
                let Some(library) =
                    pqc_rules::libraries::library(&package.ecosystem, &package.name)
                else {
                    continue;
                };
                if !seen.insert((package.name.clone(), package.version.clone())) {
                    continue;
                }
                components.push(component(
                    index,
                    format,
                    &display,
                    &package,
                    library.category,
                ));
            }
        }
        Ok(components)
    }
}

fn component(
    index: usize,
    format: &str,
    display: &Path,
    package: &Named,
    category: &str,
) -> Component {
    let readiness = pqc_rules::libraries::readiness(&package.ecosystem, &package.name)
        .map(|entry| Readiness {
            capability: entry.capability.to_owned(),
            since: entry.since.to_owned(),
            status: match package
                .version
                .as_deref()
                .and_then(|version| compare_versions(version, entry.since))
            {
                Some(Ordering::Less) => ReadinessStatus::Below,
                Some(_) => ReadinessStatus::AtOrAbove,
                None => ReadinessStatus::NotComparable,
            },
            statement: entry.statement.to_owned(),
            condition: entry.condition.map(str::to_owned),
            source: entry.source.to_owned(),
            published: entry.published.map(str::to_owned),
            retrieved: entry.retrieved.to_owned(),
        })
        .collect();
    let version = package.version.as_deref().unwrap_or("-");
    Component {
        id: FindingId::new(format!(
            "{ID_PREFIX}-{index:04}-{}-{}@{version}",
            package.ecosystem, package.name
        )),
        ecosystem: package.ecosystem.clone(),
        name: package.name.clone(),
        version: package.version.clone(),
        source_format: format.to_owned(),
        category: category.to_owned(),
        location: Location {
            path: display.to_path_buf(),
            line: package.line,
            column: None,
        },
        readiness,
    }
}

/// Dispatch on the file name. Returns the format label and the packages.
fn parse(path: &Path, text: &str) -> (&'static str, Vec<Named>) {
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default();
    match name {
        "Cargo.lock" => ("Cargo.lock", toml_packages(text, "cargo")),
        "poetry.lock" => ("poetry.lock", toml_packages(text, "pypi")),
        "package-lock.json" | "npm-shrinkwrap.json" => ("package-lock.json", npm_lock(text)),
        "yarn.lock" => ("yarn.lock", yarn_lock(text)),
        "pnpm-lock.yaml" => ("pnpm-lock.yaml", pnpm_lock(text)),
        "go.mod" => ("go.mod", go_mod(text)),
        "go.sum" => ("go.sum", go_sum(text)),
        "requirements.txt" => ("requirements.txt", requirements(text)),
        "Pipfile.lock" => ("Pipfile.lock", pipfile_lock(text)),
        "pom.xml" => ("pom.xml", pom(text)),
        "gradle.lockfile" | "buildscript-gradle.lockfile" => ("gradle.lockfile", gradle_lock(text)),
        _ => sbom(text),
    }
}

/// Value of a `key = "value"` line, as Cargo and Poetry write them.
fn toml_string<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.trim().strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    rest.strip_prefix('"')?.strip_suffix('"')
}

/// `[[package]]` tables of Cargo.lock and poetry.lock.
fn toml_packages(text: &str, ecosystem: &str) -> Vec<Named> {
    let mut out = Vec::new();
    let mut current: Option<(String, usize)> = None;
    let mut in_package = false;
    for (number, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[[package]]";
            current = None;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(name) = toml_string(trimmed, "name") {
            current = Some((name.to_owned(), number));
        } else if let Some(version) = toml_string(trimmed, "version") {
            if let Some((name, at)) = current.take() {
                out.push(Named::new(ecosystem, &name, Some(version), Some(at)));
            }
        }
    }
    out
}

/// npm lockfile v1 (`dependencies`) and v2/v3 (`packages`).
fn npm_lock(text: &str) -> Vec<Named> {
    let Ok(document) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(packages) = document
        .get("packages")
        .and_then(serde_json::Value::as_object)
    {
        for (key, value) in packages {
            // "node_modules/a/node_modules/@scope/b": the name follows the
            // last node_modules segment. The root package has an empty key.
            let Some(position) = key.rfind("node_modules/") else {
                continue;
            };
            let name = key
                .get(position + "node_modules/".len()..)
                .unwrap_or_default();
            let version = value.get("version").and_then(serde_json::Value::as_str);
            out.push(Named::new("npm", name, version, None));
        }
    } else if let Some(dependencies) = document.get("dependencies") {
        npm_v1(dependencies, &mut out);
    }
    out
}

fn npm_v1(dependencies: &serde_json::Value, out: &mut Vec<Named>) {
    let Some(map) = dependencies.as_object() else {
        return;
    };
    for (name, value) in map {
        let version = value.get("version").and_then(serde_json::Value::as_str);
        out.push(Named::new("npm", name, version, None));
        if let Some(nested) = value.get("dependencies") {
            npm_v1(nested, out);
        }
    }
}

/// Package name of an npm specifier `name@range`, scope included.
fn npm_name(spec: &str) -> &str {
    let spec = spec.trim().trim_matches('"');
    let search_from = usize::from(spec.starts_with('@'));
    match spec.get(search_from..).and_then(|rest| rest.find('@')) {
        Some(at) => spec.get(..at + search_from).unwrap_or(spec),
        None => spec,
    }
}

/// yarn.lock, classic (`version "1.0"`) and berry (`version: 1.0`).
fn yarn_lock(text: &str) -> Vec<Named> {
    let mut out = Vec::new();
    let mut current: Option<(String, usize)> = None;
    for (number, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            let header = line.trim_end().trim_end_matches(':');
            let first = header.split(',').next().unwrap_or_default();
            current = Some((npm_name(first).to_owned(), number));
            continue;
        }
        let trimmed = line.trim();
        let version = trimmed
            .strip_prefix("version ")
            .or_else(|| trimmed.strip_prefix("version:"))
            .map(|value| value.trim().trim_matches('"'));
        if let (Some(version), Some((name, at))) = (version, current.take()) {
            out.push(Named::new("npm", &name, Some(version), Some(at)));
        }
    }
    out
}

/// pnpm-lock.yaml `packages:` keys: `/name@1.0.0`, `/name/1.0.0` (v5) or
/// `name@1.0.0` (v9), quoted when scoped, with an optional peer suffix.
fn pnpm_lock(text: &str) -> Vec<Named> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for (number, line) in text.lines().enumerate() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        let Some(key) = line.strip_prefix("  ") else {
            continue;
        };
        if key.starts_with(' ') || !key.trim_end().ends_with(':') {
            continue;
        }
        let key = key
            .trim_end()
            .trim_end_matches(':')
            .trim_matches('\'')
            .trim_matches('"');
        let key = key.strip_prefix('/').unwrap_or(key);
        let key = key.split('(').next().unwrap_or(key);
        let name = if key.contains('@') && !key.starts_with('@') || key.matches('@').count() > 1 {
            npm_name(key)
        } else {
            // v5 form: name/version, the version after the last slash.
            key.rsplit_once('/').map_or(key, |(name, _)| name)
        };
        let version = key
            .get(name.len()..)
            .map(|rest| rest.trim_start_matches(['@', '/']));
        if let Some(version) = version.filter(|value| !value.is_empty()) {
            out.push(Named::new("npm", name, Some(version), Some(number)));
        }
    }
    out
}

/// go.mod: the `go` directive (minimum language version, which fixes the
/// standard library facts) and `require` lines.
fn go_mod(text: &str) -> Vec<Named> {
    let mut out = Vec::new();
    let mut in_require = false;
    for (number, raw) in text.lines().enumerate() {
        let line = raw.split("//").next().unwrap_or_default().trim();
        if in_require {
            if line == ")" {
                in_require = false;
            } else if let Some(named) = go_requirement(line, number) {
                out.push(named);
            }
            continue;
        }
        if let Some(version) = line.strip_prefix("go ") {
            out.push(Named::new("golang", "go", Some(version), Some(number)));
        } else if let Some(version) = line.strip_prefix("toolchain go") {
            // The toolchain directive names a Go release too (go1.24.2).
            out.push(Named::new("golang", "go", Some(version), Some(number)));
        } else if line == "require (" {
            in_require = true;
        } else if let Some(rest) = line.strip_prefix("require ") {
            out.extend(go_requirement(rest, number));
        }
    }
    out
}

fn go_requirement(line: &str, number: usize) -> Option<Named> {
    let mut parts = line.split_whitespace();
    let module = parts.next()?;
    let version = parts.next()?;
    Some(Named::new("golang", module, Some(version), Some(number)))
}

fn go_sum(text: &str) -> Vec<Named> {
    text.lines()
        .enumerate()
        .filter_map(|(number, line)| {
            let mut parts = line.split_whitespace();
            let module = parts.next()?;
            let version = parts.next()?.trim_end_matches("/go.mod");
            Some(Named::new("golang", module, Some(version), Some(number)))
        })
        .collect()
}

/// requirements.txt: `name==1.0` gives `1.0`; any other specifier is kept
/// verbatim (`>=46`) and is therefore never compared.
fn requirements(text: &str) -> Vec<Named> {
    let mut out = Vec::new();
    for (number, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default();
        let line = line.split(';').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with('-') || line.contains("://") {
            continue;
        }
        let end = line
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
            .unwrap_or(line.len());
        let name = line.get(..end).unwrap_or_default();
        let mut rest = line.get(end..).unwrap_or_default().trim();
        if rest.starts_with('[') {
            rest = rest.split_once(']').map_or("", |(_, after)| after.trim());
        }
        let version = rest.strip_prefix("==").map_or(rest, str::trim);
        out.push(Named::new(
            "pypi",
            &name.to_ascii_lowercase().replace('_', "-"),
            Some(version),
            Some(number),
        ));
    }
    out
}

fn pipfile_lock(text: &str) -> Vec<Named> {
    let Ok(document) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        let Some(map) = document.get(section).and_then(serde_json::Value::as_object) else {
            continue;
        };
        for (name, value) in map {
            let version = value
                .get("version")
                .and_then(serde_json::Value::as_str)
                .map(|spec| spec.strip_prefix("==").unwrap_or(spec));
            out.push(Named::new(
                "pypi",
                &name.to_ascii_lowercase(),
                version,
                None,
            ));
        }
    }
    out
}

/// Text of the first `<tag>...</tag>` inside `block`.
fn xml_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block.get(start..)?.find(&close)? + start;
    block.get(start..end).map(str::trim)
}

/// pom.xml `<dependency>` blocks. A `${property}` version is kept verbatim.
fn pom(text: &str) -> Vec<Named> {
    let mut out = Vec::new();
    let mut offset = 0;
    while let Some(start) = text
        .get(offset..)
        .and_then(|rest| rest.find("<dependency>"))
    {
        let start = offset + start;
        let Some(end) = text
            .get(start..)
            .and_then(|rest| rest.find("</dependency>"))
        else {
            break;
        };
        let end = start + end;
        let block = text.get(start..end).unwrap_or_default();
        if let (Some(group), Some(artifact)) =
            (xml_text(block, "groupId"), xml_text(block, "artifactId"))
        {
            let line = text
                .get(..start)
                .map_or(0, |before| before.matches('\n').count());
            out.push(Named::new(
                "maven",
                &format!("{group}:{artifact}"),
                xml_text(block, "version"),
                Some(line),
            ));
        }
        offset = end;
    }
    out
}

/// gradle.lockfile: `group:artifact:version=configurations`.
fn gradle_lock(text: &str) -> Vec<Named> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with('#'))
        .filter_map(|(number, line)| {
            let coordinates = line.split('=').next()?;
            let mut parts = coordinates.split(':');
            let group = parts.next()?;
            let artifact = parts.next()?;
            let version = parts.next()?;
            Some(Named::new(
                "maven",
                &format!("{group}:{artifact}"),
                Some(version),
                Some(number),
            ))
        })
        .collect()
}

/// Ecosystem and name from a package URL.
fn from_purl(purl: &str) -> Option<(String, String)> {
    let rest = purl.strip_prefix("pkg:")?;
    let (kind, path) = rest.split_once('/')?;
    let path = path.split(['@', '?', '#']).next()?.replace("%40", "@");
    let ecosystem = match kind {
        "cargo" => "cargo",
        "npm" => "npm",
        "pypi" => "pypi",
        "golang" => "golang",
        "maven" => "maven",
        "deb" | "rpm" | "apk" | "generic" | "conan" | "alpm" => "system",
        _ => return None,
    };
    let name = match ecosystem {
        "maven" => path.replacen('/', ":", 1),
        // Distribution purls carry the vendor as namespace: pkg:deb/debian/openssl.
        "system" => path.rsplit('/').next().unwrap_or_default().to_owned(),
        "pypi" => path.to_ascii_lowercase(),
        _ => path,
    };
    Some((ecosystem.to_owned(), name))
}

/// CycloneDX JSON (`components`, nested) or SPDX JSON (`packages`).
fn sbom(text: &str) -> (&'static str, Vec<Named>) {
    let Ok(document) = serde_json::from_str::<serde_json::Value>(text) else {
        return ("SBOM", Vec::new());
    };
    let mut out = Vec::new();
    if document
        .get("bomFormat")
        .and_then(serde_json::Value::as_str)
        == Some("CycloneDX")
    {
        if let Some(components) = document.get("components") {
            cyclonedx(components, &mut out);
        }
        return ("CycloneDX", out);
    }
    if document.get("spdxVersion").is_some() {
        for package in document
            .get("packages")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            let purl = package
                .get("externalRefs")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter(|reference| {
                    reference
                        .get("referenceType")
                        .and_then(serde_json::Value::as_str)
                        == Some("purl")
                })
                .find_map(|reference| reference.get("referenceLocator")?.as_str());
            let name = package.get("name").and_then(serde_json::Value::as_str);
            let version = package
                .get("versionInfo")
                .and_then(serde_json::Value::as_str);
            push_sbom_package(purl, name, version, &mut out);
        }
        return ("SPDX", out);
    }
    ("SBOM", out)
}

fn cyclonedx(components: &serde_json::Value, out: &mut Vec<Named>) {
    for component in components.as_array().into_iter().flatten() {
        let purl = component.get("purl").and_then(serde_json::Value::as_str);
        let name = component.get("name").and_then(serde_json::Value::as_str);
        let version = component.get("version").and_then(serde_json::Value::as_str);
        push_sbom_package(purl, name, version, out);
        if let Some(nested) = component.get("components") {
            cyclonedx(nested, out);
        }
    }
}

/// With a purl, its ecosystem decides; without one, only the system table is
/// consulted, because a bare name is ambiguous across ecosystems.
fn push_sbom_package(
    purl: Option<&str>,
    name: Option<&str>,
    version: Option<&str>,
    out: &mut Vec<Named>,
) {
    if let Some((ecosystem, purl_name)) = purl.and_then(from_purl) {
        out.push(Named::new(&ecosystem, &purl_name, version, None));
    } else if let Some(name) = name {
        out.push(Named::new("system", name, version, None));
    }
}

#[cfg(test)]
mod tests {
    use super::{claims, from_purl, npm_name, parse};
    use std::path::Path;

    fn names(file: &str, text: &str) -> Vec<(String, Option<String>)> {
        parse(Path::new(file), text)
            .1
            .into_iter()
            .map(|named| (named.name, named.version))
            .collect()
    }

    fn has(found: &[(String, Option<String>)], name: &str, version: &str) -> bool {
        found
            .iter()
            .any(|(n, v)| n == name && v.as_deref() == Some(version))
    }

    #[test]
    fn claims_lockfiles_by_exact_name_only() {
        assert!(claims(Path::new("a/Cargo.lock")));
        assert!(claims(Path::new("app.cdx.json")));
        assert!(!claims(Path::new("Gemfile.lock")));
        assert!(!claims(Path::new("notes.txt")));
    }

    #[test]
    fn npm_names_keep_their_scope() {
        assert_eq!(npm_name("@noble/hashes@^1.4.0"), "@noble/hashes");
        assert_eq!(npm_name("\"node-forge@^1.3.1\""), "node-forge");
        assert_eq!(npm_name("node-forge"), "node-forge");
    }

    #[test]
    fn a_version_range_is_kept_verbatim_and_not_rewritten() {
        let found = names(
            "requirements.txt",
            "cryptography>=46\npycryptodome==3.20.0 ; python_version > '3'\n# x\n-r other.txt\n",
        );
        assert!(has(&found, "cryptography", ">=46"), "{found:?}");
        assert!(has(&found, "pycryptodome", "3.20.0"), "{found:?}");
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn pnpm_keys_of_three_lockfile_versions() {
        let text = "lockfileVersion: '9.0'\npackages:\n  '@noble/post-quantum@0.2.1':\n    resolution: {}\n  /node-forge@1.3.1:\n    resolution: {}\n  /jose/4.15.4:\n    dev: false\n  elliptic@6.5.4(peer@1.0.0):\n    resolution: {}\n";
        let found = names("pnpm-lock.yaml", text);
        assert!(has(&found, "@noble/post-quantum", "0.2.1"), "{found:?}");
        assert!(has(&found, "node-forge", "1.3.1"), "{found:?}");
        assert!(has(&found, "jose", "4.15.4"), "{found:?}");
        assert!(has(&found, "elliptic", "6.5.4"), "{found:?}");
    }

    #[test]
    fn purls_map_to_ecosystems() {
        assert_eq!(
            from_purl("pkg:npm/%40noble/hashes@1.4.0"),
            Some(("npm".into(), "@noble/hashes".into()))
        );
        assert_eq!(
            from_purl("pkg:deb/debian/openssl@3.5.1-1?arch=amd64"),
            Some(("system".into(), "openssl".into()))
        );
        assert_eq!(
            from_purl("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80"),
            Some(("maven".into(), "org.bouncycastle:bcprov-jdk18on".into()))
        );
        assert_eq!(from_purl("pkg:gem/openssl@3.0"), None);
    }

    #[test]
    fn a_maven_property_is_not_resolved() {
        let text = "<project><dependencies><dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>${bc.version}</version>\n</dependency></dependencies></project>";
        let found = names("pom.xml", text);
        assert!(
            has(&found, "org.bouncycastle:bcprov-jdk18on", "${bc.version}"),
            "{found:?}"
        );
    }

    #[test]
    fn malformed_json_yields_nothing_rather_than_an_error() {
        assert!(names("package-lock.json", "{not json").is_empty());
        assert!(names("app.cdx.json", "[]").is_empty());
    }
}
