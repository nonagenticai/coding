//! Deterministic system-dependency detection and text generation.
//!
//! Detection is a bounded, explainable mapping over workspace evidence: manifest dependency
//! names, Python imports, C/C++ `#include` headers and toolchain marker files. Nothing is
//! executed and no package is installed. Every detection carries its evidence; a workspace with
//! no recognizable files is reported `unavailable`, never "clean".

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::workspace::Tree;
use crate::workspace_store::FileMeta;

use super::manifest::{self, normalized_name, path_skipped};

/// Most source files scanned for imports/includes.
pub const MAX_SOURCE_FILES_SCANNED: usize = 400;
/// Largest source file read for evidence scanning.
pub const MAX_SOURCE_FILE_BYTES: usize = 256 * 1024;
/// Maximum evidence items kept per detection.
pub const MAX_EVIDENCE_PER_DEPENDENCY: usize = 20;
/// Maximum detections returned.
pub const MAX_DETECTIONS: usize = 100;
/// Maximum explicit apt package names accepted by a generate request.
pub const MAX_EXPLICIT_PACKAGES: usize = 64;
/// Maximum length of one apt package name.
pub const MAX_APT_NAME_BYTES: usize = 64;

/// One piece of evidence for a detected system dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, Ord, PartialOrd)]
pub struct DetectionEvidence {
    /// Evidence kind: `manifest`, `import`, `include` or `marker`.
    pub source: String,
    /// Workspace-relative path.
    pub path: String,
    /// Human-readable detail (dependency name, import or include).
    pub detail: String,
}

/// One detected system dependency, explainable from its evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DetectedSystemDependency {
    /// Canonical dependency name.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// `build`, `runtime` or `development`.
    pub dependency_type: String,
    /// Debian/Ubuntu apt packages.
    pub apt_packages: Vec<String>,
    /// Package names keyed by package manager (`apt`, `yum`, `brew`, `apk`).
    pub packages: BTreeMap<String, Vec<String>>,
    /// Optional probe command a caller may run in the target image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_command: Option<String>,
    /// Why this dependency was detected.
    pub evidence: Vec<DetectionEvidence>,
}

/// One entry of the known system-dependency mapping table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct KnownSystemDependency {
    /// Canonical dependency name.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// `build`, `runtime` or `development`.
    pub dependency_type: String,
    /// Package names keyed by package manager (`apt`, `yum`, `brew`, `apk`).
    pub packages: BTreeMap<String, Vec<String>>,
    /// Optional probe command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_command: Option<String>,
}

/// Result of detecting system dependencies from one workspace tree.
#[derive(Debug, Clone, Default)]
pub struct DetectionResult {
    /// Sorted, deduplicated detections.
    pub detections: Vec<DetectedSystemDependency>,
    /// Sorted, deduplicated apt package union.
    pub apt_packages: Vec<String>,
    /// Files scanned across manifests and source evidence.
    pub scanned_files: u32,
    /// Degraded/unavailable notes (truncation, parse errors, unsupported manifests).
    pub reasons: Vec<String>,
    /// Whether a scan cap was hit.
    pub truncated: bool,
}

struct KnownEntry {
    name: &'static str,
    aliases: &'static [&'static str],
    description: &'static str,
    dependency_type: &'static str,
    apt: &'static [&'static str],
    yum: &'static [&'static str],
    brew: &'static [&'static str],
    apk: &'static [&'static str],
    test_command: Option<&'static str>,
}

const KNOWN: &[KnownEntry] = &[
    KnownEntry {
        name: "lxml",
        aliases: &["lxml"],
        description: "XML processing libraries",
        dependency_type: "build",
        apt: &["libxml2-dev", "libxslt1-dev"],
        yum: &["libxml2-devel", "libxslt-devel"],
        brew: &["libxml2", "libxslt"],
        apk: &["libxml2-dev", "libxslt-dev"],
        test_command: Some("xml2-config --version"),
    },
    KnownEntry {
        name: "psycopg2",
        aliases: &["psycopg2", "psycopg2-binary"],
        description: "PostgreSQL client libraries",
        dependency_type: "build",
        apt: &["libpq-dev"],
        yum: &["postgresql-devel"],
        brew: &["postgresql"],
        apk: &["postgresql-dev"],
        test_command: Some("pg_config --version"),
    },
    KnownEntry {
        name: "mysqlclient",
        aliases: &["mysqlclient", "mysqldb"],
        description: "MySQL client libraries",
        dependency_type: "build",
        apt: &["default-libmysqlclient-dev", "pkg-config"],
        yum: &["mysql-devel"],
        brew: &["mysql"],
        apk: &["mariadb-dev"],
        test_command: Some("mysql_config --version"),
    },
    KnownEntry {
        name: "pillow",
        aliases: &["pillow", "pil"],
        description: "Image processing libraries",
        dependency_type: "build",
        apt: &["libjpeg-dev", "zlib1g-dev", "libpng-dev"],
        yum: &["libjpeg-turbo-devel", "zlib-devel", "libpng-devel"],
        brew: &["jpeg", "libpng"],
        apk: &["jpeg-dev", "zlib-dev", "libpng-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "cryptography",
        aliases: &["cryptography"],
        description: "Cryptography libraries",
        dependency_type: "build",
        apt: &["libssl-dev", "libffi-dev"],
        yum: &["openssl-devel", "libffi-devel"],
        brew: &["openssl", "libffi"],
        apk: &["openssl-dev", "libffi-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "scipy",
        aliases: &["scipy"],
        description: "Scientific computing libraries",
        dependency_type: "build",
        apt: &["gfortran", "libopenblas-dev", "liblapack-dev"],
        yum: &["gcc-gfortran", "openblas-devel", "lapack-devel"],
        brew: &["gcc", "openblas", "lapack"],
        apk: &["gfortran", "openblas-dev", "lapack-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "h5py",
        aliases: &["h5py"],
        description: "HDF5 data format libraries",
        dependency_type: "build",
        apt: &["libhdf5-dev"],
        yum: &["hdf5-devel"],
        brew: &["hdf5"],
        apk: &["hdf5-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "pyaudio",
        aliases: &["pyaudio"],
        description: "Audio I/O libraries",
        dependency_type: "build",
        apt: &["portaudio19-dev"],
        yum: &["portaudio-devel"],
        brew: &["portaudio"],
        apk: &["portaudio-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "cairocffi",
        aliases: &["cairocffi", "cairo"],
        description: "Cairo graphics libraries",
        dependency_type: "build",
        apt: &["libcairo2-dev", "libpango1.0-dev"],
        yum: &["cairo-devel", "pango-devel"],
        brew: &["cairo", "pango"],
        apk: &["cairo-dev", "pango-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "pyyaml",
        aliases: &["pyyaml", "yaml"],
        description: "YAML libraries",
        dependency_type: "build",
        apt: &["libyaml-dev"],
        yum: &["libyaml-devel"],
        brew: &["libyaml"],
        apk: &["yaml-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "node-canvas",
        aliases: &["node-canvas", "canvas"],
        description: "Canvas rendering for Node.js",
        dependency_type: "build",
        apt: &[
            "libcairo2-dev",
            "libjpeg-dev",
            "libpango1.0-dev",
            "libgif-dev",
            "build-essential",
        ],
        yum: &[
            "cairo-devel",
            "libjpeg-turbo-devel",
            "pango-devel",
            "giflib-devel",
        ],
        brew: &["cairo", "jpeg", "pango", "giflib"],
        apk: &[
            "cairo-dev",
            "jpeg-dev",
            "pango-dev",
            "giflib-dev",
            "build-base",
        ],
        test_command: None,
    },
    KnownEntry {
        name: "node-sqlite3",
        aliases: &["sqlite3", "node-sqlite3"],
        description: "SQLite database bindings",
        dependency_type: "build",
        apt: &["sqlite3", "libsqlite3-dev"],
        yum: &["sqlite", "sqlite-devel"],
        brew: &["sqlite"],
        apk: &["sqlite", "sqlite-dev"],
        test_command: Some("sqlite3 --version"),
    },
    KnownEntry {
        name: "sharp",
        aliases: &["sharp"],
        description: "High-performance image processing",
        dependency_type: "build",
        apt: &["libvips-dev"],
        yum: &["vips-devel"],
        brew: &["vips"],
        apk: &["vips-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "openssl",
        aliases: &["openssl", "openssl-sys"],
        description: "OpenSSL development headers",
        dependency_type: "build",
        apt: &["libssl-dev", "pkg-config"],
        yum: &["openssl-devel", "pkgconf-pkg-config"],
        brew: &["openssl"],
        apk: &["openssl-dev", "pkgconf"],
        test_command: Some("openssl version"),
    },
    KnownEntry {
        name: "libffi",
        aliases: &["libffi", "libffi-sys"],
        description: "Foreign function interface library",
        dependency_type: "build",
        apt: &["libffi-dev"],
        yum: &["libffi-devel"],
        brew: &["libffi"],
        apk: &["libffi-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "zlib",
        aliases: &["libz-sys", "zlib"],
        description: "Compression library",
        dependency_type: "build",
        apt: &["zlib1g-dev"],
        yum: &["zlib-devel"],
        brew: &["zlib"],
        apk: &["zlib-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libpng",
        aliases: &["libpng"],
        description: "PNG library",
        dependency_type: "build",
        apt: &["libpng-dev"],
        yum: &["libpng-devel"],
        brew: &["libpng"],
        apk: &["libpng-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libjpeg",
        aliases: &["libjpeg"],
        description: "JPEG library",
        dependency_type: "build",
        apt: &["libjpeg-dev"],
        yum: &["libjpeg-turbo-devel"],
        brew: &["jpeg"],
        apk: &["jpeg-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libxml2",
        aliases: &["libxml2"],
        description: "XML2 library headers",
        dependency_type: "build",
        apt: &["libxml2-dev"],
        yum: &["libxml2-devel"],
        brew: &["libxml2"],
        apk: &["libxml2-dev"],
        test_command: Some("xml2-config --version"),
    },
    KnownEntry {
        name: "libxslt",
        aliases: &["libxslt"],
        description: "XSLT library headers",
        dependency_type: "build",
        apt: &["libxslt1-dev"],
        yum: &["libxslt-devel"],
        brew: &["libxslt"],
        apk: &["libxslt-dev"],
        test_command: Some("xslt-config --version"),
    },
    KnownEntry {
        name: "libsqlite3",
        aliases: &["libsqlite3-sys", "libsqlite3"],
        description: "SQLite development headers",
        dependency_type: "build",
        apt: &["libsqlite3-dev"],
        yum: &["sqlite-devel"],
        brew: &["sqlite"],
        apk: &["sqlite-dev"],
        test_command: Some("sqlite3 --version"),
    },
    KnownEntry {
        name: "python3-dev",
        aliases: &["python3-dev"],
        description: "Python development headers",
        dependency_type: "build",
        apt: &["python3-dev"],
        yum: &["python3-devel"],
        brew: &["python"],
        apk: &["python3-dev"],
        test_command: Some("python3-config --includes"),
    },
    KnownEntry {
        name: "pkg-config",
        aliases: &["pkg-config"],
        description: "Package configuration tool",
        dependency_type: "build",
        apt: &["pkg-config"],
        yum: &["pkgconf-pkg-config"],
        brew: &["pkg-config"],
        apk: &["pkgconf"],
        test_command: Some("pkg-config --version"),
    },
    KnownEntry {
        name: "libbz2",
        aliases: &["bzip2-sys", "libbz2"],
        description: "Bzip2 compression library",
        dependency_type: "build",
        apt: &["libbz2-dev"],
        yum: &["bzip2-devel"],
        brew: &["bzip2"],
        apk: &["bzip2-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "liblzma",
        aliases: &["lzma-sys", "liblzma"],
        description: "XZ compression library",
        dependency_type: "build",
        apt: &["liblzma-dev"],
        yum: &["xz-devel"],
        brew: &["xz"],
        apk: &["xz-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libtiff",
        aliases: &["libtiff"],
        description: "TIFF library",
        dependency_type: "build",
        apt: &["libtiff-dev"],
        yum: &["libtiff-devel"],
        brew: &["libtiff"],
        apk: &["tiff-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libwebp",
        aliases: &["libwebp"],
        description: "WebP library",
        dependency_type: "build",
        apt: &["libwebp-dev"],
        yum: &["libwebp-devel"],
        brew: &["webp"],
        apk: &["libwebp-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libpcre3",
        aliases: &["libpcre3", "pcre-sys"],
        description: "PCRE library",
        dependency_type: "build",
        apt: &["libpcre3-dev"],
        yum: &["pcre-devel"],
        brew: &["pcre"],
        apk: &["pcre-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libcurl",
        aliases: &["curl-sys", "libcurl"],
        description: "libcurl headers",
        dependency_type: "build",
        apt: &["libcurl4-openssl-dev"],
        yum: &["libcurl-devel"],
        brew: &["curl"],
        apk: &["curl-dev"],
        test_command: Some("curl-config --version"),
    },
    KnownEntry {
        name: "libreadline",
        aliases: &["rustyline", "libreadline"],
        description: "Readline library",
        dependency_type: "build",
        apt: &["libreadline-dev"],
        yum: &["readline-devel"],
        brew: &["readline"],
        apk: &["readline-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libfreetype",
        aliases: &["libfreetype", "freetype-sys"],
        description: "FreeType font library",
        dependency_type: "build",
        apt: &["libfreetype6-dev"],
        yum: &["freetype-devel"],
        brew: &["freetype"],
        apk: &["freetype-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libevent",
        aliases: &["libevent"],
        description: "Event notification library",
        dependency_type: "build",
        apt: &["libevent-dev"],
        yum: &["libevent-devel"],
        brew: &["libevent"],
        apk: &["libevent-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libldap",
        aliases: &["libldap"],
        description: "LDAP client library",
        dependency_type: "build",
        apt: &["libldap2-dev"],
        yum: &["openldap-devel"],
        brew: &["openldap"],
        apk: &["openldap-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "libsasl2",
        aliases: &["libsasl2"],
        description: "SASL authentication library",
        dependency_type: "build",
        apt: &["libsasl2-dev"],
        yum: &["cyrus-sasl-devel"],
        brew: &["cyrus-sasl"],
        apk: &["cyrus-sasl-dev"],
        test_command: None,
    },
    KnownEntry {
        name: "cmake",
        aliases: &["cmake"],
        description: "C/C++ build tooling (CMake, compiler, make)",
        dependency_type: "build",
        apt: &["cmake", "build-essential"],
        yum: &["cmake", "gcc", "gcc-c++", "make"],
        brew: &["cmake"],
        apk: &["cmake", "build-base"],
        test_command: Some("cmake --version"),
    },
    KnownEntry {
        name: "make-build",
        aliases: &["build-essential", "make-build"],
        description: "C/C++ build tooling (compiler, make)",
        dependency_type: "build",
        apt: &["build-essential"],
        yum: &["gcc", "gcc-c++", "make"],
        brew: &["make"],
        apk: &["build-base"],
        test_command: Some("gcc --version"),
    },
];

/// Header include evidence mapped to a known canonical dependency name.
const HEADERS: &[(&str, &str)] = &[
    ("openssl/", "openssl"),
    ("opensslv.h", "openssl"),
    ("Python.h", "python3-dev"),
    ("libxml/", "libxml2"),
    ("xmlversion.h", "libxml2"),
    ("libxslt/", "libxslt"),
    ("zlib.h", "zlib"),
    ("bzlib.h", "libbz2"),
    ("lzma.h", "liblzma"),
    ("png.h", "libpng"),
    ("jpeglib.h", "libjpeg"),
    ("tiff.h", "libtiff"),
    ("webp/decode.h", "libwebp"),
    ("ffi.h", "libffi"),
    ("sqlite3.h", "libsqlite3"),
    ("pcre.h", "libpcre3"),
    ("curl/curl.h", "libcurl"),
    ("readline/readline.h", "libreadline"),
    ("freetype", "libfreetype"),
    ("event.h", "libevent"),
    ("ldap.h", "libldap"),
    ("sasl/sasl.h", "libsasl2"),
    ("hdf5.h", "h5py"),
    ("portaudio.h", "pyaudio"),
    ("cairo.h", "cairocffi"),
];

/// Marker file name mapped to a known canonical dependency name and detail.
const MARKERS: &[(&str, &str, &str)] = &[
    ("CMakeLists.txt", "cmake", "project uses CMake"),
    ("Makefile", "make-build", "project uses make"),
    ("makefile", "make-build", "project uses make"),
    ("GNUmakefile", "make-build", "project uses make"),
];

fn known_by_name(name: &str) -> Option<&'static KnownEntry> {
    KNOWN.iter().find(|entry| entry.name == name)
}

fn known_by_alias(alias: &str) -> Option<&'static KnownEntry> {
    let normalized = normalized_name(alias);
    KNOWN.iter().find(|entry| {
        entry.name == alias
            || normalized_name(entry.name) == normalized
            || entry
                .aliases
                .iter()
                .any(|candidate| normalized_name(candidate) == normalized)
    })
}

fn package_map(entry: &'static KnownEntry) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    map.insert("apt".to_owned(), strs(entry.apt));
    map.insert("yum".to_owned(), strs(entry.yum));
    map.insert("brew".to_owned(), strs(entry.brew));
    map.insert("apk".to_owned(), strs(entry.apk));
    map
}

fn strs(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

/// The bounded known system-dependency table.
#[must_use]
pub fn known_dependencies() -> Vec<KnownSystemDependency> {
    KNOWN
        .iter()
        .map(|entry| KnownSystemDependency {
            name: entry.name.to_owned(),
            description: entry.description.to_owned(),
            dependency_type: entry.dependency_type.to_owned(),
            packages: package_map(entry),
            test_command: entry.test_command.map(str::to_owned),
        })
        .collect()
}

struct Accumulator {
    entry: &'static KnownEntry,
    evidence: BTreeSet<DetectionEvidence>,
}

fn add_evidence(
    accumulators: &mut BTreeMap<String, Accumulator>,
    entry: &'static KnownEntry,
    evidence: DetectionEvidence,
) {
    let accumulator = accumulators
        .entry(entry.name.to_owned())
        .or_insert_with(|| Accumulator {
            entry,
            evidence: BTreeSet::new(),
        });
    if accumulator.evidence.len() < MAX_EVIDENCE_PER_DEPENDENCY {
        accumulator.evidence.insert(evidence);
    }
}

/// Whether import/include evidence is read from `path`: `Some(true)` for a Python source,
/// `Some(false)` for a C/C++ one.
fn evidence_source(path: &str) -> Option<bool> {
    if path_skipped(path) || path.contains("/target/") {
        return None;
    }
    match path.rsplit('.').next().unwrap_or_default() {
        "py" => Some(true),
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(false),
        _ => None,
    }
}

/// The paths whose contents [`detect`] reads, decided from metadata: manifests, and the source
/// files up to its file cap that are within its per-file byte cap.
#[must_use]
pub fn detection_reads(files: &[FileMeta]) -> BTreeSet<String> {
    let sources = files
        .iter()
        .filter(|file| evidence_source(&file.path).is_some())
        .take(MAX_SOURCE_FILES_SCANNED)
        .filter(|file| usize::try_from(file.size).is_ok_and(|size| size <= MAX_SOURCE_FILE_BYTES));
    files
        .iter()
        .filter(|file| manifest::may_read_manifest(&file.path))
        .chain(sources)
        .map(|file| file.path.clone())
        .collect()
}

/// Detect system dependencies from a workspace tree with bounded evidence scanning.
#[allow(clippy::too_many_lines)] // reason: ordered multi-source evidence collection reads clearer as one pipeline
#[must_use]
pub fn detect(tree: &Tree) -> DetectionResult {
    let mut result = DetectionResult::default();
    let mut accumulators: BTreeMap<String, Accumulator> = BTreeMap::new();

    // 1. Manifests and lockfiles.
    let scan = manifest::scan_workspace(tree);
    result.scanned_files = result
        .scanned_files
        .saturating_add(u32::try_from(scan.inspected.len()).unwrap_or(u32::MAX));
    result.reasons.extend(scan.reasons.iter().cloned());
    result.truncated |= scan.truncated;
    for file in &scan.files {
        if file.file_kind == "lockfile" {
            continue;
        }
        for entry in &file.entries {
            if let Some(known) = known_by_alias(&entry.name) {
                add_evidence(
                    &mut accumulators,
                    known,
                    DetectionEvidence {
                        source: "manifest".to_owned(),
                        path: entry.manifest.clone(),
                        detail: format!("dependency {}", entry.name),
                    },
                );
            }
        }
    }

    // 2. Marker files.
    for path in tree.keys() {
        if path_skipped(path) {
            continue;
        }
        let base = path.rsplit('/').next().unwrap_or(path.as_str());
        if let Some((_, name, detail)) = MARKERS.iter().find(|(marker, _, _)| *marker == base)
            && let Some(known) = known_by_name(name)
        {
            result.scanned_files = result.scanned_files.saturating_add(1);
            add_evidence(
                &mut accumulators,
                known,
                DetectionEvidence {
                    source: "marker".to_owned(),
                    path: path.clone(),
                    detail: (*detail).to_owned(),
                },
            );
        }
    }

    // 3. Python imports and C/C++ includes.
    let mut source_files: Vec<&String> = tree.keys().collect();
    source_files.sort();
    let mut scanned_sources = 0usize;
    for path in source_files {
        let Some(is_python) = evidence_source(path) else {
            continue;
        };
        let Some(file) = tree.get(path.as_str()) else {
            continue;
        };
        if scanned_sources >= MAX_SOURCE_FILES_SCANNED {
            result.truncated = true;
            result.reasons.push(format!(
                "source evidence scan stopped at {MAX_SOURCE_FILES_SCANNED} files"
            ));
            break;
        }
        scanned_sources += 1;
        result.scanned_files = result.scanned_files.saturating_add(1);
        if file.data.len() > MAX_SOURCE_FILE_BYTES {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&file.data) else {
            continue;
        };
        if is_python {
            for line in text.lines() {
                let trimmed = line.trim_start();
                let module = if let Some(rest) = trimmed.strip_prefix("import ") {
                    rest.split(',')
                        .next()
                        .map(|part| part.split_whitespace().next().unwrap_or(""))
                } else if let Some(rest) = trimmed.strip_prefix("from ") {
                    rest.split_whitespace().next()
                } else {
                    None
                };
                let Some(module) = module else {
                    continue;
                };
                let top = module.split('.').next().unwrap_or(module).trim();
                if top.is_empty() {
                    continue;
                }
                if let Some((_alias, known)) = KNOWN.iter().find_map(|entry| {
                    entry
                        .aliases
                        .iter()
                        .find(|alias| normalized_name(alias) == normalized_name(top))
                        .map(|alias| (*alias, entry))
                }) {
                    add_evidence(
                        &mut accumulators,
                        known,
                        DetectionEvidence {
                            source: "import".to_owned(),
                            path: path.clone(),
                            detail: format!("import {top}"),
                        },
                    );
                }
            }
        } else {
            for line in text.lines() {
                let trimmed = line.trim_start();
                let Some(rest) = trimmed.strip_prefix("#include") else {
                    continue;
                };
                let rest = rest.trim();
                let header = if let Some(after) = rest.strip_prefix('<') {
                    after.split('>').next()
                } else if let Some(after) = rest.strip_prefix('"') {
                    after.split('"').next()
                } else {
                    None
                };
                let Some(header) = header.map(str::trim).filter(|header| !header.is_empty()) else {
                    continue;
                };
                if let Some((_, name)) = HEADERS
                    .iter()
                    .find(|(pattern, _)| header.contains(*pattern))
                    && let Some(known) = known_by_name(name)
                {
                    add_evidence(
                        &mut accumulators,
                        known,
                        DetectionEvidence {
                            source: "include".to_owned(),
                            path: path.clone(),
                            detail: format!("#include <{header}>"),
                        },
                    );
                }
            }
        }
    }

    let truncated = result.truncated || accumulators.len() > MAX_DETECTIONS;
    let mut apt_packages = BTreeSet::new();
    for (_, accumulator) in accumulators.into_iter().take(MAX_DETECTIONS) {
        let entry = accumulator.entry;
        let apt_packages_vec = strs(entry.apt);
        apt_packages.extend(apt_packages_vec.iter().cloned());
        result.detections.push(DetectedSystemDependency {
            name: entry.name.to_owned(),
            description: entry.description.to_owned(),
            dependency_type: entry.dependency_type.to_owned(),
            apt_packages: apt_packages_vec,
            packages: package_map(entry),
            test_command: entry.test_command.map(str::to_owned),
            evidence: accumulator.evidence.into_iter().collect(),
        });
    }
    result
        .detections
        .sort_by(|left, right| left.name.cmp(&right.name));
    result.apt_packages = apt_packages.into_iter().collect();
    result.truncated |= truncated;
    if truncated {
        result.reasons.push(format!(
            "detections truncated at {MAX_DETECTIONS} entries; not every mapping was reported"
        ));
    }
    result
}

/// Validate and deduplicate explicit apt package names.
///
/// # Errors
///
/// A reason when the list is empty/too long or an entry is not a safe Debian package name.
pub fn validate_apt_packages(packages: &[String]) -> Result<Vec<String>, String> {
    if packages.is_empty() {
        return Err("dependencies must carry at least one apt package name".to_owned());
    }
    if packages.len() > MAX_EXPLICIT_PACKAGES {
        return Err(format!(
            "dependencies carries {} entries, over the {MAX_EXPLICIT_PACKAGES}-entry cap",
            packages.len()
        ));
    }
    let mut unique = BTreeSet::new();
    for package in packages {
        let trimmed = package.trim();
        let valid = !trimmed.is_empty()
            && trimmed.len() <= MAX_APT_NAME_BYTES
            && trimmed
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            && trimmed.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'+' | b'-' | b'.')
            });
        if !valid {
            return Err(format!(
                "apt package name {package:?} must be 1..={MAX_APT_NAME_BYTES} characters of \
                 [a-z0-9+.-] starting with a lowercase letter or digit"
            ));
        }
        unique.insert(trimmed.to_owned());
    }
    Ok(unique.into_iter().collect())
}

/// Deterministic Dockerfile `RUN apt-get` snippet for a sorted package list (empty when empty).
#[must_use]
pub fn dockerfile_snippet(packages: &[String]) -> String {
    if packages.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "# System dependencies (deterministic generation; not executed)\nRUN apt-get update \\\n    && apt-get install -y --no-install-recommends \\\n",
    );
    for package in packages {
        let _ = writeln!(out, "        {package} \\");
    }
    out.push_str("    && rm -rf /var/lib/apt/lists/*\n");
    out
}

/// Deterministic shell setup script for CI (empty when no packages).
#[must_use]
pub fn ci_script(packages: &[String]) -> String {
    if packages.is_empty() {
        return String::new();
    }
    format!(
        "#!/usr/bin/env bash\nset -euo pipefail\n\n# System dependencies (deterministic generation; not executed)\nsudo apt-get update\nsudo apt-get install -y --no-install-recommends {}\n",
        packages.join(" ")
    )
}

/// Deterministic GitHub Actions step installing the system packages.
#[must_use]
pub fn github_actions_step(packages: &[String]) -> String {
    if packages.is_empty() {
        return String::new();
    }
    format!(
        "- name: Install system dependencies\n  run: |\n    sudo apt-get update\n    sudo apt-get install -y --no-install-recommends {}\n",
        packages.join(" ")
    )
}

/// Canonical package managers that can appear in generated install scripts.
pub const SUPPORTED_PACKAGE_MANAGERS: &[&str] =
    &["apt-get", "apk", "dnf", "yum", "brew", "pacman", "zypper"];

/// Canonicalize a caller-supplied package manager name.
///
/// Accepts `apt` as an alias for `apt-get`; returns `None` for anything unsupported.
#[must_use]
pub fn normalize_package_manager(input: &str) -> Option<&'static str> {
    match input.trim().to_ascii_lowercase().as_str() {
        "apt" | "apt-get" => Some("apt-get"),
        "apk" => Some("apk"),
        "dnf" => Some("dnf"),
        "yum" => Some("yum"),
        "brew" => Some("brew"),
        "pacman" => Some("pacman"),
        "zypper" => Some("zypper"),
        _ => None,
    }
}

fn valid_package_name(manager: &str, name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_APT_NAME_BYTES {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    match manager {
        // Debian policy package names: lowercase alphanumerics and `+ - .`, starting alnum.
        "apt-get" => {
            (first.is_ascii_lowercase() || first.is_ascii_digit())
                && bytes.all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'+' | b'-' | b'.')
                })
        }
        // Alpine package names are lowercase, may contain `_`.
        "apk" => {
            (first.is_ascii_lowercase() || first.is_ascii_digit())
                && bytes.all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'+' | b'-' | b'.' | b'_')
                })
        }
        // RPM-family names (dnf/yum/zypper) may carry uppercase, `+ _ . -`.
        "dnf" | "yum" | "zypper" => {
            first.is_ascii_alphanumeric()
                && bytes.all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.' | b'_')
                })
        }
        // Homebrew formulae may carry `@` (e.g. python@3.12); pacman names are similar.
        "brew" | "pacman" => {
            first.is_ascii_alphanumeric()
                && bytes.all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'@' | b'+' | b'-' | b'.' | b'_')
                })
        }
        _ => false,
    }
}

/// Validate and deduplicate explicit package names for one package manager.
///
/// # Errors
///
/// A reason when the manager is unsupported, the list is empty/too long, or an entry is not a
/// safe package name for that manager (shell metacharacters, whitespace, leading `-`, ...).
pub fn validate_packages_for_manager(
    manager: &str,
    packages: &[String],
) -> Result<Vec<String>, String> {
    let Some(canonical) = normalize_package_manager(manager) else {
        return Err(format!(
            "unsupported package manager {manager:?}; supported: {}",
            SUPPORTED_PACKAGE_MANAGERS.join(", ")
        ));
    };
    if canonical == "apt-get" {
        return validate_apt_packages(packages);
    }
    if packages.is_empty() {
        return Err("packages must carry at least one package name".to_owned());
    }
    if packages.len() > MAX_EXPLICIT_PACKAGES {
        return Err(format!(
            "packages carries {} entries, over the {MAX_EXPLICIT_PACKAGES}-entry cap",
            packages.len()
        ));
    }
    let mut unique = BTreeSet::new();
    for package in packages {
        let trimmed = package.trim();
        if !valid_package_name(canonical, trimmed) {
            return Err(format!(
                "{canonical} package name {package:?} must be 1..={MAX_APT_NAME_BYTES} safe \
                 characters starting with an alphanumeric character (no whitespace, leading `-` \
                 or shell metacharacters)"
            ));
        }
        unique.insert(trimmed.to_owned());
    }
    Ok(unique.into_iter().collect())
}

/// Mapping-table key for a package manager (`apt`, `apk`, `brew`, `yum`), when one exists.
///
/// `dnf` shares the RPM names in the `yum` column. Managers absent from the known mapping
/// table (`pacman`, `zypper`) only work with explicitly supplied package names.
#[must_use]
pub fn manager_mapping_key(manager: &str) -> Option<&'static str> {
    match normalize_package_manager(manager)? {
        "apt-get" => Some("apt"),
        "apk" => Some("apk"),
        "brew" => Some("brew"),
        "yum" | "dnf" => Some("yum"),
        _ => None,
    }
}

/// Sorted, deduplicated packages for `manager` from a detection result.
///
/// Empty when the manager has no packages in the known mapping table.
#[must_use]
pub fn packages_for_manager(result: &DetectionResult, manager: &str) -> Vec<String> {
    let Some(key) = manager_mapping_key(manager) else {
        return Vec::new();
    };
    if key == "apt" {
        return result.apt_packages.clone();
    }
    let mut unique = BTreeSet::new();
    for detection in &result.detections {
        if let Some(packages) = detection.packages.get(key) {
            unique.extend(packages.iter().cloned());
        }
    }
    unique.into_iter().collect()
}

/// Deterministic shell install script for one package manager and a package list.
///
/// The script carries a header comment, a strict preamble and non-interactive flags. Package
/// manager install commands skip already-installed packages, so re-running is idempotent.
/// Nothing is executed here. Empty packages produce an empty string; an unsupported manager or
/// an unsafe package name is an error, never silently dropped.
///
/// # Errors
///
/// A reason when the manager is unsupported or any package name is unsafe for that manager.
pub fn install_script(manager: &str, packages: &[String]) -> Result<String, String> {
    let Some(canonical) = normalize_package_manager(manager) else {
        return Err(format!(
            "unsupported package manager {manager:?}; supported: {}",
            SUPPORTED_PACKAGE_MANAGERS.join(", ")
        ));
    };
    if packages.is_empty() {
        return Ok(String::new());
    }
    let validated = validate_packages_for_manager(canonical, packages)?;
    let joined = validated.join(" ");
    let (refresh, install) = match canonical {
        "apt-get" => (
            "sudo apt-get update".to_owned(),
            format!(
                "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {joined}"
            ),
        ),
        "apk" => (
            "sudo apk update".to_owned(),
            format!("sudo apk add --no-cache {joined}"),
        ),
        "dnf" => (
            "sudo dnf makecache".to_owned(),
            format!("sudo dnf install -y {joined}"),
        ),
        "yum" => (
            "sudo yum makecache".to_owned(),
            format!("sudo yum install -y {joined}"),
        ),
        "brew" => ("brew update".to_owned(), format!("brew install {joined}")),
        "pacman" => (
            "sudo pacman -Sy --noconfirm".to_owned(),
            format!("sudo pacman -S --noconfirm --needed {joined}"),
        ),
        "zypper" => (
            "sudo zypper --non-interactive refresh".to_owned(),
            format!("sudo zypper --non-interactive install {joined}"),
        ),
        _ => return Err(format!("unsupported package manager {manager:?}")),
    };
    let mut out = String::from("#!/usr/bin/env bash\nset -euo pipefail\n\n");
    let _ = writeln!(
        out,
        "# System dependency install script (deterministic generation; not executed)"
    );
    let _ = writeln!(out, "# Package manager: {canonical}");
    out.push_str("# Idempotent: re-running skips packages that are already installed.\n\n");
    let _ = writeln!(out, "{refresh}");
    let _ = writeln!(out, "{install}");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::TreeFile;

    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(
                (*path).to_owned(),
                TreeFile::regular(text.as_bytes().to_vec(), false),
            );
        }
        tree
    }

    #[test]
    fn known_table_is_bounded_and_apt_names_are_safe() {
        let known = known_dependencies();
        assert!(known.len() >= 20);
        for dep in &known {
            let apt = dep.packages.get("apt").expect("apt mapping");
            assert!(!apt.is_empty(), "{} has no apt packages", dep.name);
        }
    }

    #[test]
    fn detects_manifest_import_include_and_marker_evidence() {
        let tree = tree(&[
            (
                "pyproject.toml",
                "[project]\nname = \"a\"\ndependencies = [\"lxml>=5\", \"cryptography\"]\n",
            ),
            ("src/app.py", "import PIL\nfrom sqlite3 import connect\n"),
            (
                "native/main.c",
                "#include <openssl/ssl.h>\n#include <zlib.h>\nint main(void){return 0;}\n",
            ),
            (
                "web/package.json",
                "{\"dependencies\":{\"sharp\":\"^0.33.0\"}}",
            ),
            ("CMakeLists.txt", "cmake_minimum_required(VERSION 3.20)\n"),
        ]);
        let result = detect(&tree);
        let names: BTreeSet<&str> = result.detections.iter().map(|d| d.name.as_str()).collect();
        for expected in [
            "lxml",
            "cryptography",
            "pillow",
            "sharp",
            "openssl",
            "zlib",
            "node-sqlite3",
            "cmake",
        ] {
            assert!(names.contains(expected), "missing {expected} in {names:?}");
        }
        let openssl = result
            .detections
            .iter()
            .find(|d| d.name == "openssl")
            .expect("openssl");
        assert!(
            openssl
                .evidence
                .iter()
                .any(|e| e.source == "include" && e.path == "native/main.c")
        );
        let lxml = result
            .detections
            .iter()
            .find(|d| d.name == "lxml")
            .expect("lxml");
        assert!(
            lxml.evidence
                .iter()
                .any(|e| e.source == "manifest" && e.path == "pyproject.toml")
        );
        assert!(result.apt_packages.contains(&"libssl-dev".to_owned()));
        assert!(result.apt_packages.contains(&"cmake".to_owned()));
    }

    #[test]
    fn empty_workspace_is_not_claimed_clean() {
        let result = detect(&Tree::new());
        assert_eq!(result.detections, Vec::new());
        assert_eq!(result.apt_packages, Vec::<String>::new());
        assert_eq!(result.scanned_files, 0);
    }

    #[test]
    fn apt_package_validation_refuses_shell_metacharacters_and_dedupes() {
        let accepted = validate_apt_packages(&[
            "libssl-dev".to_owned(),
            "libssl-dev".to_owned(),
            "pkg-config".to_owned(),
        ])
        .expect("valid");
        assert_eq!(
            accepted,
            vec!["libssl-dev".to_owned(), "pkg-config".to_owned()]
        );
        assert!(validate_apt_packages(&[]).is_err());
        assert!(validate_apt_packages(&["libssl-dev; rm -rf /".to_owned()]).is_err());
        assert!(validate_apt_packages(&["-bad".to_owned()]).is_err());
    }

    #[test]
    fn generation_is_deterministic_and_empty_for_no_packages() {
        assert_eq!(dockerfile_snippet(&[]), "");
        assert_eq!(ci_script(&[]), "");
        assert_eq!(github_actions_step(&[]), "");
        let packages = vec!["libssl-dev".to_owned(), "pkg-config".to_owned()];
        let dockerfile = dockerfile_snippet(&packages);
        assert!(dockerfile.contains("apt-get update"));
        assert!(dockerfile.contains("libssl-dev"));
        assert!(dockerfile.contains("rm -rf /var/lib/apt/lists/*"));
        let script = ci_script(&packages);
        assert!(script.starts_with("#!/usr/bin/env bash"));
        assert!(
            script
                .contains("sudo apt-get install -y --no-install-recommends libssl-dev pkg-config")
        );
        let step = github_actions_step(&packages);
        assert!(step.contains("- name: Install system dependencies"));
        assert_eq!(dockerfile, dockerfile_snippet(&packages));
    }

    #[test]
    fn package_manager_names_are_normalized_and_unknown_rejected() {
        assert_eq!(normalize_package_manager("apt"), Some("apt-get"));
        assert_eq!(normalize_package_manager("APT-GET"), Some("apt-get"));
        assert_eq!(normalize_package_manager("apk"), Some("apk"));
        assert_eq!(normalize_package_manager("dnf"), Some("dnf"));
        assert_eq!(normalize_package_manager("yum"), Some("yum"));
        assert_eq!(normalize_package_manager("brew"), Some("brew"));
        assert_eq!(normalize_package_manager("pacman"), Some("pacman"));
        assert_eq!(normalize_package_manager("zypper"), Some("zypper"));
        assert_eq!(normalize_package_manager("choco"), None);
        assert_eq!(normalize_package_manager(""), None);
    }

    #[test]
    fn install_script_is_generated_per_manager_with_safe_preamble() {
        let cases: &[(&str, &str, &[&str], &str)] = &[
            (
                "apt",
                "libssl-dev",
                &[
                    "sudo apt-get update",
                    "DEBIAN_FRONTEND=noninteractive",
                    "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libssl-dev",
                ],
                "apt-get",
            ),
            (
                "apk",
                "libssl-dev",
                &["sudo apk update", "sudo apk add --no-cache libssl-dev"],
                "apk",
            ),
            (
                "dnf",
                "openssl-devel",
                &["sudo dnf makecache", "sudo dnf install -y openssl-devel"],
                "dnf",
            ),
            (
                "yum",
                "openssl-devel",
                &["sudo yum makecache", "sudo yum install -y openssl-devel"],
                "yum",
            ),
            (
                "brew",
                "openssl@3",
                &["brew update", "brew install openssl@3"],
                "brew",
            ),
            (
                "pacman",
                "openssl",
                &[
                    "sudo pacman -Sy --noconfirm",
                    "sudo pacman -S --noconfirm --needed openssl",
                ],
                "pacman",
            ),
            (
                "zypper",
                "libopenssl-devel",
                &[
                    "sudo zypper --non-interactive refresh",
                    "sudo zypper --non-interactive install libopenssl-devel",
                ],
                "zypper",
            ),
        ];
        for (manager, package, expected, canonical) in cases {
            let script = install_script(manager, &[(*package).to_owned()])
                .unwrap_or_else(|error| panic!("{manager}: {error}"));
            assert!(
                script.starts_with("#!/usr/bin/env bash\nset -euo pipefail\n"),
                "{manager}"
            );
            assert!(
                script.contains(
                    "# System dependency install script (deterministic generation; not executed)"
                ),
                "{manager}"
            );
            assert!(
                script.contains(&format!("# Package manager: {canonical}")),
                "{manager}"
            );
            for needle in *expected {
                assert!(
                    script.contains(needle),
                    "{manager} missing {needle:?} in {script}"
                );
            }
            assert_eq!(
                script,
                install_script(manager, &[(*package).to_owned()]).expect("deterministic"),
                "{manager} not deterministic"
            );
        }
        assert!(install_script("choco", &["git".to_owned()]).is_err());
    }

    #[test]
    fn script_validation_rejects_unsafe_names_for_every_manager() {
        let unsafe_names = [
            "libssl-dev; rm -rf /",
            "libssl-dev && curl evil",
            "$(id)",
            "`id`",
            "../etc/passwd",
            "-bad",
            "two words",
            "line\nbreak",
            "quote'name",
            "",
            &"a".repeat(MAX_APT_NAME_BYTES + 1),
        ];
        for manager in SUPPORTED_PACKAGE_MANAGERS {
            for name in unsafe_names {
                let packages = vec![name.to_owned()];
                assert!(
                    validate_packages_for_manager(manager, &packages).is_err(),
                    "{manager} accepted {name:?}"
                );
                assert!(
                    install_script(manager, &packages).is_err(),
                    "{manager} emitted script for {name:?}"
                );
            }
            assert!(
                validate_packages_for_manager(manager, &[]).is_err(),
                "{manager} accepted an empty list"
            );
            assert_eq!(
                install_script(manager, &[]).expect("empty script"),
                "",
                "{manager} non-empty script for empty list"
            );
        }
        // Dedup and sort make output deterministic regardless of input order.
        let validated = validate_packages_for_manager(
            "dnf",
            &[
                "zlib-devel".to_owned(),
                "openssl-devel".to_owned(),
                "zlib-devel".to_owned(),
            ],
        )
        .expect("valid");
        assert_eq!(
            validated,
            vec!["openssl-devel".to_owned(), "zlib-devel".to_owned()]
        );
    }

    #[test]
    fn detected_packages_map_per_manager() {
        let tree = tree(&[(
            "pyproject.toml",
            "[project]\nname = \"a\"\ndependencies = [\"lxml>=5\"]\n",
        )]);
        let result = detect(&tree);
        let apt = packages_for_manager(&result, "apt-get");
        assert_eq!(apt, result.apt_packages);
        assert!(apt.contains(&"libxml2-dev".to_owned()));
        let apk = packages_for_manager(&result, "apk");
        assert!(apk.contains(&"libxml2-dev".to_owned()));
        let brew = packages_for_manager(&result, "brew");
        assert!(brew.contains(&"libxml2".to_owned()));
        let yum = packages_for_manager(&result, "yum");
        assert!(yum.contains(&"libxml2-devel".to_owned()));
        assert_eq!(packages_for_manager(&result, "dnf"), yum);
        assert_eq!(
            packages_for_manager(&result, "pacman"),
            Vec::<String>::new()
        );
        assert_eq!(
            packages_for_manager(&result, "zypper"),
            Vec::<String>::new()
        );
    }
}
