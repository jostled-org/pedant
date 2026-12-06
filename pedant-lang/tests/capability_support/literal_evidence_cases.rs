//! What a string-literal finding states: where the literal opens, the text it
//! holds, and how much of a secret its evidence shows.
//!
//! Literal scanning runs after either tier, so every case here holds in every
//! configuration: the answer cannot depend on which grammar this build links.

use pedant_types::{Capability, CapabilityFinding, FindingOrigin, Language};

use crate::language_probe::findings_for;

/// A private key in a literal that spans three lines.
///
/// The body line is what evidence must never show: it is the key itself.
const PEM_BODY: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";

/// A Go raw string whose PEM block opens on line 3, column 11.
const GO_PEM_SOURCE: &str = concat!(
    "package main\n",                                         // 1
    "\n",                                                     // 2
    "var pem = `-----BEGIN PRIVATE KEY-----\n",               // 3
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n", // 4
    "-----END PRIVATE KEY-----`\n",                           // 5
);

/// A JavaScript template literal whose PEM block opens on line 2, column 13.
const JS_PEM_SOURCE: &str = concat!(
    "const banner = 1;\n",                                    // 1
    "const pem = `-----BEGIN PRIVATE KEY-----\n",             // 2
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n", // 3
    "-----END PRIVATE KEY-----`;\n",                          // 4
);

/// One fixture: its source, where it lives, and the language it is read as.
type Fixture = (&'static str, &'static str, Language);

/// One row per fixture: its path and what each matching finding states.
type PathRows<T> = Box<[(&'static str, Box<[T]>)]>;

/// The string-literal findings one source reports for one capability.
fn literal_findings(
    source: &str,
    path: &str,
    language: Language,
    capability: Capability,
) -> Box<[CapabilityFinding]> {
    findings_for(source, path, language)
        .iter()
        .filter(|finding| {
            finding.capability == capability && finding.origin == Some(FindingOrigin::StringLiteral)
        })
        .cloned()
        .collect()
}

/// What `project` reads from each fixture's string-literal findings for one
/// capability, row by row, so one comparison judges every reader at once.
fn per_fixture<T>(
    fixtures: &[Fixture],
    capability: Capability,
    project: fn(&CapabilityFinding) -> T,
) -> PathRows<T> {
    fixtures
        .iter()
        .map(|&(source, path, language)| {
            let values = literal_findings(source, path, language, capability)
                .iter()
                .map(project)
                .collect();
            (path, values)
        })
        .collect()
}

/// A literal that spans lines is reported where it opens: the line and the
/// column of its opening backtick, not the line it closes on.
#[test]
fn multiline_backtick_literal_is_reported_where_it_opens() {
    let fixtures: [Fixture; 2] = [
        (GO_PEM_SOURCE, "key.go", Language::Go),
        (JS_PEM_SOURCE, "key.js", Language::JavaScript),
    ];
    let actual = per_fixture(&fixtures, Capability::Crypto, |finding| {
        (finding.location.line, finding.location.column)
    });
    let expected: PathRows<(usize, usize)> = Box::new([
        ("key.go", Box::new([(3, 11)])),
        ("key.js", Box::new([(2, 13)])),
    ]);
    assert_eq!(
        actual, expected,
        "each PEM literal must be reported at its opening backtick"
    );
}

/// Literal evidence is the text the source holds, so a non-ASCII endpoint
/// reads back as written through every literal reader: a quoted string, a
/// JavaScript template, and a Go raw string.
#[test]
fn non_ascii_literal_evidence_keeps_its_text() {
    const ENDPOINT: &str = "https://例え.jp/api";
    let fixtures: [Fixture; 3] = [
        (
            "url = \"https://例え.jp/api\"\n",
            "url.py",
            Language::Python,
        ),
        (
            "const url = `https://例え.jp/api`;\n",
            "url.js",
            Language::JavaScript,
        ),
        (
            "package main\n\nvar url = `https://例え.jp/api`\n",
            "url.go",
            Language::Go,
        ),
    ];
    let actual = per_fixture(&fixtures, Capability::Network, |finding| {
        Box::<str>::from(&*finding.evidence)
    });
    let expected: PathRows<Box<str>> = fixtures
        .iter()
        .map(|&(_, path, _)| (path, Box::from([Box::from(ENDPOINT)])))
        .collect();
    assert_eq!(
        actual, expected,
        "endpoint evidence must be the literal's own text in every reader"
    );
}

/// A PEM private key is key material, so its evidence names the block but
/// never carries the key body.
#[test]
fn pem_private_key_evidence_hides_the_key_body() {
    let findings = literal_findings(GO_PEM_SOURCE, "key.go", Language::Go, Capability::Crypto);
    assert!(
        !findings.is_empty(),
        "the PEM literal must report a Crypto finding for this case to judge"
    );
    for finding in findings.iter() {
        assert!(
            finding.evidence.starts_with("-----BEGIN "),
            "evidence must still name the PEM block, got {:?}",
            finding.evidence
        );
        assert!(
            !finding.evidence.contains(PEM_BODY),
            "evidence must not carry the private key body, got {:?}",
            finding.evidence
        );
    }
}

/// Truncated key evidence shows at most the last four characters after its
/// ellipsis, whatever bytes those characters take.
///
/// `ed25519:` and nine four-byte characters is 17 characters in 44 bytes:
/// over the 40-byte threshold, yet short enough in characters that a count
/// mixing bytes and characters finds no tail to cut and repeats the whole value
/// after the ellipsis.
#[test]
fn truncated_key_evidence_keeps_a_four_character_tail() {
    let source = "key = \"ed25519:🔑🔑🔑🔑🔑🔑🔑🔑🔑\"\n";
    let findings = literal_findings(source, "key.py", Language::Python, Capability::Crypto);
    assert!(
        !findings.is_empty(),
        "the ed25519 literal must report a Crypto finding for this case to judge"
    );
    for finding in findings.iter() {
        let evidence = &*finding.evidence;
        assert!(
            evidence.starts_with("ed25519:"),
            "evidence must keep the key's prefix, got {evidence:?}"
        );
        let tail = evidence.split_once('…').map(|(_, tail)| tail);
        assert!(
            tail.is_none_or(|tail| tail.chars().count() <= 4),
            "evidence after the ellipsis must be at most four characters, got {evidence:?}"
        );
    }
}

/// A Python source whose PEM block sits in a triple-quoted string, after a
/// docstring with an apostrophe, and before an endpoint on line 5.
///
/// `QUOTE` is replaced by `'''` or `"""`: both open a string that may span
/// lines, and a quote of the other kind inside it closes nothing.
const PY_TRIPLE_TEMPLATE: &str = concat!(
    "\"\"\"Module doc: don't \"panic\".\"\"\"\n", // 1
    "pem = QUOTE-----BEGIN PRIVATE KEY-----\n",   // 2
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n", // 3
    "-----END PRIVATE KEY-----QUOTE\n",           // 4
    "url = \"https://example.com/api\"\n",        // 5
);

/// A triple-quoted Python string is a literal like any other: it is reported
/// where it opens, its evidence hides the key body, and a literal after it
/// keeps its own line.
#[test]
fn python_triple_quoted_literal_is_scanned() {
    for quote in ["'''", "\"\"\""] {
        let source = PY_TRIPLE_TEMPLATE.replace("QUOTE", quote);
        let findings = findings_for(&source, "key.py", Language::Python);
        let literals: Box<[(Capability, usize, usize)]> = findings
            .iter()
            .filter(|finding| finding.origin == Some(FindingOrigin::StringLiteral))
            .map(|finding| {
                (
                    finding.capability,
                    finding.location.line,
                    finding.location.column,
                )
            })
            .collect();
        assert_eq!(
            &*literals,
            &[(Capability::Crypto, 2, 7), (Capability::Network, 5, 7)],
            "{quote}: the PEM literal opens at (2, 7) and the endpoint at (5, 7)"
        );
        let crypto = findings
            .iter()
            .find(|finding| finding.capability == Capability::Crypto);
        assert!(
            crypto.is_some_and(|finding| finding.evidence.starts_with("-----BEGIN ")
                && !finding.evidence.contains(PEM_BODY)),
            "{quote}: evidence must name the block and hide the key body, got {crypto:?}"
        );
    }
}

/// An escape that drops a multi-byte character leaves the text on both sides
/// of it intact, so the literal still decodes as the source wrote it.
#[test]
fn escaped_multi_byte_character_keeps_the_literal_text() {
    let fixtures: [Fixture; 3] = [
        (
            "url = \"https://例\\えx.jp/api\"\n",
            "url.py",
            Language::Python,
        ),
        (
            "const url = `https://例\\えx.jp/api`;\n",
            "url.js",
            Language::JavaScript,
        ),
        (
            "package main\n\nvar url = \"https://例\\えx.jp/api\"\n",
            "url.go",
            Language::Go,
        ),
    ];
    let actual = per_fixture(&fixtures, Capability::Network, |finding| {
        let evidence = &*finding.evidence;
        evidence.starts_with("https://例") && evidence.ends_with("x.jp/api")
    });
    let expected: PathRows<bool> = fixtures
        .iter()
        .map(|&(_, path, _)| (path, Box::from([true])))
        .collect();
    assert_eq!(
        actual, expected,
        "each reader must report one endpoint that keeps the text around the escape"
    );
}

/// The 40-character threshold and the cut points count characters, never
/// bytes: 40 multi-byte characters show whole, and 41 show 16, the `…`
/// ellipsis pedant-core also writes, and the last 4.
#[test]
fn key_evidence_threshold_counts_characters() {
    let key = |count: usize| format!("ed25519:{}", "é".repeat(count - 8));
    let evidence = |value: &str| -> Box<[Box<str>]> {
        let source = format!("key = \"{value}\"\n");
        literal_findings(&source, "key.py", Language::Python, Capability::Crypto)
            .iter()
            .map(|finding| Box::from(&*finding.evidence))
            .collect()
    };
    let forty = key(40);
    assert_eq!(
        evidence(&forty),
        Box::from([Box::from(forty.as_str())]),
        "a 40-character key shows whole, whatever its byte length"
    );
    let forty_one = key(41);
    let truncated = format!("ed25519:{}…éééé", "é".repeat(8));
    assert_eq!(
        evidence(&forty_one),
        Box::from([truncated.into_boxed_str()]),
        "a 41-character key shows its first 16 and last 4 characters"
    );
}

/// A backslash before a newline continues a quoted literal on the next line,
/// so the scan counts that newline and a later literal keeps its own line.
#[test]
fn escaped_newline_keeps_later_literal_lines() {
    let fixtures: [Fixture; 2] = [
        (
            "x = \"a\\\nb\"\nurl = \"https://example.com/api\"\n",
            "url.py",
            Language::Python,
        ),
        (
            "let x = \"a\\\nb\";\nlet url = \"https://example.com/api\";\n",
            "url.js",
            Language::JavaScript,
        ),
    ];
    let actual = per_fixture(&fixtures, Capability::Network, |finding| {
        (finding.location.line, finding.location.column)
    });
    let expected: PathRows<(usize, usize)> = Box::new([
        ("url.py", Box::new([(3, 7)])),
        ("url.js", Box::new([(3, 11)])),
    ]);
    assert_eq!(
        actual, expected,
        "the endpoint after a continued literal must report its own line"
    );
}
