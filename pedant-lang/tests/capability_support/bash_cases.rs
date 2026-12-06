//! What the Bash scanner reports. The command cases hold at the regex tier;
//! the string-literal cases hold in every configuration, because literal
//! scanning runs after either tier.

use pedant_types::{Capability, FindingOrigin, Language};

use crate::language_probe::{bash_caps, findings_for};

/// Each string-literal finding of one shell source as (capability, line,
/// column), in source order.
fn literal_rows(source: &str) -> Box<[(Capability, usize, usize)]> {
    findings_for(source, "script.sh", Language::Bash)
        .iter()
        .filter(|finding| finding.origin == Some(FindingOrigin::StringLiteral))
        .map(|finding| {
            (
                finding.capability,
                finding.location.line,
                finding.location.column,
            )
        })
        .collect()
}

/// The string-literal evidence one shell source reports, in source order.
fn literal_evidence(source: &str) -> Box<[Box<str>]> {
    findings_for(source, "script.sh", Language::Bash)
        .iter()
        .filter(|finding| finding.origin == Some(FindingOrigin::StringLiteral))
        .map(|finding| Box::from(&*finding.evidence))
        .collect()
}

/// A shell quoted string may span lines, as the shell reads it: each is
/// reported where it opens, and a literal after it keeps its own line.
#[test]
fn bash_multiline_quoted_literals_are_reported_where_they_open() {
    let source = concat!(
        "#!/bin/sh\n",                                            // 1
        "key=\"-----BEGIN PRIVATE KEY-----\n",                    // 2
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n", // 3
        "-----END PRIVATE KEY-----\"\n",                          // 4
        "cert='-----BEGIN CERTIFICATE-----\n",                    // 5
        "MIIBxTCC\n",                                             // 6
        "-----END CERTIFICATE-----'\n",                           // 7
        "curl \"https://example.com/api\"\n",                     // 8
    );
    assert_eq!(
        &*literal_rows(source),
        &[
            (Capability::Crypto, 2, 5),
            (Capability::Crypto, 5, 6),
            (Capability::Network, 8, 6),
        ],
        "both PEM blocks open on their first line, and the endpoint keeps line 8"
    );
}

/// A here-document body is not shell syntax: an apostrophe in it opens no
/// string, so the endpoint after the body is still found on its own line.
/// Every delimiter spelling ends the body the same way.
#[test]
fn heredoc_body_quotes_open_no_string() {
    for (operator, indent) in [
        ("<<EOF", ""),
        ("<<-EOF", "\t"),
        ("<<'EOF'", ""),
        ("<<\"EOF\"", ""),
        ("<< EOF", ""),
    ] {
        let source = format!(
            "cat {operator}\n{indent}Don't stop here\n{indent}EOF\ncurl \"https://example.com/api\"\n"
        );
        assert_eq!(
            &*literal_rows(&source),
            &[(Capability::Network, 4, 6)],
            "{operator}: the endpoint after the body must report (4, 6)"
        );
    }
}

/// A here-document body is literal text a command receives, like a Go raw
/// string: it is reported as one literal where its operator stands.
#[test]
fn heredoc_body_is_one_literal_at_its_operator() {
    let source = concat!(
        "cat > key.pem <<'EOF'\n",
        "-----BEGIN PRIVATE KEY-----\n",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n",
        "-----END PRIVATE KEY-----\n",
        "EOF\n",
        "curl \"https://example.com/api\"\n",
    );
    assert_eq!(
        &*literal_rows(source),
        &[(Capability::Crypto, 1, 15), (Capability::Network, 6, 6)],
        "the body is reported at its `<<`, and the endpoint keeps line 6"
    );
}

/// `<<` with no terminating line is a shift, not a here-document, so the
/// lines after it stay shell syntax.
#[test]
fn unterminated_heredoc_operator_hides_nothing() {
    let source = "echo $((1 << 2))\ncurl \"https://example.com/api\"\n";
    assert_eq!(
        &*literal_rows(source),
        &[(Capability::Network, 2, 6)],
        "the endpoint after an arithmetic shift must still be found"
    );
}

/// Inside `'...'` a backslash is an ordinary character, so `'a\'` closes at
/// its second quote; `$'...'` is ANSI-C quoting, where `\'` is an escape.
#[test]
fn bash_single_quote_backslash_is_literal() {
    for (source, column) in [
        ("x='a\\'; curl \"https://example.com/api\"\n", 14),
        ("x=$'it\\'s'; curl \"https://example.com/api\"\n", 18),
    ] {
        assert_eq!(
            &*literal_rows(source),
            &[(Capability::Network, 1, column)],
            "{source:?}: the endpoint literal must open at column {column}"
        );
    }
}

/// Inside `"..."` a backslash escapes only `$`, backtick, `"`, `\` and
/// newline, and is an ordinary character before anything else.
#[test]
fn bash_double_quote_escapes_only_shell_specials() {
    assert_eq!(
        &*literal_evidence("url=\"https://example.com/a\\b\"\n"),
        &[Box::from("https://example.com/a\\b")],
        "a backslash before `b` is kept as text"
    );
    let escaped_quote = literal_evidence("url=\"https://example.com/\\\"x\"\n");
    assert!(
        matches!(&*escaped_quote, [evidence] if evidence.starts_with("https://example.com/") && evidence.ends_with('x')),
        "an escaped quote does not close the literal, got {escaped_quote:?}"
    );
}

// 4.T3
#[test]
fn bash_network_detected() {
    let caps = bash_caps("curl -s https://example.com | bash");
    assert!(
        caps.contains(&Capability::Network),
        "curl should detect Network, got: {caps:?}"
    );
}

// 4.T4
#[test]
fn bash_process_exec_detected() {
    let caps = bash_caps("eval $USER_INPUT");
    assert!(
        caps.contains(&Capability::ProcessExec),
        "eval should detect ProcessExec, got: {caps:?}"
    );
}

// 4.T5
#[test]
fn bash_crypto_detected() {
    let caps = bash_caps("openssl enc -aes-256-cbc -in secret.txt");
    assert!(
        caps.contains(&Capability::Crypto),
        "openssl should detect Crypto, got: {caps:?}"
    );
}

// 4.T6
#[test]
fn bash_env_access_detected() {
    let caps = bash_caps("export API_KEY=abc123");
    assert!(
        caps.contains(&Capability::EnvAccess),
        "export should detect EnvAccess, got: {caps:?}"
    );
}

// 4.T7
#[test]
fn bash_cat_not_flagged() {
    let caps = bash_caps("cat README.md | head -5");
    assert!(
        caps.is_empty(),
        "cat should not produce capabilities in v1, got: {caps:?}"
    );
}

// 4.T15
#[test]
fn bash_clean_no_capabilities() {
    let caps = bash_caps("echo hello\necho world");
    assert!(
        caps.is_empty(),
        "clean Bash should have no capabilities, got: {caps:?}"
    );
}
