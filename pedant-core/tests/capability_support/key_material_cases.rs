//! Key material each string-literal check recognizes: hex keys, base58 keys,
//! known key prefixes, credential prefixes, and PEM blocks, beside the near
//! misses each leaves alone.
//!
//! A submodule of `tests/capability.rs`, reached through a `#[path]`
//! attribute and not a test root of its own.

use pedant_core::capabilities::detect_capabilities;
use pedant_core::ir;
use pedant_core::lint::analyze;
use pedant_types::Capability;

use crate::sources;
use crate::symbol_expectations::permissive_config;

// --- Hex key detection tests ---

#[test]
fn test_hex_key_64_chars_detected() {
    let source = include_str!("../fixtures/hex_key_material.rs");
    let result = analyze("hex_key.rs", source, &permissive_config(), None).unwrap();
    let findings = &result.capabilities.profile.findings;
    assert!(
        findings.iter().any(|f| f.capability == Capability::Crypto),
        "should detect Crypto from 64-char hex key"
    );
    // Evidence should be truncated (the 64-char string is > 40 chars)
    assert!(
        findings
            .iter()
            .any(|f| f.capability == Capability::Crypto && f.evidence.contains('\u{2026}')),
        "evidence should be truncated for long hex key"
    );
}

#[test]
fn test_hex_key_128_chars_detected() {
    let source = include_str!("../fixtures/hex_key_material.rs");
    let result = analyze("hex_key128.rs", source, &permissive_config(), None).unwrap();
    let crypto_count = result
        .capabilities
        .profile
        .findings
        .iter()
        .filter(|f| f.capability == Capability::Crypto)
        .count();
    // Should have findings for both the 64-char and 128-char keys
    assert!(
        crypto_count >= 2,
        "should detect Crypto from both 64-char and 128-char hex keys, found {crypto_count}"
    );
}

#[test]
fn test_hex_short_not_flagged() {
    let source = sources::HEX_32_CHAR_SOURCE;
    let result = analyze("hex_short.rs", source, &permissive_config(), None).unwrap();
    assert!(
        !result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto),
        "32-char hex string should not trigger Crypto detection"
    );
}

#[test]
fn test_hex_odd_length_not_flagged() {
    // 65-char hex: odd length prevents hex key detection.
    // Note: base58 detection may still fire (65 chars falls in Solana range,
    // and hex chars are a subset of base58). This test verifies the hex
    // checker rejects odd lengths — base58 findings are expected.
    let source = sources::HEX_ODD_LENGTH_SOURCE;
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("hex_odd.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, None);
    // Should have at most 1 finding (base58), not 2 (hex would be a second)
    let crypto_count = analysis
        .profile
        .findings
        .iter()
        .filter(|f| f.capability == Capability::Crypto)
        .count();
    assert!(
        crypto_count <= 1,
        "65-char odd-length hex string should not trigger hex key detection (found {crypto_count} crypto findings)"
    );
}

#[test]
fn test_hex_mixed_case_detected() {
    let source = sources::HEX_64_CHAR_MIXED_CASE_SOURCE;
    let result = analyze("hex_mixed.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(
        caps.contains(&Capability::Crypto),
        "mixed-case 64-char hex string should trigger Crypto detection"
    );
}

// --- Base58 key detection tests ---

#[test]
fn test_bitcoin_wif_detected() {
    let source = include_str!("../fixtures/base58_key_material.rs");
    let result = analyze("base58.rs", source, &permissive_config(), None).unwrap();
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto),
        "should detect Crypto from Bitcoin WIF key"
    );
}

#[test]
fn test_bitcoin_wif_k_prefix_detected() {
    let source = sources::BITCOIN_WIF_K_PREFIX_SOURCE;
    let result = analyze("wif_k.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(
        caps.contains(&Capability::Crypto),
        "52-char WIF key starting with 'K' should trigger Crypto detection"
    );
}

#[test]
fn test_solana_keypair_detected() {
    let source = include_str!("../fixtures/base58_key_material.rs");
    let result = analyze("solana.rs", source, &permissive_config(), None).unwrap();
    let crypto_count = result
        .capabilities
        .profile
        .findings
        .iter()
        .filter(|f| f.capability == Capability::Crypto)
        .count();
    // Should have findings for both the WIF key and the Solana keypair
    assert!(
        crypto_count >= 2,
        "should detect Crypto from both WIF and Solana keys, found {crypto_count}"
    );
}

#[test]
fn test_short_base58_not_flagged() {
    let source = sources::SHORT_BASE58_SOURCE;
    let result = analyze("base58_short.rs", source, &permissive_config(), None).unwrap();
    assert!(
        !result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto),
        "20-char base58 string should not trigger Crypto detection"
    );
}

#[test]
fn test_base58_with_invalid_chars_not_flagged() {
    // Contains '0', 'O', 'I', 'l' which are NOT in base58 alphabet
    let source = sources::BASE58_WITH_INVALID_CHARS_SOURCE;
    let result = analyze("base58_invalid.rs", source, &permissive_config(), None).unwrap();
    assert!(
        !result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto),
        "base58 string with invalid chars (0, O, I, l) should not trigger Crypto detection"
    );
}

// --- Key prefix detection tests ---

#[test]
fn test_age_secret_key_detected() {
    let source = include_str!("../fixtures/key_prefix_material.rs");
    let result = analyze("age_key.rs", source, &permissive_config(), None).unwrap();
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto
                && f.evidence.starts_with("AGE-SECRET-KEY-1")),
        "should detect AGE-SECRET-KEY-1 prefix"
    );
}

#[test]
fn test_xprv_key_detected() {
    let source = include_str!("../fixtures/key_prefix_material.rs");
    let result = analyze("xprv.rs", source, &permissive_config(), None).unwrap();
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto && f.evidence.starts_with("xprv")),
        "should detect xprv key prefix"
    );
}

#[test]
fn test_ethereum_private_key_detected() {
    let source = sources::ETHEREUM_PRIVATE_KEY_SOURCE;
    let result = analyze("eth_key.rs", source, &permissive_config(), None).unwrap();
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto),
        "should detect 0x + 64 hex chars as Ethereum private key"
    );
}

#[test]
fn test_near_ed25519_key_detected() {
    let source = sources::NEAR_ED25519_KEY_SOURCE;
    let result = analyze("near_key.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(
        caps.contains(&Capability::Crypto),
        "should detect ed25519: prefix as NEAR key"
    );
}

// --- Credential prefix detection tests ---

#[test]
fn test_aws_access_key_detected() {
    let source = include_str!("../fixtures/credential_material.rs");
    let result = analyze("aws_key.rs", source, &permissive_config(), None).unwrap();
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto && f.evidence.contains("AKIA")),
        "should detect AKIA prefix as AWS access key"
    );
}

#[test]
fn test_github_pat_detected() {
    let source = sources::GITHUB_PAT_SOURCE;
    let result = analyze("ghp.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(
        caps.contains(&Capability::Crypto),
        "should detect ghp_ prefix as GitHub PAT"
    );
}

#[test]
fn test_stripe_secret_key_detected() {
    let source = sources::STRIPE_SECRET_KEY_SOURCE;
    let result = analyze("stripe.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(
        caps.contains(&Capability::Crypto),
        "should detect sk_live_ prefix as Stripe secret key"
    );
}

#[test]
fn test_short_0x_not_flagged() {
    let source = sources::SHORT_0X_HEX_SOURCE;
    let result = analyze("short_0x.rs", source, &permissive_config(), None).unwrap();
    assert!(
        !result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto),
        "0x + 10 hex chars should not trigger key prefix detection"
    );
}

#[test]
fn test_existing_pem_still_works() {
    // Regression: verify PEM and crypto import detection still work
    let pem_source = sources::PEM_PRIVATE_KEY_SOURCE;
    let pem_result = analyze("pem_regress.rs", pem_source, &permissive_config(), None).unwrap();
    assert!(
        pem_result
            .capabilities
            .capabilities()
            .contains(&Capability::Crypto)
    );

    let import_source = "use ring::aead;\n";
    let import_result =
        analyze("ring_regress.rs", import_source, &permissive_config(), None).unwrap();
    assert!(
        import_result
            .capabilities
            .capabilities()
            .contains(&Capability::Crypto)
    );
}
