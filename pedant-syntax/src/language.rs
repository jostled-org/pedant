//! Syntax-language dispatch: which parser backend owns a source file.

use std::path::Path;

use pedant_types::Language;
use serde::{Deserialize, Serialize};

use crate::classify::{FileClassification, classify_path, language_or_shebang};

/// A language whose syntax `pedant-syntax` can parse.
///
/// Wider than the detected [`Language`] set: it adds TSX, which shares
/// TypeScript's classification but needs its own grammar. Rust is in both, but
/// only this enum reaches it by path: `.rs` classifies as
/// [`FileClassification::Rust`] and names no detected language.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SyntaxLanguage {
    /// Rust (`.rs`), parsed with `syn`.
    Rust,
    /// Python (`.py`).
    Python,
    /// JavaScript (`.js`, `.jsx`, `.mjs`, `.cjs`).
    ///
    /// `.jsx` belongs here: the JavaScript grammar already parses JSX, so the
    /// React extension needs no separate variant the way `.tsx` does.
    JavaScript,
    /// TypeScript without JSX (`.ts`, `.mts`, `.cts`).
    TypeScript,
    /// TypeScript with JSX (`.tsx`).
    Tsx,
    /// Go (`.go`).
    Go,
    /// Bash/shell (`.sh`, `.bash`, `.zsh`).
    Bash,
    /// Kotlin (`.kt`, `.kts`), including Gradle Kotlin scripts.
    Kotlin,
    /// C++ source and headers.
    Cpp,
    /// CUDA source and headers.
    Cuda,
    /// HIP source.
    Hip,
    /// Java source.
    Java,
    /// C# source.
    CSharp,
}

impl From<Language> for SyntaxLanguage {
    /// Capability `TypeScript` keeps the plain TypeScript grammar; only
    /// [`syntax_language`] distinguishes TSX.
    fn from(language: Language) -> Self {
        match language {
            Language::Rust => Self::Rust,
            Language::Python => Self::Python,
            Language::JavaScript => Self::JavaScript,
            Language::TypeScript => Self::TypeScript,
            Language::Go => Self::Go,
            Language::Bash => Self::Bash,
            Language::Kotlin => Self::Kotlin,
            Language::Cpp => Self::Cpp,
            Language::Cuda => Self::Cuda,
            Language::Hip => Self::Hip,
            Language::Java => Self::Java,
            Language::CSharp => Self::CSharp,
        }
    }
}

/// Detect the syntax language of a source file.
///
/// `.tsx` resolves to [`SyntaxLanguage::Tsx`] before classification and Rust
/// source resolves to [`SyntaxLanguage::Rust`]. A manifest that holds no source
/// resolves to nothing. Every other path follows the existing
/// [`crate::detect_language`] rules, including the shebang fallback.
/// Unrecognized files, and manifests that hold no source, return `None`.
///
/// The path is classified once and every arm reads that one answer, so the Rust
/// rule and the language rule cannot disagree about what a path is. Every
/// [`FileClassification`] variant is named rather than bound by a catch-all, so
/// a sixth variant fails to compile here rather than falling into the shebang
/// rule unexamined.
pub fn syntax_language(path: &Path, source: &str) -> Option<SyntaxLanguage> {
    if let Some(language) = navigation_only(path) {
        return Some(language.into());
    }
    if path.extension().is_some_and(|extension| extension == "tsx") {
        return Some(SyntaxLanguage::Tsx);
    }
    match classify_path(path) {
        FileClassification::Rust => Some(SyntaxLanguage::Rust),
        // A manifest holds no source, whatever its first line says.
        FileClassification::Manifest => None,
        // A component's regions state their own languages, which
        // `crate::svelte` reads with its own grammar; the shared tail answers
        // `None` for the file itself.
        classification @ (FileClassification::Source(_)
        | FileClassification::SourceAndManifest(_)
        | FileClassification::Unsupported
        | FileClassification::Component) => {
            language_or_shebang(classification, source).map(SyntaxLanguage::from)
        }
    }
}

/// Source extensions with navigation support and no capability scanner.
pub fn navigation_only(path: &Path) -> Option<Language> {
    match path.extension()?.to_str()? {
        "cc" | "cpp" | "cxx" | "C" | "hh" | "hpp" | "hxx" | "ipp" | "inl" => Some(Language::Cpp),
        "cu" | "cuh" => Some(Language::Cuda),
        "hip" => Some(Language::Hip),
        "cs" => Some(Language::CSharp),
        "java" => Some(Language::Java),
        _ => None,
    }
}
