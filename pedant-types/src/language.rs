use serde::{Deserialize, Serialize};

/// Language of a source file, symbol or capability finding.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    /// Rust (`.rs`).
    ///
    /// Rust capability analysis and symbol resolution belong to `pedant-core`,
    /// not to the `pedant-lang` backends: this variant names the language a
    /// shared result carries, not a scanner that handles it. `.rs` therefore
    /// keeps its dedicated `FileClassification::Rust` path and stays outside
    /// extension-and-shebang language detection.
    Rust,
    /// Python (`.py`).
    Python,
    /// JavaScript (`.js`, `.jsx`, `.mjs`, `.cjs`).
    JavaScript,
    /// TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`).
    TypeScript,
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

impl Language {
    /// Every language, in the order they are declared.
    ///
    /// The one list a transport describes its vocabulary from, so a schema that
    /// tells a client which tokens it may send is built from the same table the
    /// deserializer reads them back through.
    pub const ALL: [Self; 12] = [
        Self::Rust,
        Self::Python,
        Self::JavaScript,
        Self::TypeScript,
        Self::Go,
        Self::Bash,
        Self::Kotlin,
        Self::Cpp,
        Self::Cuda,
        Self::Hip,
        Self::Java,
        Self::CSharp,
    ];

    /// The stable token this language is claimed under.
    ///
    /// Exhaustive, so a new language fails to compile here rather than
    /// publishing a schema one token short of what it accepts. Every spelling is
    /// the one the `snake_case` rename above produces, which is why the
    /// compound names carry a separator.
    pub fn token(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaScript => "java_script",
            Self::TypeScript => "type_script",
            Self::Go => "go",
            Self::Bash => "bash",
            Self::Kotlin => "kotlin",
            Self::Cpp => "cpp",
            Self::Cuda => "cuda",
            Self::Hip => "hip",
            Self::Java => "java",
            Self::CSharp => "c_sharp",
        }
    }
}
