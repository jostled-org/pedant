//! Which grammar reads a script.

use std::fmt;
use std::path::Path;

use pedant_syntax::SyntaxLanguage;

/// The grammar a JavaScript or TypeScript source is read with.
///
/// TSX is its own dialect: plain TypeScript reads `<T>x` as a type assertion,
/// so it cannot read JSX, and JSX is why `.tsx` exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptDialect {
    /// `.js`, `.jsx`, `.mjs`, `.cjs`, or a `node` shebang. The JavaScript
    /// grammar reads JSX.
    JavaScript,
    /// `.ts`, `.mts`, `.cts`.
    TypeScript,
    /// `.tsx`.
    Tsx,
}

impl ScriptDialect {
    /// The dialect of a file, by the rules every pedant language detection
    /// shares: the extension, then a shebang. `None` for anything that is not
    /// a script.
    pub fn detect(path: &Path, source: &str) -> Option<Self> {
        match pedant_syntax::syntax_language(path, source)? {
            SyntaxLanguage::JavaScript => Some(Self::JavaScript),
            SyntaxLanguage::TypeScript => Some(Self::TypeScript),
            SyntaxLanguage::Tsx => Some(Self::Tsx),
            SyntaxLanguage::Rust
            | SyntaxLanguage::Python
            | SyntaxLanguage::Go
            | SyntaxLanguage::Bash
            | SyntaxLanguage::Cpp
            | SyntaxLanguage::Cuda
            | SyntaxLanguage::Hip
            | SyntaxLanguage::Java
            | SyntaxLanguage::CSharp
            | SyntaxLanguage::Kotlin => None,
        }
    }

    /// The grammar `pedant-syntax` parses this dialect with.
    pub(super) fn syntax(self) -> SyntaxLanguage {
        match self {
            Self::JavaScript => SyntaxLanguage::JavaScript,
            Self::TypeScript => SyntaxLanguage::TypeScript,
            Self::Tsx => SyntaxLanguage::Tsx,
        }
    }
}

impl fmt::Display for ScriptDialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::JavaScript => "JavaScript",
            Self::TypeScript => "TypeScript",
            Self::Tsx => "TSX",
        })
    }
}
