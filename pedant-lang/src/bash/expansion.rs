//! Whether a shell expands something in a word before it runs it.

/// Whether the shell expands something in `word` before it runs: a `$` that
/// starts an expansion or a backtick, outside single quotes and `$'…'`, and not
/// escaped.
pub(super) fn is_expanded(word: &str) -> bool {
    matches!(
        word.bytes().fold(Lexed::In(Quote::None), Lexed::step),
        Lexed::Expanded
    )
}

/// The quotes a shell word can be inside, where a `$` may still expand.
#[derive(Clone, Copy)]
enum Quote {
    None,
    Double,
    /// `$'…'`, which reads backslash escapes and expands nothing.
    AnsiC,
}

/// Where one shell word stands after a byte.
#[derive(Clone, Copy)]
enum Lexed {
    In(Quote),
    /// `'…'`, which expands nothing.
    Single,
    /// The byte after a backslash.
    Escaped(Quote),
    /// The byte after a `$`, which decides what the `$` starts.
    Dollar(Quote),
    /// Something in the word expands. Nothing after it changes that.
    Expanded,
}

impl Lexed {
    fn step(self, byte: u8) -> Self {
        match (self, byte) {
            (Self::Expanded, _) => Self::Expanded,
            (Self::Single, b'\'') => Self::In(Quote::None),
            (Self::Single, _) => Self::Single,
            (Self::Escaped(quote), _) => Self::In(quote),
            (Self::Dollar(Quote::None), b'\'') => Self::In(Quote::AnsiC),
            (Self::Dollar(_), _) if starts_expansion(byte) => Self::Expanded,
            (Self::Dollar(quote), _) => Self::In(quote).step(byte),
            (Self::In(Quote::AnsiC), b'\'') => Self::In(Quote::None),
            (Self::In(quote), b'\\') => Self::Escaped(quote),
            (Self::In(Quote::AnsiC), _) => Self::In(Quote::AnsiC),
            (Self::In(quote), b'$') => Self::Dollar(quote),
            (Self::In(_), b'`') => Self::Expanded,
            (Self::In(Quote::None), b'\'') => Self::Single,
            (Self::In(Quote::None), b'"') => Self::In(Quote::Double),
            (Self::In(Quote::Double), b'"') => Self::In(Quote::None),
            (Self::In(quote), _) => Self::In(quote),
        }
    }
}

/// Whether the byte after a `$` starts an expansion: a name, a special
/// parameter, `{`, or `(`.
fn starts_expansion(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'_' | b'{' | b'(' | b'@' | b'*' | b'#' | b'?' | b'!' | b'$' | b'-'
        )
}
