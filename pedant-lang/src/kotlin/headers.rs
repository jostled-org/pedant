//! The line scan's answer to the plugin question: does a class or object
//! header name `Plugin<Project>`, `Plugin<Settings>`, or `Plugin<Gradle>`
//! among its supertypes?
//!
//! The tree tier reads the same fact from `delegation_specifier` nodes. This
//! reader works over the code view, so a comment or a string declares nothing.
//! It reads a header's parts in the order Kotlin writes them: name, type
//! parameters, primary constructor, supertypes. Each part is optional and may
//! stand on its own line, so a header ends where the next part is not one of
//! these.

use super::patterns::is_gradle_plugin;
use crate::string_analysis::kotlin_code_view;

/// The keywords that open a declaration Gradle can apply as a plugin.
const DECLARATIONS: [&str; 2] = ["class", "object"];

/// The modifier that makes an unnamed `object` a declaration of its own.
const COMPANION: &str = "companion";

/// The modifiers that may stand before a primary constructor.
const CONSTRUCTOR_MODIFIERS: [&str; 6] = [
    "public",
    "protected",
    "private",
    "internal",
    "expect",
    "actual",
];

/// The keyword a primary constructor needs after a modifier or annotation.
const CONSTRUCTOR: &str = "constructor";

/// How many times over the headers of one source may read its length.
///
/// The headers of code that compiles hardly overlap, so together they read
/// about the source once. Unclosed or nested headers can each read to the end
/// of the file; past this bound the source is not code anyone writes.
const READ_FACTOR: usize = 8;

/// Whether a class or object header in `source` names a Gradle plugin among
/// its supertypes: `class Conventions : Plugin<Project> {`.
pub(super) fn declares_plugin(source: &str) -> bool {
    let view = kotlin_code_view(source);
    let keywords = DECLARATIONS
        .into_iter()
        .flat_map(|keyword| {
            view.match_indices(keyword)
                .map(move |(at, _)| (at, at + keyword.len()))
        })
        .filter(|&(at, end)| is_word(&view, at, end));
    let mut budget = view.len().saturating_mul(READ_FACTOR);
    for (at, end) in keywords {
        let mut header = Cursor(&view[end..]);
        if header_names_plugin(&view[..at], &mut header) {
            return true;
        }
        budget = budget.saturating_sub(view.len() - end - header.0.len());
        if budget == 0 {
            return false;
        }
    }
    false
}

/// Whether `view[at..end]` stands as a whole word.
fn is_word(view: &str, at: usize, end: usize) -> bool {
    !view[..at].ends_with(is_identifier) && !view[end..].starts_with(is_identifier)
}

/// Whether `character` can continue a Kotlin identifier.
fn is_identifier(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// Whether the declaration whose keyword stands between `before` and `header`
/// names a Gradle plugin.
///
/// An unnamed `object : T { }` is an expression and declares nothing, unless it
/// is a companion object. `Type::class` is a reference, and nothing that can
/// follow one reads as a header.
fn header_names_plugin(before: &str, header: &mut Cursor<'_>) -> bool {
    let named = header.word().is_some();
    if !(named || before.trim_end().ends_with(COMPANION)) {
        return false;
    }
    header.enclosed('<');
    header.primary_constructor() && header.eat(':') && header.supertypes_name_plugin()
}

/// What is left to read of a header. It only moves forward, so what is left
/// also tells how much was read.
struct Cursor<'v>(&'v str);

impl<'v> Cursor<'v> {
    /// Read past any whitespace, and `expected` if it comes next.
    fn eat(&mut self, expected: char) -> bool {
        self.0 = self.0.trim_start();
        let rest = self.0.strip_prefix(expected);
        self.0 = rest.unwrap_or(self.0);
        rest.is_some()
    }

    /// The identifier that comes next past any whitespace, if one does.
    fn word(&mut self) -> Option<&'v str> {
        let text = self.0.trim_start();
        let end = text
            .find(|character| !is_identifier(character))
            .unwrap_or(text.len());
        let (word, rest) = text.split_at(end);
        (!word.is_empty()).then(|| {
            self.0 = rest;
            word
        })
    }

    /// A dotted name: `org.gradle.api.Plugin`.
    fn name(&mut self) -> Option<&'v str> {
        let start = self.0.trim_start();
        self.word()?;
        while self.0.starts_with('.') {
            self.0 = &self.0[1..];
            self.word()?;
        }
        Some(&start[..start.len() - self.0.len()])
    }

    /// Read past a bracketed list that `open` starts, if it comes next, and
    /// return the text inside it. An unclosed list runs to the end.
    fn enclosed(&mut self, open: char) -> Option<&'v str> {
        let text = self.0.trim_start();
        let inner = text.strip_prefix(open)?;
        let (inside, rest) = match list_end(text) {
            Some(end) => (&text[open.len_utf8()..end - 1], &text[end..]),
            None => (inner, ""),
        };
        self.0 = rest;
        Some(inside)
    }

    /// Read past `@A`, `@a.B(x)`, and `@[A B]`, as many as come next.
    fn annotations(&mut self) {
        while self.eat('@') {
            if self.enclosed('[').is_none() {
                self.name();
                self.enclosed('(');
            }
        }
    }

    /// Read past a primary constructor, if one comes next: `(…)`, or
    /// annotations and modifiers before `constructor(…)`.
    ///
    /// `false` for any other word: it opens a `where` clause or the next
    /// declaration, so no supertype list follows.
    fn primary_constructor(&mut self) -> bool {
        self.annotations();
        while let Some(word) = self.word() {
            match word {
                CONSTRUCTOR => break,
                _ if CONSTRUCTOR_MODIFIERS.contains(&word) => self.annotations(),
                _ => return false,
            }
        }
        self.enclosed('(');
        true
    }

    /// Whether one entry of the supertype list that comes next is itself
    /// `Plugin<target>`. A `Plugin<…>` in another entry's type arguments is
    /// not a supertype.
    fn supertypes_name_plugin(&mut self) -> bool {
        loop {
            self.annotations();
            let name = self.name().unwrap_or_default();
            let target = self.enclosed('<').unwrap_or_default();
            if is_gradle_plugin(name, target.trim()) {
                return true;
            }
            self.rest_of_entry();
            if !self.eat(',') {
                return false;
            }
        }
    }

    /// Read past the rest of a supertype entry: constructor arguments, a
    /// function type, or `by expression`. The entry ends at a `,`, the body,
    /// or the end of the line.
    fn rest_of_entry(&mut self) {
        while let Some(next) = self.0.chars().next() {
            match next {
                ',' | '{' | ';' | '\n' => return,
                '(' | '[' | '<' => {
                    self.enclosed(next);
                }
                _ => self.0 = &self.0[next.len_utf8()..],
            }
        }
    }
}

/// The byte after the bracket that closes the list `text` opens with, if one
/// does.
///
/// Angle brackets count only outside parentheses, where a header holds no
/// comparison, and the `>` of a function type's `->` closes nothing.
fn list_end(text: &str) -> Option<usize> {
    let mut angles = 0usize;
    let mut nested = 0usize;
    let mut previous = b' ';
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'(' | b'[' => nested += 1,
            b')' | b']' => nested = nested.saturating_sub(1),
            b'<' if nested == 0 => angles += 1,
            b'>' if nested == 0 && previous != b'-' => angles = angles.saturating_sub(1),
            _ => {}
        }
        if nested == 0 && angles == 0 {
            return Some(at + 1);
        }
        previous = byte;
    }
    None
}
