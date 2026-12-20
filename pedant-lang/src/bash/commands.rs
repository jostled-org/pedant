//! The commands of one line, for a source no tree reads.

/// One command of a line: its words, and whether a pipe feeds it.
pub(super) struct Command<'line> {
    /// Each word with the byte it starts at. A quoted word keeps its quotes.
    pub(super) words: Vec<(usize, &'line str)>,
    pub(super) piped: bool,
}

/// Reads a line into commands, one word at a time.
struct Reader<'line> {
    line: &'line str,
    at: usize,
    /// Where the open word started, if one is open.
    word: Option<usize>,
    current: Command<'line>,
    done: Vec<Command<'line>>,
}

/// Split `line` at its pipes, lists, and groups.
///
/// A command substitution opens a command of its own, and leaves its `$(` in
/// the word that holds it. A process substitution stays one word.
pub(super) fn commands(line: &str) -> Vec<Command<'_>> {
    let mut reader = Reader {
        line,
        at: 0,
        word: None,
        current: Command {
            words: Vec::new(),
            piped: false,
        },
        done: Vec::new(),
    };
    while reader.step() {}
    reader.end_command(false);
    reader.done
}

impl<'line> Reader<'line> {
    fn bytes(&self) -> &'line [u8] {
        self.line.as_bytes()
    }

    /// Read what starts at the next byte. `false` at the end of the code.
    fn step(&mut self) -> bool {
        let bytes = self.bytes();
        let Some(&byte) = bytes.get(self.at) else {
            return false;
        };
        let next = bytes.get(self.at + 1).copied();
        match (byte, next) {
            (b'#', _) if self.word.is_none() => return false,
            (b' ' | b'\t', _) => {
                self.end_word();
                self.at += 1;
            }
            (b'\'' | b'"', _) => self.quoted(byte),
            (b'\\', _) => self.take(2),
            (b'<' | b'>', Some(b'(')) => self.process_substitution(),
            (b'<' | b'>', Some(b'&')) => self.take(2),
            (b'$', Some(b'(')) => {
                self.take(2);
                self.end_command(false);
            }
            (b'|', Some(b'|')) | (b'&', Some(b'&')) => self.separator(2, false),
            // `|&` pipes standard error too.
            (b'|', Some(b'&')) => self.separator(2, true),
            (b'|', _) => self.separator(1, true),
            (b';' | b'&' | b'(' | b')' | b'`', _) => self.separator(1, false),
            _ => self.take(1),
        }
        true
    }

    /// Add `count` bytes to the open word, or open one with them.
    fn take(&mut self, count: usize) {
        self.word.get_or_insert(self.at);
        self.at = (self.at + count).min(self.line.len());
    }

    /// Add everything up to the quote that closes `quote`.
    fn quoted(&mut self, quote: u8) {
        self.take(1);
        while let Some(&byte) = self.bytes().get(self.at) {
            self.take(match byte {
                b'\\' if quote == b'"' => 2,
                _ => 1,
            });
            if byte == quote {
                return;
            }
        }
    }

    /// Add `<(…)`, to the parenthesis that closes it.
    fn process_substitution(&mut self) {
        let mut open = 0_usize;
        self.take(1);
        while let Some(&byte) = self.bytes().get(self.at) {
            self.take(1);
            match byte {
                b'(' => open += 1,
                b')' => open -= 1,
                _ => {}
            }
            if open == 0 {
                return;
            }
        }
    }

    fn separator(&mut self, width: usize, pipes: bool) {
        self.end_command(pipes);
        self.at += width;
    }

    fn end_word(&mut self) {
        if let Some(start) = self.word.take()
            && let Some(word) = self.line.get(start..self.at)
        {
            self.current.words.push((start, word));
        }
    }

    /// Close the open command. A pipe feeds the next one when `pipes`.
    fn end_command(&mut self, pipes: bool) {
        self.end_word();
        let next = Command {
            words: Vec::new(),
            piped: pipes,
        };
        self.done.push(std::mem::replace(&mut self.current, next));
    }
}
