//! The functions, classes, and `except` clauses around the node under visit.

/// What holds code at one level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Holder {
    /// A `def`, and whether it is `async`.
    Function {
        is_async: bool,
    },
    Lambda,
    Class,
    /// An `except` clause, by the place of its site.
    Except(usize),
}

/// The holders open around the node under visit, innermost last.
#[derive(Default)]
pub(super) struct Scopes {
    open: Vec<(usize, Holder)>,
}

impl Scopes {
    /// Close each holder at `depth` or deeper, and give each in turn to
    /// `closed`, innermost first.
    pub(super) fn close(&mut self, depth: usize, mut closed: impl FnMut(Holder)) {
        while let Some(&(at, holder)) = self.open.last() {
            if at < depth {
                return;
            }
            self.open.pop();
            closed(holder);
        }
    }

    pub(super) fn open(&mut self, depth: usize, holder: Holder) {
        self.open.push((depth, holder));
    }

    /// The `except` clause that holds the node with no function or class
    /// between, by the place of its site.
    pub(super) fn except(&self) -> Option<usize> {
        match self.open.last()?.1 {
            Holder::Except(site) => Some(site),
            _ => None,
        }
    }

    /// Whether the nearest function around the node is a coroutine.
    pub(super) fn in_coroutine(&self) -> bool {
        self.open
            .iter()
            .rev()
            .find_map(|(_, holder)| match holder {
                Holder::Function { is_async } => Some(*is_async),
                Holder::Lambda => Some(false),
                Holder::Class | Holder::Except(_) => None,
            })
            .unwrap_or(false)
    }

    /// Whether module code runs the node: no function holds it, and no class
    /// does.
    pub(super) fn at_module(&self) -> bool {
        self.open
            .iter()
            .all(|(_, holder)| matches!(holder, Holder::Except(_)))
    }

    /// Whether a function or a lambda holds the node.
    pub(super) fn in_function(&self) -> bool {
        self.open
            .iter()
            .any(|(_, holder)| matches!(holder, Holder::Function { .. } | Holder::Lambda))
    }
}
