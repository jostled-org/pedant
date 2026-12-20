//! What the callables of a file hold, for the languages read from a tree-sitter
//! tree. A fingerprint is made of it.

use super::facts::ControlFlowKind;
use super::fingerprint::{Fingerprinted, Signature};

/// One part of a callable's body.
#[derive(Debug, Clone, Copy)]
pub(super) enum Part<'s> {
    /// A call, by the name it calls.
    Call(&'s str),
    /// A local name.
    Binding,
    /// A type that is named.
    #[cfg(any(
        feature = "go-ir",
        feature = "kotlin-ir",
        feature = "python-ir",
        feature = "script-ir"
    ))]
    TypeName(&'s str),
}

/// The calls, the bindings, and the named types of each callable of a file,
/// each with the number of the callable that holds it, in source order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallableContents {
    calls: Vec<(usize, Box<str>)>,
    bindings: Vec<usize>,
    type_names: Vec<(usize, Box<str>)>,
}

impl CallableContents {
    /// Add `part`, which callable number `holder` holds. One that no callable
    /// holds is dropped.
    pub(super) fn add(&mut self, holder: Option<usize>, part: Option<Part<'_>>) {
        let (Some(holder), Some(part)) = (holder, part) else {
            return;
        };
        match part {
            Part::Call(name) => self.calls.push((holder, Box::from(name))),
            Part::Binding => self.bindings.push(holder),
            #[cfg(any(
                feature = "go-ir",
                feature = "kotlin-ir",
                feature = "python-ir",
                feature = "script-ir"
            ))]
            Part::TypeName(name) => self.type_names.push((holder, Box::from(name))),
        }
    }
}

#[cfg(feature = "script-ir")]
impl CallableContents {
    /// Move every part to the callable `at` gives for its own, and drop one it
    /// gives none for.
    pub(super) fn renumber(&mut self, at: impl Fn(usize) -> Option<usize>) {
        let move_named = |parts: Vec<(usize, Box<str>)>| {
            parts
                .into_iter()
                .filter_map(|(holder, name)| at(holder).map(|holder| (holder, name)))
                .collect()
        };
        self.calls = move_named(std::mem::take(&mut self.calls));
        self.type_names = move_named(std::mem::take(&mut self.type_names));
        self.bindings = self
            .bindings
            .iter()
            .filter_map(|holder| at(*holder))
            .collect();
    }

    /// Take in the parts of another walk.
    pub(super) fn absorb(&mut self, other: Self) {
        self.calls.extend(other.calls);
        self.bindings.extend(other.bindings);
        self.type_names.extend(other.type_names);
    }
}

/// The facts of one file that a fingerprint is made of.
pub(super) trait CallableFacts {
    /// The tag of the language family.
    const FAMILY: &'static [u8];

    fn signatures(&self) -> Box<[Signature<'_>]>;
    /// Each construct that nests, with the callable that holds it.
    fn constructs(&self) -> impl Iterator<Item = (Option<usize>, ControlFlowKind)>;
    fn contents(&self) -> &CallableContents;
}

impl<F: CallableFacts> Fingerprinted for F {
    const FAMILY: &'static [u8] = <F as CallableFacts>::FAMILY;

    fn signatures(&self) -> Box<[Signature<'_>]> {
        CallableFacts::signatures(self)
    }

    fn control_flow(&self) -> impl Iterator<Item = (Option<usize>, ControlFlowKind)> {
        self.constructs()
    }

    fn calls(&self) -> impl Iterator<Item = (Option<usize>, &str)> {
        named(&self.contents().calls)
    }

    fn bindings(&self) -> impl Iterator<Item = Option<usize>> {
        self.contents().bindings.iter().copied().map(Some)
    }

    fn type_names(&self) -> impl Iterator<Item = (Option<usize>, &str)> {
        named(&self.contents().type_names)
    }
}

fn named(parts: &[(usize, Box<str>)]) -> impl Iterator<Item = (Option<usize>, &str)> {
    parts.iter().map(|(holder, name)| (Some(*holder), &**name))
}
