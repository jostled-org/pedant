//! Structural fingerprinting of extracted functions, in any language.
//!
//! Each function gets two FNV-1a hashes: a *skeleton* hash that sees only
//! shape (fact kinds and counts, names discarded) and an *exact* hash that also
//! folds in method and type names. Equal skeleton hashes across files signal
//! parametric duplicates; equal exact hashes signal copy-paste.

use super::facts::{ControlFlowKind, FileIr, FnFingerprint, IrSpan};

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a hash: fold bytes into a running `u64` state.
fn fnv1a_bytes(state: u64, bytes: &[u8]) -> u64 {
    const PRIME: u64 = 0x0100_0000_01b3;
    bytes
        .iter()
        .fold(state, |h, &b| (h ^ u64::from(b)).wrapping_mul(PRIME))
}

/// FNV-1a hash a `usize` value.
fn fnv1a_usize(state: u64, value: usize) -> u64 {
    fnv1a_bytes(state, &value.to_le_bytes())
}

/// FNV-1a hash a boolean value.
fn fnv1a_bool(state: u64, value: bool) -> u64 {
    fnv1a_bytes(state, &[u8::from(value)])
}

/// FNV-1a hash a discriminant (as its `u8` index).
fn fnv1a_discriminant(state: u64, kind: ControlFlowKind) -> u64 {
    let tag = match kind {
        ControlFlowKind::If => 0u8,
        ControlFlowKind::Match => 1,
        ControlFlowKind::ForLoop => 2,
        ControlFlowKind::WhileLoop => 3,
        ControlFlowKind::Loop => 4,
        ControlFlowKind::Closure => 5,
        ControlFlowKind::Try => 6,
    };
    fnv1a_bytes(state, &[tag])
}

/// What a fingerprint reads of one function's signature.
pub(super) struct Signature<'a> {
    pub(super) name: &'a str,
    pub(super) span: IrSpan,
    pub(super) param_count: usize,
    /// Whether it states a result type.
    pub(super) returns: bool,
}

/// What a fingerprint reads of one file, in the words every language shares.
///
/// Each item names the function that holds it by its place in
/// [`signatures`](Self::signatures), and one that no function holds counts for
/// none.
pub(super) trait Fingerprinted {
    /// What the hash of each function starts from. A family of languages has
    /// its own, so no function equals one of another family. Rust's is empty,
    /// as it was before any other had one.
    const FAMILY: &'static [u8];

    fn signatures(&self) -> Box<[Signature<'_>]>;
    fn control_flow(&self) -> impl Iterator<Item = (Option<usize>, ControlFlowKind)>;
    /// The name each call calls.
    fn calls(&self) -> impl Iterator<Item = (Option<usize>, &str)>;
    fn bindings(&self) -> impl Iterator<Item = Option<usize>>;
    fn type_names(&self) -> impl Iterator<Item = (Option<usize>, &str)>;
}

impl Fingerprinted for FileIr {
    const FAMILY: &'static [u8] = b"";

    fn signatures(&self) -> Box<[Signature<'_>]> {
        self.functions
            .iter()
            .map(|function| Signature {
                name: &function.name,
                span: function.span,
                param_count: function.params.len(),
                returns: function.return_type.is_some(),
            })
            .collect()
    }

    fn control_flow(&self) -> impl Iterator<Item = (Option<usize>, ControlFlowKind)> {
        self.control_flow
            .iter()
            .map(|fact| (fact.containing_fn, fact.kind))
    }

    fn calls(&self) -> impl Iterator<Item = (Option<usize>, &str)> {
        self.method_calls
            .iter()
            .map(|fact| (fact.containing_fn, &*fact.method_name))
    }

    fn bindings(&self) -> impl Iterator<Item = Option<usize>> {
        self.bindings.iter().map(|fact| fact.containing_fn)
    }

    fn type_names(&self) -> impl Iterator<Item = (Option<usize>, &str)> {
        self.type_refs
            .iter()
            .map(|fact| (fact.containing_fn, &*fact.text))
    }
}

/// One function's hashes, and the counts its skeleton closes with.
struct Accumulator<'a> {
    signature: Signature<'a>,
    skeleton: u64,
    exact: u64,
    calls: usize,
    bindings: usize,
    type_names: usize,
    control_flow: usize,
}

impl<'a> Accumulator<'a> {
    /// Both hashes start from the signature, the only part of it they share.
    fn seed(family: &[u8], signature: Signature<'a>) -> Self {
        let mut hash = fnv1a_bytes(FNV_OFFSET_BASIS, family);
        hash = fnv1a_usize(hash, signature.param_count);
        hash = fnv1a_bool(hash, signature.returns);
        Self {
            signature,
            skeleton: hash,
            exact: hash,
            calls: 0,
            bindings: 0,
            type_names: 0,
            control_flow: 0,
        }
    }

    /// Both hashes take the kind, since shape is the signal regardless of
    /// naming.
    fn fold_control_flow(&mut self, kind: ControlFlowKind) {
        self.skeleton = fnv1a_discriminant(self.skeleton, kind);
        self.exact = fnv1a_discriminant(self.exact, kind);
        self.control_flow += 1;
    }

    /// The exact hash takes the name. The skeleton only counts.
    fn fold_call(&mut self, name: &str) {
        self.exact = fnv1a_bytes(self.exact, name.as_bytes());
        self.calls += 1;
    }

    /// The exact hash takes the name. The skeleton only counts.
    fn fold_type_name(&mut self, name: &str) {
        self.exact = fnv1a_bytes(self.exact, name.as_bytes());
        self.type_names += 1;
    }

    /// Bindings count for both hashes, and their names for neither. The exact
    /// hash takes the count before any type name.
    fn close_bindings(&mut self) {
        self.exact = fnv1a_usize(self.exact, self.bindings);
    }

    /// The counts close the skeleton, so shape alone decides it.
    fn finish(self, fn_index: usize) -> FnFingerprint {
        let skeleton = [self.calls, self.bindings, self.type_names]
            .into_iter()
            .fold(self.skeleton, fnv1a_usize);
        FnFingerprint {
            fn_index,
            name: Box::from(self.signature.name),
            span: self.signature.span,
            skeleton_hash: skeleton,
            exact_hash: self.exact,
            fact_count: self.control_flow + self.calls + self.bindings + self.type_names,
        }
    }
}

/// The fingerprint of each function of one file.
///
/// Each kind of fact is folded in with one pass, so no table of facts by
/// function is built. The order of the passes is part of the hash: a change to
/// it invalidates every stored fingerprint.
pub(super) fn fingerprints<F: Fingerprinted>(facts: &F) -> Box<[FnFingerprint]> {
    let mut functions: Vec<Accumulator<'_>> = facts
        .signatures()
        .into_iter()
        .map(|signature| Accumulator::seed(F::FAMILY, signature))
        .collect();
    for (holder, kind) in facts.control_flow() {
        if let Some(function) = held_by(&mut functions, holder) {
            function.fold_control_flow(kind);
        }
    }
    for (holder, name) in facts.calls() {
        if let Some(function) = held_by(&mut functions, holder) {
            function.fold_call(name);
        }
    }
    for holder in facts.bindings() {
        if let Some(function) = held_by(&mut functions, holder) {
            function.bindings += 1;
        }
    }
    functions.iter_mut().for_each(Accumulator::close_bindings);
    for (holder, name) in facts.type_names() {
        if let Some(function) = held_by(&mut functions, holder) {
            function.fold_type_name(name);
        }
    }
    functions
        .into_iter()
        .enumerate()
        .map(|(index, function)| function.finish(index))
        .collect()
}

fn held_by<'f, 'a>(
    functions: &'f mut [Accumulator<'a>],
    holder: Option<usize>,
) -> Option<&'f mut Accumulator<'a>> {
    holder.and_then(|index| functions.get_mut(index))
}

/// Compute structural fingerprints for all functions in the IR.
///
/// Each function gets a skeleton hash (structure-only, names normalized) and
/// an exact hash (includes method/type names). Downstream consumers use these
/// to detect copy-paste and parametric duplicates across files.
pub fn compute_fingerprints(ir: &FileIr) -> Box<[FnFingerprint]> {
    fingerprints(ir)
}
