use syn::{Attribute, ExprMethodCall, Ident, Macro, Type};

/// Test whether `text` matches a wildcard pattern: each `*` matches any run of
/// characters, the empty run included, and every other character matches
/// itself.
///
/// The text before the first `*` must start `text`, the text after the last
/// `*` must end it, and the two never share characters. Each literal between
/// two `*` must then occur in order in what is left. Taking the leftmost
/// occurrence of each is enough: a later one never leaves more room for the
/// parts after it.
pub fn matches_pattern(text: &str, pattern: &str) -> bool {
    let Some((head, after_head)) = pattern.split_once('*') else {
        return text == pattern;
    };
    let (middle, tail) = match after_head.rsplit_once('*') {
        Some(split) => split,
        None => ("", after_head),
    };
    text.strip_prefix(head)
        .and_then(|rest| rest.strip_suffix(tail))
        .is_some_and(|between| contains_in_order(between, middle))
}

/// Whether the `*`-separated literals of `middle` occur in `text` in order,
/// without overlap.
fn contains_in_order(text: &str, middle: &str) -> bool {
    middle
        .split('*')
        .try_fold(text, |rest, part| {
            rest.split_once(part).map(|(_, after)| after)
        })
        .is_some()
}

/// Path-aware glob over `/`-separated segments. A `**` segment matches zero or
/// more whole segments. Any other segment is a [`matches_pattern`] wildcard
/// pattern for exactly one path segment, so its `*` never crosses a `/`.
///
/// A leading `./` on the path is ignored. A pattern that starts with neither
/// `/` nor `**` also matches any tail of the path, so `pedant/src/main.rs`
/// matches `/Users/jem/.../pedant/src/main.rs` and `a/**/b.rs` matches
/// `x/a/b.rs`.
pub fn matches_glob(pattern: &str, path: &str) -> bool {
    let path = match path.strip_prefix("./") {
        Some(stripped) => stripped,
        None => path,
    };
    let pat_segs: Box<[&str]> = pattern.split('/').collect();
    let path_segs: Box<[&str]> = path.split('/').collect();

    if matches_glob_at(&pat_segs, &path_segs) {
        return true;
    }

    let pattern_is_relative =
        !pattern.starts_with('/') && pat_segs.first().is_none_or(|s| *s != "**");
    pattern_is_relative
        && (1..path_segs.len())
            .filter_map(|offset| path_segs.get(offset..))
            .any(|tail| matches_glob_at(&pat_segs, tail))
}

fn matches_glob_at(pat: &[&str], path: &[&str]) -> bool {
    match (pat, path) {
        ([], _) => path.is_empty(),
        (["**", rest @ ..], _) => matches_double_star_at(rest, path),
        ([_, ..], []) => false,
        ([segment_pattern, pat_rest @ ..], [segment, path_rest @ ..]) => {
            matches_pattern(segment, segment_pattern) && matches_glob_at(pat_rest, path_rest)
        }
    }
}

/// Match `pat` after a `**` that may absorb any number of leading segments.
fn matches_double_star_at(pat: &[&str], path: &[&str]) -> bool {
    pat.is_empty()
        || (0..=path.len())
            .filter_map(|skipped| path.get(skipped..))
            .any(|tail| matches_glob_at(pat, tail))
}

/// Render the inner content of an attribute (e.g., `allow(dead_code)` from `#[allow(dead_code)]`).
pub fn extract_attribute_text(attr: &Attribute) -> Box<str> {
    let tokens = &attr.meta;
    quote::quote!(#tokens)
        .to_string()
        .replace(' ', "")
        .into_boxed_str()
}

/// Render a type with whitespace stripped for consistent pattern matching.
pub fn extract_type_text(ty: &Type) -> Box<str> {
    quote::quote!(#ty)
        .to_string()
        .replace(' ', "")
        .into_boxed_str()
}

/// Render a method call as `.method_name()` for pattern matching.
pub fn extract_method_call_text(call: &ExprMethodCall) -> Box<str> {
    method_call_text(&call.method)
}

/// Render a call to `method`, however it is written, as `.method()`.
pub fn method_call_text(method: &Ident) -> Box<str> {
    format!(".{method}()").into_boxed_str()
}

/// Render a macro invocation as `name!` (e.g., `println!`) for pattern matching.
pub fn extract_macro_text(mac: &Macro) -> Box<str> {
    let path = &mac.path;
    format!("{}!", quote::quote!(#path).to_string().replace(' ', "")).into_boxed_str()
}
