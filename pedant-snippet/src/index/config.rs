//! Read project boundaries from the same confined snapshot as the sources.
use super::{
    authority::ProjectAuthority,
    error::CodeIntelligenceError,
    issue::{IndexIssue, IssueScope, IssueStage},
    path::CanonicalRoot,
    read,
    seal::AdmittedAuthority,
    slice::directory_of,
};
use ignore::overrides::{Override, OverrideBuilder};
use pedant_types::Language;
use std::{collections::BTreeMap, sync::Arc};

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Options {
    allow_js: Option<bool>,
}
#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Script {
    #[serde(default)]
    compiler_options: Options,
    files: Option<Vec<String>>,
    include: Option<Vec<String>>,
    #[serde(default)]
    exclude: Vec<String>,
}
struct Filter {
    javascript: bool,
    matcher: Override,
    empty: bool,
}
impl Filter {
    fn parse(bytes: &[u8], js: bool) -> Result<Self, String> {
        let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
        let script: Script = serde_json::from_str(&jsonc(text)?).map_err(|e| e.to_string())?;
        Self::from_script(script, js)
    }
    fn from_script(script: Script, js: bool) -> Result<Self, String> {
        let mut matcher = OverrideBuilder::new("");
        let empty = (script.files.is_some() || script.include.is_some())
            && script.files.as_ref().is_none_or(Vec::is_empty)
            && script.include.as_ref().is_none_or(Vec::is_empty);
        for path in script
            .include
            .into_iter()
            .flatten()
            .chain(script.files.into_iter().flatten())
        {
            matcher.add(&pattern(&path)).map_err(|e| e.to_string())?;
        }
        for path in script.exclude {
            matcher
                .add(&format!("!{}", pattern(&path)))
                .map_err(|e| e.to_string())?;
        }
        Ok(Self {
            javascript: script.compiler_options.allow_js.unwrap_or(js),
            matcher: matcher.build().map_err(|e| e.to_string())?,
            empty,
        })
    }
    fn admits(&self, path: &str, language: Language) -> bool {
        !self.empty
            && (language != Language::JavaScript || self.javascript)
            && !self.matcher.matched(path, false).is_ignore()
    }
}
fn pattern(path: &str) -> String {
    let path = path.trim_start_matches("./").trim_end_matches('/');
    match path
        .rsplit('/')
        .next()
        .is_some_and(|p| p.contains(['.', '*', '?']))
    {
        true => format!("/{path}"),
        false => format!("/{path}/**"),
    }
}
// JSON with comments and trailing commas. Quoted slashes stay literal.
fn jsonc(text: &str) -> Result<String, String> {
    let mut output = String::new();
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    let mut string = false;
    let mut comma = None;
    while let Some(c) = chars.next() {
        match (string, c, chars.peek().copied()) {
            (true, '\\', Some(next)) => {
                output.push(c);
                output.push(next);
                chars.next();
                continue;
            }
            (false, '/', Some('/')) => {
                chars.by_ref().take_while(|c| *c != '\n').for_each(drop);
                output.push('\n');
                continue;
            }
            (false, '/', Some('*')) => {
                chars.next();
                block_comment(&mut chars)?;
                output.push(' ');
                continue;
            }
            (false, ']' | '}', _) => {
                output.truncate(comma.take().unwrap_or(output.len()));
            }
            _ => {}
        }
        if !string && !c.is_whitespace() {
            comma = (c == ',').then_some(output.len());
        }
        if c == '"' {
            string = !string;
        }
        output.push(c);
    }
    Ok(output)
}
fn block_comment(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<(), String> {
    while let Some(c) = chars.next() {
        if c == '*' && chars.next_if_eq(&'/').is_some() {
            return Ok(());
        }
    }
    Err("unterminated configuration comment".to_owned())
}

struct Boundary {
    path: Arc<str>,
    filter: Option<Filter>,
    failed: bool,
}
#[derive(Default)]
pub(super) struct Boundaries<'a>(BTreeMap<Language, BTreeMap<&'a str, Vec<Boundary>>>);
pub(super) type Selection<'a> = (
    &'a CanonicalRoot,
    &'a [ProjectAuthority],
    &'a [ProjectAuthority],
);
impl<'a> Boundaries<'a> {
    pub fn load(
        selection: Selection<'a>,
        limit: u64,
        admitted: &mut Vec<AdmittedAuthority>,
        issues: &mut Vec<IndexIssue>,
    ) -> Result<Self, CodeIntelligenceError> {
        let (root, selected, explicit) = selection;
        let mut boundaries = Self::default();
        for project in selected
            .iter()
            .filter(|p| !matches!(p.language(), Language::Rust | Language::Go))
        {
            let path = project.path();
            let read = read_config(root, project, limit, admitted);
            let boundary = Boundary::result(path, read, explicit.contains(project), issues)?;
            boundaries
                .0
                .entry(project.language())
                .or_default()
                .entry(directory_of(path))
                .or_default()
                .push(boundary);
        }
        Ok(boundaries)
    }
    pub fn authorities(&self, family: Language, language: Language, path: &str) -> Vec<Arc<str>> {
        let nearest = self.0.get(&family).and_then(|map| {
            directories(path).find_map(|dir| map.get(dir).map(|entries| (dir, entries)))
        });
        match nearest {
            Some((dir, entries)) => configured(entries, relative(dir, path), language),
            None => vec![directory_authority(family, path)],
        }
    }
}
fn configured(entries: &[Boundary], path: &str, language: Language) -> Vec<Arc<str>> {
    let paths: Vec<_> = entries
        .iter()
        .filter(|b| !b.failed && b.filter.as_ref().is_none_or(|f| f.admits(path, language)))
        .map(|b| Arc::clone(&b.path))
        .collect();
    if paths.is_empty() && entries.iter().all(|b| !b.failed) {
        let dir = directory_of(&entries[0].path);
        return vec![super::slice::beneath(
            dir,
            &format!("<excluded:{}>", language.token()),
        )];
    }
    paths
}
fn directories(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(directory_of(path)), |dir| {
        (!dir.is_empty()).then(|| directory_of(dir))
    })
}
fn directory_authority(family: Language, path: &str) -> Arc<str> {
    let dir = match family {
        Language::Java | Language::Kotlin => directories(path)
            .find(|dir| {
                let mut parts = dir.rsplit('/');
                parts.next() == Some(family.token()) && parts.nth(1) == Some("src")
            })
            .unwrap_or_default(),
        _ => "",
    };
    super::slice::beneath(dir, &format!("<directory:{}>", family.token()))
}
pub fn relative<'a>(dir: &str, path: &'a str) -> &'a str {
    path.strip_prefix(dir)
        .and_then(|p| p.strip_prefix('/'))
        .unwrap_or(path)
}
fn read_config(
    root: &CanonicalRoot,
    project: &ProjectAuthority,
    limit: u64,
    admitted: &mut Vec<AdmittedAuthority>,
) -> Result<Option<Filter>, CodeIntelligenceError> {
    let path = project.path();
    let bytes = read::bounded(root.as_path(), &root.resolve(path)?, (path, limit))?;
    admitted.push(AdmittedAuthority {
        path: path.into(),
        digest: read::digest(&bytes),
    });
    if project.language() != Language::TypeScript {
        return Ok(None);
    }
    Filter::parse(&bytes, path.ends_with("jsconfig.json"))
        .map(Some)
        .map_err(|reason| CodeIntelligenceError::Project {
            authority: path.into(),
            stage: IssueStage::Authority,
            reason: reason.into_boxed_str(),
        })
}

impl Boundary {
    fn result(
        path: &str,
        read: Result<Option<Filter>, CodeIntelligenceError>,
        explicit: bool,
        issues: &mut Vec<IndexIssue>,
    ) -> Result<Self, CodeIntelligenceError> {
        let path: Arc<str> = path.into();
        match read {
            Err(error) if explicit => Err(error),
            Err(error) => {
                issues.push(IndexIssue::classified(
                    IssueScope::Project {
                        authority: Arc::clone(&path),
                    },
                    &error,
                ));
                Ok(Self {
                    path,
                    failed: true,
                    filter: None,
                })
            }
            Ok(filter) => Ok(Self {
                path,
                failed: false,
                filter,
            }),
        }
    }
}
