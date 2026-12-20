//! Rows that each name one check: its sites, and its exact message.

use pedant_core::check_config::{CheckConfig, ConfigFile};

use super::judge::{configured, judged, stated, switch};

/// A check's code, a source, and the line, the column, and the opening spelling
/// of each finding.
pub(crate) type SiteRow = (
    &'static str,
    &'static str,
    &'static [(usize, usize, &'static str)],
);

/// Judge each row at `path` with the one check it is about.
pub(crate) fn assert_sites(path: &str, rows: &[SiteRow]) {
    for &(code, source, expected) in rows {
        let found = judged(path, source, &configured(&switch(code))).violations;
        let sites: Vec<_> = stated(&found)
            .into_iter()
            .map(|(line, column, raised, message)| {
                assert_eq!(raised, code, "{source}");
                let opening = message
                    .strip_prefix('`')
                    .and_then(|rest| rest.split('`').next());
                let spelling = opening.unwrap_or_else(|| panic!("no spelling opens: {message}"));
                (line, column, spelling)
            })
            .collect();
        assert_eq!(sites, expected, "{code} at {path}: {source}");
    }
}

/// Each check of `rows` says exactly its message, and nothing until its switch
/// is on.
pub(crate) fn assert_messages(path: &str, rows: &[(&str, &str, &str)]) {
    for (code, source, expected) in rows {
        let silent = judged(path, source, &CheckConfig::default()).violations;
        assert_eq!(stated(&silent), [], "{code}");
        let found = judged(path, source, &configured(&switch(code))).violations;
        let messages: Vec<&str> = found.iter().map(|violation| &*violation.message).collect();
        assert_eq!(messages, [*expected], "{code}");
        let file: ConfigFile = toml::from_str(&format!(
            "{}[overrides.\"{path}\"]\n{}",
            switch(code),
            switch(code).replace("true", "false")
        ))
        .unwrap_or_else(|error| panic!("{error}: {code}"));
        let overridden = CheckConfig::from_config_file(&file)
            .resolve_for_path(path, Some(&file))
            .expect("the override leaves the path on")
            .into_owned();
        assert_eq!(
            stated(&judged(path, source, &overridden).violations),
            [],
            "{code}"
        );
    }
}

/// The codes of `category` are exactly those that `rows` covers.
pub(crate) fn assert_covers(category: &str, rows: &[(&str, &str, &str)]) {
    let listed = pedant_core::ALL_CHECKS
        .iter()
        .filter(|info| info.category == category);
    for info in listed {
        assert!(
            rows.iter().any(|(code, ..)| *code == info.code),
            "no row for {}",
            info.code
        );
    }
}
