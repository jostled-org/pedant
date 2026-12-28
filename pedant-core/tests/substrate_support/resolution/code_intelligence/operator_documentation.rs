//! 11.T3: what an operator is told to install, and what they are shown to run.
//!
//! The README introduces the three tools. The navigation guide pairs each
//! command with its MCP tool. Both documents must use current commands.

use std::collections::BTreeSet;

use crate::resolution::authority_scan::read_text;
use crate::resolution::code_intelligence::installation_model::PRODUCTS;
use crate::resolution::code_intelligence::served_inventory::{
    CLI_SOURCE, REGISTRY_SOURCE, Served,
    assert_the_graph_gate_withholds_exactly_the_documented_extras, names, served_commands,
    served_tools,
};
use crate::resolution::manifest_reader::manifest_table;

const README: &str = "README.md";
const NAVIGATION: &str = "docs/navigation.md";

/// The heading of the navigation guide's command table.
const NAVIGATION_TABLE_HEADING: &str = "| Command | Tool | Answers |";

/// The command the product serves that answers no navigation question.
///
/// It is the transport for the other eight, so it has no tool beside it in the
/// guide's table and is excluded from the pairing below rather than left to
/// fail it.
const TRANSPORT_COMMAND: &str = "mcp";

/// Route spellings the cutover withdrew.
///
/// A README that still shows one of these is telling an operator to run a
/// command the installed binary refuses. Each is checked against the whole
/// document, because a retired route in prose is as wrong as one in a fence.
const RETIRED_ROUTES: [&str; 4] = [
    "pedant-snippet extract",
    "extract_path",
    "enclosing_unit",
    "SnippetError",
];

/// Compare the installation instructions and navigation guide with the shipped tools.
#[test]
fn code_intelligence_readme_examples_use_one_navigation_product() {
    let readme = read_text(README);
    assert!(readme.contains(&format!("]({NAVIGATION})")));
    let guide = read_text(NAVIGATION);
    let commands = served_commands();
    let tools = served_tools();

    assert_three_products_are_installed(&readme);
    assert_every_product_states_its_own_role();
    assert_the_graph_gate_withholds_exactly_the_documented_extras(&commands, &tools);
    assert_the_command_and_tool_table_is_the_served_inventory(&guide, &commands, &tools);
    for (path, document) in [(README, &readme), (NAVIGATION, &guide)] {
        assert_every_example_names_a_served_command(path, document, &commands);
        assert_no_retired_route_is_shown(path, document);
    }
}

/// The README tells an operator to install each product exactly once, and no
/// fourth one.
fn assert_three_products_are_installed(readme: &str) {
    for product in &PRODUCTS {
        let install = format!("cargo install {}\n", product.package);
        assert_eq!(
            readme.matches(&install).count(),
            1,
            "{README} states `cargo install {}` exactly once",
            product.package
        );
    }
    let installed = readme.matches("cargo install ").count();
    assert_eq!(
        installed,
        PRODUCTS.len() + 1,
        "{README} states {installed} install lines; the three products plus the one \
         feature-selecting repeat are expected"
    );
}

/// Each manifest publishes its own role, so a registry listing tells the three
/// apart.
fn assert_every_product_states_its_own_role() {
    for product in &PRODUCTS {
        let manifest = manifest_table(product.manifest);
        let description = manifest
            .get("package")
            .and_then(|package| package.get("description"))
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| panic!("{} publishes a description", product.manifest));
        assert!(
            description.contains(product.role),
            "{}'s description must name its role ({}): {description}",
            product.package,
            product.role
        );
    }
}

/// Check counts before pairing. A zip alone would hide a missing command or tool.
fn assert_the_command_and_tool_table_is_the_served_inventory(
    guide: &str,
    commands: &[Served],
    tools: &[Served],
) {
    let rows = table_rows(guide);
    let command_names = names(commands);
    let tool_names = names(tools);
    let navigable: Box<[&str]> = command_names
        .iter()
        .copied()
        .filter(|command| *command != TRANSPORT_COMMAND)
        .collect();
    assert_eq!(
        tool_names.len(),
        navigable.len(),
        "{CLI_SOURCE} serves {} commands that answer a navigation question and \
         {REGISTRY_SOURCE} serves {} tools, so no pairing of the two is exact",
        navigable.len(),
        tool_names.len()
    );
    let paired: Box<[(Box<str>, Box<str>)]> = tool_names
        .iter()
        .zip(navigable.iter())
        .map(|(tool, command)| (Box::from(*command), Box::from(*tool)))
        .collect();
    assert_eq!(
        rows, paired,
        "{NAVIGATION} must pair every served command with the tool that answers it"
    );

    let documented: BTreeSet<&str> = rows
        .iter()
        .map(|(command, _)| &**command)
        .chain([TRANSPORT_COMMAND])
        .collect();
    let served: BTreeSet<&str> = command_names.iter().copied().collect();
    assert_eq!(
        documented, served,
        "{NAVIGATION} documents exactly the commands {CLI_SOURCE} serves"
    );

    let documented: BTreeSet<&str> = rows.iter().map(|(_, tool)| &**tool).collect();
    let served: BTreeSet<&str> = tool_names.iter().copied().collect();
    assert_eq!(
        documented, served,
        "{NAVIGATION} documents exactly the tools {REGISTRY_SOURCE} serves"
    );
}

/// Every `pedant-snippet` invocation in a fenced example names a served command.
///
/// An option rather than a command — `pedant-snippet --version` — states no
/// question and is skipped; a bare mention with nothing after it is the install
/// line, which the product claim above already owns.
fn assert_every_example_names_a_served_command(path: &str, document: &str, commands: &[Served]) {
    let served: BTreeSet<&str> = names(commands).iter().copied().collect();
    let mut examined = 0;
    for line in fenced_lines(document) {
        let mut words = line.split_whitespace().peekable();
        while let Some(word) = words.next() {
            if word != "pedant-snippet" {
                continue;
            }
            let Some(next) = words.peek() else { continue };
            if next.starts_with('-') {
                continue;
            }
            examined += 1;
            assert!(
                served.contains(*next),
                "{path} shows `pedant-snippet {next}`, which {CLI_SOURCE} does not serve"
            );
        }
    }
    assert!(
        examined > 0,
        "{path} shows no `pedant-snippet` invocation, so this claim read nothing"
    );
}

/// No retired route survives anywhere in the document.
fn assert_no_retired_route_is_shown(path: &str, document: &str) {
    for route in RETIRED_ROUTES {
        assert!(
            !document.contains(route),
            "{path} still shows the withdrawn route {route}"
        );
    }
}

/// Read only the command table. Reject malformed rows so the count stays exact.
fn table_rows(guide: &str) -> Box<[(Box<str>, Box<str>)]> {
    let rows: Box<[(Box<str>, Box<str>)]> = guide
        .lines()
        .skip_while(|line| line.trim() != NAVIGATION_TABLE_HEADING)
        .skip(2)
        .take_while(|line| line.trim_start().starts_with('|'))
        .map(|line| {
            let cells: Box<[&str]> = line.split('|').map(str::trim).collect();
            match &*cells {
                [_, command, tool, _, _] => (backticked(command, line), backticked(tool, line)),
                _ => panic!(
                    "{NAVIGATION} states the navigation row [{line}], which this reader cannot turn \
                     into a command and tool pair"
                ),
            }
        })
        .collect();
    assert!(
        !rows.is_empty(),
        "{NAVIGATION} must state the navigation table under `{NAVIGATION_TABLE_HEADING}`"
    );
    rows
}

/// One table cell's backticked name.
fn backticked(cell: &str, row: &str) -> Box<str> {
    cell.strip_prefix('`')
        .and_then(|rest| rest.strip_suffix('`'))
        .map(Box::from)
        .unwrap_or_else(|| {
            panic!(
                "{NAVIGATION} states the navigation row [{row}], whose cell [{cell}] names nothing"
            )
        })
}

/// Every line inside a fenced block, which is where an example lives.
fn fenced_lines(document: &str) -> Box<[&str]> {
    let mut fenced = false;
    document
        .lines()
        .filter(|line| match line.starts_with("```") {
            true => {
                fenced = !fenced;
                false
            }
            false => fenced,
        })
        .collect()
}
