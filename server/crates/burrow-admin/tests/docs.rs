//! Anti-drift check for the admin tool: `docs/cli.md` must contain every `burrow-admin` usage line
//! and every option of every command, taken from clap's own command tree. It lives here, not in
//! `burrow-server`, because `burrow-admin` depends on `burrow-server` and not the other way round.

use std::{fs, path::PathBuf};

use burrow_admin::cli::Cli;
use clap::CommandFactory;

fn cli_page() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../docs/cli.md");
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

/// The part of the page that describes `burrow-admin` (its section runs to the end of the page).
fn admin_section(page: &str) -> &str {
    page.split_once("\n## burrow-admin\n")
        .expect("docs/cli.md has no `## burrow-admin` section")
        .1
}

/// The text of one `### burrow-admin <name>` subsection, up to the next `###` heading.
fn subsection<'a>(section: &'a str, name: &str) -> &'a str {
    let heading = format!("### burrow-admin {name}\n");
    let after = section
        .split_once(&heading)
        .unwrap_or_else(|| panic!("docs/cli.md has no `{}` heading", heading.trim()))
        .1;
    after.split("\n### ").next().expect("split yields one part")
}

#[test]
fn every_admin_usage_line_and_option_is_in_the_cli_page() {
    let page = cli_page();
    let section = admin_section(&page);
    let mut root = Cli::command();
    root.build();

    let usage = root.render_usage().to_string();
    assert!(usage.starts_with("Usage: burrow-admin"), "{usage}");
    let mut missing = Vec::new();
    if !section.contains(&usage) {
        missing.push(usage);
    }

    let mut commands = 0;
    for sub in root
        .get_subcommands_mut()
        .filter(|sub| sub.get_name() != "help")
    {
        commands += 1;
        let text = subsection(section, sub.get_name());
        let usage = sub.render_usage().to_string();
        assert!(usage.starts_with("Usage: burrow-admin "), "{usage}");
        if !text.contains(&usage) {
            missing.push(usage);
        }
        for arg in sub.get_arguments() {
            let Some(long) = arg.get_long().filter(|long| *long != "help") else {
                continue;
            };
            // A table row starts an option as `--name <VALUE>` or `--name`, inside backticks.
            if !text.contains(&format!("`--{long} ")) && !text.contains(&format!("`--{long}`")) {
                missing.push(format!("burrow-admin {}: --{long}", sub.get_name()));
            }
        }
    }
    // Guards against the command tree silently coming back empty: init and serve.
    assert_eq!(commands, 2);
    assert!(
        missing.is_empty(),
        "docs/cli.md does not document: {missing:?}"
    );
}
