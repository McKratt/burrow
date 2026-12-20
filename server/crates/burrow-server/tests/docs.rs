//! Anti-drift checks: the documentation must mention every configuration key and every
//! command line of the real program. The key and command lists are derived from the code
//! itself (serde's own "expected one of" list and clap's command tree), so adding a key or a
//! command without documenting it fails here.

use std::{fs, path::PathBuf};

use burrow_server::{cli::Cli, config::Config};
use clap::CommandFactory;

fn doc(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../docs")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

/// The field names serde lists when a `deny_unknown_fields` structure meets an unknown key:
/// ``unknown field `x`, expected one of `a`, `b`, ...``. They come from the real structure,
/// so the list cannot go stale.
fn fields_of(error: &str) -> Vec<String> {
    let (_, list) = error
        .split_once("expected one of ")
        .unwrap_or_else(|| panic!("no field list in the error: {error}"));
    let line = list.lines().next().expect("the list is on one line");
    line.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

fn config_keys() -> (Vec<String>, Vec<String>) {
    let top = Config::parse("not_a_key = 1").unwrap_err().to_string();
    let limits = Config::parse("[limits]\nnot_a_key = 1")
        .unwrap_err()
        .to_string();
    (fields_of(&top), fields_of(&limits))
}

#[test]
fn the_key_lists_come_from_the_real_structures() {
    let (top, limits) = config_keys();
    // Guards against a change in the error text silently producing empty lists.
    assert!(top.iter().any(|k| k == "listen"), "{top:?}");
    assert!(top.iter().any(|k| k == "limits"), "{top:?}");
    assert!(limits.iter().any(|k| k == "max_upload_secs"), "{limits:?}");
    assert!(top.len() >= 8 && limits.len() >= 15, "{top:?} {limits:?}");
}

#[test]
fn every_configuration_key_is_documented() {
    // The key table writes a top-level key as `key` and a `[limits]` key as `limits.key`.
    let page = doc("configuration.md");
    let (top, limits) = config_keys();
    let wanted = top
        .iter()
        .filter(|key| *key != "limits")
        .cloned()
        .chain(limits.iter().map(|key| format!("limits.{key}")))
        .chain(["[limits]".to_owned()]);
    let missing: Vec<String> = wanted
        .filter(|name| !page.contains(&format!("`{name}`")))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/configuration.md does not mention these keys: {missing:?}"
    );
}

/// The usage line of the command and of every subcommand below it, clap's own rendering.
fn usages(command: &mut clap::Command, out: &mut Vec<String>) {
    out.push(command.render_usage().to_string());
    for sub in command.get_subcommands_mut() {
        if sub.get_name() != "help" {
            usages(sub, out);
        }
    }
}

#[test]
fn every_command_synopsis_is_in_the_cli_page() {
    let page = doc("cli.md");
    let mut root = Cli::command();
    root.build();
    let mut lines = Vec::new();
    usages(&mut root, &mut lines);
    // The root, serve, init, ca, ca init, ca issue-server, users (4), enroll (2), devices (3).
    assert!(lines.len() >= 14, "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|line| line.starts_with("Usage: burrow-server")),
        "{lines:?}"
    );
    let missing: Vec<&String> = lines.iter().filter(|line| !page.contains(*line)).collect();
    assert!(
        missing.is_empty(),
        "docs/cli.md does not contain these usage lines: {missing:?}"
    );
}
