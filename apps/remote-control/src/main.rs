//! CLI entry point. The node implementation is also available as a library.
#![cfg_attr(not(test), windows_subsystem = "windows")]

fn main() -> anyhow::Result<()> {
    remote_control::run_cli()
}
