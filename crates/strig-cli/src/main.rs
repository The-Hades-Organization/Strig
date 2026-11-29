//! The `strig` command-line tool: `test`, `audit`, `import`, `diff` and `lint`.
//!
//! Run `strig help` for the usage. The commands live in the `strig_cli` library so they can be tested
//! without a process; this binary only passes the arguments and the exit code through.

fn main() -> std::process::ExitCode {
    strig_cli::main_with_env()
}
