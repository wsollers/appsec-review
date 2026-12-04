use std::env;
use std::process::ExitCode;
use std::thread;

type Handler = fn(&str, kernel_protocol::Value) -> kernel_protocol::Result;
const COMMANDS: &[(&str, Handler)] = &[
    ("clangd-normalize", clangd_normalize::run),
    ("evidence-duplicate-groups", evidence_index::run),
    ("evidence-fts-export", evidence_index::run),
    ("evidence-fts-probe", evidence_index::run),
    ("evidence-location-join", evidence_index::run),
    ("graph-assign-secondary", graph_storage::run),
    ("graph-store-artifacts", graph_storage::run),
    ("hash-files", verify_shards::run),
    ("index-build", index_build::run),
    ("jsonl-row-index", jsonl_row_index::run),
    ("probe", probe),
    ("treesitter-normalize", treesitter_normalize::run),
    ("verify-shards", verify_shards::run),
];

fn available_threads() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

fn probe(_: &str, request: kernel_protocol::Value) -> kernel_protocol::Result {
    if !request.as_object().is_some_and(|obj| obj.is_empty()) {
        return Err("probe takes an empty request".into());
    }
    Ok(kernel_protocol::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "available_threads": available_threads(),
        "commands": COMMANDS.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    }))
}

fn dispatch(command: &str, request: kernel_protocol::Value) -> kernel_protocol::Result {
    let (_, handler) = COMMANDS.iter().find(|(name, _)| *name == command)
        .ok_or_else(|| format!("unknown kernel command: {command}"))?;
    handler(command, request)
}

fn print_probe() {
    let threads = available_threads();
    println!(
        "{{\"schema\":\"appsec-review/rust-kernel-probe/1\",\"binary\":\"appsec-kernel\",\"version\":\"{}\",\"arch\":\"{}\",\"os\":\"{}\",\"available_threads\":{}}}",
        env!("CARGO_PKG_VERSION"),
        env::consts::ARCH,
        env::consts::OS,
        threads
    );
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let command = args.next();
    if let Some(flag) = args.next() {
        if flag != "--protocol=1" || args.next().is_some() {
            eprintln!("invalid kernel invocation");
            return ExitCode::from(2);
        }
        if let Err(error) = kernel_protocol::serve(command.as_deref().unwrap_or(""), std::io::stdin().lock(), std::io::stdout().lock(), dispatch) {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    match command.as_deref() {
        Some("probe") => {
            print_probe();
            ExitCode::SUCCESS
        }
        Some("--help") | Some("-h") | None => {
            eprintln!("Usage: appsec-kernel probe | <command> --protocol=1\nCommands:");
            for (name, _) in COMMANDS {
                eprintln!("  {name}");
            }
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown subcommand: {other}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::available_threads;

    #[test]
    fn reports_at_least_one_thread() {
        assert!(available_threads() >= 1);
    }
}
