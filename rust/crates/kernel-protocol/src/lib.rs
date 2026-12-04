use std::io::{Read, Write};

pub use serde_json::{json, Value};
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T = Value> = std::result::Result<T, Error>;
pub const LIMIT: usize = 1024 * 1024;
const SCHEMA: &str = "appsec-review/kernel-call/1";

pub fn serve(
    command: &str,
    input: impl Read,
    mut output: impl Write,
    handler: impl FnOnce(&str, Value) -> Result,
) -> Result<()> {
    let mut bytes = Vec::new();
    input.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT {
        return Err("kernel request exceeds 1 MiB".into());
    }
    let mut value: Value = serde_json::from_slice(&bytes)?;
    let obj = value.as_object_mut().ok_or("kernel request is not an object")?;
    if obj.len() != 3 || obj.get("schema").and_then(Value::as_str) != Some(SCHEMA)
        || obj.get("command").and_then(Value::as_str) != Some(command) {
        return Err("invalid kernel request envelope".into());
    }
    let request = obj.remove("request").filter(Value::is_object).ok_or("missing kernel request")?;
    let result = handler(command, request)?;
    if !result.is_object() {
        return Err("kernel result is not an object".into());
    }
    let reply = serde_json::to_vec(&json!({"schema":SCHEMA, "command":command, "result":result}))?;
    if reply.len() + 1 > LIMIT {
        return Err("kernel result exceeds 1 MiB".into());
    }
    output.write_all(&reply)?;
    output.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatched_command_never_calls_handler_or_emits_success() {
        let mut output = Vec::new();
        let request = br#"{"schema":"appsec-review/kernel-call/1","command":"other","request":{}}"#;
        assert!(serve("probe", &request[..], &mut output, |_, _| unreachable!()).is_err());
        assert!(output.is_empty());
    }
}
