use serde_json::Value;

use crate::error::{IdcError, Result};

fn invalid(key: &str, want: &str) -> IdcError {
    IdcError::InvalidArgs(format!("{key} must be {want}"))
}

pub fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    match args.get(key) {
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(invalid(key, "a string")),
        None => Err(IdcError::InvalidArgs(format!("{key} is required"))),
    }
}

pub fn arg_str_opt<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(invalid(key, "a string")),
    }
}

pub fn arg_u64(args: &Value, key: &str) -> Result<Option<u64>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid(key, "a non-negative integer")),
        Some(_) => Err(invalid(key, "a non-negative integer")),
    }
}

pub fn arg_bool(args: &Value, key: &str) -> Result<Option<bool>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(invalid(key, "a boolean")),
    }
}
