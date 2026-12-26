use serde::Serialize;
use serde_json::Value;

use crate::error::{IdcError, Result};

#[derive(Debug, Clone, Serialize)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Проверяет обязательные поля, типы и запрет неизвестных полей.
/// Схема инструмента — источник истины: additionalProperties = false во всех схемах.
pub fn validate_args(spec: &ToolSpec, args: &Value) -> Result<()> {
    let obj = args
        .as_object()
        .ok_or_else(|| IdcError::InvalidArgs("arguments must be an object".into()))?;
    let schema = spec
        .input_schema
        .as_object()
        .ok_or_else(|| IdcError::Internal(format!("{}: broken schema", spec.name)))?;

    if let Some(Value::Array(required)) = schema.get("required") {
        for r in required {
            let key = r.as_str().unwrap_or_default();
            if !obj.contains_key(key) {
                return Err(IdcError::InvalidArgs(format!("{key} is required")));
            }
        }
    }

    let props = schema.get("properties").and_then(Value::as_object);
    for (key, value) in obj {
        let Some(prop) = props.and_then(|p| p.get(key)) else {
            if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
                return Err(IdcError::InvalidArgs(format!("unknown argument {key}")));
            }
            continue;
        };
        let want = prop.get("type").and_then(Value::as_str).unwrap_or("any");
        let ok = match want {
            "string" => value.is_string(),
            "integer" => value.is_u64() || value.is_i64(),
            "boolean" => value.is_boolean(),
            "object" => value.is_object(),
            "array" => value.is_array(),
            _ => true,
        };
        if !ok {
            return Err(IdcError::InvalidArgs(format!("{key} must be {want}")));
        }
    }
    Ok(())
}
