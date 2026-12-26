use idc_core::tool::{validate_args, ToolSpec};
use serde_json::json;

fn spec(additional: bool) -> ToolSpec {
    ToolSpec {
        name: "idc_ping",
        description: "d",
        input_schema: json!({
            "type": "object",
            "properties": {
                "a": { "type": "string" },
                "n": { "type": "integer" },
                "f": { "type": "boolean" },
                "o": { "type": "object" },
                "l": { "type": "array" }
            },
            "required": ["a"],
            "additionalProperties": additional
        }),
    }
}

#[test]
fn unknown_field_is_rejected_by_schema() {
    let s = spec(false);
    let err = validate_args(&s, &json!({ "a": "x", "b": 1 })).unwrap_err();
    assert_eq!(err.code(), "invalid_args");
    let err = validate_args(&s, &json!({})).unwrap_err();
    assert_eq!(err.code(), "invalid_args");
    assert!(validate_args(&s, &json!({ "a": "x" })).is_ok());
}

#[test]
fn types_are_checked() {
    let s = spec(false);
    assert!(validate_args(
        &s,
        &json!({ "a": "x", "n": 5, "f": true, "o": {}, "l": [] })
    )
    .is_ok());
    assert_eq!(
        validate_args(&s, &json!({ "a": 1 })).unwrap_err().code(),
        "invalid_args"
    );
    assert_eq!(
        validate_args(&s, &json!({ "a": "x", "n": "5" }))
            .unwrap_err()
            .code(),
        "invalid_args"
    );
    assert_eq!(
        validate_args(&s, &json!({ "a": "x", "f": 1 }))
            .unwrap_err()
            .code(),
        "invalid_args"
    );
    assert_eq!(
        validate_args(&s, &json!({ "a": "x", "o": [] }))
            .unwrap_err()
            .code(),
        "invalid_args"
    );
    assert_eq!(
        validate_args(&s, &json!({ "a": "x", "l": {} }))
            .unwrap_err()
            .code(),
        "invalid_args"
    );
}

#[test]
fn additional_properties_true_allows_unknown() {
    let s = spec(true);
    assert!(validate_args(&s, &json!({ "a": "x", "b": 1 })).is_ok());
}

#[test]
fn non_object_arguments_are_rejected() {
    let s = spec(false);
    assert_eq!(
        validate_args(&s, &json!([1, 2])).unwrap_err().code(),
        "invalid_args"
    );
}
