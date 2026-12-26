use idc_core::args::{arg_bool, arg_str, arg_u64};
use serde_json::json;

#[test]
fn strict_getters_reject_wrong_types() {
    let args = json!({ "limit": "10", "flag": "yes" });
    let err = arg_u64(&args, "limit").unwrap_err();
    assert_eq!(err.code(), "invalid_args");
    let err = arg_bool(&args, "flag").unwrap_err();
    assert_eq!(err.code(), "invalid_args");
}

#[test]
fn missing_optional_is_none() {
    let args = json!({});
    assert_eq!(arg_u64(&args, "limit").unwrap(), None);
    assert_eq!(arg_bool(&args, "flag").unwrap(), None);
    assert!(arg_str(&args, "path").is_err());
}

#[test]
fn negative_and_fractional_numbers_are_rejected() {
    let args = json!({ "a": -1, "b": 1.5 });
    assert_eq!(arg_u64(&args, "a").unwrap_err().code(), "invalid_args");
    assert_eq!(arg_u64(&args, "b").unwrap_err().code(), "invalid_args");
}

#[test]
fn null_is_treated_as_missing() {
    let args = json!({ "limit": null });
    assert_eq!(arg_u64(&args, "limit").unwrap(), None);
}
