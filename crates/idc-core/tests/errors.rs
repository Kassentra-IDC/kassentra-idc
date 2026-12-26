use idc_core::error::IdcError;

#[test]
fn display_starts_with_code() {
    let cases = vec![
        IdcError::PathDenied("x".into()),
        IdcError::ApprovalRequired("x".into()),
        IdcError::PolicyDenied("x".into()),
        IdcError::NotFound("x".into()),
        IdcError::InvalidArgs("x".into()),
        IdcError::Timeout("x".into()),
        IdcError::Io("x".into()),
        IdcError::Internal("x".into()),
        IdcError::Conflict("x".into()),
        IdcError::Cancelled("x".into()),
        IdcError::AuditFailed("x".into()),
        IdcError::TooLarge("x".into()),
        IdcError::Unsupported("x".into()),
        IdcError::Stopped("x".into()),
    ];
    for e in cases {
        assert!(e.to_string().starts_with(&format!("{}: ", e.code())), "{e}");
    }
}

#[test]
fn new_codes_are_exact() {
    assert_eq!(IdcError::Conflict("x".into()).code(), "conflict");
    assert_eq!(IdcError::Cancelled("x".into()).code(), "cancelled");
    assert_eq!(IdcError::AuditFailed("x".into()).code(), "audit_failed");
    assert_eq!(IdcError::TooLarge("x".into()).code(), "too_large");
    assert_eq!(IdcError::Unsupported("x".into()).code(), "unsupported");
    assert_eq!(IdcError::Stopped("x".into()).code(), "stopped");
}
