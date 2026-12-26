use uuid::Uuid;

/// Случайный идентификатор с префиксом: "req-3f2a...", "s-9c1b...".
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

#[cfg(test)]
mod tests {
    use super::new_id;

    #[test]
    fn ids_have_prefix_and_are_unique() {
        let a = new_id("s");
        let b = new_id("s");
        assert!(a.starts_with("s-"), "{a}");
        assert_ne!(a, b);
        assert_eq!(a.len(), 2 + 32);
    }
}
