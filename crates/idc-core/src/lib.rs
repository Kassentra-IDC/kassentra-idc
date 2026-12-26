pub mod args;
pub mod audit;
pub mod error;
pub mod ids;
pub mod local_state;
pub mod pathguard;
pub mod policy;
pub mod tool;
pub mod winlock;


pub const NAME: &str = "idc-core";

#[cfg(test)]
mod tests {
    #[test]
    fn crate_name_is_set() {
        assert_eq!(crate::NAME, "idc-core");
    }
}
