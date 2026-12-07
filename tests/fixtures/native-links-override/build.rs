fn main() {
    assert_eq!(std::env::var("DEP_FIXTURE_TOKEN").unwrap(), "configured");
    assert_eq!(std::env::var("CARGO_CFG_FEATURE").unwrap(), "");
}
