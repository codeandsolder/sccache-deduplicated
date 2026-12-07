pub fn value() -> u32 {
    fixture_leaf::offset(env!("FIXTURE_NUMBER").parse().unwrap())
}
