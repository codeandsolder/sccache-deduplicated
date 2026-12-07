extern crate proc_macro;
#[proc_macro]
pub fn emit(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let default = std::fs::read_to_string("macro-input.txt").unwrap();
    let name = std::env::var("SCCACHE_PROBE_LINK").unwrap_or(default);
    format!("#[link(name={name:?},kind=\"static\")] unsafe extern \"C\" {{}} ").parse().unwrap()
}
