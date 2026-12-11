fn main() {
    // The companion is installed next to the stock rustc executable.
    // Preserve the toolchain's own dynamic library search without
    // introducing a process-wide LD_LIBRARY_PATH.
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../lib");
}
