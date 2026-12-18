// SPDX-License-Identifier: Apache-2.0

fn main() {
    // libmodsecurity v3 ships a pkg-config file. `MODSECURITY_LIB_DIR` overrides it for
    // builds against a locally compiled copy.
    if let Some(dir) = std::env::var_os("MODSECURITY_LIB_DIR") {
        println!("cargo:rustc-link-search=native={}", dir.to_string_lossy());
        println!("cargo:rustc-link-lib=modsecurity");
    } else if let Err(e) = pkg_config::Config::new()
        .atleast_version("3.0.10")
        .probe("modsecurity")
    {
        println!(
            "cargo:warning=libmodsecurity >= 3.0.10 not found via pkg-config ({e}); \
             install libmodsecurity-dev or set MODSECURITY_LIB_DIR"
        );
        // Fall back to a plain link so the error comes from the linker with a clear name.
        println!("cargo:rustc-link-lib=modsecurity");
    }
    println!("cargo:rerun-if-env-changed=MODSECURITY_LIB_DIR");
    println!("cargo:rerun-if-changed=build.rs");
}
