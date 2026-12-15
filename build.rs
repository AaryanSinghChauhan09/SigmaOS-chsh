fn main() {
    // No -dev symlinks on this host: link the versioned runtime libs.
    println!("cargo:rustc-link-arg=-l:libpam.so.0");
    println!("cargo:rustc-link-arg=-l:libpam_misc.so.0");
}
