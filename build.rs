fn main() {
    if cfg!(target_os = "macos") {
        println!("cargo:rustc-flags=-l dylib=c++");
    } else if cfg!(target_os = "linux") {
        println!("cargo:rustc-flags=-l dylib=stdc++");
    }
    println!("cargo:rustc-link-search=lib");
    println!("cargo:rustc-link-lib=QuoteVerification");
    // println!("cargo:rustc-link-lib=AttestationCommons");
    // println!("cargo:rustc-link-lib=AttestationParsers");
    // println!("cargo:rustc-link-lib=QuoteVerification");
}
