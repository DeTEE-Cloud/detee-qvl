# The Rust crate over Intel SGX Quote Verification Library

Compile the https://gitea.detee.cloud/SGX/SGX-TDX-DCAP-QuoteVerificationLibrary</br>
To run crate tests do the following steps (replace the path with the real one)

```bash
QVL_LIB=/path/to/SGX-TDX-DCAP-QuoteVerificationLibrary/Src/build/Release/out/lib
DYLD_LIBRARY_PATH="$QVL_LIB" cargo test
```

Optionally if you want to use the debug version of the library:

```bash
# replace the library in the build.rs (notice the trailing d in the name)
# println!("cargo:rustc-link-lib=QuoteVerificationd");
QVL_LIB=/path/to/SGX-TDX-DCAP-QuoteVerificationLibrary/Src/build/Debug/out/lib
DYLD_LIBRARY_PATH="$QVL_LIB" RUSTFLAGS="-L $QVL_LIB" cargo test
```
