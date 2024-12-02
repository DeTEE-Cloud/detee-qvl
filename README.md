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


## Caching Mechanism

The library uses a caching system to optimize performance when verifying Intel SGX quotes. By default, cache files are stored in `~/.detee/cache`.

### Customizing Cache Directory

You can specify a custom cache directory using the `DETEE_DIR` environment variable:

```bash
export DETEE_DIR=/path/to/your/custom/cache
```

You can dynamically set the cache directory while runtime
```rust
std::env::set_var("DETEE_DIR", "/home/ubuntu/.cache/qvl_cache");
```