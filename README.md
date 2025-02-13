# The Rust crate for Intel SGX Quote Verification in deTee stack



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

### TEST
> cargo test --release -- --nocapture --test-threads 1