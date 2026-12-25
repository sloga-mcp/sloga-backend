//! rocket_cors parses the `Origin` header of every request, before any login.

/// Nested `blob:` origins must not recurse once per level: before url 2.5.9
/// about 47 KB of them overflowed the stack and ended the process.
#[test]
fn a_deeply_nested_blob_origin_does_not_overflow_the_stack() {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let origin = format!("{}https://example.com", "blob:".repeat(80_000));
            if let Ok(url) = url::Url::parse(&origin) {
                let _ = url.origin();
            }
        })
        .expect("spawn")
        .join()
        .expect("no panic");
}
