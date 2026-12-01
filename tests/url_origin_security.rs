use url::{Origin, Url};

#[test]
fn nested_blob_origin_is_opaque_without_recursive_stack_growth() {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let input = format!("{}https://example.invalid/", "blob:".repeat(10_000));
            let parsed = Url::parse(&input).expect("nested blob URL parses");
            assert!(matches!(parsed.origin(), Origin::Opaque(_)));
        })
        .expect("security test thread starts")
        .join()
        .expect("origin computation completes without abort or panic");
}

#[test]
fn ordinary_https_and_single_blob_origins_keep_their_tuple() {
    for input in [
        "https://example.invalid:8443/path",
        "blob:https://example.invalid:8443/object",
    ] {
        let parsed = Url::parse(input).expect("ordinary URL parses");
        assert_eq!(
            parsed.origin().ascii_serialization(),
            "https://example.invalid:8443"
        );
    }
}
