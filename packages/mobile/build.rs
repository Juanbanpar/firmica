fn main() {
    println!("cargo:rerun-if-changed=ios/Signing.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("ios")
        && std::env::var_os("CARGO_FEATURE_MOBILE").is_some()
    {
        cc::Build::new()
            .file("ios/Signing.m")
            .flag("-fobjc-arc")
            .compile("firmica_ios_signing");
        for framework in [
            "Foundation",
            "UIKit",
            "LocalAuthentication",
            "UniformTypeIdentifiers",
        ] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
}
