fn main() {
    println!("cargo:rerun-if-changed=ios/Signing.m");
    println!("cargo:rerun-if-changed=ios/NfcDnie.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("ios")
        || std::env::var_os("CARGO_FEATURE_MOBILE").is_none()
    {
        return;
    }

    cc::Build::new()
        .file("ios/Signing.m")
        .file("ios/NfcDnie.m")
        .flag("-fobjc-arc")
        .compile("firmica_ios_signing");
    for framework in [
        "CoreGraphics",
        "Foundation",
        "UIKit",
        "LocalAuthentication",
        "UniformTypeIdentifiers",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }

    if std::env::var("CARGO_CFG_TARGET_ABI").as_deref() == Ok("sim") {
        link_simulator_entitlements();
    } else {
        println!("cargo:rustc-link-lib=framework=CoreNFC");
    }
}

fn link_simulator_entitlements() {
    const ENTITLEMENTS: &str = "ios/Simulator.entitlements";
    println!("cargo:rerun-if-changed={ENTITLEMENTS}");
    let plist = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .join(ENTITLEMENTS);
    let der = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap())
        .join("simulator-entitlements.der");
    let status = std::process::Command::new("/usr/bin/derq")
        .args(["query", "-f", "xml", "--raw", "-i"])
        .arg(&plist)
        .arg("-o")
        .arg(&der)
        .status()
        .expect("run macOS derq for iOS Simulator");
    assert!(status.success(), "encode iOS Simulator entitlements");

    // Simulator entitlements live in Mach-O sections. Device signing supplies
    // the actual application identifier through its provisioning profile.
    for (section, path) in [("__entitlements", plist), ("__ents_der", der)] {
        for arg in ["-sectcreate", "__TEXT", section, path.to_str().unwrap()] {
            println!("cargo:rustc-link-arg-bin=mobile=-Xlinker");
            println!("cargo:rustc-link-arg-bin=mobile={arg}");
        }
    }
}
