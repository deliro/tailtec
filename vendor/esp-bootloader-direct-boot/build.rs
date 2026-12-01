fn main() {
    println!("cargo::rerun-if-changed=ld/esp32s3");
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    println!("cargo::rustc-link-search={manifest_dir}/ld/esp32s3");
}
