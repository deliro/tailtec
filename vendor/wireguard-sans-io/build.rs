//! Build the portable mlkem-native implementation.

fn main() {
    println!("cargo::rerun-if-changed=native");
    if std::env::var_os("CARGO_CFG_MIRI").is_some() {
        return;
    }

    let mut build = cc::Build::new();
    build
        .file("native/upstream/mlkem/mlkem_native.c")
        .include("native")
        .define("MLK_CONFIG_FILE", "\"tailtec_mlkem_config.h\"")
        .flag_if_supported("-ffreestanding")
        .opt_level_str("s");
    if std::env::var("TARGET").as_deref() == Ok("xtensa-esp32s3-none-elf") {
        build.compiler("xtensa-esp32s3-elf-gcc").flag("-mlongcalls");
    }
    build.compile("tailtec_mlkem768");
}
