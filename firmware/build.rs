use std::env;

#[allow(
    clippy::print_stdout,
    reason = "Cargo receives build directives on stdout."
)]
fn main() -> Result<(), String> {
    println!("cargo::rerun-if-changed=build.rs");
    if cfg!(feature = "heltec") == cfg!(feature = "headless-xiao") {
        return Err(
            "Select Heltec (default) or use --no-default-features --features headless-xiao".into(),
        );
    }
    if !cfg!(feature = "headless-xiao") {
        return Ok(());
    }

    let admin_token = "TAILTEC_ADMIN_TOKEN_SHA256";
    println!("cargo::rerun-if-env-changed={admin_token}");
    let digest = read_env(admin_token)?;
    if let Some(digest) = &digest
        && (digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(format!("{admin_token} must contain 64 hexadecimal digits"));
    }

    for suffix in ["", "_2", "_3", "_4"] {
        let ssid_name = format!("TAILTEC_WIFI_SSID{suffix}");
        let password_name = format!("TAILTEC_WIFI_PASSWORD{suffix}");
        println!("cargo::rerun-if-env-changed={ssid_name}");
        println!("cargo::rerun-if-env-changed={password_name}");

        // rustc inherits credentials from Cargo for env!. Only variable names
        // belong in diagnostics and build directives.
        let ssid = read_env(&ssid_name)?;
        let password = read_env(&password_name)?;
        if (digest.is_some() || !suffix.is_empty()) && ssid.is_none() && password.is_none() {
            continue;
        }
        let ssid = ssid.ok_or_else(|| format!("Set {ssid_name} to a UTF-8 Wi-Fi name"))?;
        let password =
            password.ok_or_else(|| format!("Set {password_name} to a UTF-8 WPA2 password"))?;
        validate(&ssid_name, &ssid, &password_name, &password)?;
    }
    Ok(())
}

fn read_env(name: &str) -> Result<Option<String>, String> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(format!("{name} must contain UTF-8")),
    }
}

fn validate(
    ssid_name: &str,
    ssid: &str,
    password_name: &str,
    password: &str,
) -> Result<(), String> {
    if !(1..=32).contains(&ssid.len()) || ssid.contains('\0') {
        return Err(format!(
            "{ssid_name} must contain 1–32 UTF-8 bytes without NUL"
        ));
    }

    if !((8..=63).contains(&password.len()) && !password.contains('\0')
        || password.len() == 64 && password.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(format!(
            "{password_name} must contain 8–63 UTF-8 bytes without NUL or 64 hex digits"
        ));
    }
    Ok(())
}
