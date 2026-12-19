pub fn iter() -> impl Iterator<Item = (&'static str, &'static str)> {
    [
        option_env!("TAILTEC_WIFI_SSID").zip(option_env!("TAILTEC_WIFI_PASSWORD")),
        option_env!("TAILTEC_WIFI_SSID_2").zip(option_env!("TAILTEC_WIFI_PASSWORD_2")),
        option_env!("TAILTEC_WIFI_SSID_3").zip(option_env!("TAILTEC_WIFI_PASSWORD_3")),
        option_env!("TAILTEC_WIFI_SSID_4").zip(option_env!("TAILTEC_WIFI_PASSWORD_4")),
    ]
    .into_iter()
    .flatten()
}
