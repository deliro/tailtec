type Credentials<'a> = (&'a str, &'a str);

pub fn with_fallbacks<'a>(
    saved: impl Iterator<Item = Credentials<'a>> + Clone,
    embedded: impl Iterator<Item = Credentials<'static>>,
) -> impl Iterator<Item = Credentials<'a>> {
    saved.clone().chain(
        embedded.filter_map(move |(ssid, password)| -> Option<Credentials<'a>> {
            (!saved.clone().any(|(saved_ssid, _)| saved_ssid == ssid)).then_some((ssid, password))
        }),
    )
}
