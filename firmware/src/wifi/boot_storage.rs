use esp_storage::FlashStorage;

use crate::{
    flash_layout::retry_reads,
    identity::{self, DeviceIdentity},
    storage::{self, Profiles, Storage},
};

pub async fn load(
    mut flash: FlashStorage<'_>,
) -> (
    Option<DeviceIdentity>,
    Option<Storage<'_>>,
    Option<Profiles>,
) {
    let identity = identity::load_or_create(&mut flash).await.ok();

    let Some(mut storage) = retry_reads(flash, |flash| match Storage::new(flash) {
        Ok(storage) => Ok(Some(storage)),
        Err((flash, storage::Error::Read)) => Err(flash),
        Err(_) => Ok(None),
    })
    .await
    else {
        return (identity, None, None);
    };

    let profiles = retry_reads(&mut storage, |storage| match storage.load() {
        Err(storage::Error::Read) => Err(storage),
        result => Ok(result.ok()),
    })
    .await;
    (identity, Some(storage), profiles)
}
