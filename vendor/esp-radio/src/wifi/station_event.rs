// The firmware policy tests use the same event transitions without the radio
// blob, Embassy, or atomic state. The driver adds the atomic representation.
macro_rules! declare_station_state {
    ($(#[$attribute:meta])*) => {
        /// Wi-Fi interface for station state.
        $(#[$attribute])*
        #[derive(PartialEq, Debug, Clone, Copy, Hash)]
        #[non_exhaustive]
        pub(crate) enum WifiStationState {
            /// Start initiated.
            Starting,
            /// Station started.
            Started,
            /// Connect initiated.
            Connecting,
            /// Station connected.
            Connected,
            /// Disconnect initiated.
            Disconnecting,
            /// Station disconnected.
            Disconnected,
            /// Stop initiated.
            Stopping,
            /// Station stopped
            Stopped,
            /// Uninitialized state.
            Uninitialized,
            /// Applying a station-only association, with link down until verified by the owner.
            VerifyingAssociation,
            /// A disconnect arrived while the owner was verifying the association.
            AssociationInterrupted,
            /// Station-only association verified against the driver's current AP.
            VerifiedAssociation,
            /// A disconnect arrived for an established link and needs reconciliation.
            CheckingLink,
            /// The driver is being queried about a previously verified link.
            ReconcilingLink,
            /// Waiting for the driver to confirm cancellation.
            CancellingAssociation,
            /// A cancellation event is available even if its original waiter was dropped.
            CancellationReported,
            /// Station ready to associate after a confirmed disconnect.
            ReadyToAssociate,
            /// A rejected start left the station's radio state unconfirmed.
            RequiresRestart,
        }

        impl WifiStationState {
            const fn after_event(self, event: WifiEvent) -> Option<Self> {
                use WifiStationState as S;
                match (self, event) {
                    (S::Starting, WifiEvent::StationStart) => Some(S::Started),
                    (S::Stopping, WifiEvent::StationStop) => Some(S::Stopped),
                    (S::Connecting, WifiEvent::StationConnected) => Some(S::Connected),
                    (
                        S::Connecting | S::Connected | S::Disconnecting,
                        WifiEvent::StationDisconnected,
                    ) => Some(S::Disconnected),
                    (
                        S::VerifiedAssociation | S::ReconcilingLink,
                        WifiEvent::StationDisconnected,
                    ) => Some(S::CheckingLink),
                    (S::VerifyingAssociation, WifiEvent::StationDisconnected) => {
                        Some(S::AssociationInterrupted)
                    }
                    (S::CancellingAssociation, WifiEvent::StationDisconnected) => {
                        Some(S::CancellationReported)
                    }
                    _ => None,
                }
            }
        }
    };
}

pub(crate) use declare_station_state;
