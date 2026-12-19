// A DERP region advertises at most eight nodes. Retry each eligible position
// once even when the map changes while a connection is in flight.
const MAX_NODES: usize = 8;

#[derive(Clone, Copy, Default)]
pub(super) struct Attempts {
    next_node: usize,
    failure: Option<&'static str>,
}

impl Attempts {
    pub(super) fn next<T>(self, candidates: impl Iterator<Item = Option<T>>) -> Option<(T, Self)> {
        let (index, relay) = candidates
            .enumerate()
            .take(MAX_NODES)
            .skip(self.next_node)
            .find_map(|(index, relay)| relay.map(|relay| (index, relay)))?;
        Some((
            relay,
            Self {
                next_node: index.saturating_add(1),
                ..self
            },
        ))
    }

    pub(super) const fn number(self) -> usize {
        self.next_node
    }

    pub(super) fn failed(self, reason: &'static str) -> Self {
        // If any attempt failed for another reason, the sweep does not prove
        // that this Wi-Fi profile cannot reach the region.
        let failure = self.failure.filter(|error| !is_unreachable(error));
        Self {
            failure: failure.or(Some(reason)),
            ..self
        }
    }

    pub(super) fn error(self) -> &'static str {
        self.failure.unwrap_or("DERP region")
    }
}

fn is_unreachable(error: &str) -> bool {
    matches!(error, "DERP DNS" | "DERP TCP" | "DERP connect timeout")
}
