#[derive(Clone, Copy)]
pub enum Direct {
    Confirmed,
    Unavailable,
}

#[derive(Clone, Copy)]
pub enum Use {
    ActiveOrNegotiating,
    Idle,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Recovery {
    ContinueDirect,
    ReconnectRelay,
}

pub const fn after_disconnect(direct: Direct, usage: Use) -> Recovery {
    match (direct, usage) {
        (Direct::Confirmed, Use::ActiveOrNegotiating) => Recovery::ContinueDirect,
        (Direct::Confirmed, Use::Idle)
        | (Direct::Unavailable, Use::ActiveOrNegotiating | Use::Idle) => Recovery::ReconnectRelay,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_loss_does_not_end_a_confirmed_direct_transfer_or_negotiation() {
        assert_eq!(
            after_disconnect(Direct::Confirmed, Use::ActiveOrNegotiating),
            Recovery::ContinueDirect
        );
    }

    #[test]
    fn relay_reconnects_when_the_direct_transfer_becomes_idle() {
        assert_eq!(
            after_disconnect(Direct::Confirmed, Use::Idle),
            Recovery::ReconnectRelay
        );
    }

    #[test]
    fn an_unproven_direct_route_cannot_keep_a_failed_relay_session_alive() {
        assert_eq!(
            after_disconnect(Direct::Unavailable, Use::ActiveOrNegotiating),
            Recovery::ReconnectRelay
        );
    }
}
