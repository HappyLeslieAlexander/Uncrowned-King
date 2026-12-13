use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use tokio::sync::watch;

use crate::config::ClientConfig;

const INITIAL_GENERATION: u64 = 1;

#[derive(Clone)]
pub(crate) struct ClientConfigState {
    current: watch::Sender<Arc<ClientConfigGeneration>>,
    next_generation: Arc<AtomicU64>,
}

pub(crate) struct ClientConfigGeneration {
    trust: Option<ValidatedTrust>,
    pub(crate) generation: u64,
    pub(crate) degraded_epoch: u64,
    config: Arc<ClientConfig>,
}

impl ClientConfigGeneration {
    pub(crate) fn snapshot(&self) -> ClientConfigSnapshot {
        ClientConfigSnapshot {
            trust: self.trust.clone(),
            generation: self.generation,
            degraded_epoch: self.degraded_epoch,
            config: Arc::clone(&self.config),
        }
    }
}

#[derive(Clone)]
pub(crate) struct ClientConfigSnapshot {
    pub(crate) trust: Option<ValidatedTrust>,
    pub(crate) generation: u64,
    pub(crate) degraded_epoch: u64,
    pub(crate) config: Arc<ClientConfig>,
}

#[derive(Clone)]
pub(crate) enum ValidatedTrust {
    None,
    Standard(Arc<rustls::ClientConfig>),
    StealthCa(Arc<Vec<rustls::pki_types::CertificateDer<'static>>>),
}

impl ClientConfigState {
    #[cfg(test)]
    pub(crate) fn new(config: ClientConfig) -> Self {
        Self::with_trust(config, None)
    }

    pub(crate) fn with_trust(config: ClientConfig, trust: Option<ValidatedTrust>) -> Self {
        let generation = Arc::new(ClientConfigGeneration {
            trust,
            generation: INITIAL_GENERATION,
            degraded_epoch: crate::session::degraded_epoch(),
            config: Arc::new(config),
        });
        let (current, _) = watch::channel(generation);
        Self {
            current,
            next_generation: Arc::new(AtomicU64::new(INITIAL_GENERATION + 1)),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.current.borrow().generation
    }

    pub(crate) fn snapshot(&self) -> ClientConfigSnapshot {
        self.current.borrow().snapshot()
    }

    #[cfg(test)]
    pub(crate) fn replace_with_degraded_epoch(
        &self,
        config: ClientConfig,
        degraded_epoch: u64,
    ) -> u64 {
        self.replace_with_trust(config, degraded_epoch, None)
    }

    pub(crate) fn replace_with_trust(
        &self,
        config: ClientConfig,
        degraded_epoch: u64,
        trust: Option<ValidatedTrust>,
    ) -> u64 {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        self.current.send_replace(Arc::new(ClientConfigGeneration {
            trust,
            generation,
            degraded_epoch,
            config: Arc::new(config),
        }));
        generation
    }

    #[cfg(test)]
    pub(crate) fn replace(&self, config: ClientConfig) -> u64 {
        self.replace_with_degraded_epoch(config, crate::session::degraded_epoch())
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<ClientConfigGeneration>> {
        self.current.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(server_addr: &str, secret: &str) -> ClientConfig {
        ClientConfig {
            server_addr: server_addr.to_owned(),
            server_addrs: None,
            server_name: "localhost".to_owned(),
            observability_listen: None,
            ca_cert_path: "ca.pem".to_owned(),
            key_id: "client".to_owned(),
            secret: secret.to_owned(),
            handshake_timeout_seconds: None,
            server_connect_retry_delay_millis: None,
            socks_handshake_timeout_seconds: None,
            tcp_open_timeout_seconds: None,
            udp_flow_idle_timeout_seconds: None,
            shutdown_timeout_seconds: None,
            max_pending_open_bytes: None,
            max_socks_connections: None,
            max_buffered_bytes_per_session: None,
            max_buffered_bytes_per_flow: None,
            max_carrier_sessions: None,
            relay_buffer_size: None,
            stealth: None,
            socks_auth: None,
            keep_health_session: None,
            max_session_lifetime_seconds: None,
        }
    }

    #[test]
    fn replacement_is_visible_only_to_new_snapshots() {
        let state =
            ClientConfigState::new(config("127.0.0.1:9443", "0123456789abcdef0123456789abcdef"));
        let old = state.snapshot();

        let generation =
            state.replace(config("127.0.0.1:9444", "fedcba9876543210fedcba9876543210"));
        let new = state.snapshot();

        assert_eq!(generation, 2);
        assert_eq!(state.generation(), 2);
        assert_eq!(old.generation, 1);
        assert_eq!(old.config.server_addr, "127.0.0.1:9443");
        assert_eq!(new.generation, 2);
        assert_eq!(new.config.server_addr, "127.0.0.1:9444");
        assert!(!Arc::ptr_eq(&old.config, &new.config));
    }

    #[tokio::test]
    async fn subscribe_observes_generation_updates() {
        let state =
            ClientConfigState::new(config("127.0.0.1:9443", "0123456789abcdef0123456789abcdef"));
        let mut rx = state.subscribe();
        assert_eq!(rx.borrow_and_update().generation, 1);

        let generation =
            state.replace(config("127.0.0.1:9444", "fedcba9876543210fedcba9876543210"));
        assert_eq!(generation, 2);

        rx.changed()
            .await
            .expect("config watch channel must remain open while state is alive");
        assert_eq!(rx.borrow_and_update().generation, 2);
    }

    #[test]
    fn snapshot_binds_degraded_epoch_across_reload_window() {
        let _degraded_state = crate::session::lock_degraded_state();
        let initial_epoch = crate::session::clear_degraded_endpoints();
        let state =
            ClientConfigState::new(config("127.0.0.1:9443", "0123456789abcdef0123456789abcdef"));
        let snap1 = state.snapshot();
        assert_eq!(snap1.generation, 1);
        assert_eq!(snap1.degraded_epoch, initial_epoch);

        // Clearing degraded endpoints before `replace_with_degraded_epoch` must
        // not let a concurrent generation-1 snapshot adopt the new epoch.
        let reloaded_epoch = crate::session::clear_degraded_endpoints();
        assert_ne!(reloaded_epoch, initial_epoch);
        let snap_mid = state.snapshot();
        assert_eq!(snap_mid.generation, 1);
        assert_eq!(snap_mid.degraded_epoch, initial_epoch);

        let generation = state.replace_with_degraded_epoch(
            config("127.0.0.1:9444", "fedcba9876543210fedcba9876543210"),
            reloaded_epoch,
        );
        assert_eq!(generation, 2);
        let snap2 = state.snapshot();
        assert_eq!(snap2.generation, 2);
        assert_eq!(snap2.degraded_epoch, reloaded_epoch);
    }

    #[test]
    fn with_trust_binds_initial_generation_and_isolates_from_reload() {
        let initial_roots = Arc::new(Vec::new());
        let state = ClientConfigState::with_trust(
            config("127.0.0.1:9443", "0123456789abcdef0123456789abcdef"),
            Some(ValidatedTrust::StealthCa(Arc::clone(&initial_roots))),
        );
        let snap1 = state.snapshot();
        assert_eq!(snap1.generation, 1);
        match &snap1.trust {
            Some(ValidatedTrust::StealthCa(roots)) => assert!(Arc::ptr_eq(roots, &initial_roots)),
            _ => panic!("expected initial generation to carry bound StealthCa trust"),
        }

        let next_roots = Arc::new(Vec::new());
        let gen2 = state.replace_with_trust(
            config("127.0.0.1:9444", "fedcba9876543210fedcba9876543210"),
            snap1.degraded_epoch + 1,
            Some(ValidatedTrust::StealthCa(Arc::clone(&next_roots))),
        );
        assert_eq!(gen2, 2);
        let snap2 = state.snapshot();
        match &snap2.trust {
            Some(ValidatedTrust::StealthCa(roots)) => {
                assert!(Arc::ptr_eq(roots, &next_roots));
                assert!(!Arc::ptr_eq(roots, &initial_roots));
            }
            _ => panic!("expected generation 2 to carry replacement StealthCa trust"),
        }
    }
}
