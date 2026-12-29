//! Page loads in an unmodified Chrome over Caltrop.
//!
//! The study asks what multi-family assumption diversity costs a real page
//! as well as a handshake. This crate answers it the way Web Page Replay
//! studies do: sites are recorded once into an archive, then loaded
//! again and again from that archive by an unmodified Chrome whose traffic
//! crosses an emulated network to a replay server. Between arms only the
//! secure transport changes (a Caltrop tier, or a TLS 1.3 calibration
//! baseline in the same QUIC stack), while browser, content and link stay
//! the same.
//!
//! The pieces: [`archive`] holds recorded pages, [`front`] is what Chrome
//! talks to, [`replay`] serves the archive at the far end of the link,
//! [`lab`] puts them together with the emulator, [`cdp`] and [`chrome`]
//! drive the browser, and [`run`] and [`record`] are the two experiments.

#![forbid(unsafe_code)]

pub mod archive;
pub mod cdp;
pub mod certs;
pub mod chrome;
pub mod front;
pub mod lab;
pub mod record;
pub mod replay;
pub mod run;
pub mod wire;

use std::sync::Arc;

/// rustls with ring's primitives, for the two TLS legs that are not under
/// test: Chrome to the front end on the loopback interface, and the
/// recorder to real origins. rustls marks ring's provider deprecated because
/// ring has no post-quantum key exchange; neither leg is measured.
#[allow(deprecated)]
pub fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
