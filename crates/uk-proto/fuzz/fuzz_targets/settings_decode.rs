#![no_main]

//! Fuzzes SETTINGS payload decoding and both v1.0 and v3.0 negotiation.
//!
//! Decoding must never panic on arbitrary input. Successfully decoded settings
//! are run through both `negotiated_v1_0` and `negotiated_v3_0` (which enforce
//! protocol revision exact matching and peer-advertised upper bounds) as well
//! as re-encoding.

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use uk_proto::Settings;

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    if let Ok(settings) = Settings::decode(&mut input) {
        let _ = settings.negotiated_v1_0();
        let _ = settings.negotiated_v3_0();

        let mut encoded = BytesMut::new();
        let _ = settings.encode(&mut encoded);
    }
});
