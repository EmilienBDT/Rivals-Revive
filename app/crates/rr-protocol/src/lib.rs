//! Need for Speed Rivals protocol layer: TDF (Heat2), Fire2 framing, Blaze
//! components, `TLS 1.1` `OTG3` certificate generation/termination, `QoS`, `ByteVault`,
//! DLC entitlements, and Autolog/SpeedWalls.

#![forbid(unsafe_code)]

pub mod blaze;
pub mod bytevault;
pub mod dlc;
pub mod error;
pub mod fire2;
pub mod gamemanager;
pub mod nfs;
pub mod qos;
pub mod tdf;
pub mod tls;

pub use error::ProtocolError;
pub use fire2::{
    FIRE2_EXTENDED_HEADER_LEN, FIRE2_HEADER_LEN, FIRE2_OPT_EXTENDED_SIZE, Fire2Frame,
    Fire2MessageType, MAX_FIRE2_PAYLOAD_LEN,
};
pub use tdf::{
    MAX_TDF_NESTING_DEPTH, TdfField, TdfListItem, TdfTag, TdfValue, TdfVariable, TdfWireType,
    UNION_UNSET, decode_tdf, decode_varint, dump_tdf, encode_tdf, encode_varint, find_field,
    sort_fields_ascending, tdf_tag,
};
pub use tls::{
    CIPHER_TLS_RSA_WITH_RC4_128_SHA, DEFAULT_CN, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RSA_BITS,
    DEFAULT_VALIDITY_DAYS, HS_CERTIFICATE, HS_CLIENT_HELLO, HS_CLIENT_KEY_EXCHANGE, HS_FINISHED,
    HS_SERVER_HELLO, HS_SERVER_HELLO_DONE, LEAF_SERIAL, MAC_LEN, MAX_TLS_CIPHERTEXT_RECORD,
    MAX_TLS_FRAGMENT, OID_RSA_ENCRYPTION, RC4_KEY_LEN, RECORD_ALERT, RECORD_APPLICATION_DATA,
    RECORD_CHANGE_CIPHER_SPEC, RECORD_HANDSHAKE, Rc4State, SIG_OIDS, ServerIdentity, TlsKeyBlock,
    TlsRecordWire, TlsServerConfig, TlsStream, VER_SSL30, VER_TLS10, VER_TLS11, accept_tls11_rc4,
    connect_tls11_rc4_client, constant_time_eq, encoded_otg3_issuer_der,
    extract_public_key_from_der_cert, finished_verify_data, patch_signature_oid, prf_tls10,
    record_mac_sha1,
};

#[cfg(test)]
mod tests {
    #[test]
    fn core_dependency_links() {
        assert_eq!(rr_core::APP_NAME, "Rivals Revive");
    }
}
