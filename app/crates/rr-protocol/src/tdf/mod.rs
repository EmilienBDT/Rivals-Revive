//! `TDF` (`Heat2`) binary codec for Blaze payloads.

pub mod codec;
pub mod tag;
pub mod types;

pub use codec::{decode_tdf, decode_varint, encode_tdf, encode_varint};
pub use tag::{TdfTag, tdf_tag};
pub use types::{
    MAX_TDF_NESTING_DEPTH, TdfField, TdfListItem, TdfValue, TdfVariable, TdfWireType, UNION_UNSET,
    dump_tdf, find_field, sort_fields_ascending,
};
