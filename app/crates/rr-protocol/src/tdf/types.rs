//! `TDF` (`Heat2`) wire types, values, fields, and diagnostic helpers.

use std::fmt::Write as _;

use super::TdfTag;
use crate::ProtocolError;

/// Sentinel union discriminant indicating no active union member.
pub const UNION_UNSET: u8 = 0x7F;

/// Maximum recursion depth allowed while decoding nested `TDF` containers.
pub const MAX_TDF_NESTING_DEPTH: usize = 32;

/// `TDF` (`Heat2`) wire type identifier byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TdfWireType {
    /// Signed/unsigned variable-length integer.
    Int = 0x00,
    /// Length-prefixed NUL-terminated string.
    String = 0x01,
    /// Length-prefixed opaque byte blob.
    Blob = 0x02,
    /// `0x00`-terminated sequence of tagged fields.
    Struct = 0x03,
    /// Homogeneous list (or struct-union list such as `HNET`).
    List = 0x04,
    /// Key-value map (keys strictly sorted on the wire).
    Map = 0x05,
    /// Discriminated union holding a single optional tagged member.
    Union = 0x06,
    /// Dynamically typed variable `TDF` object (`tdf_id` + fields).
    Variable = 0x07,
    /// Two-varint Blaze object type `(component, type)`.
    ObjectType = 0x08,
    /// Three-varint Blaze object id `(component, type, id)`.
    ObjectId = 0x09,
    /// Big-endian 32-bit `IEEE 754` floating-point number.
    Float = 0x0A,
}

impl TdfWireType {
    /// Converts a raw wire type byte into a [`TdfWireType`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfDecode`] if the byte is not a known `Heat2` type.
    pub fn try_from_u8(byte: u8) -> Result<Self, ProtocolError> {
        match byte {
            0x00 => Ok(Self::Int),
            0x01 => Ok(Self::String),
            0x02 => Ok(Self::Blob),
            0x03 => Ok(Self::Struct),
            0x04 => Ok(Self::List),
            0x05 => Ok(Self::Map),
            0x06 => Ok(Self::Union),
            0x07 => Ok(Self::Variable),
            0x08 => Ok(Self::ObjectType),
            0x09 => Ok(Self::ObjectId),
            0x0A => Ok(Self::Float),
            other => Err(ProtocolError::TdfDecode(format!(
                "unknown TDF wire type 0x{other:02x}"
            ))),
        }
    }
}

/// Element inside a `TDF` list.
#[derive(Debug, Clone, PartialEq)]
pub enum TdfListItem {
    /// Standard untagged homogeneous list value.
    Value(TdfValue),
    /// Struct-union element (used by `HNET` in `createGame` / `NotifyGameSetup`).
    UnionStruct {
        /// Active union variant index (`1..=0x7E`).
        variant: u8,
        /// Nested fields terminated by `0x00`.
        fields: Vec<TdfField>,
    },
}

/// Present `TDF` variable payload carrying its class `tdf_id` and fields.
#[derive(Debug, Clone, PartialEq)]
pub struct TdfVariable {
    /// `TDF` class identifier varint.
    pub tdf_id: i64,
    /// Fields inside the variable object.
    pub fields: Vec<TdfField>,
}

/// Typed `TDF` (`Heat2`) value.
#[derive(Debug, Clone, PartialEq)]
pub enum TdfValue {
    /// Variable-length integer.
    Int(i64),
    /// String value (`UTF-8`, decoded with `ISO-8859-1` fallback for legacy bytes).
    String(String),
    /// Binary blob.
    Blob(Vec<u8>),
    /// Nested struct fields.
    Struct(Vec<TdfField>),
    /// List of homogeneous items (or struct-unions when `elem_type == Struct`).
    List {
        /// Wire type of list elements.
        elem_type: TdfWireType,
        /// Elements in wire order.
        items: Vec<TdfListItem>,
    },
    /// Key-value map (strictly sorted by key when encoded).
    Map {
        /// Wire type of keys.
        key_type: TdfWireType,
        /// Wire type of values.
        val_type: TdfWireType,
        /// Map entries.
        entries: Vec<(Self, Self)>,
    },
    /// Discriminated union (`active == UNION_UNSET` when `member` is `None`).
    Union {
        /// Active variant index or [`UNION_UNSET`].
        active: u8,
        /// Active tagged field when set.
        member: Option<Box<TdfField>>,
    },
    /// Optional variable `TDF` object.
    Variable(Option<TdfVariable>),
    /// Blaze object type `(component, type)`.
    ObjectType(i64, i64),
    /// Blaze object id `(component, type, id)`.
    ObjectId(i64, i64, i64),
    /// Big-endian 32-bit float.
    Float(f32),
}

impl TdfValue {
    /// Returns the `Heat2` wire type byte corresponding to this value variant.
    #[must_use]
    pub const fn wire_type(&self) -> TdfWireType {
        match self {
            Self::Int(_) => TdfWireType::Int,
            Self::String(_) => TdfWireType::String,
            Self::Blob(_) => TdfWireType::Blob,
            Self::Struct(_) => TdfWireType::Struct,
            Self::List { .. } => TdfWireType::List,
            Self::Map { .. } => TdfWireType::Map,
            Self::Union { .. } => TdfWireType::Union,
            Self::Variable(_) => TdfWireType::Variable,
            Self::ObjectType(_, _) => TdfWireType::ObjectType,
            Self::ObjectId(_, _, _) => TdfWireType::ObjectId,
            Self::Float(_) => TdfWireType::Float,
        }
    }
}

/// Tagged `TDF` field (`tag + wire_type + value`).
#[derive(Debug, Clone, PartialEq)]
pub struct TdfField {
    /// 24-bit `TDF` tag.
    pub tag: TdfTag,
    /// Typed field value.
    pub value: TdfValue,
}

impl TdfField {
    /// Constructs a new tagged field from a [`TdfTag`] and [`TdfValue`].
    #[must_use]
    pub const fn new(tag: TdfTag, value: TdfValue) -> Self {
        Self { tag, value }
    }

    /// Creates an integer field.
    #[must_use]
    pub const fn int(tag: TdfTag, value: i64) -> Self {
        Self::new(tag, TdfValue::Int(value))
    }

    /// Creates a string field.
    #[must_use]
    pub fn string(tag: TdfTag, value: impl Into<String>) -> Self {
        Self::new(tag, TdfValue::String(value.into()))
    }

    /// Creates a binary blob field.
    #[must_use]
    pub fn blob(tag: TdfTag, value: Vec<u8>) -> Self {
        Self::new(tag, TdfValue::Blob(value))
    }

    /// Creates a nested struct field.
    #[must_use]
    pub fn structure(tag: TdfTag, fields: Vec<Self>) -> Self {
        Self::new(tag, TdfValue::Struct(fields))
    }

    /// Creates an empty list field of the given element wire type.
    #[must_use]
    pub const fn empty_list(tag: TdfTag, elem_type: TdfWireType) -> Self {
        Self::new(
            tag,
            TdfValue::List {
                elem_type,
                items: Vec::new(),
            },
        )
    }

    /// Creates a list-of-integers field.
    #[must_use]
    pub fn list_int(tag: TdfTag, values: impl IntoIterator<Item = i64>) -> Self {
        let items = values
            .into_iter()
            .map(|v| TdfListItem::Value(TdfValue::Int(v)))
            .collect();
        Self::new(
            tag,
            TdfValue::List {
                elem_type: TdfWireType::Int,
                items,
            },
        )
    }

    /// Creates a list-of-strings field.
    #[must_use]
    pub fn list_string(tag: TdfTag, values: impl IntoIterator<Item = String>) -> Self {
        let items = values
            .into_iter()
            .map(|v| TdfListItem::Value(TdfValue::String(v)))
            .collect();
        Self::new(
            tag,
            TdfValue::List {
                elem_type: TdfWireType::String,
                items,
            },
        )
    }

    /// Creates a list-of-structs field.
    #[must_use]
    pub fn list_struct(tag: TdfTag, rows: Vec<Vec<Self>>) -> Self {
        let items = rows
            .into_iter()
            .map(|fields| TdfListItem::Value(TdfValue::Struct(fields)))
            .collect();
        Self::new(
            tag,
            TdfValue::List {
                elem_type: TdfWireType::Struct,
                items,
            },
        )
    }

    /// Creates an empty map field with the specified key and value wire types.
    #[must_use]
    pub const fn empty_map(tag: TdfTag, key_type: TdfWireType, val_type: TdfWireType) -> Self {
        Self::new(
            tag,
            TdfValue::Map {
                key_type,
                val_type,
                entries: Vec::new(),
            },
        )
    }

    /// Creates a set union field.
    #[must_use]
    pub fn union_set(tag: TdfTag, active: u8, member: Self) -> Self {
        Self::new(
            tag,
            TdfValue::Union {
                active,
                member: Some(Box::new(member)),
            },
        )
    }

    /// Creates an unset union field (`0x7F`).
    #[must_use]
    pub const fn union_unset(tag: TdfTag) -> Self {
        Self::new(
            tag,
            TdfValue::Union {
                active: UNION_UNSET,
                member: None,
            },
        )
    }

    /// Creates an absent variable field.
    #[must_use]
    pub const fn variable_absent(tag: TdfTag) -> Self {
        Self::new(tag, TdfValue::Variable(None))
    }

    /// Creates a present variable field.
    #[must_use]
    pub fn variable_present(tag: TdfTag, tdf_id: i64, fields: Vec<Self>) -> Self {
        Self::new(
            tag,
            TdfValue::Variable(Some(TdfVariable { tdf_id, fields })),
        )
    }

    /// Creates an `ObjectType` field.
    #[must_use]
    pub const fn obj_type(tag: TdfTag, component: i64, obj_type: i64) -> Self {
        Self::new(tag, TdfValue::ObjectType(component, obj_type))
    }

    /// Creates an `ObjectId` field.
    #[must_use]
    pub const fn obj_id(tag: TdfTag, component: i64, obj_type: i64, obj_id: i64) -> Self {
        Self::new(tag, TdfValue::ObjectId(component, obj_type, obj_id))
    }

    /// Creates a 32-bit float field.
    #[must_use]
    pub const fn float(tag: TdfTag, value: f32) -> Self {
        Self::new(tag, TdfValue::Float(value))
    }
}

/// Finds the first field matching `tag` in a slice of fields.
#[must_use]
pub fn find_field(fields: &[TdfField], tag: TdfTag) -> Option<&TdfValue> {
    fields.iter().find(|f| f.tag == tag).map(|f| &f.value)
}

/// Sorts fields in ascending `Heat2` tag order (in place).
pub fn sort_fields_ascending(fields: &mut [TdfField]) {
    fields.sort_by_key(|f| f.tag);
}

/// Formats a decoded `TDF` field tree into a human-readable multi-line string.
#[must_use]
pub fn dump_tdf(fields: &[TdfField]) -> String {
    let mut out = String::new();
    dump_fields(fields, 0, &mut out);
    out
}

fn dump_fields(fields: &[TdfField], indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    for field in fields {
        match &field.value {
            TdfValue::Struct(nested) => {
                let _ = writeln!(out, "{pad}{} (struct)", field.tag);
                dump_fields(nested, indent + 1, out);
            }
            TdfValue::Union {
                active,
                member: Some(member),
            } => {
                let _ = writeln!(out, "{pad}{} (union, variant {active})", field.tag);
                dump_fields(std::slice::from_ref(member.as_ref()), indent + 1, out);
            }
            TdfValue::Union { member: None, .. } => {
                let _ = writeln!(out, "{pad}{} (union) = UNSET", field.tag);
            }
            TdfValue::Variable(Some(var)) => {
                let _ = writeln!(
                    out,
                    "{pad}{} (variable, tdfId=0x{:x})",
                    field.tag, var.tdf_id
                );
                dump_fields(&var.fields, indent + 1, out);
            }
            TdfValue::Variable(None) => {
                let _ = writeln!(out, "{pad}{} (variable) = ABSENT", field.tag);
            }
            other => {
                let _ = writeln!(out, "{pad}{} = {other:?}", field.tag);
            }
        }
    }
}
