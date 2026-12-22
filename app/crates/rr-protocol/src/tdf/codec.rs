//! Non-panicking binary encoder and decoder for `TDF` (`Heat2`).

use std::cmp::Ordering;

use super::tag::TdfTag;
use super::types::{
    MAX_TDF_NESTING_DEPTH, TdfField, TdfListItem, TdfValue, TdfVariable, TdfWireType, UNION_UNSET,
};
use crate::ProtocolError;

/// Encodes a signed/unsigned 64-bit integer using `Heat2` varint rules.
///
/// Byte 0 stores bits `0..=5` of the magnitude, bit `6` as the sign bit, and
/// bit `7` as the continuation flag. Subsequent bytes carry 7 magnitude bits
/// plus bit `7` as the continuation flag.
pub fn encode_varint(value: i64, out: &mut Vec<u8>) {
    let neg = value < 0;
    let mut mag = value.unsigned_abs();
    let mut first = u8::try_from(mag & 0x3F).unwrap_or(0);
    mag >>= 6;
    if neg {
        first |= 0x40;
    }
    if mag != 0 {
        first |= 0x80;
    }
    out.push(first);

    while mag != 0 {
        let mut next = u8::try_from(mag & 0x7F).unwrap_or(0);
        mag >>= 7;
        if mag != 0 {
            next |= 0x80;
        }
        out.push(next);
    }
}

/// Decodes a `Heat2` varint from `buf` starting at `*pos`, guarding against
/// truncation, shift overflow, and 64-bit magnitude overflow.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if input is truncated or overflows `i64`.
pub fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<i64, ProtocolError> {
    let &first = buf
        .get(*pos)
        .ok_or_else(|| ProtocolError::TdfDecode("truncated varint".to_owned()))?;
    *pos += 1;

    let neg = (first & 0x40) != 0;
    let mut mag = u64::from(first & 0x3F);
    let mut cont = (first & 0x80) != 0;
    let mut shift = 6u32;

    while cont {
        if shift >= 64 {
            return Err(ProtocolError::TdfDecode(
                "varint exceeds 64 bits".to_owned(),
            ));
        }
        let &byte = buf
            .get(*pos)
            .ok_or_else(|| ProtocolError::TdfDecode("truncated varint continuation".to_owned()))?;
        *pos += 1;

        let bits = u64::from(byte & 0x7F);
        let max_bits = 64 - shift;
        if max_bits < 7 && (bits >> max_bits) != 0 {
            return Err(ProtocolError::TdfDecode(
                "varint magnitude overflow".to_owned(),
            ));
        }
        mag |= bits << shift;
        shift += 7;
        cont = (byte & 0x80) != 0;
    }

    if neg {
        if mag == (1u64 << 63) {
            Ok(i64::MIN)
        } else {
            let signed = i64::try_from(mag)
                .map_err(|_| ProtocolError::TdfDecode("negative varint overflow".to_owned()))?;
            Ok(-signed)
        }
    } else {
        i64::try_from(mag)
            .map_err(|_| ProtocolError::TdfDecode("positive varint overflow".to_owned()))
    }
}

/// Encodes a top-level list of `TDF` fields (no trailing `0x00` terminator).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] on invalid list/map/union layouts.
pub fn encode_tdf(fields: &[TdfField]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::new();
    for field in fields {
        encode_field(field, &mut out, 0)?;
    }
    Ok(out)
}

/// Decodes a top-level `TDF` (`Heat2`) payload into tagged fields.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] on malformed, truncated, or overly deep inputs.
pub fn decode_tdf(buf: &[u8]) -> Result<Vec<TdfField>, ProtocolError> {
    let mut pos = 0usize;
    let (fields, _) = decode_fields(buf, &mut pos, buf.len(), 0, false)?;
    Ok(fields)
}

fn encode_field(field: &TdfField, out: &mut Vec<u8>, depth: usize) -> Result<(), ProtocolError> {
    if depth > MAX_TDF_NESTING_DEPTH {
        return Err(ProtocolError::TdfEncode(
            "maximum TDF nesting depth exceeded".to_owned(),
        ));
    }
    out.extend_from_slice(&field.tag.as_bytes());
    out.push(field.value.wire_type() as u8);
    encode_value(&field.value, out, depth)
}

fn encode_len_prefixed_bytes(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), ProtocolError> {
    let len = i64::try_from(bytes.len())
        .map_err(|_| ProtocolError::TdfEncode("length exceeds i64::MAX".to_owned()))?;
    encode_varint(len, out);
    out.extend_from_slice(bytes);
    Ok(())
}

fn encode_string(text: &str, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
    let bytes = text.as_bytes();
    let len = i64::try_from(bytes.len().saturating_add(1))
        .map_err(|_| ProtocolError::TdfEncode("string length exceeds i64::MAX".to_owned()))?;
    encode_varint(len, out);
    out.extend_from_slice(bytes);
    out.push(0x00);
    Ok(())
}

fn encode_value(value: &TdfValue, out: &mut Vec<u8>, depth: usize) -> Result<(), ProtocolError> {
    match value {
        TdfValue::Int(v) => {
            encode_varint(*v, out);
            Ok(())
        }
        TdfValue::String(s) => encode_string(s, out),
        TdfValue::Blob(bytes) => encode_len_prefixed_bytes(bytes, out),
        TdfValue::Struct(fields) => {
            for f in fields {
                encode_field(f, out, depth + 1)?;
            }
            out.push(0x00);
            Ok(())
        }
        TdfValue::List { elem_type, items } => encode_list(*elem_type, items, out, depth),
        TdfValue::Map {
            key_type,
            val_type,
            entries,
        } => encode_map(*key_type, *val_type, entries, out, depth),
        TdfValue::Union { active, member } => {
            if *active == UNION_UNSET {
                if member.is_some() {
                    return Err(ProtocolError::TdfEncode(
                        "unset union (0x7F) must not carry a member".to_owned(),
                    ));
                }
                out.push(UNION_UNSET);
                Ok(())
            } else {
                let Some(field) = member.as_deref() else {
                    return Err(ProtocolError::TdfEncode(format!(
                        "union variant {active} is missing its member field"
                    )));
                };
                out.push(*active);
                encode_field(field, out, depth + 1)
            }
        }
        TdfValue::Variable(None) => {
            out.push(0x00);
            Ok(())
        }
        TdfValue::Variable(Some(var)) => {
            out.push(0x01);
            encode_varint(var.tdf_id, out);
            for f in &var.fields {
                encode_field(f, out, depth + 1)?;
            }
            out.push(0x00);
            Ok(())
        }
        TdfValue::ObjectType(comp, ty) => {
            encode_varint(*comp, out);
            encode_varint(*ty, out);
            Ok(())
        }
        TdfValue::ObjectId(comp, ty, id) => {
            encode_varint(*comp, out);
            encode_varint(*ty, out);
            encode_varint(*id, out);
            Ok(())
        }
        TdfValue::Float(f) => {
            out.extend_from_slice(&f.to_be_bytes());
            Ok(())
        }
    }
}

fn encode_list(
    elem_type: TdfWireType,
    items: &[TdfListItem],
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), ProtocolError> {
    out.push(elem_type as u8);
    let count = i64::try_from(items.len())
        .map_err(|_| ProtocolError::TdfEncode("list length exceeds i64::MAX".to_owned()))?;
    encode_varint(count, out);

    for item in items {
        match item {
            TdfListItem::Value(v) => {
                if v.wire_type() != elem_type {
                    return Err(ProtocolError::TdfEncode(format!(
                        "list element type mismatch: expected {elem_type:?}, got {:?}",
                        v.wire_type()
                    )));
                }
                encode_value(v, out, depth + 1)?;
            }
            TdfListItem::UnionStruct { variant, fields } => {
                if elem_type != TdfWireType::Struct {
                    return Err(ProtocolError::TdfEncode(
                        "UnionStruct item is only valid in Struct lists".to_owned(),
                    ));
                }
                if *variant == 0 || *variant >= 0x80 {
                    return Err(ProtocolError::TdfEncode(format!(
                        "invalid struct-list union variant 0x{variant:02x}"
                    )));
                }
                out.push(*variant);
                for f in fields {
                    encode_field(f, out, depth + 1)?;
                }
                out.push(0x00);
            }
        }
    }
    Ok(())
}

fn compare_map_keys(a: &TdfValue, b: &TdfValue) -> Ordering {
    match (a, b) {
        (TdfValue::String(sa), TdfValue::String(sb)) => sa.as_bytes().cmp(sb.as_bytes()),
        (TdfValue::Int(ia), TdfValue::Int(ib)) => ia.cmp(ib),
        _ => {
            let mut ba = Vec::new();
            let mut bb = Vec::new();
            let _ = encode_value(a, &mut ba, 0);
            let _ = encode_value(b, &mut bb, 0);
            ba.cmp(&bb)
        }
    }
}

fn encode_map(
    key_type: TdfWireType,
    val_type: TdfWireType,
    entries: &[(TdfValue, TdfValue)],
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), ProtocolError> {
    out.push(key_type as u8);
    out.push(val_type as u8);
    let count = i64::try_from(entries.len())
        .map_err(|_| ProtocolError::TdfEncode("map length exceeds i64::MAX".to_owned()))?;
    encode_varint(count, out);

    let mut order: Vec<usize> = (0..entries.len()).collect();
    for (k, v) in entries {
        if k.wire_type() != key_type {
            return Err(ProtocolError::TdfEncode(format!(
                "map key type mismatch: expected {key_type:?}, got {:?}",
                k.wire_type()
            )));
        }
        if v.wire_type() != val_type {
            return Err(ProtocolError::TdfEncode(format!(
                "map value type mismatch: expected {val_type:?}, got {:?}",
                v.wire_type()
            )));
        }
    }

    // Strict ascending key order is required by NFS14.exe's binary search (e.g. CONF, SPWA).
    order.sort_by(|&i, &j| compare_map_keys(&entries[i].0, &entries[j].0));
    for idx in order {
        let (k, v) = &entries[idx];
        encode_value(k, out, depth + 1)?;
        encode_value(v, out, depth + 1)?;
    }
    Ok(())
}

fn read_byte(buf: &[u8], pos: &mut usize, end: usize) -> Result<u8, ProtocolError> {
    if *pos >= end {
        return Err(ProtocolError::TdfDecode(
            "unexpected end of TDF buffer".to_owned(),
        ));
    }
    let &b = buf
        .get(*pos)
        .ok_or_else(|| ProtocolError::TdfDecode("unexpected end of TDF buffer".to_owned()))?;
    *pos += 1;
    Ok(b)
}

fn read_length(buf: &[u8], pos: &mut usize, end: usize) -> Result<usize, ProtocolError> {
    let raw = decode_varint(buf, pos)?;
    if raw < 0 {
        return Err(ProtocolError::TdfDecode(format!(
            "negative TDF length {raw}"
        )));
    }
    let len = usize::try_from(raw)
        .map_err(|_| ProtocolError::TdfDecode("TDF length exceeds usize".to_owned()))?;
    let remaining = end.saturating_sub(*pos);
    if len > remaining {
        return Err(ProtocolError::TdfDecode(format!(
            "TDF length {len} exceeds remaining {remaining} bytes"
        )));
    }
    Ok(len)
}

fn decode_string(buf: &[u8], pos: &mut usize, end: usize) -> Result<String, ProtocolError> {
    let len = read_length(buf, pos, end)?;
    let slice = buf
        .get(*pos..*pos + len)
        .ok_or_else(|| ProtocolError::TdfDecode("truncated TDF string".to_owned()))?;
    *pos += len;
    let trimmed = slice.strip_suffix(&[0x00]).unwrap_or(slice);
    match std::str::from_utf8(trimmed) {
        Ok(s) => Ok(s.to_owned()),
        // Fall back to ISO-8859-1 byte mapping for legacy Latin-1 strings.
        Err(_) => Ok(trimmed.iter().map(|&b| char::from(b)).collect()),
    }
}

fn decode_fields(
    buf: &[u8],
    pos: &mut usize,
    end: usize,
    depth: usize,
    expect_terminator: bool,
) -> Result<(Vec<TdfField>, bool), ProtocolError> {
    if depth > MAX_TDF_NESTING_DEPTH {
        return Err(ProtocolError::TdfDecode(
            "maximum TDF nesting depth exceeded".to_owned(),
        ));
    }

    let mut fields = Vec::new();
    while *pos < end {
        let peek = buf
            .get(*pos)
            .copied()
            .ok_or_else(|| ProtocolError::TdfDecode("truncated TDF field".to_owned()))?;
        if peek == 0x00 {
            *pos += 1;
            return Ok((fields, true));
        }
        let field = decode_one_field(buf, pos, end, depth)?;
        fields.push(field);
    }

    if expect_terminator {
        return Err(ProtocolError::TdfDecode(
            "missing 0x00 terminator for nested TDF struct".to_owned(),
        ));
    }
    Ok((fields, false))
}

fn decode_one_field(
    buf: &[u8],
    pos: &mut usize,
    end: usize,
    depth: usize,
) -> Result<TdfField, ProtocolError> {
    let tag_end = pos
        .checked_add(3)
        .ok_or_else(|| ProtocolError::TdfDecode("TDF offset overflow".to_owned()))?;
    if tag_end > end {
        return Err(ProtocolError::TdfDecode("truncated TDF tag".to_owned()));
    }
    let tag_slice = buf
        .get(*pos..tag_end)
        .ok_or_else(|| ProtocolError::TdfDecode("truncated TDF tag".to_owned()))?;
    let tag = TdfTag::from_bytes([tag_slice[0], tag_slice[1], tag_slice[2]]);
    *pos = tag_end;

    let wtype_byte = read_byte(buf, pos, end)?;
    let wtype = TdfWireType::try_from_u8(wtype_byte)?;
    let value = decode_value(buf, pos, end, wtype, depth)?;
    Ok(TdfField::new(tag, value))
}

fn decode_value(
    buf: &[u8],
    pos: &mut usize,
    end: usize,
    wtype: TdfWireType,
    depth: usize,
) -> Result<TdfValue, ProtocolError> {
    if depth > MAX_TDF_NESTING_DEPTH {
        return Err(ProtocolError::TdfDecode(
            "maximum TDF nesting depth exceeded".to_owned(),
        ));
    }

    match wtype {
        TdfWireType::Int => Ok(TdfValue::Int(decode_varint(buf, pos)?)),
        TdfWireType::String => Ok(TdfValue::String(decode_string(buf, pos, end)?)),
        TdfWireType::Blob => {
            let len = read_length(buf, pos, end)?;
            let slice = buf
                .get(*pos..*pos + len)
                .ok_or_else(|| ProtocolError::TdfDecode("truncated TDF blob".to_owned()))?;
            *pos += len;
            Ok(TdfValue::Blob(slice.to_vec()))
        }
        TdfWireType::Struct => {
            let (fields, _) = decode_fields(buf, pos, end, depth + 1, true)?;
            Ok(TdfValue::Struct(fields))
        }
        TdfWireType::List => decode_list(buf, pos, end, depth),
        TdfWireType::Map => decode_map(buf, pos, end, depth),
        TdfWireType::Union => {
            let active = read_byte(buf, pos, end)?;
            if active == UNION_UNSET {
                Ok(TdfValue::Union {
                    active,
                    member: None,
                })
            } else {
                let member = decode_one_field(buf, pos, end, depth + 1)?;
                Ok(TdfValue::Union {
                    active,
                    member: Some(Box::new(member)),
                })
            }
        }
        TdfWireType::Variable => {
            let present = read_byte(buf, pos, end)?;
            if present == 0x00 {
                Ok(TdfValue::Variable(None))
            } else if present == 0x01 {
                let tdf_id = decode_varint(buf, pos)?;
                let (fields, _) = decode_fields(buf, pos, end, depth + 1, true)?;
                Ok(TdfValue::Variable(Some(TdfVariable { tdf_id, fields })))
            } else {
                Err(ProtocolError::TdfDecode(format!(
                    "invalid TDF variable presence byte 0x{present:02x}"
                )))
            }
        }
        TdfWireType::ObjectType => {
            let comp = decode_varint(buf, pos)?;
            let ty = decode_varint(buf, pos)?;
            Ok(TdfValue::ObjectType(comp, ty))
        }
        TdfWireType::ObjectId => {
            let comp = decode_varint(buf, pos)?;
            let ty = decode_varint(buf, pos)?;
            let id = decode_varint(buf, pos)?;
            Ok(TdfValue::ObjectId(comp, ty, id))
        }
        TdfWireType::Float => {
            let f_end = pos
                .checked_add(4)
                .ok_or_else(|| ProtocolError::TdfDecode("TDF offset overflow".to_owned()))?;
            if f_end > end {
                return Err(ProtocolError::TdfDecode("truncated TDF float".to_owned()));
            }
            let slice = buf
                .get(*pos..f_end)
                .ok_or_else(|| ProtocolError::TdfDecode("truncated TDF float".to_owned()))?;
            *pos = f_end;
            Ok(TdfValue::Float(f32::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3],
            ])))
        }
    }
}

fn decode_list(
    buf: &[u8],
    pos: &mut usize,
    end: usize,
    depth: usize,
) -> Result<TdfValue, ProtocolError> {
    let elem_type = TdfWireType::try_from_u8(read_byte(buf, pos, end)?)?;
    let count = read_length(buf, pos, end)?;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        if elem_type == TdfWireType::Struct {
            let peek = buf
                .get(*pos)
                .copied()
                .ok_or_else(|| ProtocolError::TdfDecode("truncated TDF struct list".to_owned()))?;
            // Real TDF tags always have bit 7 set on byte 0 (first ASCII char >= '@');
            // 0x01..=0x7F introduces a union variant inside a struct list (e.g. HNET).
            if peek > 0 && peek < 0x80 {
                *pos += 1;
                let (fields, _) = decode_fields(buf, pos, end, depth + 1, true)?;
                items.push(TdfListItem::UnionStruct {
                    variant: peek,
                    fields,
                });
                continue;
            }
        }
        let val = decode_value(buf, pos, end, elem_type, depth + 1)?;
        items.push(TdfListItem::Value(val));
    }
    Ok(TdfValue::List { elem_type, items })
}

fn decode_map(
    buf: &[u8],
    pos: &mut usize,
    end: usize,
    depth: usize,
) -> Result<TdfValue, ProtocolError> {
    let key_type = TdfWireType::try_from_u8(read_byte(buf, pos, end)?)?;
    let val_type = TdfWireType::try_from_u8(read_byte(buf, pos, end)?)?;
    let count = read_length(buf, pos, end)?;
    // Each entry requires at least 2 bytes on the wire (1B key + 1B value).
    if count > end.saturating_sub(*pos) / 2 {
        return Err(ProtocolError::TdfDecode(format!(
            "TDF map count {count} exceeds remaining buffer capacity"
        )));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let key = decode_value(buf, pos, end, key_type, depth + 1)?;
        let val = decode_value(buf, pos, end, val_type, depth + 1)?;
        entries.push((key, val));
    }
    Ok(TdfValue::Map {
        key_type,
        val_type,
        entries,
    })
}
