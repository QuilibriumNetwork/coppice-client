//! Bounded candidate v4 encoding. Fixed fields have fixed widths; vectors use u32 lengths.
use crate::{Error, Result};
pub(crate) const MAX_WIRE: usize = 8 * 1024 * 1024;
pub(crate) trait Wire: Sized {
    fn put(&self, w: &mut Vec<u8>);
    fn get(r: &mut Reader<'_>) -> Result<Self>;
    fn put_slice(values: &[Self], w: &mut Vec<u8>) {
        for value in values {
            value.put(w);
        }
    }
    fn get_vec(r: &mut Reader<'_>, count: usize) -> Result<Vec<Self>> {
        let mut values = Vec::new();
        for _ in 0..count {
            values.push(Self::get(r)?);
        }
        Ok(values)
    }
    fn encode(&self) -> Vec<u8> {
        let mut w = Vec::new();
        self.put(&mut w);
        w
    }
    fn decode_padded(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_WIRE {
            return Err(Error::Limit);
        }
        let mut r = Reader {
            bytes,
            pos: 0,
            budget: MAX_WIRE,
        };
        let value = Self::get(&mut r)?;
        let size = if r.pos <= 2048 {
            r.pos.div_ceil(128) * 128
        } else {
            r.pos.checked_next_power_of_two().ok_or(Error::Limit)?
        };
        if size != bytes.len() || bytes[r.pos..].iter().any(|b| *b != 0) {
            return Err(Error::Malformed);
        }
        Ok(value)
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_WIRE {
            return Err(Error::Limit);
        }
        let mut r = Reader {
            bytes,
            pos: 0,
            budget: MAX_WIRE,
        };
        let value = Self::get(&mut r)?;
        if r.pos != bytes.len() {
            return Err(Error::Malformed);
        }
        Ok(value)
    }
}
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    budget: usize,
}
impl<'a> Reader<'a> {
    pub(crate) fn starts_with(&self, prefix: &[u8]) -> bool {
        self.bytes[self.pos..].starts_with(prefix)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Limit)?;
        let b = self.bytes.get(self.pos..end).ok_or(Error::Malformed)?;
        self.pos = end;
        Ok(b)
    }
}
impl Wire for u8 {
    fn put(&self, w: &mut Vec<u8>) {
        w.push(*self)
    }
    fn put_slice(values: &[Self], w: &mut Vec<u8>) {
        w.extend_from_slice(values);
    }
    fn get_vec(r: &mut Reader<'_>, count: usize) -> Result<Vec<Self>> {
        Ok(r.take(count)?.to_vec())
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        Ok(r.take(1)?[0])
    }
}
impl Wire for u32 {
    fn put(&self, w: &mut Vec<u8>) {
        w.extend(self.to_be_bytes())
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self::from_be_bytes(r.take(4)?.try_into().unwrap()))
    }
}
impl Wire for u64 {
    fn put(&self, w: &mut Vec<u8>) {
        w.extend(self.to_be_bytes())
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self::from_be_bytes(r.take(8)?.try_into().unwrap()))
    }
}
impl<const N: usize> Wire for [u8; N] {
    fn put(&self, w: &mut Vec<u8>) {
        w.extend(self)
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        Ok(r.take(N)?.try_into().unwrap())
    }
}
impl<T: Wire> Wire for Vec<T> {
    fn put(&self, w: &mut Vec<u8>) {
        (self.len() as u32).put(w);
        T::put_slice(self, w);
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        let n = u32::get(r)? as usize;
        // Charge collection overhead before allocating, including nested and empty objects.
        let cost = n
            .checked_mul(std::mem::size_of::<T>().max(1))
            .ok_or(Error::Limit)?;
        if cost > r.budget || n > r.bytes.len().saturating_sub(r.pos) {
            return Err(Error::Limit);
        }
        r.budget -= cost;
        T::get_vec(r, n)
    }
}
macro_rules! wire_struct {
    ($name:ident { $($field:ident),* $(,)? }) => {
        impl $crate::codec::Wire for $name {
            fn put(&self,w:&mut Vec<u8>){ $(self.$field.put(w);)* }
            fn get(r:&mut $crate::codec::Reader<'_>)->$crate::Result<Self>{ Ok(Self { $($field: $crate::codec::Wire::get(r)?),* }) }
        }
    };
}
pub(crate) use wire_struct;
/// Canonical Encode from §1.2: argument count, then length-prefixed arguments.
pub(crate) fn args(values: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    (values.len() as u32).put(&mut out);
    for v in values {
        (v.len() as u32).put(&mut out);
        out.extend_from_slice(v);
    }
    out
}
impl<K: Wire + Ord, V: Wire> Wire for std::collections::BTreeMap<K, V> {
    fn put(&self, w: &mut Vec<u8>) {
        (self.len() as u32).put(w);
        for (k, v) in self {
            k.put(w);
            v.put(w);
        }
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        let n = u32::get(r)? as usize;
        let cost = n
            .checked_mul(std::mem::size_of::<(K, V)>().max(1))
            .ok_or(Error::Limit)?;
        if cost > r.budget || n > r.bytes.len().saturating_sub(r.pos) {
            return Err(Error::Limit);
        }
        r.budget -= cost;
        let mut map = Self::new();
        for _ in 0..n {
            let k = K::get(r)?;
            if map.last_key_value().is_some_and(|(old, _)| old >= &k) {
                return Err(Error::Malformed);
            }
            let v = V::get(r)?;
            map.insert(k, v);
        }
        Ok(map)
    }
}

impl<A: Wire, B: Wire> Wire for (A, B) {
    fn put(&self, w: &mut Vec<u8>) {
        self.0.put(w);
        self.1.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        Ok((A::get(r)?, B::get(r)?))
    }
}
impl<T: Wire + Ord> Wire for std::collections::BTreeSet<T> {
    fn put(&self, w: &mut Vec<u8>) {
        (self.len() as u32).put(w);
        for value in self {
            value.put(w);
        }
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        let n = u32::get(r)? as usize;
        let cost = n
            .checked_mul(std::mem::size_of::<T>().max(1))
            .ok_or(Error::Limit)?;
        if cost > r.budget || n > r.bytes.len().saturating_sub(r.pos) {
            return Err(Error::Limit);
        }
        r.budget -= cost;
        let mut set = Self::new();
        for _ in 0..n {
            let value = T::get(r)?;
            if set.last().is_some_and(|old| old >= &value) {
                return Err(Error::Malformed);
            }
            set.insert(value);
        }
        Ok(set)
    }
}

impl<T: Wire> Wire for Option<T> {
    fn put(&self, w: &mut Vec<u8>) {
        match self {
            None => 0u8.put(w),
            Some(v) => {
                1u8.put(w);
                v.put(w);
            }
        }
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        match u8::get(r)? {
            0 => Ok(None),
            1 => Ok(Some(T::get(r)?)),
            _ => Err(Error::Malformed),
        }
    }
}

// Service RPCs use their own fixed 128-byte padding class, independently of content padding.
pub(crate) fn rpc_encode(bytes: &[u8]) -> Result<Vec<u8>> {
    let len = bytes.len().checked_add(4).ok_or(Error::Limit)?;
    let padded = len.checked_add(127).ok_or(Error::Limit)? / 128 * 128;
    if padded > MAX_WIRE {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity(padded);
    (bytes.len() as u32).put(&mut out);
    out.extend_from_slice(bytes);
    out.resize(padded, 0);
    Ok(out)
}
pub(crate) fn rpc_decode(bytes: &[u8]) -> Result<&[u8]> {
    if bytes.len() > MAX_WIRE {
        return Err(Error::Limit);
    }
    let n =
        u32::from_be_bytes(bytes.get(..4).ok_or(Error::Malformed)?.try_into().unwrap()) as usize;
    let end = n.checked_add(4).ok_or(Error::Limit)?;
    if bytes.len() != end.div_ceil(128) * 128
        || end > bytes.len()
        || bytes[end..].iter().any(|b| *b != 0)
    {
        return Err(Error::Malformed);
    }
    Ok(&bytes[4..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_padding_is_canonical_and_bounded() {
        for n in [0, 1, 124, 125, 2048, 8193] {
            let body = vec![7; n];
            let padded = rpc_encode(&body).unwrap();
            assert_eq!(padded.len() % 128, 0);
            assert_eq!(rpc_decode(&padded).unwrap(), body);
            let mut extra = padded.clone();
            extra.extend([0; 128]);
            assert!(rpc_decode(&extra).is_err());
            if padded.len() > n + 4 {
                let mut bad = padded;
                *bad.last_mut().unwrap() = 1;
                assert!(rpc_decode(&bad).is_err());
            }
        }
        assert!(rpc_decode(&[0; 3]).is_err());
        assert!(rpc_encode(&vec![0; MAX_WIRE]).is_err());
    }
    #[test]
    fn fixed_width_integers_argument_counts_and_lengths_are_big_endian() {
        assert_eq!(
            args(&[b"A", b"BC"]),
            vec![0, 0, 0, 2, 0, 0, 0, 1, 65, 0, 0, 0, 2, 66, 67]
        );
        assert_eq!(0x0102030405060708u64.encode(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }
    #[test]
    fn maps_reject_duplicates_and_unsorted_keys_before_accepting_state() {
        let mut bytes = 2u32.encode();
        1u64.put(&mut bytes);
        vec![7u8].put(&mut bytes);
        1u64.put(&mut bytes);
        vec![8u8].put(&mut bytes);
        assert!(std::collections::BTreeMap::<u64, Vec<u8>>::decode(&bytes).is_err());
        bytes.clear();
        2u32.put(&mut bytes);
        2u64.put(&mut bytes);
        vec![7u8].put(&mut bytes);
        1u64.put(&mut bytes);
        vec![8u8].put(&mut bytes);
        assert!(std::collections::BTreeMap::<u64, Vec<u8>>::decode(&bytes).is_err());
    }
    #[test]
    fn malformed_lengths_and_trailing_data_are_rejected() {
        assert!(Vec::<u8>::decode(&u32::MAX.to_be_bytes()).is_err());
        assert!(u64::decode(&[0; 7]).is_err());
        assert!(u8::decode(&[1, 2]).is_err());
    }
}
