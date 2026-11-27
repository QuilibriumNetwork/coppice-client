use coppice_client::{Error, Id, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_INPUT: usize = 4 * 1024 * 1024;
pub const MAX_OUTPUT: usize = 8 * 1024 * 1024;

/// Owned sensitive bytes, encoded as lowercase hexadecimal across the trusted ABI.
pub struct Bytes(pub Zeroizing<Vec<u8>>);
impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        if text.len() > MAX_INPUT || text.len() % 2 != 0 {
            return Err(serde::de::Error::custom("invalid byte string"));
        }
        let bytes = hex::decode(text.as_str())
            .map_err(|_| serde::de::Error::custom("invalid byte string"))?;
        Ok(Self(Zeroizing::new(bytes)))
    }
}
impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let text = Zeroizing::new(hex::encode(self.0.as_slice()));
        s.serialize_str(&text)
    }
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Identifier(pub Id);
impl<'de> Deserialize<'de> for Identifier {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(d)?;
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(serde::de::Error::custom("invalid identifier"));
        }
        let mut bytes = [0; 32];
        hex::decode_to_slice(value, &mut bytes)
            .map_err(|_| serde::de::Error::custom("invalid identifier"))?;
        Ok(Self(bytes))
    }
}
impl Serialize for Identifier {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(self.0))
    }
}

/// JSON returned only to the trusted application. Erase owned strings on every exit.
pub struct Reply(pub Value);
impl Drop for Reply {
    fn drop(&mut self) {
        fn wipe(v: &mut Value) {
            match v {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(wipe),
                Value::Object(o) => o.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}
impl Reply {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(serde_json::to_vec(&self.0).map_err(|_| Error::Malformed)?);
        if bytes.len() > MAX_OUTPUT {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
}

pub fn code(error: &Error) -> &'static str {
    match error {
        Error::Malformed => "malformed",
        Error::Crypto => "authentication",
        Error::Limit => "limit",
        Error::Inventory => "inventory_required",
        Error::Missing(_) | Error::Dependency(_) => "dependency_required",
        Error::NeedsSync => "sync_required",
        Error::MembershipRequired(_) => "membership_required",
        Error::Replay => "retired_or_replayed",
        Error::Conflict => "conflict",
        Error::Unauthorized => "unauthorized",
        Error::State => "invalid_state",
        Error::Storage(s) if s == "native_transport" => "transport_unavailable",
        Error::Storage(s) if s == "native_approval" => "approval_unavailable",
        Error::Storage(_) => "storage_uncertain",
    }
}
