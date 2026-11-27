//! Public account verification for hosts that already know the expected Falcon key.
use coppice_client::{identity::AccountStatement, Error, Id, Result};

/// Authenticate a signed account statement and an optional consecutive change.
/// The caller obtains the application, deployment and public key independently.
pub fn verify_statement(
    application: &str,
    deployment: &Id,
    public_key: &[u8],
    statement: &[u8],
    previous: Option<&[u8]>,
) -> Result<(Id, Id, u64)> {
    let statement = AccountStatement::decode(statement)?;
    if statement.public_key != public_key
        || &statement.deployment != deployment
        || statement.application != application
    {
        return Err(Error::Unauthorized);
    }
    if let Some(previous) = previous {
        statement.follows(&AccountStatement::decode(previous)?)?;
    } else {
        statement.verify(application, deployment)?;
    }
    Ok((
        statement.account_id(),
        statement.digest()?,
        statement.revision,
    ))
}

#[cfg(target_arch = "wasm32")]
mod wasm;
