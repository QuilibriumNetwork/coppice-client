//! Stateless public identity checks. No private credentials are returned.
use crate::wire::{Bytes, Identifier, Reply};
use coppice_client::{
    identity::{
        AccountIdentity, AccountStatement, BootstrapContext, BootstrapDeviceBinding,
        GroupDeviceBinding, OwnerAnchorContext, OwnerDeviceBinding, RequestProof,
    },
    Approval, BootstrapInvite, BootstrapRequest, Error, InventoryPlan, JoinRequest, Result,
    SetupRequest,
};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

pub fn root(application: &str, seed: &Bytes) -> Result<AccountIdentity> {
    AccountIdentity::from_seed(
        application,
        seed.0.as_slice().try_into().map_err(|_| Error::Malformed)?,
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    application: String,
    deployment: Identifier,
    account: Identifier,
    statement: Box<AccountStatement>,
}
impl Context {
    fn verify(&self) -> Result<()> {
        self.statement
            .verify(&self.application, &self.deployment.0)?;
        if self.statement.account_id() != self.account.0 {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    VerifyDeviceDocument {
        context: Context,
        document: coppice_client::identity::DeviceDocument,
        device: Identifier,
        signature: Bytes,
    },
    VerifyGroupDocument {
        group: Identifier,
        owner: Bytes,
        scope: Identifier,
        revision: u64,
        digest: Identifier,
        signature: Bytes,
    },
    VerifyChildGroup {
        parent: Identifier,
        parent_authority: Bytes,
        child: Identifier,
        child_authority: Bytes,
        context: Identifier,
        signature: Bytes,
    },
    VerifyInventoryAssignment {
        plan: Bytes,
        group: Identifier,
        publisher: Identifier,
        producer: Identifier,
        tickets: u32,
        request: Bytes,
    },
    BootstrapRequestHint {
        request: Bytes,
        group: Identifier,
        expires: u64,
    },
    BootstrapInviteRecipient {
        invite: Bytes,
    },
    VerifyOwner {
        context: Context,
        group: Identifier,
        owner_public_key: Bytes,
        scope: Bytes,
        binding: Box<OwnerDeviceBinding>,
        now: u64,
    },
    Derive {
        application: String,
        seed: Bytes,
    },
    VerifyStatement {
        context: Context,
        previous: Option<Box<AccountStatement>>,
    },
    VerifyBinding {
        context: Context,
        group: Identifier,
        offer: Bytes,
        binding: Box<GroupDeviceBinding>,
    },
    VerifyRequest {
        context: Context,
        proof: Box<RequestProof>,
        method: String,
        target: String,
        body: Bytes,
        now: u64,
    },
    VerifyBootstrap {
        context: Context,
        group: Identifier,
        owner_public_key: Bytes,
        request: Bytes,
        scope: Bytes,
        binding: Box<BootstrapDeviceBinding>,
        now: u64,
    },
}
pub fn execute(command: Command) -> Result<Reply> {
    Ok(Reply(match command {
        Command::VerifyDeviceDocument {
            context,
            document,
            device,
            signature,
        } => {
            if context.statement.account_id() != context.account.0 {
                return Err(Error::Unauthorized);
            }
            document.verify(
                &context.statement,
                &context.application,
                &context.deployment.0,
                &device.0,
                &signature.0,
            )?;
            json!({"valid":true})
        }
        Command::VerifyGroupDocument {
            group,
            owner,
            scope,
            revision,
            digest,
            signature,
        } => {
            coppice_client::GroupDocument {
                group: group.0,
                scope: scope.0,
                revision,
                digest: digest.0,
            }
            .verify(&owner.0, &signature.0)?;
            json!({"valid": true})
        }
        Command::VerifyChildGroup {
            parent,
            parent_authority,
            child,
            child_authority,
            context,
            signature,
        } => {
            let binding = coppice_client::ChildGroupScope {
                parent: parent.0,
                child: child.0,
                child_authority: &child_authority.0,
                context: context.0,
            };
            binding.verify(&parent_authority.0, &signature.0)?;
            json!({"valid":true})
        }
        Command::VerifyOwner {
            context,
            group,
            owner_public_key,
            scope,
            binding,
            now,
        } => {
            context.verify()?;
            let expected = OwnerAnchorContext {
                group: group.0,
                owner_public_key: &owner_public_key.0,
                scope: &scope.0,
                expires: binding.expires,
            };
            binding.verify(&context.statement, &expected, now)?;
            json!({"valid":true,"account":context.account,"device":Identifier(binding.device),
                "group":group,"expires":binding.expires,"revision":context.statement.revision,
                "digest":Identifier(context.statement.digest()?)})
        }
        Command::Derive { application, seed } => {
            let root = root(&application, &seed)?;
            json!({"version":1,"application":application,"account":Identifier(root.account_id()),
                "public_key":Bytes(Zeroizing::new(root.public_key().to_vec()))})
        }
        Command::VerifyStatement { context, previous } => {
            context.verify()?;
            if let Some(previous) = previous {
                context.statement.follows(&previous)?;
            }
            json!({"valid":true,"account":context.account,"revision":context.statement.revision,
                "digest":Identifier(context.statement.digest()?),"devices":context.statement.devices.iter().map(|device|
                    json!({"id":Identifier(device.id()),"public_key":hex::encode(&device.public_key)})
                    ).collect::<Vec<_>>()})
        }
        Command::VerifyBinding {
            context,
            group,
            offer,
            binding,
        } => {
            context.verify()?;
            let request = JoinRequest::from_private_bytes(&offer.0)?;
            binding.verify(&context.statement, &group.0, &request.device_id(), &offer.0)?;
            json!({"valid":true,"account":context.account,"member":Identifier(request.device_id()),
                "device":Identifier(binding.device),"revision":context.statement.revision,
                "digest":Identifier(context.statement.digest()?)})
        }
        Command::VerifyRequest {
            context,
            proof,
            method,
            target,
            body,
            now,
        } => {
            context.verify()?;
            proof.verify(&context.statement, &method, &target, &body.0, now)?;
            // This is cryptographic verification, NOT replay consumption or proof
            // that discovery supplied the newest account statement.
            json!({"valid":true,"account":context.account,"device":Identifier(proof.device),
                "nonce":Identifier(proof.nonce),"timestamp":proof.timestamp})
        }
        Command::VerifyInventoryAssignment {
            plan,
            group,
            publisher,
            producer,
            tickets,
            request,
        } => {
            if plan.0.len() > 8192
                || request.0.len() > 2 * 1024 * 1024
                || !(1..=32).contains(&tickets)
            {
                return Err(Error::Limit);
            }
            let plan = InventoryPlan::from_private_bytes(&plan.0)?;
            if plan.members().len() > 128 {
                return Err(Error::Limit);
            }
            let request = SetupRequest::from_private_bytes(&request.0)?;
            plan.verify_setup_assignment(group.0, publisher.0, producer.0, tickets, &request)?;
            json!({"approval_id": Identifier(Approval::Inventory(&request).commitment())})
        }
        // A lookup into a previously approved journal entry. This carries no authority.
        Command::BootstrapRequestHint {
            request,
            group,
            expires,
        } => {
            if group.0 == [0; 32] || expires == 0 {
                return Err(Error::Malformed);
            }
            let request = BootstrapRequest::from_bytes(&request.0)?;
            let intent = request.approval(group.0, expires);
            json!({"recipient": Identifier(request.id()),
                "approval_id": Identifier(Approval::Bootstrap(&intent).commitment())})
        }
        Command::BootstrapInviteRecipient { invite } => {
            let capsule = BootstrapInvite::from_bytes(&invite.0)?;
            json!({"recipient": Identifier(capsule.recipient_id())})
        }
        Command::VerifyBootstrap {
            context,
            group,
            owner_public_key,
            request,
            scope,
            binding,
            now,
        } => {
            context.verify()?;
            let request = BootstrapRequest::from_bytes(&request.0)?;
            let expected = BootstrapContext {
                group: group.0,
                owner_public_key: &owner_public_key.0,
                request: &request,
                scope: &scope.0,
                expires: binding.expires,
            };
            binding.verify(&context.statement, &expected, now)?;
            let intent = request.approval(group.0, binding.expires);
            json!({"valid":true,"account":context.account,"device":Identifier(binding.device),
                "group":group,"recipient":Identifier(request.id()),"expires":binding.expires,
                "approval_id":Identifier(Approval::Bootstrap(&intent).commitment()),
                "revision":context.statement.revision,"digest":Identifier(context.statement.digest()?)})
        }
    }))
}
