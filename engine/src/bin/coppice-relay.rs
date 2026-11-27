use coppice::{
    network::{server_identity, spawn_relay, RelayOptions, RelayRetention},
    DeliveryConfig,
};
use std::{io::Read, path::PathBuf, time::Duration};
fn id(value: &str) -> Result<coppice::Id, Box<dyn std::error::Error>> {
    if value.len() != 64 || !value.is_ascii() {
        return Err("expected 64 hexadecimal digits".into());
    }
    let mut out = [0; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let database=PathBuf::from(args.next().ok_or("usage: coppice-relay DATABASE IDENTITY [--listen MULTIADDR] [--peer MULTIADDR] [--group SERVICE_CONFIG] [--mdns]")?);
    let key = server_identity(args.next().ok_or("missing server identity path")?)?;
    let mut options = RelayOptions::new(database);
    let mut explicit = false;
    let mut minimum_age = 86400;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--listen" => {
                if !explicit {
                    options.listen.clear();
                    explicit = true;
                }
                options
                    .listen
                    .push(args.next().ok_or("missing listen address")?.parse()?);
            }
            "--peer" => options
                .bootstrap
                .push(args.next().ok_or("missing peer address")?.parse()?),
            "--group" => {
                let path = args.next().ok_or("missing service-config file")?;
                let mut bytes = Vec::new();
                std::fs::File::open(path)?
                    .take(8 * 1024 * 1024 + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > 8 * 1024 * 1024 {
                    return Err("oversized service-config file".into());
                }
                options
                    .groups
                    .push(DeliveryConfig::from_service_bytes(&bytes)?);
            }
            "--mdns" => options.mdns = true,
            "--maintenance-seconds" => {
                options.maintenance_interval =
                    Duration::from_secs(args.next().ok_or("missing interval")?.parse()?)
            }
            "--max-objects" => {
                options.limits.objects = args.next().ok_or("missing quota")?.parse()?
            }
            "--max-bytes" => options.limits.bytes = args.next().ok_or("missing quota")?.parse()?,
            "--max-group-objects" => {
                options.limits.objects_per_group = args.next().ok_or("missing quota")?.parse()?
            }
            "--max-group-bytes" => {
                options.limits.bytes_per_group = args.next().ok_or("missing quota")?.parse()?
            }
            "--max-variants" => {
                options.limits.variants_per_ciphertext =
                    args.next().ok_or("missing quota")?.parse()?
            }
            "--minimum-age" => minimum_age = args.next().ok_or("missing minimum age")?.parse()?,
            "--collect-group" => {
                let group = id(&args.next().ok_or("missing group ID")?)?;
                if !options.retention.iter().any(|p| p.group == group) {
                    options.retention.push(RelayRetention {
                        group,
                        roots: Vec::new(),
                        minimum_age: 0,
                    });
                }
            }
            "--keep-root" => {
                let v = args.next().ok_or("missing GROUP_HEX:ROOT_HEX")?;
                let (g, r) = v.split_once(':').ok_or("expected GROUP_HEX:ROOT_HEX")?;
                let group = id(g)?;
                let root = id(r)?;
                if let Some(p) = options.retention.iter_mut().find(|p| p.group == group) {
                    p.roots.push(root);
                } else {
                    options.retention.push(RelayRetention {
                        group,
                        roots: vec![root],
                        minimum_age: 0,
                    });
                }
            }
            "--owner-peer" => {
                options.owner_forward = Some(
                    args.next()
                        .ok_or("missing owner endpoint PeerId")?
                        .parse()?,
                )
            }
            _ => return Err(format!("unknown option {flag}").into()),
        }
    }
    for p in &mut options.retention {
        p.minimum_age = minimum_age;
        p.roots.sort();
        p.roots.dedup();
    }
    let (host, task) = spawn_relay(options, key).await?;
    eprintln!("server {}", host.peer_id());
    for _ in 0..50 {
        let addresses = host.listen_addresses()?;
        if !addresses.is_empty() {
            for a in addresses {
                eprintln!("listening {a}");
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::signal::ctrl_c().await?;
    host.shutdown().await?;
    task.await??;
    Ok(())
}
