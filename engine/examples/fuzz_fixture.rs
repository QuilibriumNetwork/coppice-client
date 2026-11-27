fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: cargo run --features fuzzing --example fuzz_fixture -- OUTPUT")?;
    let bytes = coppice::fuzzing::synthetic_stateful_fixture();
    std::fs::write(path, &bytes)?;
    println!(
        "Wrote {} bytes of deliberately public synthetic fuzz state",
        bytes.len()
    );
    Ok(())
}
