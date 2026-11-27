# Public synthetic fuzz fixture

`stateful.bin` contains three synthetic endpoint snapshots, their synthetic owner
log, bootstrap and immutable ciphertext records. **Every private key in this file
is deliberately public test data. Never enroll these identities in a real group,
import them into application storage, or treat them as recoverable user backups.**

The fixed baseline makes a failing action schedule reproducible across processes:
device identities, roster ordering, receiving scopes, reservations and ciphertext
IDs stay the same. Each fuzz input reconstructs an isolated in-memory world;
it never uses an OS keystore or network. Fresh real cryptography still executes
during the schedule. The baseline is an internal test fixture, not a standardized
Coppice wire vector or interoperable user database.

The retained baseline uses version-4 snapshots, deliberately exercising the
version-8 migration on every isolated world. New archive/job actions run after that
upgrade. Regeneration is optional for compatible migrations; retain/replay existing
corpora when intentionally changing the baseline.

Regenerate deliberately after incompatible candidate-state/fixture changes:

```sh
cargo run --features fuzzing --example fuzz_fixture -- fuzz/fixtures/stateful.bin
```

Existing corpora should then be replayed against the new baseline. Parser fuzzing
is independent of this fixture. `fuzz/seeds/stateful.json` supplies initial action
schedules; `tools/fuzz.py` imports them into the ignored working corpus.
