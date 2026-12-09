# Changelog

**Unreleased**
- `register()` and `verify()` report `backupEligible` and `backedUp` (from bx-passkeys 0.3.0).
  They're added to what `register()` returns, not stored.
- An answer that says it's backed up but not backup eligible is refused, at registration and sign-in.
- `userVerification`, `residentKey` and `origins` settings are validated when the RelyingParty
  is built, and a bad one throws `Passkeys.Configuration`. **Breaking** for apps that passed a
  value the module used to ignore, such as an origin with a path.
- `scripts/test.sh` shows which specs failed instead of printing nothing, and fetches Derby
  when `test-harness/lib/derby.jar` is missing.
- CI: GitHub Actions runs the specs on Lucee 6 and Adobe CF 2023.

**0.1.0**
- First release: a CFML port of [bx-passkeys](https://github.com/robertz/bx-passkeys) 0.2.0
  for ColdBox on Lucee 6+ and Adobe ColdFusion 2023+, with the same checks and API.
- WireBox mappings `RelyingParty@cbpasskeys`, `TableCredentialStore@cbpasskeys` and
  `MemoryCredentialStore@cbpasskeys`; the store is picked with the `credentialStore` setting.
- `TableCredentialStore` takes `unicodeNames` (default `true`) to bind passkey names as
  nvarchar, for drivers without national types.
- `MemoryCredentialStore` compares credential ids case-sensitively.
