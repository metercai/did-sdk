# KeyVaultCore Interface Contract

The KeyVaultCore contract is part of the
[DidSdk Interface Contract](DidSdk-Interface-Contract.md#3-keyvaultcore-internal-module-contract)
(§3).

`keyvault-core` is an internal module of `did-sdk`, exposed at `did_sdk::keyvault_core`. This file
is retained as a link target and for FileKeystore implementation notes; it is not a second
contract.

## FileKeystore implementation notes

The normative FileKeystore contract remains
[§3.5 of the DidSdk Interface Contract](DidSdk-Interface-Contract.md#35-filekeystore-and-memorykeystore).
The current POC implementation additionally has these operational properties:

- `.index.lock` is a persistent lock file. Unix uses OS `flock` shared/exclusive locks; Windows
  uses `share_mode(0)` and therefore treats all acquisitions as exclusive. Locks are released by
  the OS when the handle closes or the process exits, and the implementation does not steal locks
  based on file age. Wait loops are bounded and fail with an I/O timeout.
- The index is not cached. Each key operation reloads `index.json` under the shared lock, so keys
  generated or deleted by another `FileKeystore` instance become visible on the next operation.
  The decrypted-key cache is revalidated against that reloaded index and entries missing from
  disk are removed; deletes and `list_keys` also prune the cache. New keys are visible and deleted
  keys can no longer be signed through a stale cache.
- `FileKeystore::new` validates the index before rejecting an empty password with
  `InvalidPassword`. Password files follow the shared private-file policy: bounded size, private
  Unix permissions, and valid Unicode environment input. Interactive terminal prompt input may
  echo and is a POC convenience.
- POC performance caveats: Argon2id, filesystem I/O and lock waits execute synchronously inside
  the async `KeyVault` methods and can block the caller's runtime worker. Every operation reloads
  the full index, generate/delete rewrite it, and a key use may require Argon2id unlocking; these
  costs grow with the number of keys. Production or server deployments should use an asynchronous
  host `KeyVault` rather than the built-in FileKeystore.
