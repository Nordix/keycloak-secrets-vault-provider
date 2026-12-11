# Terminology

This page defines the terms of the documentation and the code.

## Project and packaging

| Term | Meaning |
|---|---|
| Secrets Provider | The project: Keycloak Secrets Provider for OpenBao and HashiCorp Vault. |
| extension | A jar file that the Keycloak administrator installs in `providers/`. |
| provider | A provider implements one Keycloak SPI and has an id. |

## Extensions

| Extension | Artifact | What it does |
|---|---|---|
| Vault extension | `keycloak-secrets-provider-vault` | Reads vault references from OpenBao KV. Contains the Secrets Manager. |
| realm keys extension | `keycloak-secrets-provider-realm-keys` | Encrypts realm keys with the KEK when they are stored. |
| OTP extension | `keycloak-secrets-provider-otp` | Encrypts OTP secrets with envelope encryption when they are stored. |
| bulk encryption extension | `keycloak-secrets-provider-bulk-encryption` | Encrypts the realm keys and OTP secrets that are unencrypted. If the realm keys extension or the OTP extension needs to be removed, it can also decrypt them. Runs at every start when installed. |

## Providers and options

| Provider id | Name | Notes |
|---|---|---|
| `secrets-provider` | vault provider | Implements the Vault SPI. It is the only provider that is selected by name: `--spi-vault--provider=secrets-provider`. |
| `secrets-manager` | Secrets Manager | Admin REST resource. The id is part of the URL: `/admin/realms/<realm>/secrets-manager/`. The Secrets Manager REST API is its API. |
| `rsa-generated` and 6 others, `otp` | realm key providers, OTP provider | They have the stock ids, so they replace the stock providers. |
| `bulk-encryption` | bulk encryption provider | Implements the `secrets-provider` SPI of this project. |

Options have the form `--spi-<spi>--secrets-provider--<option>`. The `<spi>` part shows the extension that the
option is for. There are two exceptions:

- Secrets Manager: `--spi-admin-realm-restapi-extension--secrets-manager--<option>`.
- Bulk encryption: `--spi-secrets-provider--bulk-encryption--<option>`. The options `realm-keys` and `otp` have
  the values `disabled` (default), `encrypt` and `decrypt`. The option `realms` selects the realms.

## Actors

| Term | Who | Tasks |
|---|---|---|
| Keycloak administrator | Deploys and runs Keycloak. | Installs and removes extensions, sets options, runs bulk encryption. |
| OpenBao administrator | Manages OpenBao. | Creates mounts, KEKs, policies and roles. |
| realm administrator | Has the `manage-realm` role in a realm. | Manages secrets with the Secrets Manager. Uses vault references. Does not select KEKs. |
| user | Logs in to a realm. | Enrols OTP. |

## OpenBao

| Term | Meaning |
|---|---|
| OpenBao | The server. "OpenBao" also includes HashiCorp Vault, unless the text names HashiCorp Vault. |
| KV mount, KV path prefix | The location where the vault provider and the Secrets Manager read and write secrets. |
| vault reference | `${vault.<id>}` in the Keycloak configuration. |
| Transit mount | The path of the Transit secrets engine that the realm keys extension or the OTP extension uses. |
| OpenBao role | The Kubernetes auth role that Keycloak uses to log in. |

## Encryption

| Term | Meaning |
|---|---|
| KEK (Transit key) | Key encryption key. The OpenBao administrator creates it in OpenBao Transit Secrets Engine. For realm keys, it encrypts the realm keys. For OTP, it encrypts the DEK seeds. |
| KEK name (Transit key name) | The name of the KEK. It is stored with each encrypted value. Keycloak compares it with the configured Transit key. Keycloak does not use it to make a request. |
| AAD | Additional authenticated data. A constant label in each ciphertext: `keycloak-realm-key:v1` or `keycloak-otp:v1`. It prevents a ciphertext of one extension from being used in the other. |
| key wrapping | Used for realm keys. The KEK encrypts the realm key directly. Chain: KEK -> realm key. |
| envelope encryption | Used for OTP, as in Kubernetes KMS v2. Chain: KEK -> DEK seed -> DEK -> OTP secret. |
| DEK seed | Only for OTP. A random 32-byte value. The KEK encrypts it. Up to `dek-seed-max-uses` OTP secrets use the same DEK seed. It is not the OTP secret itself (that is the value being protected). |
| encrypted DEK seed | The stored form of a DEK seed. Each encrypted OTP secret contains the encrypted DEK seed used to derive its DEK. |
| DEK | Data encryption key. Only for OTP. Each DEK encrypts one OTP secret and is used only once. It comes from the DEK seed and a random salt, with HKDF. |
| wrap, unwrap | Encryption and decryption of a key or a DEK seed with the KEK. |

## Secrets

| Term | Meaning |
|---|---|
| protected secret | A secret that is not stored unencrypted in the Keycloak database. There are three kinds: vault secrets, realm keys and OTP secrets. |
| vault secret | A secret in OpenBao KV. The Keycloak database contains only a vault reference to it. |
| realm key | The private key or secret of a generated realm key: `rsa-generated`, `rsa-enc-generated`, `hmac-generated`, `aes-generated`, `ecdsa-generated`, `eddsa-generated`, `ecdh-generated`, and their fallback keys. Stored encrypted with the KEK. Imported keys are not protected. |
| OTP secret | The secret of a TOTP or HOTP credential of a user. Stored encrypted with envelope encryption. |
| encrypted, unencrypted | The form of a realm key or OTP secret in the database. |

## Runtime behaviour

| Term | Meaning |
|---|---|
| encrypt on write | Each time a realm key or OTP secret is saved, it is stored encrypted: admin save, key generation, OTP enrolment, HOTP counter update. |
| read both forms | The realm keys extension and the OTP extension read encrypted and unencrypted values. Thus a database that is only partly encrypted works. |
| encrypted at rest | All realm keys and OTP secrets in the database are encrypted. |
| bulk encryption | One run of the bulk encryption extension at a start. It encrypts or decrypts realm keys and OTP secrets. The Keycloak administrator selects the direction with an option. |
| skipped | A realm key or OTP secret that bulk encryption does not change, because it is already in the target form. |
| realm key cache | One per node: encrypted realm key → decrypted realm key. |
| DEK seed cache | One per node: encrypted DEK seed → decrypted DEK seed. |

## Threat model

| Term | Meaning |
|---|---|
| database read access | A person can read the Keycloak database, but cannot run Keycloak or call OpenBao. Examples: backups, dumps, read-only database accounts, storage snapshots. |
| database write access | A person can change rows in the database. |
| Keycloak node compromise | A person has access to a running Keycloak node. Examples: pod exec, memory dumps, debugger, the OpenBao token of the node. |

Protected secrets are safe against database read access. They are not safe against database write access or
Keycloak node compromise.
