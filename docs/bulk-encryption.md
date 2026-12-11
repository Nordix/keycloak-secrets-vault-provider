# Bulk encryption

The realm keys extension and the OTP extension encrypt values when Keycloak saves them. These values stay
unencrypted:

- Values stored before the extensions were installed, also after a restore of an older database backup.
- OTP secrets of federated users, after `kc.sh import` or `--import-realm` of a realm export that was made
  without the OTP extension. Federated users are users of a user storage provider that does not import users,
  for example LDAP with "Import users" off. Keycloak writes their OTP secrets to the database directly.

Bulk encryption encrypts these values. It also decrypts all values before you remove an extension. Without the
extension, Keycloak cannot read encrypted values: it replaces realm keys with new keys, and OTP logins fail.

## How it works

Bulk encryption runs at each Keycloak start.

1. It reads the database to find the values that are not in the target form.
2. It converts each value through the Keycloak data model, the same as a save in the Admin Console.
3. It logs a summary for each realm.

If Keycloak stops before bulk encryption is complete, the next start converts the remaining values. If no
values need conversion, only the queries of step 1 run.

## Installation

1. Copy `keycloak-secrets-provider-bulk-encryption-<version>.jar` to `providers/`.
2. Set the options. Bulk encryption also uses the OpenBao options of the realm keys extension
   (`--spi-keys--secrets-provider--*`) and the OTP extension (`--spi-credential--secrets-provider--*`). Set
   them also when these extensions are not installed.

## Options

| Option | Values | Default |
|---|---|---|
| `--spi-secrets-provider--bulk-encryption--realm-keys` | `disabled`, `encrypt`, `decrypt` | `disabled` |
| `--spi-secrets-provider--bulk-encryption--otp` | `disabled`, `encrypt`, `decrypt` | `disabled` |
| `--spi-secrets-provider--bulk-encryption--realms` | Comma-separated realm names | All realms |
| `--spi-secrets-provider--bulk-encryption--batch-size` | OTP users in one database transaction. A larger value is faster. | `1` |

## Procedures

### Encrypt

Install the realm keys extension and the OTP extension on all nodes. Then use the offline or the online method.

#### Offline (recommended)

1. Scale Keycloak down to one node, for example `kubectl scale statefulset keycloak --replicas=1`.
2. Restart the node with `realm-keys=encrypt`, `otp=encrypt` and `batch-size=100`. The node is not ready
   (`/health/ready`) until bulk encryption is complete.
3. Scale Keycloak up again, with `batch-size=1`.

#### Online (not recommended)

Other Keycloak nodes in the cluster serve logins while one node runs bulk encryption. An HOTP login updates the
HOTP counter of the credential. If bulk encryption updates the same credential at the same time, the login fails
with HTTP 500 `unknown_error` and the counter does not change. The user can log in again with the same code. TOTP
logins do not update the credential and are not affected. A larger `batch-size` gives more failures.

1. Restart the nodes one at a time with `realm-keys=encrypt` and `otp=encrypt`.

#### After encryption

The bulk encryption extension can stay installed or be removed. If it stays installed, it runs at every start.

### Remove the realm keys extension and the OTP extension

1. Remove the realm keys extension and the OTP extension from all nodes. Keep the bulk encryption extension.
2. Start Keycloak with `realm-keys=decrypt` for the realm keys extension, and `otp=decrypt` for the OTP
   extension. Do not set `realms`.
3. Set the option to `disabled`.

## Failures

- If bulk encryption fails, for example because OpenBao is not available, the node does not start. After the
  problem is fixed, the next start converts the remaining values.

## Limitations

- Bulk encryption reads internal Keycloak tables. They can change in a new Keycloak version.
- Imported realm keys (`rsa`, `rsa-enc`, `java-keystore`) are not protected and not converted.
