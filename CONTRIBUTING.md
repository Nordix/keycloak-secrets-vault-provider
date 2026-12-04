# Contributing

This guide is for those who wish to contribute to the project.

## Project Layout

| Module       | Content                                                                                        |
|--------------|------------------------------------------------------------------------------------------------|
| `common`     | OpenBao / HashiCorp Vault client, shaded into each provider jar (not deployed on its own)      |
| `vault`      | Vault SPI provider and Secrets Manager admin REST API extension                                |
| `realm-keys` | Realm key providers with keys protected by Transit                                             |
| `otp`        | OTP credential provider with secrets protected by Transit                                      |
| `testing`    | Integration tests for all provider jars, and the test environment (`testing/manifests`, `testing/configs`) |

## Building the Project

```bash
./mvnw clean package
```

This compiles all modules, runs the unit tests, and creates the provider jars `vault/target/keycloak-secrets-provider-vault-<version>.jar`, `realm-keys/target/keycloak-secrets-provider-realm-keys-<version>.jar` and `otp/target/keycloak-secrets-provider-otp-<version>.jar`.
Add `-DskipTests` to skip the unit tests.

## Test Environment

The integration tests run against a single test environment in a local Kubernetes cluster created with [kind](https://kind.sigs.k8s.io/).
It requires kind, [kubectl](https://kubernetes.io/docs/tasks/tools/) and Docker or Podman.

The environment contains:

- Two Keycloak instances (`keycloak-0`, `keycloak-1`) in a cluster, with all three provider jars loaded from the repository's `*/target` directories
- PostgreSQL for Keycloak
- OpenBao, initialized and unsealed, with a KV secrets engine, Transit secrets engines (`transit` for realm keys, `transit-otp` for OTP secrets), Kubernetes auth, and roles and policies for each provider
- Certificates for TLS between Keycloak and OpenBao

The Keycloak and OpenBao configuration is in [testing/manifests](testing/manifests).

### Run all tests in a new environment

```bash
./mvnw clean verify -DmanageTestEnv=true
```

This builds the project, creates the environment, runs the integration tests and deletes the environment.
This is what CI runs.

### Keep the environment running during development

Creating the environment takes a few minutes, so during development create it once and keep it running.

1. Build the project and create the environment:

   ```bash
   ./mvnw pre-integration-test -DmanageTestEnv=true -DskipTests
   ```

2. Run the integration tests against the running environment, from the command line or from your IDE:

   ```bash
   ./mvnw verify                  # all tests
   ./mvnw verify -Dit.test=OtpIT  # one test class
   ```

   The tests create their own realms and delete them afterwards.

   When a test fails, the Keycloak and OpenBao logs written during the test are printed after the failure.

3. After changing provider code, rebuild the jars and restart Keycloak to load them:

   ```bash
   ./mvnw package -DskipTests
   kubectl delete pods -l app=keycloak
   ```

   After changing files in `testing/manifests`, apply them with `kubectl apply -f testing/manifests` and restart the pods.

4. Delete the environment:

   ```bash
   kind delete cluster --name secrets-provider
   ```

## Writing Integration Tests

Integration tests are `*IT` classes in `testing/src/test/java`. Helpers in `io.github.nordix.junit` and `io.github.nordix.environment`:

- `ManagedRealm`: test realm created from a `RealmRepresentation` in one call and deleted at the end. By default one realm is shared by all tests of the class; each test undoes its own changes (`addUser`, `addClient` and `addComponent` delete what they create, `cleanup(...)` registers other undo steps, `dirty()` recreates the realm). Use `lifecycle(Lifecycle.METHOD)` for tests that need a new realm every time. `awaitEvent(...)` checks login events.
- `KeycloakRestClientExtension`: admin REST client for one Keycloak node.
- `Metrics`: OpenBao request counts, for example how many Transit calls a test caused.
- `TestEnvironment`: node URLs and SQL queries against the Keycloak database.
- `Wait`: poll a condition until a timeout, instead of sleeping.

Tests of cluster behavior run in both directions with `@ParameterizedTest @CsvSource({"0, 1", "1, 0"})`: change something through one node, check it through the other.

## Test Environment Access

**Keycloak:**
- Instance 1 (keycloak-0): http://127.0.0.127:8080
- Instance 2 (keycloak-1): http://127.0.0.127:8081
- Admin credentials: `admin` / `admin`

**OpenBao:** http://127.0.0.127:8200

To get the root token and unseal key:
```bash
kubectl exec deploy/openbao -c openbao-configurator -- cat /unseal/init.json
```

**PostgreSQL:**
```bash
kubectl exec -it deploy/postgres -- psql -U keycloak -d keycloak
```

**Java debugger:** Keycloak listens for a debugger on port 8787.
```bash
kubectl port-forward pod/keycloak-0 5005:8787
```
Then attach your IDE or `jdb -attach localhost:5005`.

## Running Checkstyle

To check code style compliance using Checkstyle, run:

```bash
./mvnw checkstyle:check
```

This will analyze the codebase and report any style violations.
