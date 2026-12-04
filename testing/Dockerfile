FROM docker.io/eclipse-temurin:21 AS build

#  Copy directory
COPY . /keycloak-secrets-vault-provider
WORKDIR /keycloak-secrets-vault-provider

# Build the provider jars and skip tests
RUN ./mvnw clean package -Dmaven.test.skip -pl vault,realm-keys,otp -am

# Keycloak image version to use as base
FROM quay.io/keycloak/keycloak:26.8.2-3

# Copy the built provider jars to /opt/keycloak/providers path
COPY --from=build /keycloak-secrets-vault-provider/vault/target/keycloak-secrets-provider-vault-*.jar /opt/keycloak/providers/
COPY --from=build /keycloak-secrets-vault-provider/realm-keys/target/keycloak-secrets-provider-realm-keys-*.jar /opt/keycloak/providers/
COPY --from=build /keycloak-secrets-vault-provider/otp/target/keycloak-secrets-provider-otp-*.jar /opt/keycloak/providers/
