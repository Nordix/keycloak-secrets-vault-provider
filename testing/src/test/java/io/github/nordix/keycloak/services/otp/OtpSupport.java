/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.nordix.keycloak.services.otp;

import static io.github.nordix.environment.TestEnvironment.literal;
import static io.github.nordix.environment.TestEnvironment.sqlValue;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.jboss.logging.Logger;
import org.keycloak.models.utils.TimeBasedOTP;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

import io.github.nordix.junit.Json;
import io.github.nordix.junit.KeycloakRestClientExtension;
import io.github.nordix.junit.ManagedRealm;

final class OtpSupport {

    private static Logger logger = Logger.getLogger(OtpSupport.class);

    static final String CLIENT_ID = "otp-client";

    /** The stored format is described in {@link OtpSecretProtection}. */
    static final String PREFIX = "secrets-provider-otp:v1|";

    static final String TOTP_DATA = "{\"subType\":\"totp\",\"digits\":6,\"period\":30,"
            + "\"algorithm\":\"HmacSHA1\",\"counter\":0}";
    static final String HOTP_DATA = "{\"subType\":\"hotp\",\"digits\":6,\"period\":0,"
            + "\"algorithm\":\"HmacSHA1\",\"counter\":0}";

    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private OtpSupport() {
    }

    static RealmRepresentation realmConfig(String name) {
        ClientRepresentation client = new ClientRepresentation();
        client.setClientId(CLIENT_ID);
        client.setPublicClient(true);
        client.setDirectAccessGrantsEnabled(true);
        client.setStandardFlowEnabled(false);

        RealmRepresentation rep = new RealmRepresentation();
        rep.setRealm(name);
        rep.setEnabled(true);
        rep.setEventsEnabled(true);
        rep.setClients(List.of(client));
        return rep;
    }

    /** The password is the same as the username. */
    static String createUser(ManagedRealm realm, KeycloakRestClientExtension via, String username,
            CredentialRepresentation otp) {
        return realm.addUser(via, user(username, otp));
    }

    static UserRepresentation user(String username, CredentialRepresentation otp) {
        CredentialRepresentation password = new CredentialRepresentation();
        password.setType(CredentialRepresentation.PASSWORD);
        password.setValue(username);
        password.setTemporary(false);
        List<CredentialRepresentation> credentials = new ArrayList<>();
        credentials.add(password);
        if (otp != null) {
            credentials.add(otp);
        }

        UserRepresentation user = new UserRepresentation();
        user.setUsername(username);
        user.setEnabled(true);
        user.setEmail(username + "@example.com");
        user.setFirstName(username);
        user.setLastName("Test");
        user.setCredentials(credentials);
        return user;
    }

    static CredentialRepresentation otpCredential(String secret, String credentialData) {
        CredentialRepresentation cred = new CredentialRepresentation();
        cred.setType("otp");
        cred.setUserLabel("phone");
        cred.setSecretData(Json.toJson(Map.of("value", secret)));
        cred.setCredentialData(credentialData);
        return cred;
    }

    static String totpCode(String secret) {
        return new TimeBasedOTP("HmacSHA1", 6, 30, 1).generateTOTP(bytes(secret));
    }

    static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static String storedColumn(ManagedRealm realm, String username, String column) {
        return sqlValue("select c." + column + " from credential c join user_entity u on u.id = c.user_id"
                + " where u.realm_id = " + literal(realm.id()) + " and u.username = " + literal(username)
                + " and c.type = 'otp'");
    }

    static String storedValue(ManagedRealm realm, String username) {
        return Json.parse(storedColumn(realm, username, "secret_data")).get("value").asText();
    }

    static String wrappedSeed(ManagedRealm realm, String username) {
        return storedValue(realm, username).substring(PREFIX.length()).split("\\|")[1];
    }

    static int login(String baseUrl, ManagedRealm realm, String username, String code) throws Exception {
        Map<String, String> form = Map.of("grant_type", "password", "client_id", CLIENT_ID,
                "username", username, "password", username, "totp", code);
        String body = form.entrySet().stream()
                .map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        HttpRequest request = HttpRequest.newBuilder(
                URI.create(baseUrl + "/realms/" + realm.name() + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            logger.debugv("Login {0} at {1}: status={2} body={3}", username, baseUrl, response.statusCode(),
                    response.body());
        }
        return response.statusCode();
    }
}
