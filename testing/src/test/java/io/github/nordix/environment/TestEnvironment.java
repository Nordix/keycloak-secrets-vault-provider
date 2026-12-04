/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.nordix.environment;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Addresses of the kind test environment and access to its PostgreSQL and OpenBao through kubectl.
 */
public final class TestEnvironment {

    public static final String KEYCLOAK_0_URL = "http://127.0.0.127:8080";
    public static final String KEYCLOAK_1_URL = "http://127.0.0.127:8081";

    public static String keycloakUrl(int node) {
        return switch (node) {
            case 0 -> KEYCLOAK_0_URL;
            case 1 -> KEYCLOAK_1_URL;
            default -> throw new IllegalArgumentException("No Keycloak node " + node);
        };
    }
    public static final String OPENBAO_URL = "http://127.0.0.127:8200";
    public static final String OPENBAO_METRICS_URL = OPENBAO_URL + "/v1/sys/metrics?format=prometheus";

    /**
     * OpenBao route metrics of the Transit mounts used by the realm keys provider ("transit") and the OTP provider
     * ("transit-otp"). OpenBao counts an encrypt call with a new Transit key as "create" and other calls as "update".
     */
    public static final String[] REALM_KEYS_TRANSIT_CALLS = {
            "vault_route_create_transit__count", "vault_route_update_transit__count" };
    public static final String[] OTP_TRANSIT_CALLS = {
            "vault_route_create_transit_otp__count", "vault_route_update_transit_otp__count" };

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private TestEnvironment() {
    }

    /** Returns the result rows with columns separated by a tab. */
    public static List<String> sql(String statement) {
        String output = kubectl("exec", "deploy/postgres", "--", "psql", "-U", "keycloak", "-d", "keycloak",
                "-v", "ON_ERROR_STOP=1", "-q", "-A", "-t", "-F", "\t", "-c", statement);
        List<String> rows = new ArrayList<>();
        for (String line : output.split("\n")) {
            if (!line.isEmpty()) {
                rows.add(line);
            }
        }
        return rows;
    }

    public static String sqlValue(String query) {
        List<String> rows = sql(query);
        if (rows.size() != 1) {
            throw new IllegalStateException("Expected one row, got " + rows + " for: " + query);
        }
        return rows.get(0);
    }

    public static String literal(String value) {
        return "'" + value.replace("'", "''") + "'";
    }

    public static String openBaoRootToken() {
        String initJson = kubectl("exec", "deploy/openbao", "-c", "openbao-configurator", "--",
                "cat", "/unseal/init.json");
        try {
            return MAPPER.readTree(initJson).get("root_token").asText();
        } catch (IOException e) {
            throw new IllegalStateException("Cannot parse OpenBao init.json", e);
        }
    }

    public static String kubectl(String... args) {
        List<String> command = new ArrayList<>();
        command.add("kubectl");
        command.addAll(Arrays.asList(args));
        try {
            Process process = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.PIPE).start();
            String stdout = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            String stderr = new String(process.getErrorStream().readAllBytes(), StandardCharsets.UTF_8);
            if (process.waitFor() != 0) {
                throw new IllegalStateException("kubectl failed: " + String.join(" ", args) + "\n" + stderr);
            }
            return stdout;
        } catch (IOException e) {
            throw new IllegalStateException("Cannot run kubectl", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while running kubectl", e);
        }
    }
}
