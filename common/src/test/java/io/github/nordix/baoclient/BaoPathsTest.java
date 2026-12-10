/**
 * Copyright (c) 2026 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.baoclient;

import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

class BaoPathsTest {

    @Test
    void segmentsThatChangeThePathAreRejected() {
        for (String value : Arrays.asList(null, "", ".", "..", "a/b", "a\\b", "a?b", "a#b", "vict%69m", "%2e%2e",
                "50%")) {
            Assertions.assertThrows(IllegalArgumentException.class, () -> BaoPaths.requireSegment(value, "x"),
                    value);
        }
    }

    @Test
    void otherSegmentsAreAccepted() {
        for (String value : List.of("tenant", "caf\u00e9", "a..b", "...", "a.b", "a b", "a:b")) {
            Assertions.assertEquals(value, BaoPaths.requireSegment(value, "x"));
        }
    }

    @Test
    void pathsAreCheckedPerSegment() {
        Assertions.assertEquals("team/kv", BaoPaths.requirePath("team/kv", "x"));
        for (String value : List.of("team//kv", "/kv", "kv/", "team/../sys", "team/%2e%2e")) {
            Assertions.assertThrows(IllegalArgumentException.class, () -> BaoPaths.requirePath(value, "x"), value);
        }
    }

    @Test
    void realmPathPrefixRequiresRealmToBeOneSegment() {
        Assertions.assertEquals("keycloak/tenant", BaoPaths.realmPathPrefix("keycloak/%realm%/", "tenant"));
        Assertions.assertEquals("shared", BaoPaths.realmPathPrefix("shared", "a/b"));
        for (String realm : List.of("..", "a/b", "vict%69m")) {
            Assertions.assertThrows(IllegalArgumentException.class,
                    () -> BaoPaths.realmPathPrefix("keycloak/%realm%", realm), realm);
        }
    }

    @Test
    void prefixTemplateIsCheckedWithoutRealm() {
        BaoPaths.requirePathPrefixTemplate("keycloak/%realm%", "kv-path-prefix");
        BaoPaths.requirePathPrefixTemplate("keycloak/%realm%/", "kv-path-prefix");
        for (String value : Arrays.asList(null, "", "../%realm%", "keycloak/%realm%/%2e%2e", "50%")) {
            Assertions.assertThrows(IllegalArgumentException.class,
                    () -> BaoPaths.requirePathPrefixTemplate(value, "kv-path-prefix"), value);
        }
    }
}
