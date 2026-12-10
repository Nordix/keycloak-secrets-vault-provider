/**
 * Copyright (c) 2026 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.baoclient;

/**
 * Checks for values that become part of an OpenBao request path, so that a value cannot point the request at
 * another path. {@link java.net.URI#resolve} removes "." and ".." segments, and OpenBao decodes every %XX in the
 * path, so "vict%69m" reads the path of "victim".
 */
public final class BaoPaths {

    private static final String FORBIDDEN_CHARACTERS = "/\\?#%";
    private static final String REALM_PLACEHOLDER = "%realm%";

    private BaoPaths() {
    }

    /**
     * @throws IllegalArgumentException if the value is empty, "." or "..", or contains '/', '\', '?', '#' or '%'.
     */
    public static String requireSegment(String value, String what) {
        if (value == null || value.isEmpty() || value.equals(".") || value.equals("..")
                || value.chars().anyMatch(c -> FORBIDDEN_CHARACTERS.indexOf(c) >= 0)) {
            throw new IllegalArgumentException(what + " must be a single path segment, not '.' or '..', and without"
                    + " '/', '\\', '?', '#' or '%': '" + value + "'");
        }
        return value;
    }

    /** Requires each '/'-separated part of the value to be a segment as in {@link #requireSegment}. */
    public static String requirePath(String value, String what) {
        if (value == null) {
            throw new IllegalArgumentException(what + " must not be empty");
        }
        for (String segment : value.split("/", -1)) {
            requireSegment(segment, what);
        }
        return value;
    }

    /**
     * Replaces %realm% in the prefix with the realm name, which must be one segment so that a realm cannot reach
     * the path of another realm. A trailing '/' of the prefix is removed.
     */
    public static String realmPathPrefix(String prefixTemplate, String realmName) {
        String prefix = prefixTemplate;
        if (prefix.contains(REALM_PLACEHOLDER)) {
            prefix = prefix.replace(REALM_PLACEHOLDER, requireSegment(realmName, "Realm name"));
        }
        return requirePath(withoutTrailingSlash(prefix), "Path prefix");
    }

    /** Checks a prefix for {@link #realmPathPrefix} at startup, with a valid realm name in place of %realm%. */
    public static String requirePathPrefixTemplate(String prefixTemplate, String what) {
        if (prefixTemplate == null) {
            throw new IllegalArgumentException(what + " must not be empty");
        }
        requirePath(withoutTrailingSlash(prefixTemplate.replace(REALM_PLACEHOLDER, "realm")), what);
        return prefixTemplate;
    }

    private static String withoutTrailingSlash(String path) {
        return path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
    }
}
