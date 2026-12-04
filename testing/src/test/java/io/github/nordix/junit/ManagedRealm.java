/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.nordix.junit;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.function.Supplier;

import org.jboss.logging.Logger;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ComponentRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * Test realm created from a {@link RealmRepresentation} and deleted when the tests are done.
 * With the default {@link Lifecycle#CLASS}, all tests of the class share the realm and each test undoes its own
 * changes with cleanup tasks, which run after the test in reverse order.
 * If a cleanup task fails or the test calls {@link #dirty()}, the realm is recreated before the next test.
 * {@link Lifecycle#METHOD} creates a new realm for every test. Use it for state that only a new realm resets,
 * such as provider state that Keycloak keeps in memory per realm.
 */
public class ManagedRealm implements BeforeAllCallback, BeforeEachCallback, AfterEachCallback, AfterAllCallback {

    private static Logger logger = Logger.getLogger(ManagedRealm.class);

    public enum Lifecycle {
        CLASS, METHOD
    }

    @FunctionalInterface
    public interface Task {
        void run() throws Exception;
    }

    private final KeycloakRestClientExtension admin;
    private final Supplier<RealmRepresentation> config;
    private final String name;
    private Lifecycle lifecycle = Lifecycle.CLASS;

    private final Deque<Task> cleanupTasks = new ArrayDeque<>();
    private String id;
    private boolean dirty;
    private long testStartMillis;

    /** {@code config} is called each time the realm is created, so it must return a new instance. */
    public ManagedRealm(KeycloakRestClientExtension admin, Supplier<RealmRepresentation> config) {
        this.admin = admin;
        this.config = config;
        this.name = config.get().getRealm();
    }

    public ManagedRealm lifecycle(Lifecycle lifecycle) {
        this.lifecycle = lifecycle;
        return this;
    }

    public String name() {
        return name;
    }

    /** Changes when the realm is recreated. */
    public String id() {
        return id;
    }

    /** Admin REST path of the realm, for example {@code path("/users")}. */
    public String path(String suffix) {
        return "/admin/realms/" + name + suffix;
    }

    /** Registers a task to run after the current test. Register it right after making the change. */
    public void cleanup(Task task) {
        cleanupTasks.push(task);
    }

    public void dirty() {
        dirty = true;
    }

    /** Creates a user and deletes it after the test. Returns the user ID. */
    public String addUser(UserRepresentation user) {
        return addUser(admin, user);
    }

    /** Like {@link #addUser(UserRepresentation)}, created through the given Keycloak node. */
    public String addUser(KeycloakRestClientExtension via, UserRepresentation user) {
        String userId = create(via, "/users", user);
        cleanup(() -> delete("/users/" + userId));
        return userId;
    }

    /** Creates a client and deletes it after the test. Returns the client's internal ID. */
    public String addClient(ClientRepresentation client) {
        String clientId = create(admin, "/clients", client);
        cleanup(() -> delete("/clients/" + clientId));
        return clientId;
    }

    /** Creates a component and deletes it after the test. Returns the component ID. */
    public String addComponent(ComponentRepresentation component) {
        return addComponent(admin, component);
    }

    /** Like {@link #addComponent(ComponentRepresentation)}, created through the given Keycloak node. */
    public String addComponent(KeycloakRestClientExtension via, ComponentRepresentation component) {
        if (component.getParentId() == null) {
            component.setParentId(id);
        }
        String componentId = create(via, "/components", component);
        cleanup(() -> delete("/components/" + componentId));
        return componentId;
    }

    /**
     * Events of the given type, such as LOGIN or LOGIN_ERROR, stored since the current test started.
     * The realm configuration must set eventsEnabled.
     */
    public List<JsonNode> events(String type) {
        HttpResponse<JsonNode> resp = admin.sendRequest(path("/events?type=" + type + "&dateFrom=" + testStartMillis),
                "GET");
        Assertions.assertEquals(200, resp.statusCode(), String.valueOf(resp.body()));
        List<JsonNode> events = new ArrayList<>();
        resp.body().forEach(events::add);
        return events;
    }

    /** Waits until {@link #events} returns a matching event. */
    public JsonNode awaitEvent(String type, Predicate<JsonNode> matches) {
        return Wait.untilPresent(type + " event in realm " + name, Duration.ofSeconds(10),
                () -> events(type).stream().filter(matches).findFirst());
    }

    @Override
    public void beforeAll(ExtensionContext context) {
        admin.waitForReady();
        admin.login();
        if (lifecycle == Lifecycle.CLASS) {
            createRealm();
        }
    }

    @Override
    public void beforeEach(ExtensionContext context) {
        if (lifecycle == Lifecycle.METHOD || dirty) {
            createRealm();
        }
        testStartMillis = System.currentTimeMillis();
    }

    @Override
    public void afterEach(ExtensionContext context) throws Exception {
        List<Exception> failures = new ArrayList<>();
        while (!cleanupTasks.isEmpty()) {
            try {
                cleanupTasks.pop().run();
            } catch (Exception | AssertionError e) {
                failures.add(e instanceof Exception ex ? ex : new RuntimeException(e));
            }
        }
        if (lifecycle == Lifecycle.METHOD) {
            deleteRealm();
        }
        if (!failures.isEmpty()) {
            dirty = true;
            Exception first = failures.get(0);
            failures.stream().skip(1).forEach(first::addSuppressed);
            throw new IllegalStateException("Cleanup failed in realm " + name + ", the realm will be recreated",
                    first);
        }
    }

    @Override
    public void afterAll(ExtensionContext context) {
        deleteRealm();
    }

    private void createRealm() {
        deleteRealm();
        logger.infov("Creating realm {0}", name);
        HttpResponse<JsonNode> resp = admin.sendRequest("/admin/realms", "POST", Json.toJson(config.get()));
        if (resp.statusCode() == 409) {
            // Left over from an aborted run.
            delete("");
            resp = admin.sendRequest("/admin/realms", "POST", Json.toJson(config.get()));
        }
        Assertions.assertEquals(201, resp.statusCode(), "Failed to create realm " + name + ": " + resp.body());
        id = admin.sendRequest(path(""), "GET").body().get("id").asText();
        dirty = false;
    }

    private void deleteRealm() {
        if (id != null) {
            logger.infov("Deleting realm {0}", name);
            delete("");
            id = null;
        }
    }

    private String create(KeycloakRestClientExtension via, String collection, Object representation) {
        HttpResponse<JsonNode> resp = via.sendRequest(path(collection), "POST", Json.toJson(representation));
        Assertions.assertEquals(201, resp.statusCode(), "Failed to create " + collection + ": " + resp.body());
        return createdId(resp);
    }

    private void delete(String suffix) {
        HttpResponse<JsonNode> resp = admin.sendRequest(path(suffix), "DELETE");
        Assertions.assertTrue(resp.statusCode() == 204 || resp.statusCode() == 404,
                "Failed to delete " + path(suffix) + ": " + resp.statusCode() + " " + resp.body());
    }

    /** ID from the Location header of a 201 Created response. */
    public static String createdId(HttpResponse<?> resp) {
        Optional<String> location = resp.headers().firstValue("Location");
        Assertions.assertTrue(location.isPresent(), "No Location header");
        String value = location.get();
        return value.substring(value.lastIndexOf('/') + 1);
    }
}
