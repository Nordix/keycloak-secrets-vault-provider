/**
 * Copyright (c) 2025 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package io.github.nordix.junit;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import org.jboss.logging.Logger;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.TestWatcher;

import io.github.nordix.environment.TestEnvironment;

/**
 * Logs the start and result of each test. When a test fails, also prints the Keycloak and OpenBao logs written
 * while the test ran.
 */
public class LoggingExtension implements TestWatcher, BeforeEachCallback {

    private static Logger logger = Logger.getLogger(LoggingExtension.class);

    private static final ExtensionContext.Namespace NAMESPACE = ExtensionContext.Namespace.create(LoggingExtension.class);
    private static final String START_TIME = "startTime";

    private static final List<String[]> SERVER_LOGS = List.of(
            new String[] { "pod/keycloak-0" },
            new String[] { "pod/keycloak-1" },
            new String[] { "deploy/openbao", "-c", "openbao" });

    @Override
    public void testDisabled(ExtensionContext context, Optional<String> reason) {
        logger.warnv("Test {0} is disabled: {1}", name(context), reason.orElse("No reason provided"));
    }

    @Override
    public void testSuccessful(ExtensionContext context) {
        logger.infov("Test {0} succeeded", name(context));
    }

    @Override
    public void testAborted(ExtensionContext context, Throwable cause) {
        logger.errorv(cause, "Test {0} aborted", name(context));
    }

    @Override
    public void testFailed(ExtensionContext context, Throwable cause) {
        logger.errorv(cause, "Test {0} failed", name(context));
        Instant start = context.getStore(NAMESPACE).get(START_TIME, Instant.class);
        if (start != null) {
            printServerLogs(name(context), start);
        }
    }

    @Override
    public void beforeEach(ExtensionContext context) {
        // Rounded down because kubectl --since-time has second precision.
        context.getStore(NAMESPACE).put(START_TIME, Instant.now().truncatedTo(ChronoUnit.SECONDS));
        logger.infov("Starting test {0}", name(context));
    }

    private static void printServerLogs(String test, Instant since) {
        for (String[] target : SERVER_LOGS) {
            String[] args = new String[target.length + 2];
            args[0] = "logs";
            System.arraycopy(target, 0, args, 1, target.length);
            args[args.length - 1] = "--since-time=" + since;
            String header = "===== " + target[0] + " logs since " + since + " (failed test " + test + ")";
            try {
                logger.error(header + "\n" + TestEnvironment.kubectl(args) + "===== end of " + target[0]);
            } catch (RuntimeException e) {
                logger.errorv("{0}: cannot read logs: {1}", header, e.getMessage());
            }
        }
    }

    private static String name(ExtensionContext context) {
        String method = context.getTestMethod().map(m -> m.getName()).orElse("");
        String display = context.getDisplayName();
        return display.startsWith(method) ? display : method + " " + display;
    }
}
