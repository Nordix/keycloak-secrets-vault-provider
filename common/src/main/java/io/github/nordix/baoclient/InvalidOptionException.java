/**
 * Copyright (c) 2026 OpenInfra Foundation Europe and others.
 *
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Apache License, Version 2.0
 * which accompanies this distribution, and is available at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package io.github.nordix.baoclient;

/** The caller knows how the option is named to the user and builds its message from {@link #option()}. */
public final class InvalidOptionException extends IllegalArgumentException {

    private final String option;
    private final String problem;

    public InvalidOptionException(String option, String problem) {
        super(option + " " + problem);
        this.option = option;
        this.problem = problem;
    }

    public String option() {
        return option;
    }

    /** Such as "must be provided", to follow the option name. */
    public String problem() {
        return problem;
    }
}
