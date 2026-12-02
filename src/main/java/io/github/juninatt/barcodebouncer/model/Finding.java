package io.github.juninatt.barcodebouncer.model;

import java.util.Objects;

/**
 * A single observation about a payload.
 *
 * @param severity how serious the observation is
 * @param rule stable, machine-readable rule id such as {@code url.userinfo}
 * @param message human-readable explanation; any payload excerpt in it must already be escaped
 */
public record Finding(Severity severity, String rule, String message) {

  public Finding {
    Objects.requireNonNull(severity, "severity");
    Objects.requireNonNull(rule, "rule");
    Objects.requireNonNull(message, "message");
  }
}
