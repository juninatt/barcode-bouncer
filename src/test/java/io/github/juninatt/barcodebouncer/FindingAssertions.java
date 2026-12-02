package io.github.juninatt.barcodebouncer;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import java.util.List;

/** Shared assertions with readable failure messages. */
public final class FindingAssertions {

  private FindingAssertions() {}

  public static void assertHas(List<Finding> findings, String rule, Severity severity) {
    assertTrue(
        findings.stream().anyMatch(f -> f.rule().equals(rule) && f.severity() == severity),
        () -> "Expected " + rule + "/" + severity + " in " + findings);
  }

  public static void assertLacks(List<Finding> findings, String rulePrefix) {
    assertTrue(
        findings.stream().noneMatch(f -> f.rule().startsWith(rulePrefix)),
        () -> "Did not expect " + rulePrefix + "* in " + findings);
  }

  public static void assertNothingAbove(List<Finding> findings, Severity max) {
    assertTrue(
        findings.stream().allMatch(f -> f.severity().compareTo(max) <= 0),
        () -> "Expected nothing above " + max + " in " + findings);
  }
}
