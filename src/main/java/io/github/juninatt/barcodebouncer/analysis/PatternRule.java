package io.github.juninatt.barcodebouncer.analysis;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A rule that fires when its pattern occurs anywhere in the text.
 *
 * <p>Patterns must stay simple, with bounded repetition and no nested quantifiers, so that hostile
 * input cannot make matching take exponential time (ReDoS).
 */
record PatternRule(Severity severity, String id, Pattern pattern, String message) {

  static PatternRule of(Severity severity, String id, String regex, String message) {
    return new PatternRule(severity, id, Pattern.compile(regex, Pattern.CASE_INSENSITIVE), message);
  }

  /** Applies all rules; a rule that matches several times is still reported once. */
  static List<Finding> applyAll(List<PatternRule> rules, String text) {
    Set<Finding> out = new LinkedHashSet<>();
    for (PatternRule rule : rules) {
      if (rule.pattern().matcher(text).find()) {
        out.add(new Finding(rule.severity(), rule.id(), rule.message()));
      }
    }
    return List.copyOf(out);
  }
}
