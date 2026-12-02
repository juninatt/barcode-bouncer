package io.github.juninatt.barcodebouncer.analysis;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import java.util.List;

/**
 * Notes personal or secret data stored in plain text. Not an attack, but anyone who photographs the
 * code can read it.
 */
public final class PrivacyCheck implements TextCheck {

  private static final List<PatternRule> RULES =
      List.of(
          PatternRule.of(
              Severity.INFO,
              "privacy.personal-id",
              "\\b(19|20)?\\d{6}[-+]\\d{4}\\b",
              "Looks like a Swedish personal identity number."),
          PatternRule.of(
              Severity.INFO,
              "privacy.email",
              // The negative lookbehind skips user info in URLs, which UrlCheck reports instead.
              "(?<![/\\w.+-])[\\w.+-]{1,64}@[\\w-]{1,63}(\\.[\\w-]{1,63}){1,5}",
              "Contains an e-mail address."),
          PatternRule.of(
              Severity.INFO,
              "privacy.jwt",
              "\\beyJ[\\w-]{5,2000}\\.eyJ[\\w-]{5,4000}\\.[\\w-]{0,2000}",
              "Looks like a JSON Web Token: may contain personal data and act as a login."));

  @Override
  public List<Finding> inspect(String text) {
    return PatternRule.applyAll(RULES, text);
  }
}
