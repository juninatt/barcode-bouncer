package io.github.juninatt.barcodebouncer.analysis;

import static io.github.juninatt.barcodebouncer.FindingAssertions.assertHas;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class SchemeCheckTest {

  private final SchemeCheck check = new SchemeCheck();

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      quoteCharacter = '"',
      value = {
        "javascript:alert(1)                 | scheme.script   | HIGH",
        "  JavaScript:alert(1)               | scheme.script   | HIGH",
        "data:text/html,<b>x</b>             | scheme.data     | HIGH",
        "file:///C:/Windows/win.ini          | scheme.file     | HIGH",
        "\\\\attacker\\share                 | scheme.file     | HIGH",
        "intent://scan/#Intent;end           | scheme.app      | MEDIUM",
        "tel:+46900123456                    | scheme.premium  | MEDIUM",
        "SMSTO:+46900123456:hi               | scheme.premium  | MEDIUM",
        "WIFI:T:WPA;S:FreeWifi;P:secret;;    | scheme.wifi     | MEDIUM",
        "bitcoin:bc1qexample?amount=1        | scheme.crypto   | MEDIUM",
        "http://example.com                  | scheme.http     | MEDIUM",
        "myapp://pay?amount=1000             | scheme.custom   | MEDIUM",
        "mailto:someone@example.com          | scheme.mail     | LOW",
        "BEGIN:VCARD                         | scheme.contact  | LOW",
        "BEGIN:VEVENT                        | scheme.calendar | LOW",
        "https://example.com                 | scheme.https    | INFO",
      })
  void classifiesByPrefix(String input, String rule, Severity severity) {
    assertHas(check.inspect(input), rule, severity);
  }

  @Test
  void reportsOnlyTheFirstMatchingRule() {
    assertEquals(1, check.inspect("javascript:data:file:").size());
  }

  @Test
  void plainTextHasNoScheme() {
    assertTrue(check.inspect("Platform 3, coach 4").isEmpty());
    assertTrue(check.inspect("see https://example.com").isEmpty());
  }

  @Test
  void recognisesStructuredRecords() {
    assertTrue(SchemeCheck.isStructuredRecord("BEGIN:VCARD\nFN: Anna"));
    assertTrue(SchemeCheck.isStructuredRecord("MECARD:N:Anna;;"));
    assertFalse(SchemeCheck.isStructuredRecord("value\r\nSet-Cookie: x"));
  }
}
