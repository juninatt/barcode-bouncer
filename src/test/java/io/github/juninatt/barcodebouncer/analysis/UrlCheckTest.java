package io.github.juninatt.barcodebouncer.analysis;

import static io.github.juninatt.barcodebouncer.FindingAssertions.assertHas;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class UrlCheckTest {

  private final UrlCheck check = new UrlCheck();

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
        "https://www.bank.example@evil.example/login | url.userinfo      | HIGH",
        "http://192.168.1.1/admin                    | url.internal      | HIGH",
        "http://localhost:8080/                      | url.internal      | HIGH",
        "http://169.254.169.254/latest/meta-data/    | url.internal      | HIGH",
        "http://[::1]:8080/                          | url.internal      | HIGH",
        "http://printer.local/                       | url.internal      | HIGH",
        "http://2130706433/                          | url.obfuscated-ip | HIGH",
        "http://0x7f.0x0.0x0.0x1/                    | url.obfuscated-ip | HIGH",
        "https://8.8.8.8/                            | url.ip            | MEDIUM",
        "https://[2001:db8::1]/                      | url.ip            | MEDIUM",
        "https://xn--pypal-4ve.com/                  | url.punycode      | MEDIUM",
        "https://bit.ly/abc                          | url.shortener     | LOW",
        "https://example.com:8443/                   | url.port          | LOW",
        "https:///path                               | url.nohost        | MEDIUM",
      })
  void flags(String url, String rule, Severity severity) {
    assertHas(check.inspect(url), rule, severity);
  }

  @Test
  void flagsNonAsciiDomain() {
    assertHas(check.inspect("https://p\u0430ypal.com/"), "url.idn", Severity.MEDIUM);
  }

  @Test
  void flagsVeryLongUrl() {
    assertHas(check.inspect("https://example.com/" + "a".repeat(600)), "url.long", Severity.LOW);
  }

  @Test
  void ordinaryUrlsAreClean() {
    assertTrue(check.inspect("https://www.example.com/ticket?id=123").isEmpty());
    assertTrue(check.inspect("http://example.com:80/ and https://example.com:443/").isEmpty());
  }

  @Test
  void findsUrlsEmbeddedInText() {
    assertHas(
        check.inspect("Your ticket: https://8.8.8.8/t?id=1 - have a nice trip"),
        "url.ip",
        Severity.MEDIUM);
  }

  @Test
  void reportsTheSameIssueOnce() {
    assertEquals(1, check.inspect("https://8.8.8.8/a https://8.8.8.8/b").size());
  }

  @ParameterizedTest
  @ValueSource(strings = {"10.0.0.1", "127.0.0.1", "172.16.0.1", "172.31.255.255", "100.64.0.1"})
  void privateRangesAreInternal(String host) {
    assertTrue(UrlCheck.isPrivateOrLocal(host));
  }

  @ParameterizedTest
  @ValueSource(strings = {"8.8.8.8", "172.32.0.1", "192.169.0.1", "example.com", "[2001:db8::1]"})
  void publicHostsAreNotInternal(String host) {
    assertFalse(UrlCheck.isPrivateOrLocal(host));
  }
}
