package io.github.juninatt.barcodebouncer.analysis;

import static io.github.juninatt.barcodebouncer.FindingAssertions.assertHas;
import static io.github.juninatt.barcodebouncer.FindingAssertions.assertLacks;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.model.Severity;
import org.junit.jupiter.api.Test;

class PrivacyCheckTest {

  private final PrivacyCheck check = new PrivacyCheck();

  @Test
  void flagsPersonalIdentityNumber() {
    assertHas(check.inspect("Customer 19900101-1234"), "privacy.personal-id", Severity.INFO);
    assertHas(check.inspect("Customer 900101+1234"), "privacy.personal-id", Severity.INFO);
  }

  @Test
  void flagsEmailAddress() {
    assertHas(check.inspect("Contact anna.svensson@example.com"), "privacy.email", Severity.INFO);
  }

  @Test
  void urlUserInfoIsNotAnEmailAddress() {
    assertLacks(check.inspect("https://www.bank.example@evil.example/"), "privacy.email");
  }

  @Test
  void flagsJsonWebToken() {
    String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
    assertHas(check.inspect("token=" + jwt), "privacy.jwt", Severity.INFO);
  }

  @Test
  void ordinaryTextIsClean() {
    assertTrue(check.inspect("Departure 08:05, platform 3").isEmpty());
  }
}
