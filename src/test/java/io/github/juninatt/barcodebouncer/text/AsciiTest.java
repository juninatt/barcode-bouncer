package io.github.juninatt.barcodebouncer.text;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import org.junit.jupiter.api.Test;

class AsciiTest {

  @Test
  void lowersAsciiLetters() {
    assertEquals("https://example.com", Ascii.toLowerCase("HTTPS://Example.COM"));
  }

  @Test
  void leavesNonAsciiUntouched() {
    // Kelvin sign U+212A and Latin capital A with ring U+00C5 must not be folded.
    assertEquals("\u212Aey \u00C5", Ascii.toLowerCase("\u212AEY \u00C5"));
  }

  @Test
  void returnsSameInstanceWhenNothingChanges() {
    String s = "already lower";
    assertSame(s, Ascii.toLowerCase(s));
  }
}
