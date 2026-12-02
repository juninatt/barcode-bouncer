package io.github.juninatt.barcodebouncer.analysis;

import static io.github.juninatt.barcodebouncer.FindingAssertions.assertHas;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.model.Severity;
import org.junit.jupiter.api.Test;

class UnicodeSpoofingCheckTest {

  private final UnicodeSpoofingCheck check = new UnicodeSpoofingCheck();

  @Test
  void singleScriptTextIsClean() {
    assertTrue(check.inspect("Stockholm C - G\u00F6teborg C").isEmpty());
    assertTrue(
        check
            .inspect("\u041C\u043E\u0441\u043A\u0432\u0430 - \u0391\u03B8\u03AE\u03BD\u03B1")
            .isEmpty());
  }

  @Test
  void flagsBidiOverride() {
    assertHas(check.inspect("invoice\u202Egpj.exe"), "unicode.bidi", Severity.HIGH);
    assertHas(check.inspect("a\u2067b"), "unicode.bidi", Severity.HIGH);
  }

  @Test
  void flagsInvisibleCharacters() {
    assertHas(check.inspect("pay\u200Bpal"), "unicode.invisible", Severity.MEDIUM);
    assertHas(check.inspect("pay\u00ADpal"), "unicode.invisible", Severity.MEDIUM);
  }

  @Test
  void flagsUnusualSpaces() {
    assertHas(check.inspect("a\u00A0b"), "unicode.space", Severity.LOW);
  }

  @Test
  void flagsCyrillicHomoglyph() {
    // The second letter below is Cyrillic U+0430, not Latin 'a'.
    assertHas(check.inspect("https://p\u0430ypal.com"), "unicode.homoglyph", Severity.MEDIUM);
  }

  @Test
  void flagsGreekHomoglyph() {
    // The second letter below is Greek omicron U+03BF, not Latin 'o'.
    assertHas(check.inspect("g\u03BFogle"), "unicode.homoglyph", Severity.MEDIUM);
  }
}
