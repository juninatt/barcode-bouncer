package io.github.juninatt.barcodebouncer.text;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class SafeTextTest {

  @Test
  void escapesTerminalEscapeSequences() {
    String s = SafeText.escape("hi\u001B[2Jthere", 100);
    assertEquals("hi\\x1B[2Jthere", s);
    assertFalse(s.contains("\u001B"));
  }

  @Test
  void escapesBidiZeroWidthAndOddSpaces() {
    assertEquals("a\\u{202E}b\\u{200B}c\\xA0d", SafeText.escape("a\u202Eb\u200Bc\u00A0d", 100));
  }

  @Test
  void keepsLettersFromAnyScript() {
    assertEquals(
        "\u00C5sa \u00E5ker t\u00E5g, \u0395\u03BB\u03BB\u03AC\u03B4\u03B1, \u6771\u4EAC",
        SafeText.escape(
            "\u00C5sa \u00E5ker t\u00E5g, \u0395\u03BB\u03BB\u03AC\u03B4\u03B1, \u6771\u4EAC",
            100));
  }

  @Test
  void escapesLineBreaksAndTabs() {
    assertEquals("a\\nb\\rc\\td", SafeText.escape("a\nb\rc\td", 100));
  }

  @Test
  void escapesBackslashSoOutputIsUnambiguous() {
    assertEquals("\\\\x1B", SafeText.escape("\\x1B", 100));
  }

  @Test
  void escapesC1ControlsAndLoneSurrogates() {
    assertEquals("\\x9B\\u{D800}", SafeText.escape("\u009B\uD800", 10));
  }

  @Test
  void truncatesByCodePoint() {
    assertEquals("abc...[+2 chars]", SafeText.escape("abcde", 3));
    assertEquals("\uD83D\uDE00...[+1 chars]", SafeText.escape("\uD83D\uDE00\uD83D\uDE00", 1));
  }

  @Test
  void latin1ReadsBinaryFields() {
    byte[] data = "xx#UT\u0000".getBytes(StandardCharsets.ISO_8859_1);
    assertEquals("#UT\\x00", SafeText.latin1(data, 2, 4));
  }

  @Test
  void hexDumpShowsOffsetHexAndAscii() {
    String d = SafeText.hexDump(new byte[] {'#', 'U', 'T', 0}, 16);
    assertTrue(d.startsWith("0000  23 55 54 00"), d);
    assertTrue(d.contains("|#UT.|"), d);
  }

  @Test
  void hexDumpTruncates() {
    String d = SafeText.hexDump(new byte[40], 16);
    assertEquals(2, d.lines().count());
    assertTrue(d.endsWith("...[+24 bytes]\n"), d);
  }
}
