package io.github.juninatt.barcodebouncer.text;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.Fuzz;
import org.junit.jupiter.api.Test;

class SafeTextFuzzTest {

  @Test
  void escapedTextIsSafeAndUnambiguous() {
    Fuzz.repeat(
        5_000,
        random -> {
          String original = Fuzz.text(random, 40);
          String escaped = SafeText.escape(original, Integer.MAX_VALUE);
          assertTrue(escaped.codePoints().allMatch(SafeTextFuzzTest::isHarmless), escaped);
          assertEquals(original, unescape(escaped));
        });
  }

  @Test
  void hexDumpContainsOnlyPrintableAscii() {
    Fuzz.repeat(
        5_000,
        random -> {
          String dump = SafeText.hexDump(Fuzz.bytes(random, 200), 1 + random.nextInt(200));
          assertTrue(dump.chars().allMatch(c -> c == '\n' || (c >= 0x20 && c < 0x7F)), dump);
        });
  }

  /** Deliberately written without reusing the categories in {@link SafeText}. */
  private static boolean isHarmless(int cp) {
    return cp == ' '
        || (Character.isDefined(cp)
            && !Character.isISOControl(cp)
            && !Character.isWhitespace(cp)
            && !Character.isSpaceChar(cp)
            && Character.getType(cp) != Character.FORMAT
            && Character.getType(cp) != Character.SURROGATE
            && Character.getType(cp) != Character.PRIVATE_USE);
  }

  /** Reverses the escaping; only possible if no two inputs share the same output. */
  private static String unescape(String s) {
    StringBuilder sb = new StringBuilder();
    int i = 0;
    while (i < s.length()) {
      char c = s.charAt(i++);
      if (c != '\\') {
        sb.append(c);
        continue;
      }
      char kind = s.charAt(i++);
      switch (kind) {
        case '\\' -> sb.append('\\');
        case 'n' -> sb.append('\n');
        case 'r' -> sb.append('\r');
        case 't' -> sb.append('\t');
        case 'x' -> {
          sb.append((char) Integer.parseInt(s, i, i + 2, 16));
          i += 2;
        }
        case 'u' -> {
          int end = s.indexOf('}', i);
          sb.appendCodePoint(Integer.parseInt(s, i + 1, end, 16));
          i = end + 1;
        }
        default -> throw new AssertionError("Unknown escape: " + kind);
      }
    }
    return sb.toString();
  }
}
