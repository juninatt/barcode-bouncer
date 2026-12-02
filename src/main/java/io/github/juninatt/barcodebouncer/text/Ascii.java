package io.github.juninatt.barcodebouncer.text;

/**
 * Case handling for protocol identifiers such as URI schemes and host names.
 *
 * <p>{@link String#toLowerCase} applies full Unicode case mapping, so for example the Kelvin sign
 * becomes a Latin "k". When comparing against fixed ASCII keywords, that can make lookalike input
 * match. Only ASCII letters are changed here; everything else stays as it is and is left to the
 * Unicode checks.
 */
public final class Ascii {

  private Ascii() {}

  public static String toLowerCase(String s) {
    StringBuilder sb = null;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c >= 'A' && c <= 'Z') {
        if (sb == null) {
          sb = new StringBuilder(s);
        }
        sb.setCharAt(i, (char) (c + ('a' - 'A')));
      }
    }
    return sb == null ? s : sb.toString();
  }
}
