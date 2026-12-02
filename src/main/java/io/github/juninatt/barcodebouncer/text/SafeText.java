package io.github.juninatt.barcodebouncer.text;

import java.nio.charset.StandardCharsets;

/**
 * Turns untrusted text into something safe to print in a terminal.
 *
 * <p>Anything that could control the terminal (escape sequences, control characters), deceive the
 * reader (bidi overrides, zero-width characters, unusual spaces) or break the layout (line breaks)
 * is replaced by a visible escape. Ordinary letters in any script are kept as they are. The
 * backslash itself is escaped, so the output is unambiguous.
 */
public final class SafeText {

  private SafeText() {}

  /**
   * Escapes {@code s}, keeping at most {@code maxCodePoints} code points and noting how many were
   * cut off.
   */
  public static String escape(String s, int maxCodePoints) {
    StringBuilder sb = new StringBuilder(Math.min(s.length(), maxCodePoints) + 16);
    int count = 0;
    int i = 0;
    while (i < s.length()) {
      if (count >= maxCodePoints) {
        sb.append("...[+").append(s.codePointCount(i, s.length())).append(" chars]");
        break;
      }
      int cp = s.codePointAt(i);
      i += Character.charCount(cp);
      count++;
      sb.append(escapeCodePoint(cp));
    }
    return sb.toString();
  }

  /** Interprets bytes as ISO-8859-1 and escapes them. Meant for fields inside binary formats. */
  public static String latin1(byte[] data, int offset, int length) {
    return escape(new String(data, offset, length, StandardCharsets.ISO_8859_1), length);
  }

  /** Classic hex dump: offset, hex bytes and an ASCII column where non-printables become '.'. */
  public static String hexDump(byte[] data, int maxBytes) {
    int len = Math.min(data.length, maxBytes);
    StringBuilder sb = new StringBuilder();
    for (int row = 0; row < len; row += 16) {
      sb.append(String.format("%04X  ", row));
      StringBuilder ascii = new StringBuilder(16);
      for (int j = 0; j < 16; j++) {
        int idx = row + j;
        if (idx < len) {
          int b = data[idx] & 0xFF;
          sb.append(String.format("%02X ", b));
          ascii.append(b >= 0x20 && b < 0x7F ? (char) b : '.');
        } else {
          sb.append("   ");
        }
      }
      sb.append(" |").append(ascii).append("|\n");
    }
    if (data.length > len) {
      sb.append("...[+").append(data.length - len).append(" bytes]\n");
    }
    return sb.toString();
  }

  private static String escapeCodePoint(int cp) {
    switch (cp) {
      case '\\' -> {
        return "\\\\";
      }
      case '\n' -> {
        return "\\n";
      }
      case '\r' -> {
        return "\\r";
      }
      case '\t' -> {
        return "\\t";
      }
      default -> {}
    }
    if (cp >= 0x20 && cp < 0x7F) {
      return String.valueOf((char) cp);
    }
    if (isSafeToShow(cp)) {
      return Character.toString(cp);
    }
    return cp <= 0xFF ? String.format("\\x%02X", cp) : String.format("\\u{%04X}", cp);
  }

  private static boolean isSafeToShow(int cp) {
    return switch (Character.getType(cp)) {
      case Character.CONTROL,
          Character.FORMAT, // bidi controls, zero-width characters, BOM
          Character.SURROGATE, // unpaired halves of a surrogate pair
          Character.PRIVATE_USE,
          Character.UNASSIGNED,
          Character.LINE_SEPARATOR,
          Character.PARAGRAPH_SEPARATOR,
          Character.SPACE_SEPARATOR -> // NBSP, em space, ... (plain space is handled earlier)
          false;
      default -> true;
    };
  }
}
