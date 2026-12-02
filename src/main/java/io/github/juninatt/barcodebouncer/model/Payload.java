package io.github.juninatt.barcodebouncer.model;

import java.util.Arrays;
import java.util.Objects;

/**
 * Content decoded from a barcode. Always untrusted input.
 *
 * <p>Both representations are kept because they answer different questions: the text is what a
 * scanning app would show or act on, while the bytes are needed for binary formats such as railway
 * tickets, where re-encoding the text would lose information.
 *
 * <p>Immutable: the byte array is copied on the way in and on the way out.
 */
public final class Payload {

  private final String format;
  private final String text;
  private final byte[] bytes;

  /**
   * @param format symbology the content came from, e.g. {@code QR_CODE}
   * @param text content as interpreted text
   * @param bytes best-effort raw bytes of the content
   */
  public Payload(String format, String text, byte[] bytes) {
    this.format = Objects.requireNonNull(format, "format");
    this.text = Objects.requireNonNull(text, "text");
    this.bytes = Objects.requireNonNull(bytes, "bytes").clone();
  }

  public String format() {
    return format;
  }

  public String text() {
    return text;
  }

  public byte[] bytes() {
    return bytes.clone();
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof Payload other
        && format.equals(other.format)
        && text.equals(other.text)
        && Arrays.equals(bytes, other.bytes);
  }

  @Override
  public int hashCode() {
    return Objects.hash(format, text, Arrays.hashCode(bytes));
  }

  /** Deliberately omits the content, so payloads never leak unescaped into logs. */
  @Override
  public String toString() {
    return "Payload[format=" + format + ", bytes=" + bytes.length + "]";
  }
}
