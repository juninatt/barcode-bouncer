package io.github.juninatt.barcodebouncer.ticket;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.Deflater;

/**
 * Builds made-up UIC 918.3 tickets for tests. No real ticket data is ever stored in the repository;
 * everything here is generated, including the (invalid) signature.
 */
public final class SyntheticTickets {

  /** Fictional operator code, not assigned to any real company. */
  public static final String RICS = "9999";

  private SyntheticTickets() {}

  /** A version 01 ticket wrapping {@code records}. */
  public static byte[] ticket(byte[] records) {
    return envelope("01", zlib(records));
  }

  /**
   * A ticket around already compressed data, so tests can supply broken or unusual streams.
   *
   * @param version "01" (50-byte signature) or "02" (64-byte signature)
   */
  public static byte[] envelope(String version, byte[] compressed) {
    int signatureLength = version.equals("02") ? 64 : 50;
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(ascii("#UT" + version + RICS + "00001"));
    out.writeBytes(new byte[signatureLength]); // fake signature
    out.writeBytes(ascii(String.format("%04d", compressed.length)));
    out.writeBytes(compressed);
    return out.toByteArray();
  }

  /** One record whose length field is computed from {@code content}. */
  public static byte[] record(String id, String content) {
    byte[] body = content.getBytes(StandardCharsets.ISO_8859_1);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(ascii(id + "01" + String.format("%04d", body.length + 12)));
    out.writeBytes(body);
    return out.toByteArray();
  }

  public static byte[] concat(byte[]... parts) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (byte[] part : parts) {
      out.writeBytes(part);
    }
    return out.toByteArray();
  }

  public static byte[] zlib(byte[] data) {
    return zlib(data, null);
  }

  /** Compresses with a preset dictionary, which a reader must know to decompress. */
  public static byte[] zlibWithDictionary(byte[] data, byte[] dictionary) {
    return zlib(data, dictionary);
  }

  private static byte[] zlib(byte[] data, byte[] dictionary) {
    Deflater deflater = new Deflater(Deflater.BEST_COMPRESSION);
    try {
      if (dictionary != null) {
        deflater.setDictionary(dictionary);
      }
      deflater.setInput(data);
      deflater.finish();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      while (!deflater.finished()) {
        out.write(buffer, 0, deflater.deflate(buffer));
      }
      return out.toByteArray();
    } finally {
      deflater.end();
    }
  }

  public static byte[] ascii(String s) {
    return s.getBytes(StandardCharsets.US_ASCII);
  }
}
