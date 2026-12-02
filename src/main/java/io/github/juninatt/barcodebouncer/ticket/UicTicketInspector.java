package io.github.juninatt.barcodebouncer.ticket;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import io.github.juninatt.barcodebouncer.text.SafeText;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Best-effort reader for UIC 918.3 railway tickets, the Aztec format used by many European rail
 * operators.
 *
 * <p>Layout, where every field except the signature and data is ASCII:
 *
 * <pre>
 * "#UT" | version (2) | RICS operator code (4) | key id (5) | signature (50 for v01, 64 for v02)
 *       | length of compressed data (4) | zlib data
 * </pre>
 *
 * The decompressed data is a sequence of records: id (6) | version (2) | record length including
 * this 12-byte header (4) | content.
 *
 * <p>Every field is read with bounds checks, and decompression is capped. The signature is
 * <strong>not</strong> verified, since that needs the operator's public key, so the content may be
 * forged.
 */
public final class UicTicketInspector {

  /** Generous for real tickets (a few kB) while keeping hostile input cheap. */
  public static final int MAX_INFLATED_BYTES = 64 * 1024;

  private static final byte[] MAGIC = "#UT".getBytes(StandardCharsets.US_ASCII);
  private static final int FIXED_HEADER = 14; // magic + version + RICS + key id
  private static final int RECORD_HEADER = 12;
  private static final int MAX_RECORDS = 50;
  private static final int SUSPICIOUS_RATIO = 100;
  private static final Pattern LENGTH_FIELD = Pattern.compile("\\d{1,4}");
  private static final Pattern RECORD_LENGTH = Pattern.compile("\\d{4}");

  /** Observations about the ticket structure, plus the decompressed record data. */
  public static final class Inspection {

    private final List<Finding> findings;
    private final byte[] records;

    Inspection(List<Finding> findings, byte[] records) {
      this.findings = List.copyOf(findings);
      this.records = records.clone();
    }

    public List<Finding> findings() {
      return findings;
    }

    /** Decompressed record data; empty if it could not be obtained. */
    public byte[] records() {
      return records.clone();
    }
  }

  private UicTicketInspector() {}

  /** Cheap check on the magic prefix, so other payloads skip ticket parsing. */
  public static boolean looksLikeUicTicket(byte[] data) {
    if (data.length < MAGIC.length) {
      return false;
    }
    for (int i = 0; i < MAGIC.length; i++) {
      if (data[i] != MAGIC[i]) {
        return false;
      }
    }
    return true;
  }

  public static Inspection inspect(byte[] b) {
    List<Finding> f = new ArrayList<>();
    if (b.length < FIXED_HEADER) {
      f.add(medium("uic.truncated", "UIC header is truncated (" + b.length + " bytes)."));
      return new Inspection(f, new byte[0]);
    }
    String version = SafeText.latin1(b, 3, 2);
    int signatureLength =
        switch (version) {
          case "01" -> 50;
          case "02" -> 64;
          default -> -1;
        };
    if (signatureLength < 0) {
      f.add(medium("uic.version", "Unknown UIC version '" + version + "'."));
      return new Inspection(f, new byte[0]);
    }
    f.add(
        new Finding(
            Severity.INFO,
            "uic.detected",
            "UIC 918.3 v"
                + version
                + ", RICS "
                + SafeText.latin1(b, 5, 4)
                + ", key id "
                + SafeText.latin1(b, 9, 5)
                + "."));
    f.add(
        new Finding(
            Severity.INFO,
            "uic.signature",
            "Signature is NOT verified: the content may be forged."));

    int lengthOffset = FIXED_HEADER + signatureLength;
    if (b.length < lengthOffset + 4) {
      f.add(medium("uic.truncated", "Data ends before the length field."));
      return new Inspection(f, new byte[0]);
    }
    String lengthField = SafeText.latin1(b, lengthOffset, 4).strip();
    if (!LENGTH_FIELD.matcher(lengthField).matches()) {
      f.add(medium("uic.length", "Length field is not numeric: '" + lengthField + "'."));
      return new Inspection(f, new byte[0]);
    }
    int declared = Integer.parseInt(lengthField);
    int dataOffset = lengthOffset + 4;
    int available = b.length - dataOffset;
    if (declared > available) {
      f.add(
          medium(
              "uic.length",
              "Declared length " + declared + " exceeds the available data (" + available + ")."));
    } else if (declared < available) {
      f.add(
          new Finding(
              Severity.LOW,
              "uic.trailing",
              (available - declared) + " bytes after the compressed data."));
    }
    int compressedLength = Math.min(declared, available);

    BoundedInflater.Result r =
        BoundedInflater.inflate(b, dataOffset, compressedLength, MAX_INFLATED_BYTES);
    switch (r.outcome()) {
      case LIMIT_REACHED ->
          f.add(
              new Finding(
                  Severity.HIGH,
                  "uic.zip-bomb",
                  "Decompression stopped at "
                      + MAX_INFLATED_BYTES
                      + " bytes: possible decompression bomb."));
      case INCOMPLETE_STREAM -> f.add(medium("uic.zlib", "Compressed data is incomplete."));
      case NEEDS_DICTIONARY ->
          f.add(medium("uic.zlib", "Compressed data needs a preset dictionary."));
      case INVALID_DATA -> f.add(medium("uic.zlib", "Compressed data is not valid zlib."));
      case COMPLETE -> {}
    }
    if (compressedLength > 0 && r.size() / compressedLength > SUSPICIOUS_RATIO) {
      f.add(
          medium(
              "uic.ratio",
              "Suspiciously high compression ratio (" + r.size() / compressedLength + ":1)."));
    }
    byte[] records = r.data();
    parseRecords(records, f);
    return new Inspection(f, records);
  }

  private static void parseRecords(byte[] d, List<Finding> f) {
    List<String> names = new ArrayList<>();
    int p = 0;
    while (p + RECORD_HEADER <= d.length && names.size() < MAX_RECORDS) {
      String id = SafeText.latin1(d, p, 6);
      String version = SafeText.latin1(d, p + 6, 2);
      String lengthField = SafeText.latin1(d, p + 8, 4);
      if (!RECORD_LENGTH.matcher(lengthField).matches()) {
        f.add(
            medium(
                "uic.record",
                "Record at offset " + p + " has an invalid length '" + lengthField + "'."));
        return;
      }
      int length = Integer.parseInt(lengthField);
      if (length < RECORD_HEADER || p + length > d.length) {
        f.add(
            medium(
                "uic.record",
                "Record '"
                    + id
                    + "' at offset "
                    + p
                    + " claims length "
                    + length
                    + ", which falls outside the data."));
        return;
      }
      names.add(id + " v" + version + " (" + length + " B)");
      p += length;
    }
    if (!names.isEmpty()) {
      f.add(
          new Finding(Severity.INFO, "uic.records", "Records: " + String.join(", ", names) + "."));
    }
    if (names.size() >= MAX_RECORDS) {
      f.add(medium("uic.records", "More than " + MAX_RECORDS + " records; stopped reading."));
    } else if (p < d.length) {
      f.add(
          new Finding(
              Severity.LOW,
              "uic.record",
              (d.length - p) + " leftover bytes after the last record."));
    }
  }

  private static Finding medium(String rule, String message) {
    return new Finding(Severity.MEDIUM, rule, message);
  }
}
