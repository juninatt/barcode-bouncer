package io.github.juninatt.barcodebouncer.ticket;

import static io.github.juninatt.barcodebouncer.FindingAssertions.assertHas;
import static io.github.juninatt.barcodebouncer.FindingAssertions.assertNothingAbove;
import static io.github.juninatt.barcodebouncer.ticket.SyntheticTickets.ascii;
import static io.github.juninatt.barcodebouncer.ticket.SyntheticTickets.concat;
import static io.github.juninatt.barcodebouncer.ticket.SyntheticTickets.record;
import static io.github.juninatt.barcodebouncer.ticket.SyntheticTickets.ticket;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class UicTicketInspectorTest {

  private static final int LENGTH_OFFSET = 14 + 50;

  private static List<Finding> inspect(byte[] b) {
    return UicTicketInspector.inspect(b).findings();
  }

  @Test
  void recognisesMagicPrefix() {
    assertTrue(UicTicketInspector.looksLikeUicTicket(ascii("#UT01")));
    assertFalse(UicTicketInspector.looksLikeUicTicket(ascii("#U")));
    assertFalse(UicTicketInspector.looksLikeUicTicket(ascii("#UX01")));
  }

  @Test
  void readsValidTicket() {
    byte[] records =
        concat(record("U_HEAD", "9999ABC123  2611271200DE"), record("U_TLAY", "RCT2 Test"));

    UicTicketInspector.Inspection i = UicTicketInspector.inspect(ticket(records));

    assertHas(i.findings(), "uic.detected", Severity.INFO);
    assertHas(i.findings(), "uic.signature", Severity.INFO);
    assertTrue(
        i.findings().stream()
            .anyMatch(f ->
                f.rule().equals("uic.records")
                    && f.message().contains("U_HEAD v01 (36 B)")
                    && f.message().contains("U_TLAY v01 (21 B)")),
        i.findings()::toString);
    assertNothingAbove(i.findings(), Severity.INFO);
    assertEquals(records.length, i.records().length);
  }

  @Test
  void readsVersion02WithLongerSignature() {
    byte[] t = SyntheticTickets.envelope("02", SyntheticTickets.zlib(record("U_HEAD", "x")));

    UicTicketInspector.Inspection i = UicTicketInspector.inspect(t);

    assertHas(i.findings(), "uic.detected", Severity.INFO);
    assertHas(i.findings(), "uic.records", Severity.INFO);
    assertNothingAbove(i.findings(), Severity.INFO);
  }

  @Test
  void flagsSuspiciousCompressionRatio() {
    assertHas(inspect(ticket(new byte[50_000])), "uic.ratio", Severity.MEDIUM);
  }

  @Test
  void flagsStreamThatNeedsDictionary() {
    byte[] compressed = SyntheticTickets.zlibWithDictionary(ascii("x"), ascii("dictionary"));
    assertHas(inspect(SyntheticTickets.envelope("01", compressed)), "uic.zlib", Severity.MEDIUM);
  }

  @Test
  void flagsIncompleteStream() {
    byte[] compressed = SyntheticTickets.zlib(new byte[5_000]);
    byte[] truncated = Arrays.copyOf(compressed, compressed.length / 2);
    assertHas(inspect(SyntheticTickets.envelope("01", truncated)), "uic.zlib", Severity.MEDIUM);
  }

  @Test
  void detectsDecompressionBomb() {
    assertHas(inspect(ticket(new byte[2 * 1024 * 1024])), "uic.zip-bomb", Severity.HIGH);
  }

  @Test
  void rejectsTruncatedHeader() {
    assertHas(inspect(ascii("#UT01")), "uic.truncated", Severity.MEDIUM);
    assertHas(
        inspect(concat(ascii("#UT01999900001"), new byte[20])), "uic.truncated", Severity.MEDIUM);
  }

  @Test
  void rejectsUnknownVersion() {
    assertHas(inspect(ascii("#UT99999900001xxxx")), "uic.version", Severity.MEDIUM);
  }

  @Test
  void rejectsNonNumericLength() {
    byte[] t = ticket(record("U_HEAD", "x"));
    System.arraycopy(ascii("ab12"), 0, t, LENGTH_OFFSET, 4);
    assertHas(inspect(t), "uic.length", Severity.MEDIUM);
  }

  @Test
  void flagsLengthLargerThanData() {
    byte[] t = ticket(record("U_HEAD", "x"));
    System.arraycopy(ascii("9999"), 0, t, LENGTH_OFFSET, 4);
    assertHas(inspect(t), "uic.length", Severity.MEDIUM);
  }

  @Test
  void flagsTrailingBytes() {
    byte[] t = concat(ticket(record("U_HEAD", "x")), new byte[3]);
    assertHas(inspect(t), "uic.trailing", Severity.LOW);
  }

  @Test
  void flagsCorruptZlibData() {
    byte[] t = ticket(record("U_HEAD", "x"));
    t[t.length - 3] ^= 0x55;
    assertHas(inspect(t), "uic.zlib", Severity.MEDIUM);
  }

  @Test
  void flagsRecordPointingOutsideData() {
    assertHas(inspect(ticket(ascii("U_HEAD019999short"))), "uic.record", Severity.MEDIUM);
  }

  @Test
  void flagsRecordWithInvalidLength() {
    assertHas(inspect(ticket(ascii("U_HEAD01abcdxxxx"))), "uic.record", Severity.MEDIUM);
  }

  @Test
  void flagsLeftoverBytes() {
    assertHas(
        inspect(ticket(concat(record("U_HEAD", "x"), ascii("tail")))), "uic.record", Severity.LOW);
  }

  @Test
  void stopsAfterTooManyRecords() {
    byte[][] many = new byte[60][];
    for (int i = 0; i < many.length; i++) {
      many[i] = record("U_TEST", "");
    }
    assertHas(inspect(ticket(concat(many))), "uic.records", Severity.MEDIUM);
  }
}
