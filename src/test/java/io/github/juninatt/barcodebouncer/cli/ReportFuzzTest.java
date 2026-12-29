package io.github.juninatt.barcodebouncer.cli;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.Fuzz;
import io.github.juninatt.barcodebouncer.analysis.PayloadAnalyzer;
import io.github.juninatt.barcodebouncer.model.Payload;
import io.github.juninatt.barcodebouncer.ticket.SyntheticTickets;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/** Whatever a code contains, the printed report must never carry it to the terminal unescaped. */
class ReportFuzzTest {

  @Test
  void reportsOnTextAreSafeToPrint() {
    Fuzz.repeat(
        5_000,
        random -> {
          String text = Fuzz.text(random, 60);
          assertSafeReport(new Payload("TEXT", text, text.getBytes(StandardCharsets.UTF_8)));
        });
  }

  @Test
  void reportsOnBinaryDataAreSafeToPrint() {
    Fuzz.repeat(5_000, random -> assertSafeReport(binary(Fuzz.bytes(random, 300))));
  }

  @Test
  void reportsOnTicketsAreSafeToPrint() {
    Fuzz.repeat(
        5_000,
        random -> {
          byte[] records = SyntheticTickets.record("U_TLAY", Fuzz.text(random, 60));
          byte[] ticket = SyntheticTickets.ticket(Fuzz.mutate(random, records));
          assertSafeReport(binary(ticket));
        });
  }

  private static Payload binary(byte[] data) {
    return new Payload("AZTEC", new String(data, StandardCharsets.ISO_8859_1), data);
  }

  private static void assertSafeReport(Payload payload) {
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    PrintStream out = new PrintStream(buffer, true, StandardCharsets.UTF_8);

    new ReportPrinter(out).print("fuzz", 1, payload, new PayloadAnalyzer().analyze(payload));

    String report = buffer.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    assertTrue(report.codePoints().allMatch(ReportFuzzTest::isSafe), report);
  }

  private static boolean isSafe(int cp) {
    return cp == '\n'
        || (!Character.isISOControl(cp)
            && Character.getType(cp) != Character.FORMAT
            && Character.getType(cp) != Character.LINE_SEPARATOR
            && Character.getType(cp) != Character.PARAGRAPH_SEPARATOR);
  }
}
