package io.github.juninatt.barcodebouncer.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.TestImages;
import io.github.juninatt.barcodebouncer.decode.BarcodeDecoder;
import io.github.juninatt.barcodebouncer.ticket.SyntheticTickets;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MainTest {

  @TempDir Path dir;

  private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();

  private int run(String... args) {
    PrintStream out = new PrintStream(buffer, true, StandardCharsets.UTF_8);
    return new Main(out, new BarcodeDecoder()).run(args);
  }

  private String output() {
    return buffer.toString(StandardCharsets.UTF_8);
  }

  @Test
  void printsUsageWithoutArguments() {
    assertEquals(Main.EXIT_ERROR, run());
    assertTrue(output().startsWith("Usage:"));
  }

  @Test
  void printsUsageOnHelpFlags() {
    assertEquals(Main.EXIT_ERROR, run("--help"));
    assertEquals(Main.EXIT_ERROR, run("-h"));
    assertTrue(output().startsWith("Usage:"));
  }

  @Test
  void textModeRequiresExactlyOneArgument() {
    assertEquals(Main.EXIT_ERROR, run("--text"));
    assertEquals(Main.EXIT_ERROR, run("--text", "a", "b"));
  }

  @Test
  void highRiskTextGivesHighRiskExitCode() {
    assertEquals(Main.EXIT_HIGH_RISK, run("--text", "https://bank.example@10.0.0.1/"));
    assertTrue(output().contains("url.userinfo"));
    assertTrue(output().contains("HIGH RISK"));
  }

  @Test
  void harmlessTextGivesOkExitCode() {
    assertEquals(Main.EXIT_OK, run("--text", "Platform 3"));
    assertTrue(output().contains("(none)"));
    assertTrue(output().contains("Nothing suspicious found."));
  }

  @Test
  void mediumAndLowFindingsGiveMatchingVerdicts() {
    assertEquals(Main.EXIT_OK, run("--text", "http://example.com"));
    assertTrue(output().contains("Verdict: Be careful."));
    assertEquals(Main.EXIT_OK, run("--text", "https://bit.ly/abc"));
    assertTrue(output().contains("Verdict: Minor remarks."));
  }

  @Test
  void showsHexDumpForBinaryText() {
    run(
        "--text",
        "\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001\u0001");
    assertTrue(output().contains("Hex dump:"));
    assertTrue(output().contains("encoding.binary"));
  }

  @Test
  void invalidPathGivesErrorExitCode() {
    assertEquals(Main.EXIT_ERROR, run("bad\u0000name.png"));
    assertTrue(output().contains("Could not read:"));
  }

  @Test
  void neverPrintsRawControlCharacters() {
    run("--text", "evil\u001B]0;pwned\u0007");
    assertFalse(output().contains("\u001B"));
    assertTrue(output().contains("evil\\x1B]0;pwned\\x07"));
  }

  @Test
  void showsHexDumpForTickets() throws Exception {
    byte[] ticket = SyntheticTickets.ticket(SyntheticTickets.record("U_HEAD", "x"));

    assertEquals(Main.EXIT_OK, run(TestImages.aztecPng(dir, ticket).toString()));
    assertTrue(output().contains("AZTEC"));
    assertTrue(output().contains("Hex dump:"));
    assertTrue(output().contains("uic.detected"));
  }

  @Test
  void reportsImagesWithoutCodes() throws Exception {
    assertEquals(Main.EXIT_OK, run(TestImages.blankPng(dir).toString()));
    assertTrue(output().contains("No QR or Aztec code found."));
  }

  @Test
  void rejectedInputGivesErrorExitCode() throws Exception {
    Path notImage = Files.writeString(dir.resolve("x.png"), "not an image");
    assertEquals(Main.EXIT_ERROR, run(notImage.toString()));
    assertTrue(output().contains("Rejected:"));
  }

  @Test
  void highRiskWinsOverErrors() throws Exception {
    Path qr = TestImages.qrPng(dir, "https://www.bank.example@evil.example/login");
    assertEquals(Main.EXIT_HIGH_RISK, run(qr.toString(), dir.resolve("missing.png").toString()));
  }
}
