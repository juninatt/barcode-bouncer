package io.github.juninatt.barcodebouncer.analysis;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Payload;
import io.github.juninatt.barcodebouncer.model.Severity;
import io.github.juninatt.barcodebouncer.ticket.UicTicketInspector;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Entry point of the analysis. Decides what kind of payload it is (railway ticket, other binary
 * data or text) and runs the checks that make sense for it.
 *
 * <p>It never acts on the content: no network access (not even DNS), no files, no execution.
 */
public final class PayloadAnalyzer {

  /** Upper bound on analysed text, keeping every check fast whatever the input. */
  public static final int MAX_ANALYZED_CHARS = 16_384;

  private static final int LONG_PAYLOAD = 4_096;

  /** Short strings are never treated as binary, or a few control characters would hide them. */
  private static final int MIN_BINARY_LENGTH = 32;

  private static final List<TextCheck> CONTENT_CHECKS =
      List.of(
          new ControlCharacterCheck(),
          new UnicodeSpoofingCheck(),
          new UrlCheck(),
          new InjectionCheck(),
          new PrivacyCheck());

  private static final TextCheck SCHEME_CHECK = new SchemeCheck();

  /** Returns all findings, most severe first. */
  public List<Finding> analyze(Payload payload) {
    List<Finding> out = new ArrayList<>();
    byte[] bytes = payload.bytes();
    String text = payload.text();

    if (text.length() > MAX_ANALYZED_CHARS) {
      out.add(
          new Finding(
              Severity.MEDIUM,
              "size.truncated",
              "Only the first "
                  + MAX_ANALYZED_CHARS
                  + " of "
                  + text.length()
                  + " characters were analysed."));
      text = text.substring(0, MAX_ANALYZED_CHARS);
    } else if (text.length() > LONG_PAYLOAD) {
      out.add(
          new Finding(
              Severity.LOW,
              "size.long",
              "Unusually long content (" + text.length() + " characters)."));
    }

    if (UicTicketInspector.looksLikeUicTicket(bytes)) {
      analyzeTicket(bytes, out);
    } else if (looksBinary(text)) {
      out.add(
          new Finding(
              Severity.INFO,
              "encoding.binary",
              "Content is mostly binary, so text checks were skipped. See the hex dump."));
    } else {
      if (hasHighBytes(bytes) && !isValidUtf8(bytes)) {
        out.add(
            new Finding(
                Severity.INFO,
                "encoding.not-utf8",
                "Bytes are not valid UTF-8; the text was decoded with another charset."));
      }
      out.addAll(SCHEME_CHECK.inspect(text));
      out.addAll(runContentChecks(text));
    }

    out.sort(Comparator.comparing(Finding::severity).reversed());
    return List.copyOf(out);
  }

  private static void analyzeTicket(byte[] bytes, List<Finding> out) {
    UicTicketInspector.Inspection ticket = UicTicketInspector.inspect(bytes);
    out.addAll(ticket.findings());
    byte[] records = ticket.records();
    if (records.length > 0) {
      // Free-text fields such as the passenger name can carry injections too.
      String recordText = new String(records, StandardCharsets.ISO_8859_1);
      for (Finding f : runContentChecks(recordText)) {
        out.add(new Finding(f.severity(), "uic." + f.rule(), "In ticket data: " + f.message()));
      }
    }
  }

  private static List<Finding> runContentChecks(String text) {
    List<Finding> out = new ArrayList<>();
    for (TextCheck check : CONTENT_CHECKS) {
      out.addAll(check.inspect(text));
    }
    return out;
  }

  /** More than 10 % control characters: random binary data rather than text. */
  private static boolean looksBinary(String text) {
    if (text.length() < MIN_BINARY_LENGTH) {
      return false;
    }
    long controls =
        text.chars()
            .filter(
                c -> (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || (c >= 0x7F && c <= 0x9F))
            .count();
    return controls * 10 > text.length();
  }

  private static boolean hasHighBytes(byte[] bytes) {
    for (byte b : bytes) {
      if (b < 0) {
        return true;
      }
    }
    return false;
  }

  private static boolean isValidUtf8(byte[] bytes) {
    try {
      StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(bytes));
      return true;
    } catch (CharacterCodingException e) {
      return false;
    }
  }
}
