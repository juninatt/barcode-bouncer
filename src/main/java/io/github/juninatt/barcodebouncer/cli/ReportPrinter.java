package io.github.juninatt.barcodebouncer.cli;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Payload;
import io.github.juninatt.barcodebouncer.model.Severity;
import io.github.juninatt.barcodebouncer.text.SafeText;
import java.io.PrintStream;
import java.util.List;

/**
 * Prints a human-readable report for one payload. Payload content only ever reaches the output
 * through {@link SafeText}.
 */
final class ReportPrinter {

  private static final int MAX_SHOWN_CHARS = 2_000;
  private static final int MAX_HEX_BYTES = 512;

  private final PrintStream out;

  ReportPrinter(PrintStream out) {
    this.out = out;
  }

  /** Prints the report and returns the most severe finding's level. */
  Severity print(String label, int index, Payload payload, List<Finding> findings) {
    byte[] bytes = payload.bytes();
    out.printf(
        "[%d] %s, %d bytes, %d characters%n", index, label, bytes.length, payload.text().length());
    out.println("Content (escaped):");
    out.println("  " + SafeText.escape(payload.text(), MAX_SHOWN_CHARS));
    if (isBinary(findings)) {
      out.println("Hex dump:");
      out.print(SafeText.hexDump(bytes, MAX_HEX_BYTES).indent(2));
    }

    out.println("Findings:");
    if (findings.isEmpty()) {
      out.println("  (none)");
    }
    Severity worst = Severity.INFO;
    for (Finding f : findings) {
      out.printf("  [%-6s] %-24s %s%n", f.severity(), f.rule(), f.message());
      if (f.severity().compareTo(worst) > 0) {
        worst = f.severity();
      }
    }
    out.println("Verdict: " + verdict(worst));
    out.println();
    return worst;
  }

  private static boolean isBinary(List<Finding> findings) {
    return findings.stream()
        .anyMatch(f -> f.rule().equals("encoding.binary") || f.rule().startsWith("uic."));
  }

  private static String verdict(Severity worst) {
    return switch (worst) {
      case HIGH -> "HIGH RISK - do not act on this content.";
      case MEDIUM -> "Be careful.";
      case LOW -> "Minor remarks.";
      case INFO -> "Nothing suspicious found.";
    };
  }
}
