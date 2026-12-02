package io.github.juninatt.barcodebouncer.cli;

import io.github.juninatt.barcodebouncer.analysis.PayloadAnalyzer;
import io.github.juninatt.barcodebouncer.decode.BarcodeDecoder;
import io.github.juninatt.barcodebouncer.decode.ImageRejectedException;
import io.github.juninatt.barcodebouncer.model.Payload;
import io.github.juninatt.barcodebouncer.model.Severity;
import io.github.juninatt.barcodebouncer.text.SafeText;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.List;

/**
 * Command-line entry point: decodes, shows (escaped) and flags. Nothing else.
 *
 * <pre>
 *   barcode-bouncer image.png [more.jpg ...]
 *   barcode-bouncer --text "https://example.com"
 * </pre>
 */
public final class Main {

  /** No finding above MEDIUM, and every input could be read. */
  static final int EXIT_OK = 0;

  /** Usage error, or an input could not be read. */
  static final int EXIT_ERROR = 1;

  /** At least one HIGH finding. Takes precedence over {@link #EXIT_ERROR}. */
  static final int EXIT_HIGH_RISK = 2;

  private final PrintStream out;
  private final BarcodeDecoder decoder;
  private final PayloadAnalyzer analyzer = new PayloadAnalyzer();
  private final ReportPrinter printer;

  Main(PrintStream out, BarcodeDecoder decoder) {
    this.out = out;
    this.decoder = decoder;
    this.printer = new ReportPrinter(out);
  }

  public static void main(String[] args) {
    PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
    System.exit(new Main(out, new BarcodeDecoder()).run(args));
  }

  int run(String[] args) {
    if (args.length == 0 || args[0].equals("-h") || args[0].equals("--help")) {
      out.println("Usage: barcode-bouncer <image> [image ...]");
      out.println("       barcode-bouncer --text <string>");
      return EXIT_ERROR;
    }
    Severity worst = Severity.INFO;
    boolean failed = false;

    if (args[0].equals("--text")) {
      if (args.length != 2) {
        out.println("--text takes exactly one argument.");
        return EXIT_ERROR;
      }
      Payload p = new Payload("TEXT", args[1], args[1].getBytes(StandardCharsets.UTF_8));
      worst = printer.print("text from command line", 1, p, analyzer.analyze(p));
    } else {
      for (String arg : args) {
        out.println("=== " + SafeText.escape(arg, 200) + " ===");
        try {
          worst = max(worst, reportImage(Path.of(arg)));
        } catch (ImageRejectedException e) {
          out.println("Rejected: " + e.getMessage());
          out.println();
          failed = true;
        } catch (IOException | UncheckedIOException | InvalidPathException e) {
          out.println("Could not read: " + SafeText.escape(String.valueOf(e.getMessage()), 300));
          out.println();
          failed = true;
        }
      }
    }
    out.println("Nothing was opened, followed or executed.");
    if (worst == Severity.HIGH) {
      return EXIT_HIGH_RISK;
    }
    return failed ? EXIT_ERROR : EXIT_OK;
  }

  private Severity reportImage(Path path) throws IOException, ImageRejectedException {
    List<Payload> payloads = decoder.decode(path);
    if (payloads.isEmpty()) {
      out.println("No QR or Aztec code found.");
      out.println();
    }
    Severity worst = Severity.INFO;
    int index = 1;
    for (Payload p : payloads) {
      worst = max(worst, printer.print(p.format(), index++, p, analyzer.analyze(p)));
    }
    return worst;
  }

  private static Severity max(Severity a, Severity b) {
    return a.compareTo(b) >= 0 ? a : b;
  }
}
