package io.github.juninatt.barcodebouncer;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * Keeps the source tree ASCII-only. A project about spotting hidden Unicode tricks should not
 * contain any itself: invisible or look-alike characters in code are written as Unicode escapes so
 * reviewers can see them.
 */
class SourceHygieneTest {

  @Test
  void javaSourcesAreAscii() throws IOException {
    List<String> offenders = new ArrayList<>();
    try (Stream<Path> files = Files.walk(Path.of("src"))) {
      for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
        List<String> lines = Files.readAllLines(file);
        for (int i = 0; i < lines.size(); i++) {
          if (lines.get(i).chars().anyMatch(c -> c > 0x7F)) {
            offenders.add(file + ":" + (i + 1));
          }
        }
      }
    }
    assertTrue(offenders.isEmpty(), () -> "Non-ASCII characters at " + offenders);
  }
}
