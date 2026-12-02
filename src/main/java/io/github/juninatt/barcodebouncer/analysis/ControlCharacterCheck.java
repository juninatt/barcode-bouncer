package io.github.juninatt.barcodebouncer.analysis;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import java.util.ArrayList;
import java.util.List;

/**
 * Flags control characters. These are invisible when printed, yet can rewrite a terminal (ESC
 * sequences) or truncate strings in C-based systems (NUL).
 */
public final class ControlCharacterCheck implements TextCheck {

  private static final char NUL = 0x00;
  private static final char ESC = 0x1B;
  private static final char CSI = 0x9B; // 8-bit form of "ESC ["

  @Override
  public List<Finding> inspect(String text) {
    boolean nul = false;
    boolean escape = false;
    boolean other = false;
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == NUL) {
        nul = true;
      } else if (c == ESC || c == CSI) {
        escape = true;
      } else if (isOtherControl(c)) {
        other = true;
      }
    }

    List<Finding> out = new ArrayList<>();
    if (escape) {
      out.add(
          new Finding(
              Severity.HIGH,
              "ctrl.ansi",
              "ESC/CSI character: terminal escape sequences can retitle windows, hide text or,"
                  + " in vulnerable terminals, run commands."));
    }
    if (nul) {
      out.add(
          new Finding(
              Severity.HIGH,
              "ctrl.nul",
              "NUL byte: can truncate strings and bypass validation in C-based systems."));
    }
    if (other) {
      out.add(new Finding(Severity.MEDIUM, "ctrl.other", "Other control characters present."));
    }
    return out;
  }

  /** Tab, LF and CR are ordinary formatting and therefore not flagged here. */
  private static boolean isOtherControl(char c) {
    return (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || (c >= 0x7F && c <= 0x9F);
  }
}
