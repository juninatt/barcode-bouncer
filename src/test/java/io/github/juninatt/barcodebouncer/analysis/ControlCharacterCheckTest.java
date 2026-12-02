package io.github.juninatt.barcodebouncer.analysis;

import static io.github.juninatt.barcodebouncer.FindingAssertions.assertHas;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.model.Severity;
import org.junit.jupiter.api.Test;

class ControlCharacterCheckTest {

  private final ControlCharacterCheck check = new ControlCharacterCheck();

  @Test
  void ordinaryTextWithLineBreaksIsClean() {
    assertTrue(check.inspect("line 1\nline 2\r\n\tindented").isEmpty());
  }

  @Test
  void flagsAnsiEscapeSequence() {
    assertHas(check.inspect("ok\u001B]0;pwned\u0007"), "ctrl.ansi", Severity.HIGH);
  }

  @Test
  void flagsEightBitCsi() {
    assertHas(check.inspect("ok\u009B2J"), "ctrl.ansi", Severity.HIGH);
  }

  @Test
  void flagsNulByte() {
    assertHas(check.inspect("admin\u0000.jpg"), "ctrl.nul", Severity.HIGH);
  }

  @Test
  void flagsOtherControls() {
    assertHas(check.inspect("bell\u0007"), "ctrl.other", Severity.MEDIUM);
    assertHas(check.inspect("del\u007F"), "ctrl.other", Severity.MEDIUM);
  }

  @Test
  void reportsEachKindOnce() {
    assertEquals(3, check.inspect("\u0000\u0000\u001B\u001B\u0007\u0007").size());
  }
}
