package io.github.juninatt.barcodebouncer.model;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class ModelTest {

  @Test
  void payloadIsImmutable() {
    byte[] source = {1, 2, 3};
    Payload p = new Payload("QR_CODE", "x", source);
    source[0] = 9;
    p.bytes()[1] = 9;
    assertArrayEquals(new byte[] {1, 2, 3}, p.bytes());
  }

  @Test
  void payloadEqualityComparesByteContent() {
    Payload a = new Payload("AZTEC", "t", new byte[] {1});
    Payload b = new Payload("AZTEC", "t", new byte[] {1});
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
    assertNotEquals(a, new Payload("AZTEC", "t", new byte[] {2}));
    assertNotEquals(a, new Payload("QR_CODE", "t", new byte[] {1}));
    assertNotEquals(a, new Payload("AZTEC", "u", new byte[] {1}));
    assertNotEquals(a, "not a payload");
  }

  @Test
  void payloadToStringHidesContent() {
    String s = new Payload("QR_CODE", "secret\u001B[2J", new byte[] {1, 2}).toString();
    assertFalse(s.contains("secret"));
    assertEquals("Payload[format=QR_CODE, bytes=2]", s);
  }

  @Test
  void nullsAreRejected() {
    assertThrows(NullPointerException.class, () -> new Payload(null, "", new byte[0]));
    assertThrows(NullPointerException.class, () -> new Payload("QR", null, new byte[0]));
    assertThrows(NullPointerException.class, () -> new Payload("QR", "", null));
    assertThrows(NullPointerException.class, () -> new Finding(null, "r", "m"));
    assertThrows(NullPointerException.class, () -> new Finding(Severity.LOW, null, "m"));
    assertThrows(NullPointerException.class, () -> new Finding(Severity.LOW, "r", null));
  }
}
