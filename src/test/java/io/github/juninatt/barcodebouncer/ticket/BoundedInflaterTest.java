package io.github.juninatt.barcodebouncer.ticket;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.juninatt.barcodebouncer.ticket.BoundedInflater.Outcome;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class BoundedInflaterTest {

  @Test
  void inflatesValidStream() {
    byte[] original = "hello ticket".getBytes(StandardCharsets.US_ASCII);
    byte[] compressed = SyntheticTickets.zlib(original);

    BoundedInflater.Result r = BoundedInflater.inflate(compressed, 0, compressed.length, 1024);

    assertArrayEquals(original, r.data());
    assertEquals(Outcome.COMPLETE, r.outcome());
  }

  @Test
  void acceptsValidStreamWithoutContent() {
    byte[] compressed = SyntheticTickets.zlib(new byte[0]);

    BoundedInflater.Result r = BoundedInflater.inflate(compressed, 0, compressed.length, 1024);

    assertEquals(Outcome.COMPLETE, r.outcome());
    assertEquals(0, r.size());
  }

  @Test
  void respectsOffsetAndLength() {
    byte[] compressed = SyntheticTickets.zlib(new byte[] {1, 2, 3});
    byte[] padded = SyntheticTickets.concat(new byte[] {9, 9}, compressed, new byte[] {9});

    BoundedInflater.Result r = BoundedInflater.inflate(padded, 2, compressed.length, 1024);

    assertArrayEquals(new byte[] {1, 2, 3}, r.data());
  }

  @Test
  void stopsAtTheLimit() {
    byte[] bomb = SyntheticTickets.zlib(new byte[10 * 1024 * 1024]);

    BoundedInflater.Result r = BoundedInflater.inflate(bomb, 0, bomb.length, 1000);

    assertEquals(1000, r.size());
    assertEquals(Outcome.LIMIT_REACHED, r.outcome());
  }

  @Test
  void reportsTruncatedStream() {
    byte[] compressed = SyntheticTickets.zlib(new byte[5000]);

    BoundedInflater.Result r =
        BoundedInflater.inflate(compressed, 0, compressed.length / 2, 10_000);

    assertEquals(Outcome.INCOMPLETE_STREAM, r.outcome());
  }

  @Test
  void reportsStreamThatNeedsDictionary() {
    byte[] compressed =
        SyntheticTickets.zlibWithDictionary(
            SyntheticTickets.ascii("ticket"), SyntheticTickets.ascii("dictionary"));

    BoundedInflater.Result r = BoundedInflater.inflate(compressed, 0, compressed.length, 1024);

    assertEquals(Outcome.NEEDS_DICTIONARY, r.outcome());
  }

  @Test
  void reportsGarbage() {
    byte[] garbage = new byte[32];
    Arrays.fill(garbage, (byte) 0xFF);

    BoundedInflater.Result r = BoundedInflater.inflate(garbage, 0, garbage.length, 1024);

    assertEquals(Outcome.INVALID_DATA, r.outcome());
  }

  @Test
  void resultIsImmutable() {
    byte[] compressed = SyntheticTickets.zlib(new byte[] {1});
    BoundedInflater.Result r = BoundedInflater.inflate(compressed, 0, compressed.length, 10);
    r.data()[0] = 5;
    assertEquals(1, r.data()[0]);
  }
}
