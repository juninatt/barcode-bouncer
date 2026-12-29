package io.github.juninatt.barcodebouncer.ticket;

import static io.github.juninatt.barcodebouncer.ticket.SyntheticTickets.ascii;
import static io.github.juninatt.barcodebouncer.ticket.SyntheticTickets.concat;
import static io.github.juninatt.barcodebouncer.ticket.SyntheticTickets.record;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.Fuzz;
import io.github.juninatt.barcodebouncer.ticket.BoundedInflater.Outcome;
import org.junit.jupiter.api.Test;

class TicketFuzzTest {

  private static final byte[] RECORDS =
      concat(record("U_HEAD", "9999ABC123"), record("U_TLAY", "RCT2 Anna Andersson"));

  @Test
  void damagedTicketsAreAlwaysHandled() {
    byte[] ticket = SyntheticTickets.ticket(RECORDS);
    Fuzz.repeat(5_000, random -> inspect(Fuzz.mutate(random, ticket)));
  }

  @Test
  void damagedRecordsAreAlwaysHandled() {
    Fuzz.repeat(5_000, random -> inspect(SyntheticTickets.ticket(Fuzz.mutate(random, RECORDS))));
  }

  @Test
  void randomDataAfterTheMagicIsAlwaysHandled() {
    Fuzz.repeat(5_000, random -> inspect(concat(ascii("#UT01"), Fuzz.bytes(random, 300))));
  }

  @Test
  void inflaterReturnsTheOriginalOrStopsAtTheLimit() {
    Fuzz.repeat(
        5_000,
        random -> {
          byte[] original = Fuzz.bytes(random, 6_000);
          byte[] compressed = SyntheticTickets.zlib(original);
          int limit = random.nextInt(8_000);
          BoundedInflater.Result r =
              BoundedInflater.inflate(compressed, 0, compressed.length, limit);
          if (original.length <= limit) {
            assertEquals(Outcome.COMPLETE, r.outcome());
            assertArrayEquals(original, r.data());
          } else {
            assertEquals(Outcome.LIMIT_REACHED, r.outcome());
            assertEquals(limit, r.size());
          }
        });
  }

  @Test
  void inflaterHandlesDamagedStreams() {
    byte[] compressed = SyntheticTickets.zlib(new byte[100_000]);
    Fuzz.repeat(
        5_000,
        random -> {
          byte[] damaged = Fuzz.mutate(random, compressed);
          assertTrue(BoundedInflater.inflate(damaged, 0, damaged.length, 5_000).size() <= 5_000);
        });
  }

  private static void inspect(byte[] data) {
    UicTicketInspector.Inspection result = UicTicketInspector.inspect(data);
    assertFalse(result.findings().isEmpty());
    assertTrue(result.records().length <= UicTicketInspector.MAX_INFLATED_BYTES);
  }
}
