package io.github.juninatt.barcodebouncer;

import java.util.Arrays;
import java.util.List;
import java.util.SplittableRandom;
import java.util.random.RandomGenerator;

/**
 * Small helper for fuzz tests: runs a test many times with different random input.
 *
 * <p>Every run gets its own fixed seed, so results are the same on each build and a failure can be
 * reproduced from the seed in its message. Use {@code -Dfuzz.iterations=100000} for a longer
 * search.
 */
public final class Fuzz {

  /** One fuzz run. All randomness must come from {@code random}. */
  @FunctionalInterface
  public interface Run {
    void with(RandomGenerator random) throws Exception;
  }

  /** Pieces that are likely to reach the interesting parts of the checks. */
  private static final List<String> FRAGMENTS =
      List.of(
          "https://",
          "http://",
          "javascript:",
          "data:",
          "file:",
          "WIFI:",
          "BEGIN:VCARD",
          "MECARD:",
          "@",
          ":",
          "/",
          "//",
          "[",
          "]",
          "::1",
          ".",
          "..",
          "xn--",
          "10.0.0.1",
          "0x7f",
          "2130706433",
          "bit.ly",
          "localhost",
          "' OR 1=1",
          "union select ",
          "<script>",
          " onload=",
          "${jndi:",
          "{{",
          "}}",
          "<%",
          "%n",
          "%00",
          "$(",
          "`",
          "|",
          ";",
          "eyJ",
          "-",
          "_",
          "a",
          "\\",
          "\"",
          " ",
          "\r\n",
          "\n",
          "\t",
          "Name: ",
          "a@b.example",
          "19900101-1234",
          "#UT01");

  private Fuzz() {}

  public static void repeat(int defaultIterations, Run run) {
    int iterations = Integer.getInteger("fuzz.iterations", defaultIterations);
    for (int seed = 0; seed < iterations; seed++) {
      try {
        run.with(new SplittableRandom(seed));
      } catch (Exception | AssertionError | StackOverflowError | OutOfMemoryError e) {
        throw new AssertionError("Fuzz run failed with seed " + seed + ": " + e, e);
      }
    }
  }

  public static byte[] bytes(RandomGenerator random, int maxLength) {
    byte[] data = new byte[random.nextInt(maxLength + 1)];
    random.nextBytes(data);
    return data;
  }

  /** Damages a few places in {@code original}, so most of it still looks valid to a parser. */
  public static byte[] mutate(RandomGenerator random, byte[] original) {
    byte[] data = original.clone();
    int changes = random.nextInt(1, 6);
    for (int i = 0; i < changes && data.length > 0; i++) {
      int at = random.nextInt(data.length);
      switch (random.nextInt(5)) {
        case 0 -> data[at] ^= (byte) (1 << random.nextInt(8));
        case 1 -> data[at] = (byte) random.nextInt(256);
        case 2 -> data[at] = (byte) (random.nextBoolean() ? 0xFF : 0x00);
        case 3 -> data = Arrays.copyOf(data, at);
        default -> data = insert(data, at, bytes(random, 16));
      }
    }
    return data;
  }

  /** Text mixing attack fragments with random characters, including invalid surrogates. */
  public static String text(RandomGenerator random, int maxParts) {
    StringBuilder sb = new StringBuilder();
    int parts = random.nextInt(maxParts + 1);
    for (int i = 0; i < parts; i++) {
      switch (random.nextInt(5)) {
        case 0 -> sb.append((char) random.nextInt(0x100));
        case 1 -> sb.append((char) random.nextInt(0x10000));
        case 2 -> sb.appendCodePoint(random.nextInt(Character.MAX_CODE_POINT + 1));
        default -> sb.append(FRAGMENTS.get(random.nextInt(FRAGMENTS.size())));
      }
    }
    return sb.toString();
  }

  private static byte[] insert(byte[] data, int at, byte[] extra) {
    byte[] out = Arrays.copyOf(data, data.length + extra.length);
    System.arraycopy(extra, 0, out, at, extra.length);
    System.arraycopy(data, at, out, at + extra.length, data.length - at);
    return out;
  }
}
