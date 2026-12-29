package io.github.juninatt.barcodebouncer.ticket;

import java.io.ByteArrayOutputStream;
import java.util.Objects;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * zlib decompression with a hard cap on output size. Guards against decompression bombs, where a
 * few hundred bytes expand to gigabytes.
 */
public final class BoundedInflater {

  /** How a decompression attempt ended. */
  public enum Outcome {
    /** The stream ended properly within the limit. */
    COMPLETE,
    /** Output reached the limit before the stream ended. */
    LIMIT_REACHED,
    /** The input ran out before the stream ended. */
    INCOMPLETE_STREAM,
    /** The stream needs a preset dictionary, which is not available. */
    NEEDS_DICTIONARY,
    /** The input is not valid zlib data. */
    INVALID_DATA
  }

  /** Decompressed bytes (never more than the requested maximum) and how decompression ended. */
  public static final class Result {

    private final Outcome outcome;
    private final byte[] data;

    Result(Outcome outcome, byte[] data) {
      this.outcome = Objects.requireNonNull(outcome, "outcome");
      this.data = data.clone();
    }

    public Outcome outcome() {
      return outcome;
    }

    public byte[] data() {
      return data.clone();
    }

    /** Number of decompressed bytes, without copying them. */
    public int size() {
      return data.length;
    }
  }

  private static final int BUFFER_SIZE = 4096;

  private BoundedInflater() {}

  /** Decompresses {@code length} bytes of {@code input} starting at {@code offset}. */
  public static Result inflate(byte[] input, int offset, int length, int maxOutput) {
    Inflater inflater = new Inflater();
    try {
      inflater.setInput(input, offset, length);
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[BUFFER_SIZE];
      while (!inflater.finished()) {
        int n = inflater.inflate(buffer);
        if (n == 0 && !inflater.finished()) {
          // No progress: the input ran out or needs a dictionary we do not have.
          Outcome outcome =
              inflater.needsDictionary() ? Outcome.NEEDS_DICTIONARY : Outcome.INCOMPLETE_STREAM;
          return new Result(outcome, out.toByteArray());
        }
        if (out.size() + n > maxOutput) {
          out.write(buffer, 0, maxOutput - out.size());
          return new Result(Outcome.LIMIT_REACHED, out.toByteArray());
        }
        out.write(buffer, 0, n);
      }
      return new Result(Outcome.COMPLETE, out.toByteArray());
    } catch (DataFormatException e) {
      return new Result(Outcome.INVALID_DATA, new byte[0]);
    } finally {
      inflater.end();
    }
  }
}
