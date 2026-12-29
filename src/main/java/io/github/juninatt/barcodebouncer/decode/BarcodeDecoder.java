package io.github.juninatt.barcodebouncer.decode;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.NotFoundException;
import com.google.zxing.Result;
import com.google.zxing.ResultMetadataType;
import com.google.zxing.client.j2se.BufferedImageLuminanceSource;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.multi.GenericMultipleBarcodeReader;
import io.github.juninatt.barcodebouncer.model.Payload;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;

/**
 * Reads an image file and decodes the QR and Aztec codes in it.
 *
 * <p>The image is untrusted input too. File size and image dimensions are therefore checked
 * <em>before</em> any pixels are decoded, so a small file claiming to be 100,000 x 100,000 pixels
 * (an image decompression bomb) cannot exhaust memory.
 */
public final class BarcodeDecoder {

  public static final long DEFAULT_MAX_FILE_BYTES = 20L * 1024 * 1024;
  public static final long DEFAULT_MAX_PIXELS = 40_000_000L;

  private static final Map<DecodeHintType, Object> HINTS =
      Map.of(
          DecodeHintType.POSSIBLE_FORMATS,
          List.of(BarcodeFormat.QR_CODE, BarcodeFormat.AZTEC),
          DecodeHintType.TRY_HARDER,
          true);

  private final long maxFileBytes;
  private final long maxPixels;

  public BarcodeDecoder() {
    this(DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_PIXELS);
  }

  public BarcodeDecoder(long maxFileBytes, long maxPixels) {
    if (maxFileBytes <= 0 || maxPixels <= 0) {
      throw new IllegalArgumentException("limits must be positive");
    }
    this.maxFileBytes = maxFileBytes;
    this.maxPixels = maxPixels;
  }

  /**
   * Decodes all QR and Aztec codes found in the image at {@code path}.
   *
   * @return the decoded payloads, empty if no code was found
   * @throws ImageRejectedException if the file is not a readable image within the limits
   * @throws IOException if the file cannot be read
   */
  public List<Payload> decode(Path path) throws IOException, ImageRejectedException {
    if (!Files.isRegularFile(path)) {
      throw new ImageRejectedException("Not a regular file.");
    }
    long size = Files.size(path);
    if (size > maxFileBytes) {
      throw new ImageRejectedException(
          "File is too large (" + size + " bytes, limit " + maxFileBytes + ").");
    }
    return decode(readImageWithinLimits(path));
  }

  /** Decodes all QR and Aztec codes found in an already loaded image. */
  public List<Payload> decode(BufferedImage image) {
    LuminanceSource source = new BufferedImageLuminanceSource(image);
    // Hybrid copes with uneven lighting; global histogram sometimes reads sharp screenshots better.
    List<BinaryBitmap> attempts =
        List.of(
            new BinaryBitmap(new HybridBinarizer(source)),
            new BinaryBitmap(new GlobalHistogramBinarizer(source)));
    Set<Payload> found = new LinkedHashSet<>(); // binarizers may find the same code twice
    for (BinaryBitmap bitmap : attempts) {
      for (Result r : decodeAll(bitmap)) {
        found.add(toPayload(r));
      }
      if (!found.isEmpty()) {
        break;
      }
    }
    return List.copyOf(found);
  }

  private static List<Result> decodeAll(BinaryBitmap bitmap) {
    try {
      return List.of(
          new GenericMultipleBarcodeReader(new MultiFormatReader()).decodeMultiple(bitmap, HINTS));
    } catch (NotFoundException multiMiss) {
      // The multi-reader sometimes misses a lone code that a plain read finds.
      try {
        return List.of(new MultiFormatReader().decode(bitmap, HINTS));
      } catch (NotFoundException singleMiss) {
        return List.of();
      }
    }
  }

  private BufferedImage readImageWithinLimits(Path path)
      throws IOException, ImageRejectedException {
    try (ImageInputStream in = ImageIO.createImageInputStream(path.toFile())) {
      if (in == null) {
        throw new ImageRejectedException("Could not open the file as an image.");
      }
      Iterator<ImageReader> readers = ImageIO.getImageReaders(in);
      if (!readers.hasNext()) {
        throw new ImageRejectedException("Unknown or unsupported image format.");
      }
      ImageReader reader = readers.next();
      try {
        reader.setInput(in, true, true); // seek forward only, ignore metadata
        long width = reader.getWidth(0); // reads only the header
        long height = reader.getHeight(0);
        if (width <= 0 || height <= 0 || width * height > maxPixels) {
          throw new ImageRejectedException(
              "Image size "
                  + width
                  + "x"
                  + height
                  + " exceeds the limit of "
                  + maxPixels
                  + " pixels.");
        }
        return reader.read(0);
      } catch (RuntimeException e) {
        // The JDK's readers throw all kinds of unchecked exceptions on damaged files.
        throw new ImageRejectedException("The image is damaged.", e);
      } finally {
        reader.dispose();
      }
    }
  }

  private static Payload toPayload(Result r) {
    String text = r.getText() == null ? "" : r.getText();
    return new Payload(r.getBarcodeFormat().name(), text, rawBytes(r, text));
  }

  /**
   * QR codes report their byte segments, which are the true bytes. Otherwise (e.g. Aztec, which
   * ZXing decodes as ISO-8859-1 by default) the bytes are recovered by re-encoding the text.
   */
  private static byte[] rawBytes(Result r, String text) {
    Map<ResultMetadataType, Object> meta = r.getResultMetadata();
    if (meta != null && meta.get(ResultMetadataType.BYTE_SEGMENTS) instanceof List<?> segments) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      for (Object segment : segments) {
        if (segment instanceof byte[] b) {
          out.writeBytes(b);
        }
      }
      if (out.size() > 0) {
        return out.toByteArray();
      }
    }
    boolean latin1 = text.chars().allMatch(c -> c <= 0xFF);
    return text.getBytes(latin1 ? StandardCharsets.ISO_8859_1 : StandardCharsets.UTF_8);
  }
}
