package io.github.juninatt.barcodebouncer.decode;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.Fuzz;
import io.github.juninatt.barcodebouncer.TestImages;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class BarcodeDecoderFuzzTest {

  @TempDir Path dir;

  /** Every image format the JDK can read, since the format is detected from the content. */
  @ParameterizedTest
  @ValueSource(strings = {"png", "jpg", "gif", "bmp", "wbmp", "tiff"})
  void damagedImagesAreReadOrRejected(String format) throws Exception {
    byte[] image = encode(format);
    Path file = dir.resolve("fuzz." + format);
    BarcodeDecoder decoder = new BarcodeDecoder(1_000_000, 200_000);
    Fuzz.repeat(
        100,
        random -> {
          Files.write(file, Fuzz.mutate(random, image));
          try {
            decoder.decode(file);
          } catch (ImageRejectedException | IOException expected) {
            // Rejecting a damaged image is fine; any other exception is a bug.
          }
        });
  }

  private byte[] encode(String format) throws Exception {
    BufferedImage source = ImageIO.read(TestImages.qrPng(dir, "fuzz").toFile());
    int type = format.equals("wbmp") ? BufferedImage.TYPE_BYTE_BINARY : BufferedImage.TYPE_INT_RGB;
    BufferedImage small = new BufferedImage(100, 100, type);
    small.createGraphics().drawImage(source, 0, 0, 100, 100, null);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    assertTrue(ImageIO.write(small, format, out), "No writer for " + format);
    return out.toByteArray();
  }
}
