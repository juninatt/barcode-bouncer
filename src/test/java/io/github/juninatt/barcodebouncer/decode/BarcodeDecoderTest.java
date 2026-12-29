package io.github.juninatt.barcodebouncer.decode;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.juninatt.barcodebouncer.TestImages;
import io.github.juninatt.barcodebouncer.model.Payload;
import io.github.juninatt.barcodebouncer.ticket.SyntheticTickets;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BarcodeDecoderTest {

  @TempDir Path dir;

  @Test
  void decodesQrCode() throws Exception {
    String evil = "https://www.bank.example@evil.example/login";

    List<Payload> found = new BarcodeDecoder().decode(TestImages.qrPng(dir, evil));

    assertEquals(1, found.size());
    assertEquals("QR_CODE", found.getFirst().format());
    assertEquals(evil, found.getFirst().text());
    assertArrayEquals(evil.getBytes(StandardCharsets.UTF_8), found.getFirst().bytes());
  }

  @Test
  void decodesBinaryAztecTicketByteForByte() throws Exception {
    byte[] ticket = SyntheticTickets.ticket(SyntheticTickets.record("U_HEAD", "9999ABC123"));

    List<Payload> found = new BarcodeDecoder().decode(TestImages.aztecPng(dir, ticket));

    assertEquals(1, found.size());
    assertEquals("AZTEC", found.getFirst().format());
    assertArrayEquals(ticket, found.getFirst().bytes());
  }

  @Test
  void decodesUnicodeAztecText() throws Exception {
    // "Goteborg" with o-umlaut, an arrow and "Tokyo" in kanji.
    String text = "G\u00F6teborg \u2192 \u6771\u4EAC";

    List<Payload> found = new BarcodeDecoder().decode(TestImages.aztecTextPng(dir, text));

    assertEquals(1, found.size());
    assertEquals(text, found.getFirst().text());
    assertArrayEquals(text.getBytes(StandardCharsets.UTF_8), found.getFirst().bytes());
  }

  @Test
  void decodesSeveralCodesInOneImage() throws Exception {
    Path image = TestImages.twoQrCodesPng(dir, "https://one.example", "https://two.example");

    List<Payload> found = new BarcodeDecoder().decode(image);

    assertEquals(
        Set.of("https://one.example", "https://two.example"),
        found.stream().map(Payload::text).collect(Collectors.toSet()));
  }

  @Test
  void returnsEmptyListWhenNoCodeIsFound() throws Exception {
    assertTrue(new BarcodeDecoder().decode(TestImages.blankPng(dir)).isEmpty());
  }

  @Test
  void rejectsTooManyPixelsBeforeDecoding() throws Exception {
    Path p = TestImages.qrPng(dir, "x");
    BarcodeDecoder strict = new BarcodeDecoder(BarcodeDecoder.DEFAULT_MAX_FILE_BYTES, 1_000);
    assertThrows(ImageRejectedException.class, () -> strict.decode(p));
  }

  @Test
  void rejectsTooLargeFile() throws Exception {
    Path p = Files.write(dir.resolve("large.png"), new byte[2048]);
    assertThrows(ImageRejectedException.class, () -> new BarcodeDecoder(1024, 1_000).decode(p));
  }

  @Test
  void rejectsNonImage() throws Exception {
    Path p = Files.writeString(dir.resolve("not-an-image.png"), "<?php system($_GET['c']); ?>");
    assertThrows(ImageRejectedException.class, () -> new BarcodeDecoder().decode(p));
  }

  @Test
  void rejectsDamagedImageThatCrashesTheReader() throws Exception {
    ByteArrayOutputStream bmp = new ByteArrayOutputStream();
    ImageIO.write(new BufferedImage(1, 1, BufferedImage.TYPE_INT_RGB), "bmp", bmp);
    byte[] data = bmp.toByteArray();
    data[13] = (byte) 0xFF; // high byte of the pixel data offset, which becomes negative
    Path p = Files.write(dir.resolve("damaged.bmp"), data);

    assertThrows(ImageRejectedException.class, () -> new BarcodeDecoder().decode(p));
  }

  @Test
  void rejectsDirectoryAndMissingFile() {
    BarcodeDecoder decoder = new BarcodeDecoder();
    assertThrows(ImageRejectedException.class, () -> decoder.decode(dir));
    assertThrows(ImageRejectedException.class, () -> decoder.decode(dir.resolve("missing.png")));
  }

  @Test
  void rejectsNonPositiveLimits() {
    assertThrows(IllegalArgumentException.class, () -> new BarcodeDecoder(0, 1));
    assertThrows(IllegalArgumentException.class, () -> new BarcodeDecoder(1, -1));
  }
}
