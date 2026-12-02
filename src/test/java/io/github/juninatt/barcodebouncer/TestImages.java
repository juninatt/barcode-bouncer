package io.github.juninatt.barcodebouncer;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.aztec.AztecWriter;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import javax.imageio.ImageIO;

/** Writes generated barcode images to disk for tests. */
public final class TestImages {

  private static final int SIZE = 300;
  private static final int BORDER = 40;

  private TestImages() {}

  public static Path qrPng(Path dir, String content) throws IOException, WriterException {
    return png(dir, new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, SIZE, SIZE));
  }

  /** Encodes raw bytes losslessly by mapping each byte to one ISO-8859-1 character. */
  public static Path aztecPng(Path dir, byte[] content) throws IOException {
    BitMatrix m =
        new AztecWriter()
            .encode(
                new String(content, StandardCharsets.ISO_8859_1),
                BarcodeFormat.AZTEC,
                SIZE,
                SIZE,
                Map.of(EncodeHintType.CHARACTER_SET, "ISO-8859-1"));
    return png(dir, m);
  }

  /** Encodes text as UTF-8, which the code announces with an ECI marker. */
  public static Path aztecTextPng(Path dir, String text) throws IOException {
    BitMatrix m =
        new AztecWriter()
            .encode(
                text,
                BarcodeFormat.AZTEC,
                SIZE,
                SIZE,
                Map.of(EncodeHintType.CHARACTER_SET, "UTF-8"));
    return png(dir, m);
  }

  /** Two QR codes side by side in one image. */
  public static Path twoQrCodesPng(Path dir, String left, String right)
      throws IOException, WriterException {
    BufferedImage a = qrImage(left);
    BufferedImage b = qrImage(right);
    BufferedImage both =
        new BufferedImage(a.getWidth() + b.getWidth(), a.getHeight(), BufferedImage.TYPE_INT_RGB);
    Graphics2D g = both.createGraphics();
    try {
      g.drawImage(a, 0, 0, null);
      g.drawImage(b, a.getWidth(), 0, null);
    } finally {
      g.dispose();
    }
    return write(dir, both);
  }

  public static Path blankPng(Path dir) throws IOException {
    return write(dir, new BufferedImage(100, 100, BufferedImage.TYPE_INT_RGB));
  }

  private static BufferedImage qrImage(String content) throws WriterException {
    BitMatrix m = new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, SIZE, SIZE);
    return withBorder(MatrixToImageWriter.toBufferedImage(m));
  }

  private static Path png(Path dir, BitMatrix matrix) throws IOException {
    return write(dir, withBorder(MatrixToImageWriter.toBufferedImage(matrix)));
  }

  private static Path write(Path dir, BufferedImage image) throws IOException {
    Path p = Files.createTempFile(dir, "code", ".png");
    ImageIO.write(image, "png", p.toFile());
    return p;
  }

  /** Aztec codes have no built-in quiet zone, so detection needs white space around them. */
  private static BufferedImage withBorder(BufferedImage code) {
    BufferedImage img =
        new BufferedImage(
            code.getWidth() + 2 * BORDER,
            code.getHeight() + 2 * BORDER,
            BufferedImage.TYPE_INT_RGB);
    Graphics2D g = img.createGraphics();
    try {
      g.setColor(Color.WHITE);
      g.fillRect(0, 0, img.getWidth(), img.getHeight());
      g.drawImage(code, BORDER, BORDER, null);
    } finally {
      g.dispose();
    }
    return img;
  }
}
