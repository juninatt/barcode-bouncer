package io.github.juninatt.barcodebouncer.decode;

import java.io.Serial;

/** The input was refused before decoding, e.g. because it is too large or not an image. */
public class ImageRejectedException extends Exception {

  @Serial private static final long serialVersionUID = 1L;

  public ImageRejectedException(String message) {
    super(message);
  }

  public ImageRejectedException(String message, Throwable cause) {
    super(message, cause);
  }
}
