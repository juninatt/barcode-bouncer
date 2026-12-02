package io.github.juninatt.barcodebouncer.analysis;

import io.github.juninatt.barcodebouncer.model.Finding;
import java.util.List;

/**
 * One focused group of rules that inspects payload text.
 *
 * <p>Implementations are stateless and side-effect free: they never open, resolve, decode or
 * execute anything they find. They only describe it.
 */
@FunctionalInterface
public interface TextCheck {

  /** Returns the findings for {@code text}, or an empty list when nothing stands out. */
  List<Finding> inspect(String text);
}
