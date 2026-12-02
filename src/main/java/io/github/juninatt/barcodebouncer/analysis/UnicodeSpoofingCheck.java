package io.github.juninatt.barcodebouncer.analysis;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import io.github.juninatt.barcodebouncer.text.SafeText;
import java.lang.Character.UnicodeScript;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Flags Unicode tricks that make text look different from what it is: reordering (bidi controls),
 * hidden characters, and homoglyphs such as a Cyrillic "a" (U+0430) inside a Latin word.
 */
public final class UnicodeSpoofingCheck implements TextCheck {

  private static final Pattern NON_LETTERS = Pattern.compile("[^\\p{L}]+");
  private static final Set<UnicodeScript> LOOKALIKE_SCRIPTS =
      EnumSet.of(UnicodeScript.CYRILLIC, UnicodeScript.GREEK);

  @Override
  public List<Finding> inspect(String text) {
    boolean bidi = false;
    boolean invisible = false;
    boolean oddSpace = false;
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (isBidiControl(c)) {
        bidi = true;
      } else if (isInvisible(c)) {
        invisible = true;
      } else if (c != ' ' && Character.getType(c) == Character.SPACE_SEPARATOR) {
        oddSpace = true;
      }
    }

    List<Finding> out = new ArrayList<>();
    if (bidi) {
      out.add(
          new Finding(
              Severity.HIGH,
              "unicode.bidi",
              "Bidirectional control characters: text may display in a different order than it"
                  + " is stored (\"Trojan Source\")."));
    }
    if (invisible) {
      out.add(
          new Finding(
              Severity.MEDIUM,
              "unicode.invisible",
              "Invisible characters (zero-width, soft hyphen): can hide differences in e.g."
                  + " domain names."));
    }
    if (oddSpace) {
      out.add(new Finding(Severity.LOW, "unicode.space", "Unusual space characters (e.g. NBSP)."));
    }
    findMixedScriptWord(text).ifPresent(out::add);
    return out;
  }

  private static Optional<Finding> findMixedScriptWord(String text) {
    return NON_LETTERS
        .splitAsStream(text)
        .filter(UnicodeSpoofingCheck::mixesLatinWithLookalikes)
        .findFirst()
        .map(word ->
            new Finding(
                Severity.MEDIUM,
                "unicode.homoglyph",
                "Word mixes Latin with Cyrillic/Greek letters: '"
                    + SafeText.escape(word, 40)
                    + "'."));
  }

  private static boolean mixesLatinWithLookalikes(String word) {
    EnumSet<UnicodeScript> scripts = EnumSet.noneOf(UnicodeScript.class);
    word.codePoints().forEach(cp -> scripts.add(UnicodeScript.of(cp)));
    return scripts.contains(UnicodeScript.LATIN)
        && scripts.stream().anyMatch(LOOKALIKE_SCRIPTS::contains);
  }

  private static boolean isBidiControl(char c) {
    return (c >= 0x202A && c <= 0x202E)
        || (c >= 0x2066 && c <= 0x2069)
        || c == 0x200E
        || c == 0x200F
        || c == 0x061C;
  }

  private static boolean isInvisible(char c) {
    return c == 0x200B || c == 0x200C || c == 0x200D || c == 0x2060 || c == 0xFEFF || c == 0x00AD;
  }
}
