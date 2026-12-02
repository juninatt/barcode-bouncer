package io.github.juninatt.barcodebouncer.analysis;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import io.github.juninatt.barcodebouncer.text.Ascii;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Classifies what a scanning app would do with the payload as a whole, based on its URI scheme or
 * well-known prefix: open a page, dial a number, join a Wi-Fi network, and so on.
 *
 * <p>Only the start of the payload matters here, since that is what scanner apps act on. Links
 * embedded elsewhere in the text are handled by {@link UrlCheck}.
 */
public final class SchemeCheck implements TextCheck {

  private record SchemeRule(List<String> prefixes, Severity severity, String id, String message) {}

  /** First match wins, so more specific prefixes must come before broader ones. */
  private static final List<SchemeRule> RULES =
      List.of(
          new SchemeRule(
              List.of("javascript:", "vbscript:"),
              Severity.HIGH,
              "scheme.script",
              "Script URL: runs immediately if opened in a browser or web view."),
          new SchemeRule(
              List.of("data:"),
              Severity.HIGH,
              "scheme.data",
              "data: URL: can carry HTML, script or files inside the code itself."),
          new SchemeRule(
              List.of("file:", "smb:", "\\\\"),
              Severity.HIGH,
              "scheme.file",
              "Points to a local file or network share (file:, smb:, UNC): can leak Windows"
                  + " credentials (NTLM hashes)."),
          new SchemeRule(
              List.of("intent:", "android-app:", "market:", "itms-apps:", "itms-services:"),
              Severity.MEDIUM,
              "scheme.app",
              "Launches an app or app store directly."),
          new SchemeRule(
              List.of("tel:", "sms:", "smsto:", "mms:"),
              Severity.MEDIUM,
              "scheme.premium",
              "Calls or texts a number: check that it is not a premium-rate number."),
          new SchemeRule(
              List.of("wifi:"),
              Severity.MEDIUM,
              "scheme.wifi",
              "Wi-Fi configuration: a device may join an unknown network."),
          new SchemeRule(
              List.of("bitcoin:", "ethereum:", "lightning:"),
              Severity.MEDIUM,
              "scheme.crypto",
              "Cryptocurrency payment request: verify the recipient carefully."),
          new SchemeRule(
              List.of("mailto:", "matmsg:"),
              Severity.LOW,
              "scheme.mail",
              "Pre-filled e-mail message."),
          new SchemeRule(
              List.of("begin:vcard", "mecard:"),
              Severity.LOW,
              "scheme.contact",
              "Contact card: may add contacts or links."),
          new SchemeRule(
              List.of("begin:vcalendar", "begin:vevent"),
              Severity.LOW,
              "scheme.calendar",
              "Calendar event."),
          new SchemeRule(
              List.of("http://"),
              Severity.MEDIUM,
              "scheme.http",
              "Unencrypted http link: can be intercepted or modified in transit."),
          new SchemeRule(
              List.of("https://"), Severity.INFO, "scheme.https", "https link (not opened)."));

  private static final Pattern CUSTOM_SCHEME = Pattern.compile("^[a-z][a-z0-9+.-]{1,30}://.*");

  @Override
  public List<Finding> inspect(String text) {
    String start = Ascii.toLowerCase(text.strip());
    for (SchemeRule rule : RULES) {
      if (rule.prefixes().stream().anyMatch(start::startsWith)) {
        return List.of(new Finding(rule.severity(), rule.id(), rule.message()));
      }
    }
    if (CUSTOM_SCHEME.matcher(start).matches()) {
      return List.of(
          new Finding(
              Severity.MEDIUM,
              "scheme.custom",
              "Custom URL scheme (deep link): can trigger actions in an installed app."));
    }
    return List.of();
  }

  /** True for formats where "Name: value" lines are expected rather than suspicious. */
  static boolean isStructuredRecord(String text) {
    String start = Ascii.toLowerCase(text.strip());
    return start.startsWith("begin:") || start.startsWith("mecard:");
  }
}
