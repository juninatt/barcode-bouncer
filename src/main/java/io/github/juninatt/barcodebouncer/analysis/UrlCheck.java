package io.github.juninatt.barcodebouncer.analysis;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import io.github.juninatt.barcodebouncer.text.Ascii;
import io.github.juninatt.barcodebouncer.text.SafeText;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Inspects every URL in the text for ways of hiding where it really leads.
 *
 * <p>The host is parsed by hand instead of with {@link java.net.URI}, which rejects many of the
 * malformed URLs attackers use, and no lookup of any kind is performed: a DNS query alone can
 * signal an attacker that the code was scanned.
 */
public final class UrlCheck implements TextCheck {

  private static final int MAX_URLS = 20;
  private static final int LONG_URL = 512;

  private static final Pattern URL =
      Pattern.compile("\\b[a-z][a-z0-9+.-]{1,30}://[^\\s\"'<>]{1,2048}", Pattern.CASE_INSENSITIVE);
  private static final Pattern AUTHORITY =
      Pattern.compile("^[a-z][a-z0-9+.-]*://([^/?#]*)", Pattern.CASE_INSENSITIVE);
  private static final Pattern IPV4 =
      Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");

  /** Decimal, hex or partial forms that browsers still accept as IPs, e.g. 2130706433. */
  private static final Pattern NUMERIC_HOST =
      Pattern.compile(
          "^(0x[0-9a-f]{1,8}|\\d{1,10})(\\.(0x[0-9a-f]{1,8}|\\d{1,10})){0,3}$",
          Pattern.CASE_INSENSITIVE);

  private static final Set<String> SHORTENERS =
      Set.of(
          "bit.ly",
          "tinyurl.com",
          "t.co",
          "goo.gl",
          "is.gd",
          "ow.ly",
          "buff.ly",
          "rb.gy",
          "cutt.ly",
          "shorturl.at",
          "tiny.cc",
          "s.id",
          "qrco.de");

  private record Authority(boolean hasUserInfo, String host, String port) {}

  @Override
  public List<Finding> inspect(String text) {
    Set<Finding> out = new LinkedHashSet<>(); // the same issue in two URLs is reported once
    Matcher m = URL.matcher(text);
    for (int n = 0; n < MAX_URLS && m.find(); n++) {
      out.addAll(inspectUrl(m.group()));
    }
    return List.copyOf(out);
  }

  private static List<Finding> inspectUrl(String url) {
    List<Finding> out = new ArrayList<>();
    Matcher m = AUTHORITY.matcher(url);
    if (!m.find()) {
      return out;
    }
    Authority a = parseAuthority(m.group(1));
    String shown = SafeText.escape(a.host(), 80);

    if (a.hasUserInfo()) {
      out.add(
          new Finding(
              Severity.HIGH,
              "url.userinfo",
              "URL contains '@' before the host: everything before it is ignored, so"
                  + " 'https://bank.example@evil.example' leads to evil.example."));
    }
    if (a.host().isEmpty()) {
      out.add(new Finding(Severity.MEDIUM, "url.nohost", "URL without a host name."));
      return out;
    }
    if (isPrivateOrLocal(a.host())) {
      out.add(
          new Finding(
              Severity.HIGH,
              "url.internal",
              "Points to a local or internal address ("
                  + shown
                  + "): server-side request forgery or attacks on local services."));
    } else if (IPV4.matcher(a.host()).matches() || a.host().startsWith("[")) {
      out.add(
          new Finding(
              Severity.MEDIUM,
              "url.ip",
              "Host is an IP address (" + shown + ") instead of a domain name."));
    } else if (NUMERIC_HOST.matcher(a.host()).matches()) {
      out.add(
          new Finding(
              Severity.HIGH,
              "url.obfuscated-ip",
              "Obfuscated IP address (" + shown + ") in decimal or hex form hides the target."));
    }
    if (a.host().startsWith("xn--") || a.host().contains(".xn--")) {
      out.add(
          new Finding(
              Severity.MEDIUM,
              "url.punycode",
              "Punycode domain (" + shown + "): may imitate a well-known domain."));
    }
    if (a.host().chars().anyMatch(c -> c > 0x7F)) {
      out.add(
          new Finding(
              Severity.MEDIUM, "url.idn", "Domain contains non-ASCII characters (" + shown + ")."));
    }
    if (SHORTENERS.contains(a.host())) {
      out.add(
          new Finding(
              Severity.LOW,
              "url.shortener",
              "Link shortener (" + shown + ") hides the real destination."));
    }
    if (!a.port().isEmpty() && !a.port().equals("80") && !a.port().equals("443")) {
      out.add(
          new Finding(
              Severity.LOW, "url.port", "Unusual port: " + SafeText.escape(a.port(), 10) + "."));
    }
    if (url.length() > LONG_URL) {
      out.add(
          new Finding(
              Severity.LOW, "url.long", "Very long URL (" + url.length() + " characters)."));
    }
    return out;
  }

  private static Authority parseAuthority(String authority) {
    int at = authority.lastIndexOf('@');
    String hostPort = authority.substring(at + 1);
    String host;
    String port = "";
    if (hostPort.startsWith("[")) { // IPv6 literal, e.g. [::1]:8080
      int end = hostPort.indexOf(']');
      host = end > 0 ? hostPort.substring(0, end + 1) : hostPort;
      if (end > 0 && hostPort.startsWith(":", end + 1)) {
        port = hostPort.substring(end + 2);
      }
    } else {
      int colon = hostPort.lastIndexOf(':');
      host = colon >= 0 ? hostPort.substring(0, colon) : hostPort;
      port = colon >= 0 ? hostPort.substring(colon + 1) : "";
    }
    return new Authority(at >= 0, Ascii.toLowerCase(host), port);
  }

  /** Pure string comparison. Deliberately performs no DNS resolution. */
  static boolean isPrivateOrLocal(String host) {
    if (host.equals("localhost")
        || host.endsWith(".localhost")
        || host.endsWith(".local")
        || host.endsWith(".internal")
        || host.endsWith(".lan")) {
      return true;
    }
    if (host.startsWith("[")) {
      String h = host.substring(1, host.endsWith("]") ? host.length() - 1 : host.length());
      return h.equals("::1")
          || h.equals("::")
          || h.startsWith("fc")
          || h.startsWith("fd")
          || h.startsWith("fe80")
          || h.startsWith("::ffff:");
    }
    Matcher m = IPV4.matcher(host);
    if (!m.matches()) {
      return false;
    }
    int a = Integer.parseInt(m.group(1));
    int b = Integer.parseInt(m.group(2));
    return a == 0
        || a == 10
        || a == 127
        || (a == 100 && b >= 64 && b <= 127) // carrier-grade NAT
        || (a == 169 && b == 254) // link-local, incl. cloud metadata endpoints
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 168);
  }
}
