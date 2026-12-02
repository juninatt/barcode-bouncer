package io.github.juninatt.barcodebouncer.analysis;

import io.github.juninatt.barcodebouncer.model.Finding;
import io.github.juninatt.barcodebouncer.model.Severity;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Looks for text crafted to attack whatever system later consumes the payload: databases, web
 * pages, shells, loggers, XML parsers and template engines.
 *
 * <p>These are heuristics. A match means "a careless consumer could be harmed", not "this is an
 * attack", and a clean result does not prove the payload is safe.
 */
public final class InjectionCheck implements TextCheck {

  private static final List<PatternRule> RULES =
      List.of(
          PatternRule.of(
              Severity.HIGH,
              "inject.sql",
              "['\"]\\s{0,5}(or|and)\\s{1,5}['\"\\w]{1,20}\\s{0,5}=\\s{0,5}['\"\\w]{1,20}",
              "SQL injection (tautology such as ' OR 1=1)."),
          PatternRule.of(
              Severity.HIGH,
              "inject.sql",
              "\\bunion\\s{1,10}(all\\s{1,10})?select\\b",
              "SQL injection (UNION SELECT)."),
          PatternRule.of(
              Severity.HIGH,
              "inject.sql",
              ";\\s{0,5}(drop|delete|insert|update|alter|truncate|exec)\\s",
              "SQL injection (stacked statement)."),
          PatternRule.of(
              Severity.HIGH,
              "inject.html",
              "<\\s{0,5}/?\\s{0,5}(script|iframe|object|embed|svg|img|body|meta|link|form|style)\\b",
              "HTML or script tags: cross-site scripting if shown in a web page."),
          PatternRule.of(
              Severity.HIGH,
              "inject.html",
              "\\bon[a-z]{3,20}\\s{0,5}=",
              "HTML event handler attribute (onload=, onerror=, ...)."),
          PatternRule.of(
              Severity.HIGH,
              "inject.jndi",
              "\\$\\{\\s{0,5}(jndi|env|sys|java|lower|upper|date|::-)",
              "Log4Shell-style lookup (${jndi:...})."),
          PatternRule.of(
              Severity.HIGH,
              "inject.xxe",
              "<!\\s{0,5}(entity|doctype)",
              "XML DOCTYPE/ENTITY: XML external entity attack if parsed as XML."),
          PatternRule.of(
              Severity.HIGH,
              "inject.shell",
              "\\$\\(|`",
              "Shell command substitution ($( ) or backtick)."),
          PatternRule.of(
              Severity.HIGH,
              "inject.shell",
              "(;|&&|\\|\\||\\|)\\s{0,5}(rm|curl|wget|sh|bash|zsh|nc|ncat|python|perl|powershell"
                  + "|pwsh|cmd|certutil)\\b",
              "Shell command after ;, | or &&."),
          PatternRule.of(
              Severity.MEDIUM,
              "inject.traversal",
              "\\.\\.[/\\\\]|%2e%2e|%252e",
              "Path traversal (../)."),
          PatternRule.of(
              Severity.MEDIUM,
              "inject.template",
              "\\{\\{[^}]{0,200}\\}\\}|\\$\\{[^}]{0,200}\\}|<%[^%]{0,200}%>",
              "Template syntax ({{ }}, ${ }, <% %>): risk of template injection."),
          PatternRule.of(
              Severity.MEDIUM,
              "inject.format",
              "%(\\d{1,3}\\$)?n|(%[sxp]){3,}",
              "Format string attack (%n, %x%x%x)."),
          PatternRule.of(
              Severity.MEDIUM,
              "inject.nullbyte",
              "%00",
              "URL-encoded NUL byte (%00): can truncate strings in C-based systems."));

  /** A line break followed by "Name: " is how HTTP and mail headers get injected. */
  private static final Pattern HEADER_AFTER_NEWLINE =
      Pattern.compile("[\\r\\n][A-Za-z-]{2,40}:\\s");

  @Override
  public List<Finding> inspect(String text) {
    List<Finding> out = new ArrayList<>(PatternRule.applyAll(RULES, text));
    if (!SchemeCheck.isStructuredRecord(text) && HEADER_AFTER_NEWLINE.matcher(text).find()) {
      out.add(
          new Finding(
              Severity.LOW,
              "inject.crlf",
              "Line break followed by 'Name: ': possible header injection (CRLF)."));
    }
    return out;
  }
}
