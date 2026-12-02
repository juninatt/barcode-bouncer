package io.github.juninatt.barcodebouncer.model;

/** How serious a finding is. Constants are declared from least to most severe. */
public enum Severity {
  /** Neutral observation, e.g. the detected payload format. */
  INFO,
  /** Unusual but rarely harmful on its own. */
  LOW,
  /** Worth a closer look before trusting the content. */
  MEDIUM,
  /** Content that is likely crafted to cause harm. Do not act on it. */
  HIGH
}
