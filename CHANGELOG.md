# Changelog

## 0.7.0 — 2026-12-02

This release uses index schema v8. Refresh existing indexes when scan evidence
is stale or incomplete.

- Invalidate older indexes after the npm self-reference correction. Upgraded
  indexes agree with a fresh index and retain genuinely undeclared dependencies.
- Recognize statically confirmed npm package self-exports. Conditional exports
  that cannot be confirmed remain qualified as unknown.

- Compare uniquely matched direct declaration constraints in saved scan reports,
  with both source locations; this does not infer installed versions.
- Accept CWE 5.0/cwe-8 weakness and relationship projections while reporting
  omitted sections; this is not full Schema 8 XSD validation.
- Show retained OSV severity source, package and applicability in text output,
  separately from the finding level.
