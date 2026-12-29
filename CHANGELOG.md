# Changelog

## v1.0.0 — 2026-12-29

Initial release of **wp-hardening-audit**.

- Zero-dependency PHP 8.1+ modular PSR-4 static security, `wp-config.php`, `.htaccess`, exposure, and performance auditor for WordPress.
- Token-aware comment stripping in `PluginThemeScanner` to preserve accurate line numbers and prevent comment false positives.
- Weighted 0–100 scorer with letter grades (`A+` to `F`) and diminishing-return rule penalties.
- Output formatters for `text`, `json`, `markdown`, `github` Actions annotations, and `sarif` v2.1.0.
- Bundled `insecure-site` and `hardened-site` fixtures plus offline `demo` command.
