# wp-hardening-audit

**Zero-dependency PHP 8.1+ static security, `wp-config.php`, `.htaccess`, and performance hardening auditor for WordPress sites, themes, and plugins — with SARIF v2.1.0, GitHub Actions, Markdown, JSON, and text exports.**

[![CI](https://github.com/mghdotco/wp-hardening-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/mghdotco/wp-hardening-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![PHP 8.1+](https://img.shields.io/badge/PHP-8.1%2B-777BB4.svg)](https://www.php.net)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-22c55e.svg)](#features)

Built and maintained by **[MGH.CO](https://mghdotco.ir)** — Custom PHP/WordPress engineering, technical SEO, Core Web Vitals, and AI-search (GEO/AEO) optimization.

## Architecture

```mermaid
flowchart LR
  CLI["bin/wp-hardening-audit CLI"] --> ENG["AuditEngine"]
  ENG --> COL["FileCollector (safe, symlink-skip)"]
  COL --> WC["WpConfigScanner"]
  COL --> PT["PluginThemeScanner (token_get_all)"]
  COL --> EX["ExposureScanner"]
  COL --> HT["HtaccessScanner"]
  WC & PT & EX & HT --> SC["Weighted Scorer (0-100 / A+..F)"]
  SC --> FMT["Text / JSON / Markdown / GitHub / SARIF"]
```

## Features

- **Zero dependencies** — pure PHP 8.1+ stdlib with bundled PSR-4 autoloader (no Composer install required).
- **`wp-config.php` auditor:** flags `WP_DEBUG`, `WP_DEBUG_DISPLAY`, `ALLOW_UNFILTERED_UPLOADS`, `SAVEQUERIES`, missing `DISALLOW_FILE_EDIT` / `FORCE_SSL_ADMIN`, default `wp_` prefix, weak/placeholder salts, `FS_METHOD = direct`, disabled core updates, and unbounded `WP_POST_REVISIONS`.
- **Theme & plugin static analyzer:** strips comments cleanly with PHP `token_get_all()` and catches unprepared `$wpdb` queries, unescaped superglobal echoes (XSS), `eval`/`shell_exec`/`proc_open`, unsafe `unserialize()`, deprecated `mysql_*`, `sslverify => false`, `extract()`, missing `ABSPATH` guards, `wp_ajax_` handlers lacking nonces, `query_posts()`, and `time()` cache-busting on enqueued scripts.
- **Exposure detector:** finds `debug.log`, `wp-config.php.bak`, `.env`, SQL/ZIP backup archives in web root, `phpinfo.php`, and `readme.html`/`license.txt`.
- **Apache `.htaccess` auditor:** checks `Options +Indexes`, missing `wp-config.php` and `xmlrpc.php` denies, missing `X-Content-Type-Options: nosniff`, and PHP execution protection inside `wp-content/uploads/`.
- **CI-ready outputs:** `text`, `json`, `markdown`, `github` Actions annotations, and **`sarif` v2.1.0** for GitHub Code Scanning.

## Quick Start

```bash
git clone https://github.com/mghdotco/wp-hardening-audit.git
cd wp-hardening-audit

# Run offline demo against bundled insecure WordPress fixture
php bin/wp-hardening-audit demo

# Scan a WordPress directory and fail below score 80
php bin/wp-hardening-audit scan --fail-below 80 /path/to/wordpress

# Verify a hardened fixture strictly
php bin/wp-hardening-audit --strict examples/hardened-site

# Generate SARIF v2.1.0 for GitHub Code Scanning
php bin/wp-hardening-audit scan --format sarif --out wp-hardening.sarif /path/to/wordpress
```

## CLI Options

| Flag | Description |
| --- | --- |
| `--format <text\|json\|markdown\|github\|sarif>` | Output format (default: `text`) |
| `--min-severity <critical\|high\|medium\|low>` | Filter findings by minimum severity |
| `--fail-below <score>` | Exit `1` if overall score is below threshold |
| `--strict` | Exit `1` on any finding |
| `--out <file>` | Write output report to file |
| `-h, --help` | Print help |
| `-v, --version` | Print version |

## Scoring Weights

- **Security (code & handlers):** `35%`
- **Config (`wp-config.php`):** `30%`
- **Exposure (leaks & `.htaccess`):** `25%`
- **Performance:** `10%`

## Development

```bash
php tests/TestRunner.php
```

## License

[MIT](./LICENSE) © 2026 [MGH.CO](https://mghdotco.ir) — Need custom WordPress security hardening or Core Web Vitals optimization? Visit [mghdotco.ir/audit](https://mghdotco.ir/audit/).
