# Contributing to wp-hardening-audit

Contributions, false-positive reports, and new WordPress hardening rules are welcome!

## Development Checks

```bash
php -l src/**/*.php
php tests/TestRunner.php
```

## Guidelines

- Keep runtime dependencies at zero (`composer.json` requires only `php >= 8.1`).
- Use `declare(strict_types=1);` in all PHP files.
- Add test assertions in `tests/TestRunner.php` for every new scanner rule or bug fix.
