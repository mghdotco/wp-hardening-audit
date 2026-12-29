<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Scanner;

use Mgh\WpHardening\Model\Finding;

final class WpConfigScanner implements ScannerInterface
{
    private const SALT_KEYS = [
        'AUTH_KEY',
        'SECURE_AUTH_KEY',
        'LOGGED_IN_KEY',
        'NONCE_KEY',
        'AUTH_SALT',
        'SECURE_AUTH_SALT',
        'LOGGED_IN_SALT',
        'NONCE_SALT',
    ];

    public function scan(string $rootDir, array $files): array
    {
        $findings = [];
        foreach ($files as $rel) {
            if (strtolower(basename($rel)) !== 'wp-config.php') {
                continue;
            }
            $full = $rootDir . '/' . $rel;
            $content = @file_get_contents($full);
            if ($content === false) {
                continue;
            }
            $lines = preg_split('/\R/', $content) ?: [];

            $this->checkBoolConstant($findings, $rel, $content, $lines, 'WP_DEBUG', true, 'wp-debug-enabled', 'config', 'high', 'WP_DEBUG is enabled', 'Debug mode reveals sensitive PHP notices and paths in production.', 'Set define(\'WP_DEBUG\', false); in production environments.', 15);
            $this->checkBoolConstant($findings, $rel, $content, $lines, 'WP_DEBUG_DISPLAY', true, 'wp-debug-display', 'config', 'critical', 'WP_DEBUG_DISPLAY is enabled', 'Errors and stack traces are printed directly to visitors.', 'Set define(\'WP_DEBUG_DISPLAY\', false); immediately.', 25);
            $this->checkBoolConstant($findings, $rel, $content, $lines, 'ALLOW_UNFILTERED_UPLOADS', true, 'wp-unfiltered-uploads', 'config', 'critical', 'ALLOW_UNFILTERED_UPLOADS is enabled', 'Administrators can upload arbitrary file types including executables/SVGs.', 'Remove or set define(\'ALLOW_UNFILTERED_UPLOADS\', false);.', 22);
            $this->checkBoolConstant($findings, $rel, $content, $lines, 'SAVEQUERIES', true, 'wp-savequeries-enabled', 'performance', 'medium', 'SAVEQUERIES is enabled', 'Recording every SQL query with backtraces degrades memory and TTFB in production.', 'Disable SAVEQUERIES in production.', 12);

            if (!$this->isDefinedTrue($content, 'DISALLOW_FILE_EDIT')) {
                $findings[] = new Finding(
                    'wp-file-edit-allowed',
                    'config',
                    'high',
                    $rel,
                    1,
                    'Theme & plugin file editor is not disabled',
                    'DISALLOW_FILE_EDIT is missing or false, enabling arbitrary PHP edits via wp-admin.',
                    "Add define('DISALLOW_FILE_EDIT', true); to wp-config.php.",
                    14
                );
            }

            if (!$this->isDefinedTrue($content, 'FORCE_SSL_ADMIN')) {
                $findings[] = new Finding(
                    'wp-force-ssl-admin',
                    'config',
                    'high',
                    $rel,
                    1,
                    'FORCE_SSL_ADMIN is not enabled',
                    'Admin authentication and cookies are not explicitly restricted to HTTPS.',
                    "Add define('FORCE_SSL_ADMIN', true); to wp-config.php.",
                    12
                );
            }

            if (preg_match('/\$table_prefix\s*=\s*[\'"]wp_[\'"]\s*;/i', $content, $m, PREG_OFFSET_CAPTURE)) {
                $line = $this->offsetToLine($content, $m[0][1]);
                $findings[] = new Finding(
                    'wp-default-table-prefix',
                    'config',
                    'low',
                    $rel,
                    $line,
                    'Default database table prefix (wp_) used',
                    'The default prefix simplifies automated SQL injection targeting.',
                    'Use a custom unpredictable prefix (e.g., mgh7k_) during installation or migration.',
                    5,
                    trim($lines[$line - 1] ?? '')
                );
            }

            // Default or weak salts
            $weakSalts = 0;
            $firstSaltLine = 1;
            foreach (self::SALT_KEYS as $key) {
                $pattern = '/define\s*\(\s*[\'"]' . preg_quote($key, '/') . '[\'"]\s*,\s*[\'"]([^\'"]*)[\'"]\s*\)/i';
                if (preg_match($pattern, $content, $m, PREG_OFFSET_CAPTURE)) {
                    $val = $m[1][0];
                    if ($val === '' || str_contains(strtolower($val), 'put your unique phrase here') || strlen($val) < 32) {
                        if ($weakSalts === 0) {
                            $firstSaltLine = $this->offsetToLine($content, $m[0][1]);
                        }
                        $weakSalts++;
                    }
                }
            }
            if ($weakSalts > 0) {
                $findings[] = new Finding(
                    'wp-weak-salts',
                    'config',
                    'critical',
                    $rel,
                    $firstSaltLine,
                    'Default or weak authentication keys/salts',
                    "{$weakSalts} authentication key/salt constant(s) use placeholder text or are shorter than 32 chars.",
                    'Generate unique 64-character random salts using WordPress salt API or CSPRNG.',
                    22
                );
            }

            // Direct FS_METHOD check
            if (preg_match('/define\s*\(\s*[\'"]FS_METHOD[\'"]\s*,\s*[\'"]direct[\'"]\s*\)/i', $content, $m, PREG_OFFSET_CAPTURE)) {
                $line = $this->offsetToLine($content, $m[0][1]);
                $findings[] = new Finding(
                    'wp-fs-method-direct',
                    'config',
                    'low',
                    $rel,
                    $line,
                    'FS_METHOD set to direct',
                    'Direct filesystem writes require web-server write permissions across core/plugin directories.',
                    'Keep core read-only in immutable deployments and restrict file permissions (0644/0755).',
                    4,
                    trim($lines[$line - 1] ?? '')
                );
            }

            // Auto-updates disabled
            if (preg_match('/define\s*\(\s*[\'"]WP_AUTO_UPDATE_CORE[\'"]\s*,\s*false\s*\)/i', $content, $m, PREG_OFFSET_CAPTURE)) {
                $line = $this->offsetToLine($content, $m[0][1]);
                $findings[] = new Finding(
                    'wp-auto-updates-disabled',
                    'config',
                    'medium',
                    $rel,
                    $line,
                    'Core security auto-updates are disabled',
                    'WP_AUTO_UPDATE_CORE is set to false, delaying minor security patches.',
                    "Use define('WP_AUTO_UPDATE_CORE', 'minor'); unless updates are managed via automated CI.",
                    8
                );
            }

            // Unbounded post revisions hurt DB size and query speed
            if (!preg_match('/define\s*\(\s*[\'"]WP_POST_REVISIONS[\'"]\s*,/i', $content)) {
                $findings[] = new Finding(
                    'wp-unbounded-revisions',
                    'performance',
                    'low',
                    $rel,
                    1,
                    'WP_POST_REVISIONS is unbounded',
                    'Without a revision limit, wp_posts can grow indefinitely and slow database backups/queries.',
                    "Add define('WP_POST_REVISIONS', 5); to wp-config.php.",
                    5
                );
            }
        }
        return $findings;
    }

    /**
     * @param list<Finding> $findings
     * @param list<string> $lines
     */
    private function checkBoolConstant(
        array &$findings,
        string $rel,
        string $content,
        array $lines,
        string $const,
        bool $badValue,
        string $ruleId,
        string $category,
        string $severity,
        string $title,
        string $description,
        string $recommendation,
        int $impact
    ): void {
        $target = $badValue ? 'true' : 'false';
        $pattern = '/define\s*\(\s*[\'"]' . preg_quote($const, '/') . '[\'"]\s*,\s*' . $target . '\s*\)/i';
        if (preg_match($pattern, $content, $m, PREG_OFFSET_CAPTURE)) {
            $line = $this->offsetToLine($content, $m[0][1]);
            $findings[] = new Finding(
                $ruleId,
                $category,
                $severity,
                $rel,
                $line,
                $title,
                $description,
                $recommendation,
                $impact,
                trim($lines[$line - 1] ?? '')
            );
        }
    }

    private function isDefinedTrue(string $content, string $const): bool
    {
        return (bool) preg_match('/define\s*\(\s*[\'"]' . preg_quote($const, '/') . '[\'"]\s*,\s*true\s*\)/i', $content);
    }

    private function offsetToLine(string $content, int $offset): int
    {
        return substr_count(substr($content, 0, $offset), "\n") + 1;
    }
}
