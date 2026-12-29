<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Scanner;

use Mgh\WpHardening\Model\Finding;

final class ExposureScanner implements ScannerInterface
{
    public function scan(string $rootDir, array $files): array
    {
        $findings = [];
        foreach ($files as $rel) {
            $base = strtolower(basename($rel));
            $lowerRel = strtolower($rel);

            if ($base === 'debug.log' || str_ends_with($lowerRel, 'wp-content/debug.log')) {
                $findings[] = new Finding(
                    'wp-exposed-debug-log',
                    'exposure',
                    'critical',
                    $rel,
                    1,
                    'Publicly exposed debug.log file',
                    'WordPress debug logs often contain absolute paths, SQL errors, emails, and session tokens.',
                    'Delete debug.log from the web root or block access in Nginx/Apache.',
                    28
                );
            } elseif (preg_match('/^wp-config\.php(?:\.bak|\.old|\.orig|\.save|\.swp|~|\.txt)$/i', $base)) {
                $findings[] = new Finding(
                    'wp-config-backup-exposed',
                    'exposure',
                    'critical',
                    $rel,
                    1,
                    'Exposed wp-config.php backup file',
                    'Non-.php backup extensions are served as plain text, leaking database credentials and salts.',
                    'Remove backup files from web root immediately and rotate DB credentials/salts.',
                    35
                );
            } elseif ($base === '.env' || preg_match('/^\.env\.(local|prod|production|backup)$/i', $base)) {
                $findings[] = new Finding(
                    'wp-exposed-env',
                    'exposure',
                    'critical',
                    $rel,
                    1,
                    'Environment secret file present in web root',
                    'Exposed .env files can leak API keys, SMTP passwords, and database credentials.',
                    'Move .env outside the public web root and block dotfiles at the web server.',
                    30
                );
            } elseif (preg_match('/\.(?:sql|sql\.gz|tar\.gz|tgz|zip)$/i', $base) && !str_contains($lowerRel, '/tests/')) {
                $findings[] = new Finding(
                    'wp-backup-archive-exposed',
                    'exposure',
                    'high',
                    $rel,
                    1,
                    'Database dump or archive inside web root',
                    'Backup archives stored in web-accessible directories can be downloaded by attackers.',
                    'Store backups outside public_html in encrypted off-site object storage.',
                    20
                );
            } elseif ($base === 'phpinfo.php' || $base === 'info.php') {
                $findings[] = new Finding(
                    'wp-phpinfo-exposed',
                    'exposure',
                    'high',
                    $rel,
                    1,
                    'Diagnostic phpinfo script left in repository/web root',
                    'phpinfo() leaks PHP extensions, environment variables, and server configuration.',
                    'Delete phpinfo.php / info.php from production.',
                    18
                );
            } elseif ($base === 'readme.html' || $base === 'license.txt') {
                $findings[] = new Finding(
                    'wp-version-disclosure-file',
                    'exposure',
                    'low',
                    $rel,
                    1,
                    'WordPress version disclosure file present',
                    "{$base} advertises WordPress core version information for automated scanners.",
                    'Block access to readme.html and license.txt at the web server or remove on deploy.',
                    5
                );
            }
        }

        return $findings;
    }
}
