<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Scanner;

use Mgh\WpHardening\Model\Finding;

final class HtaccessScanner implements ScannerInterface
{
    public function scan(string $rootDir, array $files): array
    {
        $findings = [];
        $hasUploadsGuard = false;
        $hasRootHtaccess = false;

        foreach ($files as $rel) {
            $lower = strtolower($rel);
            if (str_ends_with($lower, 'wp-content/uploads/.htaccess')) {
                $hasUploadsGuard = true;
                $content = @file_get_contents($rootDir . '/' . $rel);
                if ($content !== false && !preg_match('/(deny from all|require all denied|return 403)/i', $content)) {
                    $findings[] = new Finding(
                        'wp-uploads-php-allowed',
                        'exposure',
                        'high',
                        $rel,
                        1,
                        'Uploads .htaccess does not block PHP execution',
                        'A PHP file uploaded via a plugin vulnerability could execute inside wp-content/uploads.',
                        'Deny execution of *.php files inside wp-content/uploads/.htaccess (or Nginx config).',
                        16
                    );
                }
                continue;
            }

            if ($lower === '.htaccess') {
                $hasRootHtaccess = true;
                $content = @file_get_contents($rootDir . '/' . $rel);
                if ($content === false) {
                    continue;
                }
                if (preg_match('/Options\s+[^\n]*\+Indexes/i', $content)) {
                    $findings[] = new Finding(
                        'wp-htaccess-directory-listing',
                        'exposure',
                        'medium',
                        $rel,
                        1,
                        'Directory listing enabled (+Indexes)',
                        'Directory browsing exposes plugin/theme file inventories to visitors.',
                        'Replace with `Options -Indexes`.',
                        10
                    );
                }
                if (!stripos($content, 'wp-config.php')) {
                    $findings[] = new Finding(
                        'wp-htaccess-missing-wpconfig-deny',
                        'exposure',
                        'medium',
                        $rel,
                        1,
                        'No explicit wp-config.php denial rule in .htaccess',
                        'Defense-in-depth rules blocking direct requests to wp-config.php were not found.',
                        'Add a <Files wp-config.php> Require all denied </Files> block.',
                        8
                    );
                }
                if (!stripos($content, 'xmlrpc.php')) {
                    $findings[] = new Finding(
                        'wp-htaccess-xmlrpc-open',
                        'exposure',
                        'low',
                        $rel,
                        1,
                        'xmlrpc.php not blocked in .htaccess',
                        'Leaving XML-RPC exposed increases brute-force amplification and pingback abuse risk.',
                        'Block xmlrpc.php if unused by mobile apps or Jetpack.',
                        5
                    );
                }
                if (!stripos($content, 'X-Content-Type-Options')) {
                    $findings[] = new Finding(
                        'wp-htaccess-missing-nosniff',
                        'security',
                        'low',
                        $rel,
                        1,
                        'Missing X-Content-Type-Options header rule',
                        'Setting nosniff prevents MIME-sniffing attacks.',
                        'Add `Header always set X-Content-Type-Options "nosniff"` when mod_headers is enabled.',
                        4
                    );
                }
            }
        }

        // Only suggest uploads .htaccess if wp-content exists in scanned root
        $hasWpContent = false;
        foreach ($files as $rel) {
            if (str_starts_with(strtolower($rel), 'wp-content/')) {
                $hasWpContent = true;
                break;
            }
        }
        if ($hasWpContent && !$hasUploadsGuard && $hasRootHtaccess) {
            $findings[] = new Finding(
                'wp-uploads-missing-htaccess',
                'exposure',
                'medium',
                'wp-content/uploads/.htaccess',
                1,
                'Missing wp-content/uploads/.htaccess PHP execution guard',
                'No .htaccess guard was found inside wp-content/uploads/ to block PHP execution.',
                'Add an uploads/.htaccess denying PHP execution (or configure equivalent Nginx location block).',
                10
            );
        }

        return $findings;
    }
}
