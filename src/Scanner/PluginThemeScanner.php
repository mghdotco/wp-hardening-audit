<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Scanner;

use Mgh\WpHardening\Model\Finding;

final class PluginThemeScanner implements ScannerInterface
{
    private const MAX_FILE_BYTES = 1048576; // 1 MB

    /**
     * @var list<array{id: string, cat: string, sev: string, regex: string, title: string, desc: string, rec: string, impact: int}>
     */
    private const PATTERNS = [
        [
            'id' => 'wp-sql-injection-wpdb',
            'cat' => 'security',
            'sev' => 'critical',
            'regex' => '/\$wpdb->(?:query|get_results|get_row|get_var|get_col)\s*\(\s*(?!\$wpdb->prepare\b)(?:"[^"]*\$[a-zA-Z_]|\'[^\']*\'\s*\.\s*\$)/i',
            'title' => 'Unprepared $wpdb SQL query with interpolated input',
            'desc' => 'Direct variable interpolation or concatenation inside $wpdb queries risks SQL injection.',
            'rec' => 'Wrap queries with $wpdb->prepare() using %s, %d, or %f placeholders.',
            'impact' => 25,
        ],
        [
            'id' => 'wp-xss-unescaped-superglobal',
            'cat' => 'security',
            'sev' => 'critical',
            'regex' => '/\b(?:echo|print)\s+\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i',
            'title' => 'Unescaped superglobal output (XSS risk)',
            'desc' => 'Printing request superglobals directly enables reflected Cross-Site Scripting.',
            'rec' => 'Sanitize on input and escape on output using esc_html(), esc_attr(), or esc_url().',
            'impact' => 24,
        ],
        [
            'id' => 'wp-dangerous-eval-exec',
            'cat' => 'security',
            'sev' => 'critical',
            'regex' => '/\b(?:eval|shell_exec|passthru|system|proc_open|popen)\s*\(/i',
            'title' => 'Dangerous code/command execution function',
            'desc' => 'Calls to eval() or OS shell functions drastically expand RCE blast radius.',
            'rec' => 'Remove dynamic evaluation and replace shell execution with safe PHP APIs.',
            'impact' => 22,
        ],
        [
            'id' => 'wp-unsafe-unserialize',
            'cat' => 'security',
            'sev' => 'high',
            'regex' => '/\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)|\bunserialize\s*\([^,\)]+\)/i',
            'title' => 'Potentially unsafe unserialize() call',
            'desc' => 'Calling unserialize() without allowed_classes => false allows PHP object injection.',
            'rec' => 'Use json_decode() instead, or pass [\'allowed_classes\' => false].',
            'impact' => 16,
        ],
        [
            'id' => 'wp-deprecated-mysql',
            'cat' => 'security',
            'sev' => 'high',
            'regex' => '/\bmysql_(?:connect|query|select_db|real_escape_string)\s*\(/i',
            'title' => 'Deprecated ext/mysql function usage',
            'desc' => 'ext/mysql was removed in PHP 7.0 and lacks prepared-statement security.',
            'rec' => 'Migrate database access to $wpdb or PDO prepared statements.',
            'impact' => 16,
        ],
        [
            'id' => 'wp-sslverify-disabled',
            'cat' => 'security',
            'sev' => 'high',
            'regex' => '/[\'"]sslverify[\'"]\s*=>\s*false/i',
            'title' => 'TLS verification disabled in HTTP request',
            'desc' => 'Disabling sslverify allows man-in-the-middle attacks on outbound WordPress HTTP calls.',
            'rec' => 'Remove sslverify => false and fix the CA bundle or endpoint TLS certificate.',
            'impact' => 14,
        ],
        [
            'id' => 'wp-extract-usage',
            'cat' => 'security',
            'sev' => 'medium',
            'regex' => '/\bextract\s*\(\s*\$/i',
            'title' => 'Variable pollution via extract()',
            'desc' => 'extract() can overwrite local variables and violates WordPress coding standards.',
            'rec' => 'Access array keys explicitly instead of calling extract().',
            'impact' => 8,
        ],
        [
            'id' => 'wp-query-posts-perf',
            'cat' => 'performance',
            'sev' => 'medium',
            'regex' => '/\bquery_posts\s*\(/i',
            'title' => 'Use of query_posts() harms performance',
            'desc' => 'query_posts() overrides the main query and causes redundant SQL queries.',
            'rec' => 'Use pre_get_posts filter or a dedicated WP_Query instance.',
            'impact' => 12,
        ],
    ];

    public function scan(string $rootDir, array $files): array
    {
        $findings = [];
        foreach ($files as $rel) {
            if (!str_ends_with(strtolower($rel), '.php')) {
                continue;
            }
            if (strtolower(basename($rel)) === 'wp-config.php') {
                continue;
            }
            $full = $rootDir . '/' . $rel;
            $size = @filesize($full);
            if ($size === false || $size > self::MAX_FILE_BYTES) {
                continue;
            }
            $content = @file_get_contents($full);
            if ($content === false) {
                continue;
            }
            $lines = preg_split('/\R/', $content) ?: [];
            $codeLines = $this->stripCommentsKeepLines($content);

            foreach (self::PATTERNS as $rule) {
                if (preg_match_all($rule['regex'], $codeLines, $matches, PREG_OFFSET_CAPTURE)) {
                    foreach ($matches[0] as $hit) {
                        $line = substr_count(substr($codeLines, 0, $hit[1]), "\n") + 1;
                        $findings[] = new Finding(
                            $rule['id'],
                            $rule['cat'],
                            $rule['sev'],
                            $rel,
                            $line,
                            $rule['title'],
                            $rule['desc'],
                            $rule['rec'],
                            $rule['impact'],
                            trim($lines[$line - 1] ?? '')
                        );
                    }
                }
            }

            // Missing ABSPATH guard on plugin/theme PHP files containing hooks or functions
            if (str_contains($rel, 'wp-content/') && preg_match('/\b(add_action|add_filter|register_activation_hook)\s*\(/', $codeLines)) {
                if (!str_contains($codeLines, 'ABSPATH') && !str_contains($codeLines, 'WPINC')) {
                    $findings[] = new Finding(
                        'wp-missing-abspath-guard',
                        'security',
                        'medium',
                        $rel,
                        1,
                        'Missing ABSPATH direct-access guard',
                        'PHP file registers WordPress hooks without checking defined(\'ABSPATH\').',
                        "Add `if (!defined('ABSPATH')) { exit; }` at the top of the file.",
                        8
                    );
                }
            }

            // AJAX handler missing nonce verification check heuristic
            if (preg_match('/add_action\s*\(\s*[\'"]wp_ajax_(?:nopriv_)?([^\'"]+)[\'"]/i', $codeLines, $m, PREG_OFFSET_CAPTURE)) {
                if (!preg_match('/\b(check_ajax_referer|wp_verify_nonce)\s*\(/i', $codeLines)) {
                    $line = substr_count(substr($codeLines, 0, $m[0][1]), "\n") + 1;
                    $findings[] = new Finding(
                        'wp-ajax-missing-nonce',
                        'security',
                        'high',
                        $rel,
                        $line,
                        'AJAX handler missing nonce check (CSRF risk)',
                        "Hook wp_ajax_{$m[1][0]} detected with no check_ajax_referer() or wp_verify_nonce() in this file.",
                        'Verify a WordPress nonce with check_ajax_referer() and validate permissions with current_user_can().',
                        15,
                        trim($lines[$line - 1] ?? '')
                    );
                }
            }

            // Enqueued scripts missing explicit version or defer/footer strategy
            if (preg_match_all('/wp_enqueue_script\s*\(([^;]+)\);/i', $codeLines, $m, PREG_OFFSET_CAPTURE)) {
                foreach ($m[1] as $call) {
                    $args = $call[0];
                    $line = substr_count(substr($codeLines, 0, $call[1]), "\n") + 1;
                    if (preg_match('/\btime\s*\(\s*\)/i', $args)) {
                        $findings[] = new Finding(
                            'wp-cache-bust-time',
                            'performance',
                            'medium',
                            $rel,
                            $line,
                            'Dynamic time() cache-busting on script enqueue',
                            'Using time() as asset version defeats browser and CDN caching on every request.',
                            'Use a static release version or filemtime() for production assets.',
                            10,
                            trim($lines[$line - 1] ?? '')
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * Replace PHP comments with whitespace while preserving exact line numbers.
     */
    private function stripCommentsKeepLines(string $source): string
    {
        $tokens = @token_get_all($source);
        if (!is_array($tokens)) {
            return $source;
        }
        $out = '';
        foreach ($tokens as $tok) {
            if (is_array($tok) && ($tok[0] === T_COMMENT || $tok[0] === T_DOC_COMMENT)) {
                $out .= preg_replace('/[^\n]/', ' ', $tok[1]);
            } else {
                $out .= is_array($tok) ? $tok[1] : $tok;
            }
        }
        return $out;
    }
}
