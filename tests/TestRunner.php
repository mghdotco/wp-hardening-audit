<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/Autoloader.php';

\Mgh\WpHardening\Autoloader::register();

use Mgh\WpHardening\AuditEngine;
use Mgh\WpHardening\Formatter\GitHubFormatter;
use Mgh\WpHardening\Formatter\JsonFormatter;
use Mgh\WpHardening\Formatter\MarkdownFormatter;
use Mgh\WpHardening\Formatter\SarifFormatter;
use Mgh\WpHardening\Scorer\Scorer;

$passed = 0;
$failed = 0;

function assertTrue(bool $cond, string $message): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "  [OK] {$message}\n";
    } else {
        $failed++;
        fwrite(STDERR, "  [FAIL] {$message}\n");
    }
}

$root = dirname(__DIR__);
$engine = new AuditEngine();

echo "Running wp-hardening-audit test suite...\n";

// 1. Insecure fixture should detect every major vulnerability class
$bad = $engine->audit($root . '/examples/insecure-site');
$badRules = array_map(static fn ($f): string => $f->ruleId, $bad->findings);
assertTrue($bad->overallScore < 50, 'insecure-site scores below 50 (got ' . $bad->overallScore . ')');
foreach ([
    'wp-debug-enabled',
    'wp-debug-display',
    'wp-unfiltered-uploads',
    'wp-savequeries-enabled',
    'wp-file-edit-allowed',
    'wp-force-ssl-admin',
    'wp-default-table-prefix',
    'wp-weak-salts',
    'wp-sql-injection-wpdb',
    'wp-xss-unescaped-superglobal',
    'wp-unsafe-unserialize',
    'wp-sslverify-disabled',
    'wp-query-posts-perf',
    'wp-missing-abspath-guard',
    'wp-ajax-missing-nonce',
    'wp-cache-bust-time',
    'wp-exposed-debug-log',
    'wp-htaccess-directory-listing',
    'wp-uploads-missing-htaccess',
] as $expected) {
    assertTrue(in_array($expected, $badRules, true), "detected rule {$expected}");
}

// 2. Hardened fixture should achieve 100/100 A+ with 0 findings
$good = $engine->audit($root . '/examples/hardened-site');
assertTrue($good->overallScore === 100 && $good->grade === 'A+', 'hardened-site achieves 100 A+ (got ' . $good->overallScore . ')');
assertTrue(count($good->findings) === 0, 'hardened-site produces zero findings');

// 3. Severity filter works
$critOnly = $engine->audit($root . '/examples/insecure-site', 'critical');
$allCrit = array_reduce($critOnly->findings, static fn (bool $acc, $f): bool => $acc && $f->severity === 'critical', true);
assertTrue($allCrit && count($critOnly->findings) >= 4, 'min-severity=critical returns only critical findings');

// 4. Formatters produce valid outputs
$json = (new JsonFormatter())->format($bad);
$decodedJson = json_decode($json, true);
assertTrue(is_array($decodedJson) && $decodedJson['tool'] === 'wp-hardening-audit', 'JsonFormatter emits valid JSON');

$sarif = (new SarifFormatter())->format($bad);
$decodedSarif = json_decode($sarif, true);
assertTrue(is_array($decodedSarif) && $decodedSarif['version'] === '2.1.0' && count($decodedSarif['runs'][0]['results']) > 0, 'SarifFormatter emits valid SARIF 2.1.0');

$md = (new MarkdownFormatter())->format($bad);
assertTrue(str_contains($md, '# WordPress Hardening Audit Report'), 'MarkdownFormatter emits heading');

$gh = (new GitHubFormatter())->format($bad);
assertTrue(str_contains($gh, '::error file='), 'GitHubFormatter emits workflow annotations');

// 5. Scorer grades accurately
assertTrue(Scorer::letterGrade(96) === 'A+' && Scorer::letterGrade(82) === 'B' && Scorer::letterGrade(40) === 'F', 'Scorer letter grades accurate');

// 6. CLI integration exit codes
$bin = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($root . '/bin/wp-hardening-audit');
exec($bin . ' --strict ' . escapeshellarg($root . '/examples/hardened-site'), $outGood, $codeGood);
assertTrue($codeGood === 0, 'CLI exits 0 on hardened-site with --strict');

exec($bin . ' ' . escapeshellarg($root . '/examples/insecure-site'), $outBad, $codeBad);
assertTrue($codeBad === 1, 'CLI exits 1 on insecure-site');

exec($bin . ' demo --format sarif', $outDemo, $codeDemo);
assertTrue($codeDemo === 0 && str_contains(implode("\n", $outDemo), '"2.1.0"'), 'CLI demo --format sarif exits 0');

echo "\nResults: {$passed} passed, {$failed} failed.\n";
exit($failed === 0 ? 0 : 1);
