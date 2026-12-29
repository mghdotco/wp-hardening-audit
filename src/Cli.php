<?php

declare(strict_types=1);

namespace Mgh\WpHardening;

use Mgh\WpHardening\Formatter\GitHubFormatter;
use Mgh\WpHardening\Formatter\JsonFormatter;
use Mgh\WpHardening\Formatter\MarkdownFormatter;
use Mgh\WpHardening\Formatter\SarifFormatter;
use Mgh\WpHardening\Formatter\TextFormatter;

final class Cli
{
    /**
     * @param list<string> $argv
     */
    public function run(array $argv): int
    {
        $args = array_slice($argv, 1);
        if ($args === [] || in_array('-h', $args, true) || in_array('--help', $args, true)) {
            $this->printHelp();
            return 0;
        }
        if (in_array('-v', $args, true) || in_array('--version', $args, true)) {
            echo AuditEngine::VERSION . "\n";
            return 0;
        }

        $command = 'scan';
        if (in_array($args[0], ['scan', 'demo'], true)) {
            $command = array_shift($args);
        }

        $format = 'text';
        $minSeverity = 'low';
        $failBelow = -1;
        $strict = false;
        $outPath = null;
        $target = null;

        for ($i = 0; $i < count($args); $i++) {
            $a = $args[$i];
            if ($a === '--format') {
                $format = strtolower((string) ($args[++$i] ?? ''));
            } elseif ($a === '--min-severity') {
                $minSeverity = strtolower((string) ($args[++$i] ?? 'low'));
            } elseif ($a === '--fail-below') {
                $failBelow = (int) ($args[++$i] ?? -1);
            } elseif ($a === '--out') {
                $outPath = (string) ($args[++$i] ?? '');
            } elseif ($a === '--strict') {
                $strict = true;
            } elseif (str_starts_with($a, '-')) {
                fwrite(STDERR, "Error: Unknown option {$a}\n");
                return 2;
            } else {
                $target = $a;
            }
        }

        if (!in_array($format, ['text', 'json', 'markdown', 'md', 'github', 'sarif'], true)) {
            fwrite(STDERR, "Error: Invalid --format '{$format}' (expected text, json, markdown, github, sarif)\n");
            return 2;
        }

        if ($command === 'demo') {
            $target = dirname(__DIR__) . '/examples/insecure-site';
        }
        if ($target === null || $target === '') {
            fwrite(STDERR, "Error: Please provide a WordPress directory to scan.\n");
            return 2;
        }

        try {
            $engine = new AuditEngine();
            $report = $engine->audit($target, $minSeverity);
        } catch (\Throwable $e) {
            fwrite(STDERR, 'Error: ' . $e->getMessage() . "\n");
            return 2;
        }

        $rendered = match ($format) {
            'json' => (new JsonFormatter())->format($report),
            'markdown', 'md' => (new MarkdownFormatter())->format($report),
            'github' => (new GitHubFormatter())->format($report),
            'sarif' => (new SarifFormatter())->format($report),
            default => (new TextFormatter())->format($report),
        };

        if ($outPath !== null && $outPath !== '') {
            $dir = dirname($outPath);
            if (!is_dir($dir)) {
                mkdir($dir, 0755, true);
            }
            file_put_contents($outPath, $rendered . "\n");
            fwrite(STDERR, "Wrote {$format} report to {$outPath} (Score: {$report->overallScore}/100 {$report->grade})\n");
        } else {
            echo $rendered . "\n";
        }

        if ($command === 'demo') {
            return 0;
        }
        if ($failBelow >= 0 && $report->overallScore < $failBelow) {
            return 1;
        }
        if ($strict && count($report->findings) > 0) {
            return 1;
        }
        return (($report->severityCounts['critical'] ?? 0) > 0 || ($report->severityCounts['high'] ?? 0) > 0) ? 1 : 0;
    }

    private function printHelp(): void
    {
        $v = AuditEngine::VERSION;
        echo <<<TXT
wp-hardening-audit v{$v}
Zero-dependency PHP 8.1+ static security, wp-config, and performance hardening auditor for WordPress.

Usage:
  wp-hardening-audit [scan] [options] <wordpress-dir>
  wp-hardening-audit demo [--format <text|json|markdown|github|sarif>]

Options:
  --format <text|json|markdown|github|sarif>  Output format (default: text)
  --min-severity <critical|high|medium|low>   Filter minimum severity (default: low)
  --fail-below <score>                        Exit 1 if overall score is below threshold
  --strict                                    Exit 1 on any finding
  --out <file>                                Write report to file instead of stdout
  -h, --help                                  Show help
  -v, --version                               Show version

Built by MGH.CO — https://mghdotco.ir

TXT;
    }
}
