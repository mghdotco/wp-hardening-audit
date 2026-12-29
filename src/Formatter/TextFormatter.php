<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Formatter;

use Mgh\WpHardening\Model\Report;

final class TextFormatter
{
    public function format(Report $report): string
    {
        $lines = [
            "{$report->tool} v{$report->version}",
            "Target: {$report->target} | Files scanned: {$report->filesScanned}",
            sprintf(
                'Score: %d/100 (%s) | config:%d  security:%d  exposure:%d  performance:%d',
                $report->overallScore,
                $report->grade,
                $report->categoryScores['config'] ?? 100,
                $report->categoryScores['security'] ?? 100,
                $report->categoryScores['exposure'] ?? 100,
                $report->categoryScores['performance'] ?? 100
            ),
            sprintf(
                'Findings: %d total (%d critical, %d high, %d medium, %d low)',
                count($report->findings),
                $report->severityCounts['critical'] ?? 0,
                $report->severityCounts['high'] ?? 0,
                $report->severityCounts['medium'] ?? 0,
                $report->severityCounts['low'] ?? 0
            ),
        ];

        if ($report->findings !== []) {
            $lines[] = '';
            foreach ($report->findings as $f) {
                $sev = strtoupper(str_pad($f->severity, 8));
                $lines[] = "  [{$sev}] {$f->file}:{$f->line} — {$f->title} [{$f->ruleId}]";
                $lines[] = "             fix: {$f->recommendation}";
            }
        }

        $lines[] = '';
        $lines[] = 'Built by MGH.CO — https://mghdotco.ir';
        return implode("\n", $lines);
    }
}
