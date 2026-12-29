<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Formatter;

use Mgh\WpHardening\Model\Report;

final class GitHubFormatter
{
    public function format(Report $report): string
    {
        $lines = [];
        foreach ($report->findings as $f) {
            $level = match (strtolower($f->severity)) {
                'critical', 'high' => 'error',
                'medium' => 'warning',
                default => 'notice',
            };
            $file = str_replace(['%', "\r", "\n", ':', ','], ['%25', '%0D', '%0A', '%3A', '%2C'], $f->file);
            $msg = str_replace(['%', "\r", "\n"], ['%25', '%0D', '%0A'], "[{$f->ruleId}] {$f->title} — {$f->recommendation}");
            $lines[] = "::{$level} file={$file},line={$f->line}::{$msg}";
        }
        return implode("\n", $lines);
    }
}
