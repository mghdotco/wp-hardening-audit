<?php

declare(strict_types=1);

namespace Mgh\WpHardening;

use Mgh\WpHardening\Model\Finding;
use Mgh\WpHardening\Model\Report;
use Mgh\WpHardening\Scanner\ExposureScanner;
use Mgh\WpHardening\Scanner\FileCollector;
use Mgh\WpHardening\Scanner\HtaccessScanner;
use Mgh\WpHardening\Scanner\PluginThemeScanner;
use Mgh\WpHardening\Scanner\ScannerInterface;
use Mgh\WpHardening\Scanner\WpConfigScanner;
use Mgh\WpHardening\Scorer\Scorer;

final class AuditEngine
{
    public const VERSION = '1.0.0';

    /** @var list<ScannerInterface> */
    private array $scanners;
    private FileCollector $collector;
    private Scorer $scorer;

    /**
     * @param list<ScannerInterface>|null $scanners
     */
    public function __construct(?array $scanners = null)
    {
        $this->collector = new FileCollector();
        $this->scorer = new Scorer();
        $this->scanners = $scanners ?? [
            new WpConfigScanner(),
            new PluginThemeScanner(),
            new ExposureScanner(),
            new HtaccessScanner(),
        ];
    }

    public function audit(string $rootDir, string $minSeverity = 'low'): Report
    {
        $files = $this->collector->collect($rootDir);
        $findings = [];
        foreach ($this->scanners as $scanner) {
            foreach ($scanner->scan($rootDir, $files) as $finding) {
                $findings[] = $finding;
            }
        }

        $minRank = Finding::severityRank($minSeverity);
        $filtered = array_values(array_filter(
            $findings,
            static fn (Finding $f): bool => Finding::severityRank($f->severity) <= $minRank
        ));

        usort($filtered, static function (Finding $a, Finding $b): int {
            $sev = Finding::severityRank($a->severity) <=> Finding::severityRank($b->severity);
            if ($sev !== 0) {
                return $sev;
            }
            $file = strcmp($a->file, $b->file);
            return $file !== 0 ? $file : ($a->line <=> $b->line);
        });

        $scoreData = $this->scorer->score($filtered);

        return new Report(
            'wp-hardening-audit',
            self::VERSION,
            $rootDir,
            gmdate('c'),
            count($files),
            $scoreData['overall'],
            $scoreData['grade'],
            $scoreData['categories'],
            $scoreData['severities'],
            $filtered
        );
    }
}
