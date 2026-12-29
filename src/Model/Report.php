<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Model;

final class Report
{
    /**
     * @param list<Finding> $findings
     * @param array<string, int> $categoryScores
     * @param array<string, int> $severityCounts
     */
    public function __construct(
        public readonly string $tool,
        public readonly string $version,
        public readonly string $target,
        public readonly string $generatedAt,
        public readonly int $filesScanned,
        public readonly int $overallScore,
        public readonly string $grade,
        public readonly array $categoryScores,
        public readonly array $severityCounts,
        public readonly array $findings,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'tool' => $this->tool,
            'version' => $this->version,
            'target' => $this->target,
            'generatedAt' => $this->generatedAt,
            'filesScanned' => $this->filesScanned,
            'score' => $this->overallScore,
            'grade' => $this->grade,
            'categoryScores' => $this->categoryScores,
            'severityCounts' => $this->severityCounts,
            'totalFindings' => count($this->findings),
            'findings' => array_map(static fn (Finding $f): array => $f->toArray(), $this->findings),
        ];
    }
}
