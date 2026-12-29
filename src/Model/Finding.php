<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Model;

final class Finding
{
    public function __construct(
        public readonly string $ruleId,
        public readonly string $category,
        public readonly string $severity,
        public readonly string $file,
        public readonly int $line,
        public readonly string $title,
        public readonly string $description,
        public readonly string $recommendation,
        public readonly int $impact = 5,
        public readonly string $evidence = '',
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'ruleId' => $this->ruleId,
            'category' => $this->category,
            'severity' => $this->severity,
            'file' => $this->file,
            'line' => $this->line,
            'title' => $this->title,
            'description' => $this->description,
            'recommendation' => $this->recommendation,
            'impact' => $this->impact,
            'evidence' => $this->evidence,
        ];
    }

    public static function severityRank(string $severity): int
    {
        return match (strtolower($severity)) {
            'critical' => 0,
            'high' => 1,
            'medium' => 2,
            'low' => 3,
            default => 4,
        };
    }
}
