<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Scorer;

use Mgh\WpHardening\Model\Finding;

final class Scorer
{
    private const WEIGHTS = [
        'config' => 0.30,
        'security' => 0.35,
        'exposure' => 0.25,
        'performance' => 0.10,
    ];

    /**
     * @param list<Finding> $findings
     * @return array{overall: int, grade: string, categories: array<string, int>, severities: array<string, int>}
     */
    public function score(array $findings): array
    {
        $penalties = [
            'config' => 0.0,
            'security' => 0.0,
            'exposure' => 0.0,
            'performance' => 0.0,
        ];
        $severities = [
            'critical' => 0,
            'high' => 0,
            'medium' => 0,
            'low' => 0,
            'info' => 0,
        ];
        $ruleHits = [];

        foreach ($findings as $finding) {
            $sev = strtolower($finding->severity);
            $severities[$sev] = ($severities[$sev] ?? 0) + 1;

            $cat = array_key_exists($finding->category, $penalties) ? $finding->category : 'security';
            $key = $cat . ':' . $finding->ruleId;
            $seen = $ruleHits[$key] ?? 0;
            $ruleHits[$key] = $seen + 1;

            $factor = $seen === 0 ? 1.0 : (0.35 / $seen);
            $penalties[$cat] += $finding->impact * $factor;
        }

        $categories = [];
        $weighted = 0.0;
        foreach (self::WEIGHTS as $cat => $weight) {
            $catScore = (int) round(max(0.0, min(100.0, 100.0 - $penalties[$cat])));
            $categories[$cat] = $catScore;
            $weighted += $catScore * $weight;
        }

        $overall = (int) round(max(0.0, min(100.0, $weighted)));

        return [
            'overall' => $overall,
            'grade' => self::letterGrade($overall),
            'categories' => $categories,
            'severities' => $severities,
        ];
    }

    public static function letterGrade(int $score): string
    {
        return match (true) {
            $score >= 95 => 'A+',
            $score >= 90 => 'A',
            $score >= 80 => 'B',
            $score >= 70 => 'C',
            $score >= 60 => 'D',
            default => 'F',
        };
    }
}
