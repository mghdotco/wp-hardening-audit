<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Formatter;

use Mgh\WpHardening\Model\Report;

final class SarifFormatter
{
    public function format(Report $report): string
    {
        $rules = [];
        $seen = [];
        $results = [];

        foreach ($report->findings as $f) {
            $level = match (strtolower($f->severity)) {
                'critical', 'high' => 'error',
                'medium' => 'warning',
                default => 'note',
            };
            if (!isset($seen[$f->ruleId])) {
                $seen[$f->ruleId] = true;
                $rules[] = [
                    'id' => $f->ruleId,
                    'shortDescription' => ['text' => $f->title],
                    'fullDescription' => ['text' => $f->description],
                    'help' => ['text' => $f->recommendation],
                    'defaultConfiguration' => ['level' => $level],
                    'properties' => ['tags' => ['wordpress', 'security', $f->category]],
                ];
            }
            $results[] = [
                'ruleId' => $f->ruleId,
                'level' => $level,
                'message' => ['text' => "{$f->title} — {$f->description} Fix: {$f->recommendation}"],
                'locations' => [
                    [
                        'physicalLocation' => [
                            'artifactLocation' => ['uri' => $f->file],
                            'region' => ['startLine' => max(1, $f->line)],
                        ],
                    ],
                ],
            ];
        }

        $payload = [
            '$schema' => 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [
                [
                    'tool' => [
                        'driver' => [
                            'name' => $report->tool,
                            'version' => $report->version,
                            'informationUri' => 'https://mghdotco.ir',
                            'rules' => $rules,
                        ],
                    ],
                    'results' => $results,
                ],
            ],
        ];

        return (string) json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    }
}
