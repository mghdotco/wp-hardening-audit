<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Formatter;

use Mgh\WpHardening\Model\Report;

final class JsonFormatter
{
    public function format(Report $report): string
    {
        return (string) json_encode($report->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    }
}
