<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Scanner;

use Mgh\WpHardening\Model\Finding;

interface ScannerInterface
{
    /**
     * Scan collected project files relative to $rootDir.
     *
     * @param list<string> $files Relative file paths (forward-slash normalized).
     * @return list<Finding>
     */
    public function scan(string $rootDir, array $files): array;
}
