<?php

declare(strict_types=1);

namespace Mgh\WpHardening\Scanner;

use FilesystemIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class FileCollector
{
    private const IGNORED_DIRS = [
        '.git',
        'node_modules',
        'vendor',
        'cache',
        '.idea',
        '.vscode',
    ];

    /**
     * Collect relative file paths safely inside $rootDir (skipping symlinks and ignored dirs).
     *
     * @return list<string>
     */
    public function collect(string $rootDir, int $maxFiles = 5000): array
    {
        $realRoot = realpath($rootDir);
        if ($realRoot === false || !is_dir($realRoot)) {
            throw new \InvalidArgumentException("Target directory does not exist: {$rootDir}");
        }

        $files = [];
        $dirIter = new RecursiveDirectoryIterator(
            $realRoot,
            FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
        );
        $filterIter = new \RecursiveCallbackFilterIterator(
            $dirIter,
            static function (SplFileInfo $current): bool {
                if ($current->isLink()) {
                    return false;
                }
                if ($current->isDir()) {
                    return !in_array($current->getFilename(), self::IGNORED_DIRS, true);
                }
                return true;
            }
        );

        $iterator = new RecursiveIteratorIterator($filterIter);
        $prefixLen = strlen($realRoot) + 1;

        /** @var SplFileInfo $info */
        foreach ($iterator as $info) {
            if (!$info->isFile()) {
                continue;
            }
            $realPath = $info->getPathname();
            $relative = str_replace('\\', '/', substr($realPath, $prefixLen));
            $files[] = $relative;
            if (count($files) >= $maxFiles) {
                break;
            }
        }

        sort($files);
        return $files;
    }
}
