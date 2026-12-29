<?php

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

add_action('wp_enqueue_scripts', static function (): void {
    wp_enqueue_script('clean-theme', get_template_directory_uri() . '/assets/app.js', [], '1.0.0', ['strategy' => 'defer', 'in_footer' => true]);
});
