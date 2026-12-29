<?php
// Example intentionally insecure wp-config.php for demo and automated testing.
define('WP_DEBUG', true);
define('WP_DEBUG_DISPLAY', true);
define('ALLOW_UNFILTERED_UPLOADS', true);
define('SAVEQUERIES', true);
define('WP_AUTO_UPDATE_CORE', false);
define('AUTH_KEY', 'put your unique phrase here');
define('SECURE_AUTH_KEY', 'short');
$table_prefix = 'wp_';
