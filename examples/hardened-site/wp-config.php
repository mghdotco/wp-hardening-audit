<?php
// Hardened production-style wp-config.php fixture.
define('WP_DEBUG', false);
define('WP_DEBUG_DISPLAY', false);
define('DISALLOW_FILE_EDIT', true);
define('FORCE_SSL_ADMIN', true);
define('WP_AUTO_UPDATE_CORE', 'minor');
define('WP_POST_REVISIONS', 5);
define('AUTH_KEY',         'k9F2xP8mQ4vL7nR1wT5yB3cD6hJ0sG8zA2eU4iO6pM9qV1xZ3bN5cK7fH2jL8rT4');
define('SECURE_AUTH_KEY',  'm4V8bN2cX6zL0kJ9hG7fD5sA3pO1iU8yT6rE4wQ2nB9vC7xZ5mL3kJ1hG8fD4sA2');
define('LOGGED_IN_KEY',    'p7O5iU3yT1rE9wQ8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4oP2aS9dF7gH5');
define('NONCE_KEY',        'q2W4eR6tY8uI0oP9lK7jH5gF3dS1aZ8xC6vB4nM2mK0jH8gF6dS4aP2oI9uY7tR5');
define('AUTH_SALT',        'z9X7cV5bN3mK1jH8gF6dS4aQ2wE0rT9yU7iO5pA3sD1fG8hJ6kL4zX2cV9bN7mQ5');
define('SECURE_AUTH_SALT', 'r5T7yU9iO1pA3sD5fG7hJ9kL2zX4cV6bN8mQ0wE2rT4yU6iO8pA1sD3fG5hJ7kL9');
define('LOGGED_IN_SALT',   'a1S3dF5gH7jK9lQ2wE4rT6yU8iO0pZ9xC7vB5nM3kJ1hG8fD6sA4qW2eR9tY7uI5');
define('NONCE_SALT',       'f8G6hJ4kL2zX0cV9bN7mQ5wE3rT1yU8iO6pA4sD2dF9gH7jK5lZ3xC1vB8nM6qW4');
$table_prefix = 'mgh9k_';
