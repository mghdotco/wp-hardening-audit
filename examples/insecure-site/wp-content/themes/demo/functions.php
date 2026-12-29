<?php
// Intentionally vulnerable theme functions.php fixture (for static scanning only).
add_action('wp_ajax_nopriv_demo_lookup', function () {
    global $wpdb;
    $id = $_GET['id'];
    echo $_GET['label'];
    $rows = $wpdb->get_results("SELECT * FROM wp_posts WHERE ID = $id");
    $data = unserialize($_POST['payload']);
    $res = wp_remote_get('https://example.com', ['sslverify' => false]);
    query_posts('posts_per_page=50');
    wp_enqueue_script('demo-app', '/app.js', [], time(), false);
    return [$rows, $data, $res];
});
