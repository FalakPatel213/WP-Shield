<?php
if(!defined('ABSPATH')) {
    exit;
}

function wpshield_log_event($event_type, $username = '') {
    global $wpdb;

    $table_name = $wpdb->prefix.'wpshield_logs';

    $ip = wpshield_get_user_ip();

    $data = array(
        'event_type' => sanitize_text_field($event_type),
        'username' => sanitize_text_field($username),
        'ip_address' => $ip,
        'event_time' => current_time('mysql')
    );

    $wpdb->insert($table_name, $data, array('%s', '%s', '%s', '%s'));
}

function wpshield_log_failed_login($username) {
    wpshield_log_event(
        'failed_login',
        $username
    );
}
add_action('wp_login_failed', 'wpshield_log_failed_login', 20, 1);


function wpshield_log_success_login($username) {
    wpshield_log_event(
        'successful_login',
        $username
    );
}
add_action('wp_login', 'wpshield_log_success_login', 20, 1);