<?php
if(!defined('ABSPATH')) {
    exit;
}

function wpshield_create_logs_table() {
    global $wpdb;

    $table_name = $wpdb->prefix.'wpshield_logs';

    $charset_collate = $wpdb->get_charset_collate();

    $sql = "CREATE TABLE $table_name (
        id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
        event_type varchar(50) NOT NULL,
        username varchar(100) NOT NULL DEFAULT '',
        ip_address varchar(45) NOT NULL,
        event_time datetime NOT NULL,
        PRIMARY KEY  (id),
        KEY event_type (event_type),
        KEY event_time (event_time)
    ) $charset_collate;";

    require_once ABSPATH.'wp-admin/includes/upgrade.php';

    dbDelta($sql);

    
    $blocked_table = $wpdb->prefix.'wpshield_blocked_ips';

    $blocked_sql = "CREATE TABLE $blocked_table (
        id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
        ip_address varchar(45) NOT NULL,
        blocked_at datetime NOT NULL,
        PRIMARY KEY  (id),
        UNIQUE KEY ip_address (ip_address)
    ) $charset_collate;";

    dbDelta($blocked_sql);

}