<?php
/** 
 * Plugin Name: WP Shield
 * Description: A WordPress security and hardening plugin with login protection, security monitoring and website hardening checks.
 * Version: 1.0.0
 * Author: Falak Patel
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once plugin_dir_path(__FILE__).'/includes/login-protection.php';
require_once plugin_dir_path(__FILE__).'/includes/database.php';
require_once plugin_dir_path(__FILE__).'/includes/security-logs.php';
require_once plugin_dir_path(__FILE__).'/admin/dashboard.php';

register_activation_hook(
    __FILE__,
    'wpshield_create_logs_table'
);