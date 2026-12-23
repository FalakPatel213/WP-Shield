<?php
if(!defined('ABSPATH')) {
    exit;
}

function wpshield_register_admin_menu() {

    add_menu_page(
        'WP Shield',
        'WP Shield',
        'manage_options',
        'wp-shield',
        'wpshield_dashboard_page',
        'dashicons-shield',
        30
    );
}

add_action(
    'admin_menu',
    'wpshield_register_admin_menu'
);

function wpshield_dashboard_page($username) {
    if (!current_user_can('manage_options')) {
        wp_die('You do not have permission to access this page.');
    }

    global $wpdb;

    if (isset($_POST['wpshield_block_ip'])) {
        if (
            !isset($_POST['wpshield_block_nonce']) ||
            !wp_verify_nonce(
                sanitize_text_field(wp_unslash(($_POST['wpshield_block_nonce']))),
                'wpshield_block_ip'
            )
        ) {
            wp_die('Security varification failed');
        }

        $ip = isset($_POST['wpshield_block_ip']) ? sanitize_text_field(wp_unslash($_POST['wpshield_ip'])) : '';

        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            $blocked_table = $wpdb->prefix.'wpshield_blocked_ips';

            $existing_ip = $wpdb->get_var(
                $wpdb->prepare(
                    'SELECT id FROM $blocked_table WHERE ip_address = %s', $ip
                )
            );

            if ($existing_ip) {
                echo '<div class="notice notice-warning"><p>This IP address is already Blocked.</p></div>';
            } else {
                $wpdb->insert(
                    $blocked_table,
                    array(
                        'ip_address' => $ip,
                        'blocked_at' => current_time('mysql')
                    ),
                    array('%s', "%s")
                );

                echo '<div class="notice notice-success"><p>IP address bloked successfully.</p></div>';

            }
        } else {

            echo '<div class="notice notice-warning"><p>Please enter a valid IP address.</p></div>';

        }

        wpshield_log_event(
            'manual_blocked_ip',
            'admin'
        );
    }

    if (isset($_POST['wpshield_delete_ip'])) {
        if (
            !isset($_POST['wpshield_delete_nonce']) ||
            !wp_verify_nonce(
                sanitize_text_field(wp_unslash(($_POST['wpshield_delete_nonce']))),
                'wpshield_delete_ip'
            )
        ) {
            wp_die('Security varification failed');
        }

        $ip_id = isset($_POST['wpshield_delete_ip']) ? absint($_POST['blocked_ip_id']) : 0;

        if ($ip_id > 0) {
            $blocked_table = $wpdb->prefix.'wpshield_blocked_ips';

            $wpdb->delete(
                $blocked_table,
                array('id' => $ip_id),
                array('%d')
            );

            echo '<div class="notice notice-success"><p>IP address unblocked successfully.</p></div>';
        }

        wpshield_log_event(
            'manual_remove_ip',
            'admin'
        );
    
    }


    $table_name = $wpdb->prefix.'wpshield_logs';

    $logs = $wpdb->get_results(
        "SELECT * FROM $table_name
        ORDER BY event_time DESC
        LIMIT 100"
    );

    $total_events = $wpdb->get_var(
        "SELECT COUNT(*) FROM $table_name"
    );

    $failed_logins = $wpdb->get_var(
        "SELECT COUNT(*) FROM $table_name
        WHERE event_type = 'failed_login'"
    );

    $success_logins = $wpdb->get_var(
        "SELECT COUNT(*) FROM $table_name
        WHERE event_type = 'successful_login'"
    );

    $blocked_events = $wpdb->get_var(
        "SELECT COUNT(*) FROM $table_name
        WHERE event_type = 'login_blocked'"
    );

    $manually_blocked_events = $wpdb->get_var(
        "SELECT COUNT(*) FROM $table_name
        WHERE event_type = 'manual_blocked_ip'"
    );

    if ($manually_blocked_events > 0 || $blocked_events > 0) {
        $security_status = 'Suspicious Activity Detected';
        $status_color = '#d63638';
    } elseif ($failed_logins > 0) {
        $security_status = 'Activity Needs Attention';
        $status_color = '#dba617';
    } else {
        $security_status = 'No Suspicious Activity';
        $status_color = '#00a32a';
    }

    $blocked_table = $wpdb->prefix.'wpshield_blocked_ips';

    $blocked_ips = $wpdb->get_results(
        "SELECT * FROM $blocked_table
        ORDER BY blocked_at DESC"
    );
    

    ?>
    <div>
        
        <h1>WP Shield Dashboard</h1>

        <h2>Security Overview</h2>

        <div class="card" style="margin: 15px 0; padding: 15px;">
            <h3>Website Security Status</h3>

            <h2 style="color: <?php echo esc_attr($status_color); ?>;">
                <?php echo esc_html($security_status); ?>
            </h2>
        </div>

        <div style="
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 20px 0;
        ">

            <div class="card">
                <h3>Total Security Events</h3>
                <h1><?php echo esc_html($total_events); ?></h1>
            </div>

            <div class="card">
                <h3>Failed Logins</h3>
                <h1><?php echo esc_html($failed_logins); ?></h1>
            </div>

            <div class="card">
                <h3>Successful Logins</h3>
                <h1><?php echo esc_html($success_logins); ?></h1>
            </div>

            <div class="card">
                <h3>Blocked Attempts</h3>
                <h1><?php echo esc_html($blocked_events); ?></h1>
            </div>

            <div class="card">
                <h3>Permenently Blocked Attempts</h3>
                <h1><?php echo esc_html($manually_blocked_events); ?></h1>
            </div>

        </div>

        <h2>Block IP Address</h2>

        <form method="post">

            <?php wp_nonce_field('wpshield_block_ip', 'wpshield_block_nonce'); ?>

            <input
                type="text"
                name="wpshield_ip"
                placeholder="Enter IP address"
                required
            >

            <button type="submit" name="wpshield_block_ip">
                Block IP
            </button>

        </form>

        <h2>Permenently Blocked IP addresses.</h2>

        <table class='widefat striped'>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>IP Address</th>
                    <th>Blocked At</th>
                    <th>Delete</th>
                </tr>
            </thead>
            <tbody>
                <?php if (!empty($blocked_ips)) : ?>

                    <?php foreach ($blocked_ips as $blocked_ip) : ?>

                        <tr>
                            <td><?php echo esc_html($blocked_ip->id); ?></td>
                            <td><?php echo esc_html($blocked_ip->ip_address); ?></td>
                            <td><?php echo esc_html($blocked_ip->blocked_at); ?></td>
                            <td>
                                <form method="post">
                                    <?php wp_nonce_field('wpshield_delete_ip', 'wpshield_delete_nonce'); ?>

                                    <input type="hidden" name="blocked_ip_id" value="<?php echo esc_attr($blocked_ip->id) ?>">

                                    <button type="submit" name="wpshield_delete_ip" class="button button-secondary">Delete</button>
                                </form>
                            </td>
                        </tr>

                    <?php endforeach; ?>
                
                <?php else : ?>

                    <tr>
                        <td colspan='4'>No Blocked IP address.</td>
                    </tr>
                
                <?php endif; ?>

            </tbody>

        </table>

        <h2>Recent Security Logs</h2>

        <table class='widefat striped'>

            <thead>
                <tr>
                    <th>ID</th>
                    <th>Event Type</th>
                    <th>Username</th>
                    <th>IP Address</th>
                    <th>Event Time</th>
                </tr>
            </thead>

            <tbody>

            <?php if(!empty($logs)) : ?>

                <?php foreach ($logs as $log) : ?>

                    <tr>
                        <td><?php echo esc_html($log->id); ?></td>
                        <td>
                            <?php
                            $event_names = array(
                                'failed_login'       => 'Failed Login',
                                'successful_login'   => 'Successful Login',
                                'login_blocked'      => 'Temporary IP Lockout',
                                'login_extended_blocked' => '5-Hour IP Lockout',
                                'login_max_blocked' => '48-Hour IP Lockout',
                                'ip_locked'          => 'IP Locked',
                                'manual_ip_blocked'  => 'Manually Blocked IP',
                                'manual_blocked_ip'  => 'IP Manually Blocked',
                                'manual_remove_ip'   => 'IP Unblocked'
                            );

                            echo esc_html(
                                $event_names[$log->event_type] ?? $log->event_type
                            );
                            ?>  
                        </td>
                        <td><?php echo esc_html($log->username); ?></td>
                        <td><?php echo esc_html($log->ip_address); ?></td>
                        <td><?php echo esc_html($log->event_time); ?></td>
                    </tr>

                <?php endforeach; ?>

            <?php else : ?>
                <tr colspan='5'>
                    <td>No Security Log Found.</td>
                </tr>
            
            <?php endif; ?>
            </tbody>

        </table>
    </div>

    <?php

}