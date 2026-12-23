<?php

// define('WPSHIELD_MAX_ATTEMPTS', 5);
// define('WPSHIELD_LOCKOUT_TIME', 30 * MINUTE_IN_SECONDS);
// define('WPSHIELD_MAX_LOCKOUT', 3);
// define('WPSHIELD_EXTENDED_LOCKOUT_TIME', 5 * HOUR_IN_SECONDS);
// define('WPSHIELD_MAX_TIME_LOCKOUT', 6);
// define('WPSHIELD_MAX_LOCKOUT_TIME', 48 * HOUR_IN_SECONDS);
// define('WPSHIELD_ATTEMPT_HISTORY_TIME', 30 * DAY_IN_SECONDS);

define('WPSHIELD_MAX_ATTEMPTS', 5);
define('WPSHIELD_LOCKOUT_TIME', MINUTE_IN_SECONDS);
define('WPSHIELD_MAX_LOCKOUT', 3);
define('WPSHIELD_EXTENDED_LOCKOUT_TIME', 2 * MINUTE_IN_SECONDS);
define('WPSHIELD_MAX_TIME_LOCKOUT', 6);
define('WPSHIELD_MAX_LOCKOUT_TIME', 3 * MINUTE_IN_SECONDS);
define('WPSHIELD_ATTEMPT_HISTORY_TIME', 10 * MINUTE_IN_SECONDS);


function wpshield_get_user_ip() {

    if (!empty($_SERVER['REMOTE_ADDR'])) {

        $ip = sanitize_text_field(
            wp_unslash($_SERVER['REMOTE_ADDR'])
        );

        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            return $ip;
        }
    }

    return 'unknown';
}


function wpshield_get_attempt_key() {

    $ip = wpshield_get_user_ip();

    return 'wpshield_attempts_' . hash('sha256', $ip);
}

function wpshield_get_lockout_key() {

    $ip = wpshield_get_user_ip();

    return 'wpshield_lockout_' . hash('sha256', $ip);
}

function wpshield_get_extended_attempt_key() {
    
    $ip = wpshield_get_user_ip();

    return 'wpshield_extended_attempts_'.hash('sha256', $ip);
}

function wpshield_get_extended_lockout_key() {
    $ip = wpshield_get_user_ip();

    return 'wpshield_extended_lockout_'.hash('sha256', $ip);
}


function wpshield_record_failed_attempt($username) {

    $ip = wpshield_get_user_ip();

    if ($ip === 'unknown') {
        return;
    }

    global $wpdb;

    $blocked_table = $wpdb->prefix.'wpshield_blocked_ips';

    $manually_blocked = $wpdb->get_var(
        $wpdb->prepare(
            "SELECT id FROM $blocked_table WHERE ip_address = %s LIMIT 1",
            $ip
        )
    );

    if ($manually_blocked) {
        
        return new WP_Error(
            'wpshield_manual_blocked',
            'YOur IP address is Permenently blocked by the website.'
        );
    }

    $lockout_key = wpshield_get_lockout_key();
    $attempt_key = wpshield_get_attempt_key();
    $extended_lockout_key = wpshield_get_extended_lockout_key();
    $extended_attempt_key = wpshield_get_extended_attempt_key();

    if (
        get_transient($lockout_key) !== false ||
        get_transient($extended_lockout_key) !== false
    ) {

        return;

    }

    $attempts = (int) get_transient($attempt_key);

    $attempts++;

    set_transient(
        $attempt_key,
        $attempts,
        WPSHIELD_LOCKOUT_TIME
    );

    if ($attempts >= WPSHIELD_MAX_ATTEMPTS) {

        $extended_attempts = (int) get_transient($extended_attempt_key);

        $extended_attempts ++;

        set_transient(
            $extended_attempt_key,
            $extended_attempts,
            WPSHIELD_ATTEMPT_HISTORY_TIME
        );

        if ($extended_attempts >= WPSHIELD_MAX_TIME_LOCKOUT) {

            set_transient(
                $extended_lockout_key,
                true,
                WPSHIELD_MAX_LOCKOUT_TIME
            );
            
            wpshield_log_event(
                'login_max_blocked',
                $username
            );

            set_transient(
                $extended_attempt_key,
                0,
                WPSHIELD_MAX_LOCKOUT_TIME
            );

            delete_transient($attempt_key);
                
        } else if ($extended_attempts >= WPSHIELD_MAX_LOCKOUT) {

            set_transient(
                $extended_lockout_key,
                true,
                WPSHIELD_EXTENDED_LOCKOUT_TIME
            );

            wpshield_log_event(
                'login_extended_blocked',
                $username
            );

            delete_transient($attempt_key);

        } else {

            set_transient(
                $lockout_key,
                true,
                WPSHIELD_LOCKOUT_TIME
            );  
            
            wpshield_log_event(
                'ip_locked',
                $username
            );
        }

    }
}

add_action(
    'wp_login_failed',
    'wpshield_record_failed_attempt',
    10,
    1
);


function wpshield_check_login_lockout($user, $username, $password) {

    $ip = wpshield_get_user_ip();

    if ($ip === 'unknown') {
        return $user;
    }

    global $wpdb;

    $blocked_table = $wpdb->prefix.'wpshield_blocked_ips';

    $manually_blocked = $wpdb->get_var(
        $wpdb->prepare(
            "SELECT id FROM $blocked_table WHERE ip_address = %s LIMIT 1",
            $ip
        )
    );

    if ($manually_blocked) {
        
        return new WP_Error(
            'wpshield_manual_blocked',
            'YOur IP address is Permenently blocked by the website.'
        );
    }

    $lockout_key = wpshield_get_lockout_key();
    $extended_lockout_key = wpshield_get_extended_lockout_key();

    if (get_transient($extended_lockout_key) !== false) {

        wpshield_log_event(
            'login_extended_blocked',
            $username
        );

        return new WP_Error(
            'wpshield_extended_locked',
            'Too many blocked attempts. Please try again later.'
        );
    }

    if (get_transient($lockout_key) !== false) {

        wpshield_log_event(
            'login_blocked',
            $username
        );

        return new WP_Error(
            'wpshield_locked',
            'Too many failed login attempts. Please try again after 30 minutes.'
        );
    }

    return $user;


}

add_filter(
    'authenticate',
    'wpshield_check_login_lockout',
    30,
    3
);

function wpshield_reset_login_attempts($username, $user) {

    delete_transient(wpshield_get_attempt_key());

    delete_transient(wpshield_get_lockout_key());

    delete_transient(wpshield_get_extended_lockout_key());

    delete_transient(wpshield_get_extended_attempt_key());

}

add_action(
    'wp_login',
    'wpshield_reset_login_attempts',
    10,
    2
);