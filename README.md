# WP Shield – WordPress Security Plugin

WP Shield is a custom WordPress security plugin developed to improve website login security through IP-based login protection, automatic lockouts and security event logging.

The plugin helps protect WordPress websites against repeated failed login attempts and provides administrators with visibility into suspicious login activity.

## Features

### 1. Login Protection
- Tracks failed WordPress login attempts.
- Allows a maximum of 5 failed attempts before triggering a lockout.
- Identifies visitors using their IP addresses.

### 2. Automatic IP Lockout
- Blocks an IP address for 30 minutes after reaching the failed login attempt limit.
- Automatically escalates lockout duration when repeated lockouts occur.

### 3. Progressive Lockout System

The plugin uses a progressive IP-based lockout mechanism:

| Lockout count | Lockout duration |
|---|---|
| 1st | 30 minutes |
| 2nd | 30 minutes |
| 3rd–5th | 5 hours |
| 6th | 48 hours |

The extended lockout history expires after 30 days of inactivity. A successful login resets the login attempt counters and lockout history.

### 4. Manual IP Blocking
- Administrators can manually block IP addresses.
- Manually blocked IP addresses are prevented from logging in.

### 5. Security Event Logging
- Records failed login attempts and lockout events.
- Stores security events in a custom WordPress database table.
- Provides administrators with a way to review recorded security activity.

### 6. Admin Dashboard
- Provides an administrative interface for managing security information.
- Displays recorded security events.
- Supports reviewing IP-related login activity.

### 7. Admin Dashboard Screenshot

![alt text](./screenshots/dashboard.png)

### 8. Security Logs Screenshot
![alt text](./screenshots/security_logs.png)

## Technologies Used

- PHP
- WordPress
- MySQL
- WordPress Hooks and Filters
- WordPress Transients API
- HTML
- CSS
- JavaScript (if applicable)

## Installation

1. Download or clone this repository.
2. Copy the `wp-shield` folder into:

   `wp-content/plugins/`

3. Log in to your WordPress administration dashboard.
4. Navigate to **Plugins → Installed Plugins**.
5. Find WP Shield and click **Activate**.
6. Access the plugin's admin menu to review its security features.

## How It Works

WP Shield uses WordPress authentication hooks to monitor login activity.

- The `wp_login_failed` action records failed login attempts.
- The `authenticate` filter checks whether an IP address is currently blocked before allowing authentication to continue.
- WordPress Transients API stores temporary failed-attempt counters and lockout information.
- A custom database table stores security event logs and manually blocked IP addresses.

## Project Status

Developed as a custom WordPress security plugin. Features are implemented and tested in a local WordPress development environment.

## Disclaimer

WP Shield is a custom security project and should be thoroughly tested in a staging environment before being deployed on a production website.

It is intended to provide an additional layer of login protection and should be used alongside other WordPress security best practices.

## Author

Developed as a WordPress security and hardening project.