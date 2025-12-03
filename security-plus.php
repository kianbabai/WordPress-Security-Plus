<?php

/**
 * Plugin Name: WordPress Security Hardening
 * Description: Comprehensive security hardening for WordPress - addresses user enumeration, version disclosure, and other vulnerabilities
 * Version: 1.0.0
 * Author: kian babaabady
 * Author URI: https://kianbabaabady.ir
 * Requires at least: 5.0
 * Tested up to: 6.4
 * Requires PHP: 7.2
 * License: GPL v2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: wp-security-hardening
 * 
 * This is a must-use plugin. Place this file in wp-content/mu-plugins/
 */

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

class WP_Security_Hardening
{

    const LOGIN_ATTEMPT_QUANTITY = 5;
    const LOGIN_ATTEMP_DURATION = 15; //in munites

    public function __construct()
    {
        // Disable user enumeration
        $this->disable_user_enumeration();

        // Hide WordPress version
        $this->hide_wordpress_version();

        // Disable XML-RPC
        $this->disable_xmlrpc();

        // Remove sensitive headers
        $this->remove_sensitive_headers();

        // Disable file editing
        $this->disable_file_editing();

        // Remove version from scripts and styles
        $this->remove_version_from_assets();

        // Limit login attempts
        $this->limit_login_attempts();

        // Disable directory browsing
        $this->disable_directory_browsing();

        // Security headers
        $this->add_security_headers();

        // Disable REST API user enumeration
        $this->disable_rest_api_user_enumeration();

        // Remove RSS feed generator
        $this->remove_rss_generator();

        // Disable RSS feed user enumeration
        $this->disable_rss_user_enumeration();
    }

    /**
     * Disable user enumeration via author archives and REST API
     */
    private function disable_user_enumeration() {
        // Block author archive access (only on actual author archive pages, not comment submissions)
        add_action('template_redirect', function() {
            if (!is_admin() && is_author()) {
                // Allow comment form submissions (they may have 'author' field but aren't author archives)
                if (isset($_POST['comment']) || isset($_POST['submit']) || strpos($_SERVER['REQUEST_URI'], 'wp-comments-post.php') !== false) {
                    return;
                }
                wp_die('Author archives are disabled for security reasons.', 'Forbidden', array('response' => 403));
            }
        }, 1);
        
        // Block author queries via parse_query (but allow comment processing)
        add_action('parse_query', function($query) {
            if (!is_admin() && $query->is_author()) {
                // Don't block if it's a comment submission
                if (isset($_POST['comment']) || isset($_POST['submit']) || strpos($_SERVER['REQUEST_URI'], 'wp-comments-post.php') !== false) {
                    return;
                }
                $query->set_404();
                status_header(404);
            }
        }, 1);
    }

    /**
     * Hide WordPress version from various locations
     */
    private function hide_wordpress_version()
    {
        // Remove version from head
        remove_action('wp_head', 'wp_generator');

        // Remove version from RSS feeds
        add_filter('the_generator', '__return_empty_string');

        // Remove version from scripts and styles
        add_filter('script_loader_src', array($this, 'remove_version_from_url'), 999);
        add_filter('style_loader_src', array($this, 'remove_version_from_url'), 999);
    }

    /**
     * Remove version parameter from URLs
     */
    private function remove_version_from_url($src)
    {
        if (strpos($src, 'ver=')) {
            $src = remove_query_arg('ver', $src);
        }
        return $src;
    }

    /**
     * Disable XML-RPC
     */
    private function disable_xmlrpc()
    {
        // Disable XML-RPC
        add_filter('xmlrpc_enabled', '__return_false');

        // Remove X-Pingback header
        add_filter('wp_headers', function ($headers) {
            unset($headers['X-Pingback']);
            return $headers;
        });

        // Block XML-RPC requests
        if (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) {
            wp_die('XML-RPC is disabled for security reasons.', 'Forbidden', array('response' => 403));
        }
    }

    /**
     * Remove sensitive headers
     */
    private function remove_sensitive_headers()
    {
        add_filter('wp_headers', function ($headers) {
            // Remove server information
            unset($headers['X-Powered-By']);

            return $headers;
        });
    }

    /**
     * Disable file editing in WordPress admin
     */
    private function disable_file_editing()
    {
        if (!defined('DISALLOW_FILE_EDIT')) {
            define('DISALLOW_FILE_EDIT', true);
        }
    }

    /**
     * Remove version from scripts and styles
     * Note: Filters are already added in hide_wordpress_version()
     * This method is kept for backward compatibility but does nothing
     */
    private function remove_version_from_assets()
    {
        // Filters already registered in hide_wordpress_version() method
        // No need to register them again
    }

    /**
     * Limit login attempts
     */
    private function limit_login_attempts()
    {
        add_action('wp_login_failed', array($this, 'track_failed_login'));
        add_filter('authenticate', array($this, 'check_login_attempts'), 30, 3);
    }

    /**
     * Track failed login attempts
     */
    public function track_failed_login($username)
    {
        $ip = $this->get_client_ip();
        $transient_key = 'login_attempts_' . md5($ip . $username);
        $attempts = get_transient($transient_key);

        if ($attempts === false) {
            set_transient($transient_key, 1, self::LOGIN_ATTEMP_DURATION * 60);
        } else {
            $attempts++;
            set_transient($transient_key, $attempts, 900);
        }
    }

    /**
     * Check login attempts before authentication
     */
    public function check_login_attempts($user, $username, $password)
    {
        if (empty($username) || empty($password)) {
            return $user;
        }

        $ip = $this->get_client_ip();
        $transient_key = 'login_attempts_' . md5($ip . $username);
        $attempts = get_transient($transient_key);

        if ($attempts !== false && $attempts >= self::LOGIN_ATTEMPT_QUANTITY) {
            return new WP_Error(
                'too_many_attempts',
                'Too many failed login attempts. Please try again in 15 minutes.',
                array('status' => 429)
            );
        }

        return $user;
    }

    /**
     * Get client IP address
     */
    private function get_client_ip()
    {
        $ip_keys = array(
            'HTTP_CF_CONNECTING_IP', // Cloudflare
            'HTTP_X_REAL_IP',
            'HTTP_X_FORWARDED_FOR',
            'REMOTE_ADDR'
        );

        foreach ($ip_keys as $key) {
            if (!empty($_SERVER[$key])) {
                $ip = $_SERVER[$key];
                if (strpos($ip, ',') !== false) {
                    $ip_parts = explode(',', $ip);
                    $ip = !empty($ip_parts[0]) ? $ip_parts[0] : $ip;
                }
                $ip = trim($ip);
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    return $ip;
                }
            }
        }

        return '0.0.0.0';
    }

    /**
     * Disable directory browsing
     * Note: This only works on Apache servers. For Nginx, configure in server block.
     */
    private function disable_directory_browsing()
    {
        // Only attempt on Apache servers
        if (!function_exists('apache_get_modules') && !isset($_SERVER['SERVER_SOFTWARE'])) {
            return;
        }

        $server_software = isset($_SERVER['SERVER_SOFTWARE']) ? strtolower($_SERVER['SERVER_SOFTWARE']) : '';
        if (strpos($server_software, 'apache') === false && strpos($server_software, 'litespeed') === false) {
            return;
        }

        $htaccess_file = ABSPATH . '.htaccess';

        // Check if file exists and is writable
        if (!file_exists($htaccess_file)) {
            // Try to create it if directory is writable
            if (!is_writable(ABSPATH)) {
                return;
            }
            $htaccess_content = '';
        } else {
            if (!is_writable($htaccess_file)) {
                return;
            }
            $htaccess_content = file_get_contents($htaccess_file);
            if ($htaccess_content === false) {
                return;
            }
        }

        // Only add if not already present
        if (strpos($htaccess_content, 'Options -Indexes') === false) {
            $htaccess_content = "Options -Indexes\n" . $htaccess_content;
            $result = file_put_contents($htaccess_file, $htaccess_content, LOCK_EX);
            if ($result === false) {
                // Silently fail - don't break the site
                return;
            }
        }
    }

    /**
     * Add security headers
     */
    private function add_security_headers()
    {
        add_action('send_headers', function () {
            if (!is_admin()) {
                // X-Content-Type-Options
                header('X-Content-Type-Options: nosniff');

                // X-Frame-Options
                header('X-Frame-Options: SAMEORIGIN');

                // X-XSS-Protection
                header('X-XSS-Protection: 1; mode=block');

                // Referrer-Policy
                header('Referrer-Policy: strict-origin-when-cross-origin');

                // Permissions-Policy
                header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
            }
        });
    }

    /**
     * Disable REST API user enumeration
     */
    private function disable_rest_api_user_enumeration()
    {
        // Remove users endpoint from REST API
        add_filter('rest_endpoints', function ($endpoints) {
            if (isset($endpoints['/wp/v2/users'])) {
                unset($endpoints['/wp/v2/users']);
            }
            if (isset($endpoints['/wp/v2/users/(?P<id>[\d]+)'])) {
                unset($endpoints['/wp/v2/users/(?P<id>[\d]+)']);
            }
            return $endpoints;
        });

        // Block user queries via REST API
        add_filter('rest_prepare_user', '__return_false', 10, 3);
    }

    /**
     * Remove RSS feed generator
     */
    private function remove_rss_generator()
    {
        add_filter('the_generator', '__return_empty_string');
        remove_action('wp_head', 'wp_generator');
    }

    /**
     * Disable RSS feed user enumeration
     */
    private function disable_rss_user_enumeration()
    {
        // Remove author information from RSS feed items
        add_filter('the_author', array($this, 'sanitize_rss_author'), 10, 2);
        add_filter('get_the_author', array($this, 'sanitize_rss_author'), 10, 2);

        // Remove author from RSS feed
        add_filter('the_author_rss', '__return_empty_string');
        add_filter('get_the_author_rss', '__return_empty_string');

        // Remove author email from RSS
        add_filter('the_author_email', array($this, 'sanitize_rss_author_email'));

        // Remove author display name from RSS
        add_filter('the_author_display_name', array($this, 'sanitize_rss_author'), 10, 2);

        // Block author queries in RSS feeds
        add_action('pre_get_posts', array($this, 'block_rss_author_queries'), 1);

        // Remove default author output from feeds
        remove_action('rss2_item', 'rss_enclosure');
        remove_action('atom_entry', 'atom_enclosure');

        // Filter RSS feed output to remove author elements using output buffering
        add_action('template_redirect', array($this, 'intercept_feed_output'), 1);

        // Remove author from feed item hooks
        add_filter('rss_enclosure', '__return_empty_string');
        add_filter('atom_enclosure', '__return_empty_string');
    }

    /**
     * Sanitize RSS author information
     */
    public function sanitize_rss_author($author, $user_id = null)
    {
        if (is_feed()) {
            return '';
        }
        return $author;
    }

    /**
     * Sanitize RSS author email
     */
    public function sanitize_rss_author_email($email)
    {
        if (is_feed()) {
            return '';
        }
        return $email;
    }

    /**
     * Sanitize RSS content to remove author references
     */
    public function sanitize_rss_content($content)
    {
        if (is_feed()) {
            // Remove any author mentions from content
            $content = preg_replace('/\b(by|author|written by)\s+[a-zA-Z0-9_\-\.]+\b/i', '', $content);
        }
        return $content;
    }

    /**
     * Block author queries in RSS feeds
     */
    public function block_rss_author_queries($query)
    {
        if (!is_admin() && $query->is_feed() && $query->is_author()) {
            $query->set_404();
            status_header(404);
        }
    }


    /**
     * Intercept feed output and remove author elements
     */
    public function intercept_feed_output()
    {
        if (is_feed()) {
            ob_start(array($this, 'clean_feed_output'));
        }
    }

    /**
     * Clean feed output by removing author elements
     */
    public function clean_feed_output($buffer)
    {
        if (empty($buffer)) {
            return $buffer;
        }

        // Remove author elements from RSS2 feeds (dc:creator)
        $buffer = preg_replace('/<dc:creator>.*?<\/dc:creator>/is', '', $buffer);
        $buffer = preg_replace('/<dc:creator\s*\/>/is', '', $buffer);

        // Remove author elements from Atom feeds
        $buffer = preg_replace('/<author>.*?<\/author>/is', '', $buffer);
        $buffer = preg_replace('/<atom:author>.*?<\/atom:author>/is', '', $buffer);

        // Remove name and email elements only from author context in Atom feeds
        // Be more specific to avoid breaking valid feed elements
        $buffer = preg_replace('/<author>.*?<name>.*?<\/name>.*?<\/author>/is', '<author></author>', $buffer);
        $buffer = preg_replace('/<atom:author>.*?<name>.*?<\/name>.*?<\/atom:author>/is', '<atom:author></atom:author>', $buffer);

        // Remove any author attributes
        $buffer = preg_replace('/\s+author="[^"]*"/i', '', $buffer);

        return $buffer;
    }
}

// Initialize the security hardening
new WP_Security_Hardening();
