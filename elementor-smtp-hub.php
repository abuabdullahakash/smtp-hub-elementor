<?php
/**
 * Plugin Name: SMTP Hub for Elementor
 * Description: Clean, automated SMTP and Auto-responder for Elementor Forms. Just type text, we handle the design.
 * Version: 2.3.0
 * Author: Abu Abdullah Akash
 * Author URI: https://www.linkedin.com/in/akash-wpexpert
 * Text Domain: smtp-hub-elementor
 * Requires at least: 5.8
 * Tested up to: 7.0
 * Requires PHP: 7.4
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

if ( ! defined( 'ABSPATH' ) ) exit;

define( 'EH_SMTP_VERSION', '2.3.0' );
define( 'EH_SMTP_DB_VERSION', '2.5' );

// Create Database Table on Activation
register_activation_hook(__FILE__, 'eh_smtp_create_activation');
function eh_smtp_create_activation() {
    eh_smtp_create_table();
    update_option('eh_smtp_version', EH_SMTP_DB_VERSION);
}

function eh_smtp_create_table() {
    global $wpdb;
    $table_name = $wpdb->prefix . 'eh_submissions';
    $charset_collate = $wpdb->get_charset_collate();

    $sql = "CREATE TABLE $table_name (
        id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
        time datetime DEFAULT CURRENT_TIMESTAMP NOT NULL,
        form_name varchar(255) NOT NULL,
        form_id varchar(100) DEFAULT '' NOT NULL,
        post_id bigint(20) unsigned DEFAULT 0 NOT NULL,
        customer_name varchar(255) DEFAULT '' NOT NULL,
        customer_email varchar(255) DEFAULT '' NOT NULL,
        form_data text NOT NULL,
        status varchar(50) DEFAULT 'active' NOT NULL,
        delivery_status varchar(50) DEFAULT 'pending' NOT NULL,
        is_spam tinyint(1) DEFAULT 0 NOT NULL,
        error_log text DEFAULT NULL,
        is_starred tinyint(1) DEFAULT 0 NOT NULL,
        PRIMARY KEY  (id),
        KEY idx_time (time),
        KEY idx_form_id (form_id),
        KEY idx_status_spam (status, is_spam)
    ) $charset_collate;";

    require_once( ABSPATH . 'wp-admin/includes/upgrade.php' );
    dbDelta( $sql );
}

// Upgrade existing tables if needed - runs on admin access to ensure schema is correct
add_action('admin_init', 'eh_smtp_upgrade_db');
function eh_smtp_upgrade_db() {
    $current_version = EH_SMTP_DB_VERSION;
    $installed_version = get_option('eh_smtp_version');
    
    if ($installed_version !== $current_version) {
        eh_smtp_create_table();
        update_option('eh_smtp_version', $current_version);
    }
}

// Encryption & Security Helpers
function eh_smtp_get_cipher_key($mode = 'v2') {
    if ($mode === 'v2') {
        $salt = function_exists('wp_salt') ? wp_salt('auth') : (defined('SECURE_AUTH_KEY') ? SECURE_AUTH_KEY : __FILE__);
        return hash('sha256', (string) $salt, true);
    }
    return defined('SECURE_AUTH_KEY') ? SECURE_AUTH_KEY : 'eh_smtp_fallback_key_2026';
}

function eh_smtp_encrypt($data) {
    if (empty($data)) return '';
    $key = eh_smtp_get_cipher_key('v2');
    $iv_len = openssl_cipher_iv_length('aes-256-cbc');
    $iv = function_exists('random_bytes') ? random_bytes($iv_len) : openssl_random_pseudo_bytes($iv_len);
    $encrypted = openssl_encrypt((string) $data, 'aes-256-cbc', $key, 0, $iv);
    if ($encrypted === false) return '';
    return 'v2::' . base64_encode($iv . '::' . $encrypted);
}

function eh_smtp_decrypt($data) {
    if (empty($data)) return '';
    $raw = (string) $data;

    if (strpos($raw, 'v2::') === 0) {
        $decoded = base64_decode(substr($raw, 4), true);
        if ($decoded === false || strpos($decoded, '::') === false) {
            return '';
        }
        list($iv, $encrypted) = explode('::', $decoded, 2);
        if (strlen($iv) !== 16) {
            return '';
        }
        $decrypted = openssl_decrypt($encrypted, 'aes-256-cbc', eh_smtp_get_cipher_key('v2'), 0, $iv);
        return $decrypted !== false ? $decrypted : '';
    }

    // Legacy v1 decrypt fallback
    $decoded = base64_decode($raw, true);
    if ($decoded === false || strpos($decoded, '::') === false) {
        return $raw;
    }
    list($encrypted, $iv) = explode('::', $decoded, 2);
    if (strlen($iv) !== 16) {
        return $raw;
    }
    $decrypted = openssl_decrypt($encrypted, 'aes-256-cbc', eh_smtp_get_cipher_key('legacy'), 0, $iv);
    return $decrypted !== false ? $decrypted : $raw;
}

function eh_smtp_sanitize_header_value($value) {
    $cleaned = str_ireplace(array('%0a', '%0d', '%00'), '', (string) $value);
    $cleaned = str_replace(array("\r", "\n", "\0"), '', $cleaned);
    return trim($cleaned);
}

function eh_smtp_csv_safe($value) {
    $str = (string) $value;
    if ($str !== '' && preg_match('/^[=+\-@\t\r]/', $str)) {
        return "'" . $str;
    }
    return $str;
}

function eh_smtp_is_public_smtp_host($host) {
    $host = trim((string) $host);
    if ($host === '' || strlen($host) > 253 || strpos($host, ' ') !== false) {
        return false;
    }
    // Disallow raw IP literals and internal hostnames
    if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
        return false;
    }
    $lower = strtolower($host);
    if ($lower === 'localhost' || substr($lower, -6) === '.local' || substr($lower, -9) === '.internal' || substr($lower, -10) === '.localhost') {
        return false;
    }
    $ips = @gethostbynamel($host);
    if (!is_array($ips) || empty($ips)) {
        return false;
    }
    foreach ($ips as $ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }
    }
    return true;
}

function eh_smtp_resolve_safe_upload_path($url) {
    $url = trim((string) $url);
    if ($url === '' || strpos($url, "\0") !== false || strpos($url, '..') !== false) {
        return false;
    }

    $upload_dir  = wp_upload_dir();
    $upload_url  = isset($upload_dir['baseurl']) ? rtrim((string) $upload_dir['baseurl'], '/') : '';
    $upload_base = isset($upload_dir['basedir']) ? (string) $upload_dir['basedir'] : '';
    if ($upload_url === '' || $upload_base === '') {
        return false;
    }

    $prefix = $upload_url . '/';
    if (strpos($url, $prefix) !== 0) {
        return false;
    }

    $rel_path = ltrim(substr($url, strlen($upload_url)), '/');
    if ($rel_path === '' || strpos($rel_path, '..') !== false) {
        return false;
    }

    // Strip any query string or fragment
    $rel_path = preg_replace('/[?#].*$/', '', $rel_path);
    $real_base = realpath($upload_base);
    if (!$real_base) {
        return false;
    }

    $candidate = $real_base . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel_path);
    $real_file = realpath($candidate);
    if (!$real_file || !is_file($real_file)) {
        return false;
    }

    $base_prefix = rtrim($real_base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (strpos($real_file, $base_prefix) !== 0) {
        return false;
    }

    $ext = strtolower(pathinfo($real_file, PATHINFO_EXTENSION));
    $blocked_exts = array('php', 'phtml', 'phar', 'php5', 'php7', 'php8', 'pht', 'env', 'htaccess', 'htpasswd', 'ini', 'sql', 'sh', 'key', 'pem', 'exe', 'bat', 'cmd', 'cgi');
    if ($ext !== '' && in_array($ext, $blocked_exts, true)) {
        return false;
    }

    return $real_file;
}

// Retrieve live Elementor forms mapping dynamically with transient caching
add_action('save_post', 'eh_smtp_flush_forms_cache');
function eh_smtp_flush_forms_cache() {
    delete_transient('eh_smtp_live_forms_cache');
}

function eh_get_live_elementor_forms() {
    $cached = get_transient('eh_smtp_live_forms_cache');
    if (is_array($cached)) {
        return $cached;
    }

    global $wpdb;
    $live_forms = [];
    
    // Memory fix: Only query posts that ACTUALLY contain a form widget, and limit to prevent exhaustion.
    $meta_results = $wpdb->get_results(
        $wpdb->prepare(
            "SELECT meta_value FROM {$wpdb->postmeta} WHERE meta_key = %s AND meta_value LIKE %s LIMIT 500",
            '_elementor_data',
            '%"widgetType":"form"%'
        )
    );
    
    if ($meta_results) {
        foreach ($meta_results as $row) {
            $data = json_decode($row->meta_value, true);
            if (is_array($data)) {
                $find_forms = function($elements) use (&$find_forms, &$live_forms) {
                    if (!is_array($elements)) return;
                    foreach ($elements as $el) {
                        if (isset($el['widgetType']) && $el['widgetType'] === 'form') {
                            $id = isset($el['id']) ? $el['id'] : '';
                            $name = isset($el['settings']['form_name']) ? $el['settings']['form_name'] : '';
                            if ($id && is_scalar($id) && $name && is_scalar($name)) {
                                $live_forms[$id] = $name;
                            }
                        }
                        if (isset($el['elements']) && is_array($el['elements'])) {
                            $find_forms($el['elements']);
                        }
                    }
                };
                $find_forms($data);
            }
            unset($row, $data);
        }
    }

    set_transient('eh_smtp_live_forms_cache', $live_forms, 5 * MINUTE_IN_SECONDS);
    return $live_forms;
}

// Action Handler for Submissions (Moved out of page to avoid Headers Already Sent)
add_action('admin_init', 'eh_smtp_handle_actions');
function eh_smtp_handle_actions() {
    if (!isset($_GET['page']) || $_GET['page'] !== 'eh-smtp-hub') return;
    if (!current_user_can('manage_options')) return;

    global $wpdb;
    $table_name = esc_sql($wpdb->prefix . 'eh_submissions');

    // Handle Single Delete
    if (isset($_GET['delete_submission'])) {
        check_admin_referer('eh_smtp_submission_action');
        $del_id = absint(wp_unslash($_GET['delete_submission']));
        if ($del_id > 0) {
            $wpdb->delete($table_name, ['id' => $del_id], ['%d']);
        }
        wp_safe_redirect(add_query_arg('msg', 'single_delete', remove_query_arg(array('delete_submission', '_wpnonce'))));
        exit;
    }

    // Handle Trash
    if (isset($_GET['trash_submission'])) {
        check_admin_referer('eh_smtp_submission_action');
        $trash_id = absint(wp_unslash($_GET['trash_submission']));
        if ($trash_id > 0) {
            $wpdb->update($table_name, ['status' => 'trash'], ['id' => $trash_id], ['%s'], ['%d']);
        }
        wp_safe_redirect(add_query_arg('msg', 'single_trash', remove_query_arg(array('trash_submission', '_wpnonce'))));
        exit;
    }

    // Handle Star Toggle
    if (isset($_GET['star_submission'])) {
        check_admin_referer('eh_smtp_submission_action');
        $id = absint(wp_unslash($_GET['star_submission']));
        if ($id > 0) {
            $current = $wpdb->get_var($wpdb->prepare("SELECT is_starred FROM `{$table_name}` WHERE id = %d", $id));
            $wpdb->update($table_name, ['is_starred' => $current ? 0 : 1], ['id' => $id], ['%d'], ['%d']);
        }
        wp_safe_redirect(remove_query_arg(array('star_submission', '_wpnonce')));
        exit;
    }

    // Handle Resend (PRG redirect to avoid duplicate sends on browser refresh)
    if (isset($_GET['resend_submission'])) {
        check_admin_referer('eh_smtp_submission_action');
        $id = absint(wp_unslash($_GET['resend_submission']));
        $msg_code = 'resend_failed';
        if ($id > 0) {
            $sub = $wpdb->get_row($wpdb->prepare("SELECT * FROM `{$table_name}` WHERE id = %d", $id));
            if ($sub && eh_smtp_trigger_resend($sub)) {
                $msg_code = 'resent';
            }
        }
        wp_safe_redirect(add_query_arg('msg', $msg_code, remove_query_arg(array('resend_submission', '_wpnonce'))));
        exit;
    }

    // Handle CSV Export
    if (isset($_GET['eh_export_csv'])) {
        check_admin_referer('eh_smtp_export_csv');
        $status = isset($_GET['status']) ? sanitize_text_field(wp_unslash($_GET['status'])) : 'active';
        $filter = isset($_GET['form_filter']) ? sanitize_text_field(wp_unslash($_GET['form_filter'])) : '';
        $all_forms = eh_scan_all_forms();

        $where_clauses = [];
        $where_params  = [];
        if ($filter !== '') {
            $readable_name   = isset($all_forms[$filter]) ? $all_forms[$filter] : $filter;
            $where_clauses[] = '(form_id = %s OR form_name = %s OR form_name = %s OR form_name = %s OR form_name = %s OR form_name = %s)';
            array_push(
                $where_params,
                $filter,
                $readable_name,
                'Elementor: ' . $readable_name,
                'CF7: ' . $readable_name,
                'WPForms: ' . $readable_name,
                'FluentForms: ' . $readable_name
            );
        }
        if ($status === 'starred') {
            $where_clauses[] = 'is_starred = %d';
            $where_params[]  = 1;
            $where_clauses[] = 'status != %s';
            $where_params[]  = 'trash';
        } elseif ($status === 'trash') {
            $where_clauses[] = 'status = %s';
            $where_params[]  = 'trash';
        } else {
            $where_clauses[] = 'status != %s';
            $where_params[]  = 'trash';
        }

        $where = !empty($where_clauses) ? ' WHERE ' . implode(' AND ', $where_clauses) : '';
        $sql = "SELECT * FROM `{$table_name}` {$where} ORDER BY time DESC LIMIT 5000";
        if (!empty($where_params)) {
            $sql = $wpdb->prepare($sql, $where_params);
        }
        $results = $wpdb->get_results($sql);

        if ($results) {
            header('Content-Type: text/csv; charset=utf-8');
            header('Content-Disposition: attachment; filename=submissions-export-' . wp_date('Y-m-d') . '.csv');
            $output = fopen('php://output', 'w');
            // UTF-8 BOM for Excel Unicode compatibility
            fwrite($output, "\xEF\xBB\xBF");
            fputcsv($output, array('ID', 'Time', 'Form Name', 'Customer Name', 'Customer Email', 'Data'));
            foreach ($results as $row) {
                $form_name_cleaned = trim(str_replace(['Elementor: ', 'CF7: ', 'WPForms: ', 'FluentForms: '], '', $row->form_name));
                $form_name_display = ($row->form_id && isset($all_forms[$row->form_id]))
                    ? $all_forms[$row->form_id]
                    : (isset($all_forms[$form_name_cleaned]) ? $all_forms[$form_name_cleaned] : $form_name_cleaned);
                fputcsv($output, array(
                    eh_smtp_csv_safe($row->id),
                    eh_smtp_csv_safe($row->time),
                    eh_smtp_csv_safe($form_name_display),
                    eh_smtp_csv_safe($row->customer_name),
                    eh_smtp_csv_safe($row->customer_email),
                    eh_smtp_csv_safe($row->form_data),
                ));
            }
            fclose($output);
            exit;
        }
    }
}

// Standard admin-post hook for bulk actions
add_action('admin_post_eh_bulk_action_process', 'eh_smtp_handle_bulk_actions_post');
function eh_smtp_handle_bulk_actions_post() {
    if (!current_user_can('manage_options')) {
        wp_die('Unauthorized');
    }
    
    if (!isset($_POST['eh_smtp_nonce']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['eh_smtp_nonce'])), 'eh_smtp_bulk')) {
        wp_die('Security check failed');
    }

    $fallback_url = admin_url('admin.php?page=eh-smtp-hub&tab=submissions');
    $raw_redirect = isset($_POST['redirect_to']) ? esc_url_raw(wp_unslash($_POST['redirect_to'])) : $fallback_url;
    $redirect_to  = wp_validate_redirect($raw_redirect, $fallback_url);
    
    if (!isset($_POST['eh_bulk_action']) || empty($_POST['selected_ids']) || !is_array($_POST['selected_ids'])) {
        wp_safe_redirect(add_query_arg('msg', 'bulk_error', $redirect_to));
        exit;
    }
    
    global $wpdb;
    $table_name = esc_sql($wpdb->prefix . 'eh_submissions');
    
    $ids = array_values(array_filter(array_map('absint', wp_unslash($_POST['selected_ids'])), function($id) {
        return $id > 0;
    }));
    $action = sanitize_key(wp_unslash($_POST['eh_bulk_action']));
    
    if (empty($ids) || !in_array($action, array('delete', 'trash', 'active'), true)) {
        wp_safe_redirect(add_query_arg('msg', 'bulk_error', $redirect_to));
        exit;
    }
    
    $placeholders = implode(',', array_fill(0, count($ids), '%d'));
    
    if ($action === 'delete') {
        $wpdb->query($wpdb->prepare("DELETE FROM `{$table_name}` WHERE id IN ($placeholders)", $ids));
    } elseif ($action === 'trash') {
        $wpdb->query($wpdb->prepare("UPDATE `{$table_name}` SET status = %s WHERE id IN ($placeholders)", array_merge(array('trash'), $ids)));
    } elseif ($action === 'active') {
        $wpdb->query($wpdb->prepare("UPDATE `{$table_name}` SET status = %s WHERE id IN ($placeholders)", array_merge(array('active'), $ids)));
    }
    
    wp_safe_redirect(add_query_arg('msg', 'bulk_' . $action, $redirect_to));
    exit;
}

// Initialize Settings
add_action('admin_init', 'eh_smtp_init_settings');
function eh_smtp_init_settings() {
    register_setting('eh_smtp_group', 'eh_smtp_settings', array(
        'type'              => 'array',
        'sanitize_callback' => 'eh_smtp_sanitize_settings',
        'default'           => array(),
    ));
}

function eh_smtp_sanitize_settings($input) {
    if (!is_array($input)) {
        return array();
    }
    return $input;
}

// Add Admin Menu
add_action('admin_menu', 'eh_smtp_menu');
function eh_smtp_menu() {
    add_menu_page(
        'SMTP Hub', 
        'SMTP Hub', 
        'manage_options', 
        'eh-smtp-hub', 
        'eh_smtp_page', 
        'dashicons-email-alt',
        80
    );
}

// Enqueue Local Assets
add_action('admin_enqueue_scripts', 'eh_smtp_enqueue_assets');
function eh_smtp_enqueue_assets($hook) {
    if ($hook !== 'toplevel_page_eh-smtp-hub') {
        return;
    }
    wp_enqueue_script('eh-jspdf', plugins_url('assets/js/jspdf.umd.min.js', __FILE__), array(), '2.5.1', true);
}

// Admin Page Layout
function eh_smtp_page() {
    if (!current_user_can('manage_options')) {
        wp_die(esc_html__('Unauthorized access.', 'smtp-hub-elementor'), 403);
    }

    wp_enqueue_media();
    $active_tab = isset($_GET['tab']) ? sanitize_key(wp_unslash($_GET['tab'])) : 'settings';
    
    $settings = get_option('eh_smtp_settings', [
        'active' => '0',
        'provider' => 'google',
        'email' => '',
        'password' => '',
        'sender_name' => get_bloginfo('name'),
        'customer_from_email' => '',
        'admin_email' => get_option('admin_email'),
        'admin_cc' => '',
        'admin_bcc' => '',
        'customer_subject' => 'Thank you for your booking!',
        'customer_template' => "We have received your inquiry and our team is already reviewing the details. We will get back to you shortly to confirm the availability.",
        'footer_text' => "© " . wp_date('Y') . " " . get_bloginfo('name') . ". All rights reserved.",
        'custom_host' => '',
        'custom_port' => '',
        'working_port' => '',
        'log_retention' => '0', // 0 means forever
        'enable_templates' => '0',
        'pdf_logo' => '',
        'pdf_color' => '#2563eb',
        'pdf_signature' => '',
    ]);

    // Get Base64 Logo for PDF Branding (only from valid image attachments in Media Library)
    $logo_base64 = '';
    if (!empty($settings['pdf_logo'])) {
        $logo_path = get_attached_file(absint($settings['pdf_logo']));
        if ($logo_path && is_file($logo_path)) {
            $type = strtolower(pathinfo($logo_path, PATHINFO_EXTENSION));
            if (in_array($type, array('png', 'jpg', 'jpeg', 'webp', 'gif'), true)) {
                $data = file_get_contents($logo_path);
                if ($data !== false) {
                    $mime_ext = ($type === 'jpg') ? 'jpeg' : $type;
                    $logo_base64 = 'data:image/' . $mime_ext . ';base64,' . base64_encode($data);
                }
            }
        }
    }

    // Handle Form Templates Save
    if (isset($_POST['submit_eh_template'])) {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('Unauthorized access.', 'smtp-hub-elementor'), 403);
        }
        if (!isset($_POST['eh_smtp_nonce']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['eh_smtp_nonce'])), 'eh_smtp_action')) {
            wp_die('Security check failed');
        }
        $form_id = isset($_POST['form_id']) ? sanitize_text_field(wp_unslash($_POST['form_id'])) : '';
        $templates = get_option('eh_form_templates', []);

        $rules = [];
        if (isset($_POST['rules']) && is_array($_POST['rules'])) {
            foreach (wp_unslash($_POST['rules']) as $rule) {
                if (!is_array($rule) || empty($rule['field_name'])) continue;
                $r_action = isset($rule['action']) ? sanitize_key($rule['action']) : 'admin_to';
                $r_op     = isset($rule['operator']) ? sanitize_key($rule['operator']) : 'equals';
                $r_val    = isset($rule['action_value']) ? $rule['action_value'] : '';
                $rules[] = [
                    'field_name'   => sanitize_text_field($rule['field_name']),
                    'operator'     => in_array($r_op, array('equals', 'contains'), true) ? $r_op : 'equals',
                    'value'        => isset($rule['value']) ? sanitize_text_field($rule['value']) : '',
                    'action'       => in_array($r_action, array('admin_to', 'customer_subject', 'customer_message'), true) ? $r_action : 'admin_to',
                    'action_value' => ($r_action === 'customer_message') ? wp_kses_post($r_val) : sanitize_text_field($r_val),
                ];
            }
        }

        if ($form_id !== '') {
            $templates[$form_id] = [
                'admin_to' => isset($_POST['admin_to']) ? sanitize_text_field(wp_unslash($_POST['admin_to'])) : '',
                'admin_subject' => isset($_POST['admin_subject']) ? sanitize_text_field(wp_unslash($_POST['admin_subject'])) : '',
                'admin_message' => isset($_POST['admin_message']) ? wp_kses_post(wp_unslash($_POST['admin_message'])) : '',
                'customer_subject' => isset($_POST['customer_subject']) ? sanitize_text_field(wp_unslash($_POST['customer_subject'])) : '',
                'customer_message' => isset($_POST['customer_message']) ? wp_kses_post(wp_unslash($_POST['customer_message'])) : '',
                'sender_name' => isset($_POST['sender_name_custom']) ? sanitize_text_field(wp_unslash($_POST['sender_name_custom'])) : '',
                'footer_text' => isset($_POST['footer_text']) ? sanitize_text_field(wp_unslash($_POST['footer_text'])) : '',
                'conditional_rules' => $rules,
            ];
            update_option('eh_form_templates', $templates);
            add_settings_error('eh_smtp_messages', 'template_saved', 'Form Template saved successfully.', 'updated');
        }
    }

    if (isset($_POST['submit_eh_settings'])) {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('Unauthorized access.', 'smtp-hub-elementor'), 403);
        }
        if (!isset($_POST['eh_smtp_nonce']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['eh_smtp_nonce'])), 'eh_smtp_action')) {
            wp_die('Security check failed');
        }
        $old_settings = get_option('eh_smtp_settings');
        // Preserve raw SMTP password characters (quotes, <, >, %, spaces inside tokens) without stripping via sanitize_text_field
        $posted_password = isset($_POST['password']) ? trim((string) wp_unslash($_POST['password']), "\r\n") : '';
        
        if ($posted_password === '***************' && isset($old_settings['password'])) {
            $final_password = $old_settings['password'];
        } else {
            $final_password = eh_smtp_encrypt($posted_password);
        }

        $provider_raw = isset($_POST['provider']) ? sanitize_key(wp_unslash($_POST['provider'])) : 'google';
        $provider     = in_array($provider_raw, array('google', 'outlook', 'custom'), true) ? $provider_raw : 'google';

        $settings = array(
            'active' => isset($_POST['active']) ? '1' : '0',
            'provider' => $provider,
            'email' => isset($_POST['email']) ? sanitize_email(wp_unslash($_POST['email'])) : '',
            'password' => $final_password,
            'sender_name' => isset($_POST['sender_name']) ? eh_smtp_sanitize_header_value(sanitize_text_field(wp_unslash($_POST['sender_name']))) : '',
            'customer_from_email' => isset($_POST['customer_from_email']) ? sanitize_email(wp_unslash($_POST['customer_from_email'])) : '',
            'admin_email' => isset($_POST['admin_email']) ? sanitize_text_field(wp_unslash($_POST['admin_email'])) : '',
            'admin_cc' => isset($_POST['admin_cc']) ? sanitize_text_field(wp_unslash($_POST['admin_cc'])) : '',
            'admin_bcc' => isset($_POST['admin_bcc']) ? sanitize_text_field(wp_unslash($_POST['admin_bcc'])) : '',
            'customer_subject' => isset($_POST['customer_subject']) ? sanitize_text_field(wp_unslash($_POST['customer_subject'])) : '',
            'customer_template' => isset($_POST['customer_template']) ? wp_kses_post(wp_unslash($_POST['customer_template'])) : '',
            'footer_text' => isset($_POST['footer_text']) ? sanitize_text_field(wp_unslash($_POST['footer_text'])) : '',
            'custom_host' => isset($_POST['custom_host']) ? sanitize_text_field(wp_unslash($_POST['custom_host'])) : '',
            'custom_port' => isset($_POST['custom_port']) && '' !== $_POST['custom_port'] ? (string) absint(wp_unslash($_POST['custom_port'])) : '',
            'working_port' => isset($_POST['working_port']) && '' !== $_POST['working_port'] ? (string) absint(wp_unslash($_POST['working_port'])) : '',
            'log_retention' => isset($_POST['log_retention']) && in_array((string) wp_unslash($_POST['log_retention']), array('0', '15', '30', '60'), true) ? (string) wp_unslash($_POST['log_retention']) : '0',
            'enable_templates' => isset($_POST['enable_templates']) ? '1' : '0',
            'pdf_logo' => isset($_POST['pdf_logo']) && '' !== $_POST['pdf_logo'] ? (string) absint(wp_unslash($_POST['pdf_logo'])) : '',
            'pdf_color' => isset($_POST['pdf_color']) && sanitize_hex_color(wp_unslash($_POST['pdf_color'])) ? sanitize_hex_color(wp_unslash($_POST['pdf_color'])) : '#2563eb',
            'pdf_signature' => isset($_POST['pdf_signature']) ? sanitize_text_field(wp_unslash($_POST['pdf_signature'])) : '',
        );
        
        // Auto-scan public SMTP host/ports with SSRF protection
        if ($settings['active'] === '1' && !empty($settings['email']) && !empty($settings['password'])) {
            $hosts_to_test = [];
            if ($settings['provider'] === 'custom') {
                if (!empty($settings['custom_host'])) {
                    $hosts_to_test[] = $settings['custom_host'];
                } else {
                    $parts = explode('@', $settings['email']);
                    if (count($parts) === 2) {
                        $domain = $parts[1];
                        $hosts_to_test = ['mail.' . $domain, 'smtp.' . $domain, $domain];
                    }
                }
            } else {
                $hosts_to_test[] = ($settings['provider'] === 'google') ? 'smtp.gmail.com' : 'smtp.office365.com';
            }
            
            $ports_to_test = [587, 465, 25, 2525];
            if (!empty($settings['custom_port'])) {
                $custom_p = absint($settings['custom_port']);
                if ($custom_p >= 1 && $custom_p <= 65535) {
                    array_unshift($ports_to_test, $custom_p);
                }
            }
            
            $found_port = '';
            $found_host = '';
            foreach ($hosts_to_test as $h) {
                if (!eh_smtp_is_public_smtp_host($h)) {
                    continue;
                }
                foreach (array_unique($ports_to_test) as $p) {
                    $errno = 0;
                    $errstr = '';
                    $check = stream_socket_client('tcp://' . $h . ':' . intval($p), $errno, $errstr, 2);
                    if ($check) {
                        fclose($check);
                        $found_port = $p;
                        $found_host = $h;
                        break 2;
                    }
                }
            }
            
            if (!empty($found_host) && empty($settings['custom_host']) && $settings['provider'] === 'custom') {
                $settings['custom_host'] = $found_host;
            }
            $settings['working_port'] = $found_port;
            
            if (empty($found_port)) {
                add_settings_error('eh_smtp_messages', 'port_fail', 'Warning: Could not connect to mail server. Ensure the SMTP host is a valid public hostname and common SMTP ports are reachable.', 'error');
            } else if (empty($_POST['custom_host']) && $settings['provider'] === 'custom') {
                add_settings_error('eh_smtp_messages', 'auto_discover_success', 'Smart Webmail Discovery Success: Auto-configured to use ' . esc_html($found_host) . ' on port ' . intval($found_port) . '.', 'updated');
            }
        }
        
        update_option('eh_smtp_settings', $settings);
        add_settings_error('eh_smtp_messages', 'settings_saved', 'Settings saved.', 'updated');
    }

    if (isset($_POST['submit_eh_test_email'])) {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('Unauthorized access.', 'smtp-hub-elementor'), 403);
        }
        if (!isset($_POST['eh_smtp_nonce']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['eh_smtp_nonce'])), 'eh_smtp_action')) {
            wp_die('Security check failed');
        }
        $test_to = isset($_POST['test_email_to']) ? sanitize_email(wp_unslash($_POST['test_email_to'])) : '';
        if (!empty($test_to)) {
            $settings = get_option('eh_smtp_settings');
            if (!$settings || $settings['active'] !== '1' || empty($settings['email']) || empty($settings['password'])) {
                add_settings_error('eh_smtp_messages', 'test_email_fail', 'Please save your settings and ensure SMTP is active with an email and password before testing.', 'error');
            } else {
                global $eh_smtp_debug_log;
                $eh_smtp_debug_log = '';
                
                // Hook into PHPMailer to capture debug log
                add_action('phpmailer_init', 'eh_smtp_enable_test_debug', 999);
                
                $on_test_mail_failed = function($error) {
                    add_settings_error('eh_smtp_messages', 'test_email_fail', 'Test Email Failed: ' . esc_html($error->get_error_message()), 'error');
                };
                add_action('wp_mail_failed', $on_test_mail_failed);
                
                $result = wp_mail($test_to, 'SMTP Hub Test Email', 'Success! This is a test email sent from Elementor SMTP Hub plugin. If you are reading this, your SMTP configuration is working correctly.');
                
                // Cleanup hooks immediately
                remove_action('wp_mail_failed', $on_test_mail_failed);
                remove_action('phpmailer_init', 'eh_smtp_enable_test_debug', 999);

                // Store the captured logs in a transient
                if (!empty($eh_smtp_debug_log)) {
                    set_transient('eh_smtp_test_log', $eh_smtp_debug_log, 300);
                }
                
                if ($result) {
                    add_settings_error('eh_smtp_messages', 'test_email_success', 'Test Email sent successfully to ' . esc_html($test_to), 'updated');
                } else if (empty(get_settings_errors('eh_smtp_messages'))) {
                    add_settings_error('eh_smtp_messages', 'test_email_fail', 'Test Email Failed to send. Please check your SMTP credentials or ensure the App Password is correct.', 'error');
                }
            }
        }
    }

    if (isset($_GET['msg'])) {
        $msg_code = sanitize_key(wp_unslash($_GET['msg']));
        if ($msg_code === 'bulk_delete' || $msg_code === 'single_delete') { add_settings_error('eh_smtp_messages', '', 'Selected submission(s) deleted permanently.', 'updated'); }
        if ($msg_code === 'bulk_trash' || $msg_code === 'single_trash') { add_settings_error('eh_smtp_messages', '', 'Selected submission(s) moved to trash.', 'updated'); }
        if ($msg_code === 'bulk_active') { add_settings_error('eh_smtp_messages', '', 'Selected submissions restored.', 'updated'); }
        if ($msg_code === 'bulk_error') { add_settings_error('eh_smtp_messages', '', 'No valid submissions selected or action missing.', 'error'); }
        if ($msg_code === 'resent') { add_settings_error('eh_smtp_messages', 'resent', 'Submission email resent successfully.', 'updated'); }
        if ($msg_code === 'resend_failed') { add_settings_error('eh_smtp_messages', 'resend_failed', 'Resend failed. Check SMTP settings and error log.', 'error'); }
    }
    
    settings_errors('eh_smtp_messages');

    $google_pass_link = "https://myaccount.google.com/apppasswords";
    $outlook_pass_link = "https://mysignins.microsoft.com/security-info";
    ?>
    <style>
        .eh-tooltip-wrap {
            position: relative;
            display: inline-flex;
            align-items: center;
            margin-left: 6px;
            vertical-align: middle;
        }
        .eh-info-icon {
            width: 14px;
            height: 14px;
            border-radius: 50%;
            background-color: #94a3b8;
            color: #ffffff;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-size: 10px;
            font-family: monospace;
            font-weight: bold;
            cursor: help;
            transition: background-color 0.2s;
            text-decoration: none;
        }
        .eh-info-icon:hover {
            background-color: #475569;
        }
        .eh-tooltip-content {
            visibility: hidden;
            opacity: 0;
            width: max-content;
            max-width: 250px;
            background-color: #1e293b;
            color: #f8fafc;
            text-align: left;
            border-radius: 6px;
            padding: 8px 12px;
            position: absolute;
            z-index: 999;
            bottom: 125%;
            left: 50%;
            transform: translateX(-50%);
            font-size: 11px;
            font-weight: normal;
            line-height: 1.4;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
            transition: opacity 0.3s;
            pointer-events: none;
            white-space: normal;
        }
        .eh-tooltip-content::after {
            content: "";
            position: absolute;
            top: 100%;
            left: 50%;
            margin-left: -5px;
            border-width: 5px;
            border-style: solid;
            border-color: #1e293b transparent transparent transparent;
        }
        .eh-tooltip-wrap:hover .eh-tooltip-content {
            visibility: visible;
            opacity: 1;
        }
        .eh-hub-container {
            width: 95%;
            max-width: 1400px;
            margin: 40px auto;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif;
            color: #1e293b;
        }
        .eh-tabs {
            display: flex;
            gap: 10px;
            margin-bottom: 24px;
            border-bottom: 1px solid #e2e8f0;
            padding-bottom: 10px;
        }
        .eh-tab {
            padding: 8px 16px;
            border-radius: 8px;
            text-decoration: none;
            color: #64748b;
            font-weight: 600;
            font-size: 14px;
            transition: all 0.2s ease;
        }
        .eh-tab.active {
            background: #2563eb;
            color: white;
        }
        .eh-tab:not(.active):hover {
            background: #f1f5f9;
            color: #2563eb;
        }
        .eh-sub-tabs {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            margin-bottom: 20px;
        }
        .eh-sub-tab {
            padding: 6px 14px;
            border-radius: 6px;
            text-decoration: none;
            color: #64748b;
            background: #fff;
            border: 1px solid #e2e8f0;
            font-size: 12px;
            font-weight: 600;
        }
        .eh-sub-tab.active {
            background: #f1f5f9;
            border-color: #2563eb;
            color: #2563eb;
        }
        .eh-card {
            background: #fff;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 24px;
            box-shadow: 0 10px 15px -3px rgba(0,0,0,0.05), 0 4px 6px -2px rgba(0,0,0,0.025);
        }
        .eh-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 24px;
        }
        .eh-header-left {
            display: flex;
            align-items: center;
            gap: 20px;
        }
        .eh-author-profile {
            display: flex;
            align-items: center;
            gap: 15px;
            background: #ffffff;
            padding: 12px 20px;
            border-radius: 12px;
            border: 1px solid #e2e8f0;
            box-shadow: 0 4px 6px -1px rgba(0,0,0,0.05);
        }
        .eh-author-avatar {
            width: 50px;
            height: 50px;
            border-radius: 50%;
            object-fit: cover;
            border: 2px solid #2563eb;
            padding: 2px;
            cursor: pointer;
            transition: transform 0.2s, box-shadow 0.2s;
        }
        .eh-author-avatar:hover {
            transform: scale(1.05);
            box-shadow: 0 0 10px rgba(37, 99, 235, 0.5);
        }
        .eh-image-modal {
            display: none;
            position: fixed;
            z-index: 99999;
            left: 0;
            top: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            background-color: rgba(15, 23, 42, 0.85);
            align-items: center;
            justify-content: center;
            opacity: 0;
            transition: opacity 0.3s ease;
            backdrop-filter: blur(5px);
            -webkit-backdrop-filter: blur(5px);
        }
        .eh-image-modal.show {
            display: flex;
            opacity: 1;
        }
        .eh-modal-content {
            max-width: 60vw;
            max-height: 60vh;
            border-radius: 12px;
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
            border: 3px solid rgba(255, 255, 255, 0.2);
            transform: scale(0.95);
            transition: transform 0.3s cubic-bezier(0.16, 1, 0.3, 1);
            object-fit: contain;
        }
        .eh-image-modal.show .eh-modal-content {
            transform: scale(1);
        }
        .eh-modal-close {
            position: absolute;
            top: 20px;
            right: 30px;
            color: #f8fafc;
            font-size: 40px;
            font-weight: 300;
            cursor: pointer;
            transition: color 0.2s, transform 0.2s;
            line-height: 1;
            padding: 10px;
        }
        .eh-modal-close:hover {
            color: #60a5fa;
            transform: scale(1.1);
        }
        .eh-author-info {
            display: flex;
            flex-direction: column;
            justify-content: center;
        }
        .eh-author-name {
            font-weight: 800;
            font-size: 15px;
            color: #0f172a;
            line-height: 1.2;
            margin-bottom: 2px;
        }
        .eh-author-role {
            font-size: 12px;
            color: #64748b;
            font-weight: 600;
            margin-bottom: 5px;
        }
        .eh-author-links {
            display: flex;
            gap: 10px;
            align-items: center;
        }
        .eh-author-links a {
            color: #94a3b8;
            text-decoration: none;
            transition: color 0.2s;
            display: flex;
            align-items: center;
        }
        .eh-author-links a:hover {
            color: #2563eb;
        }
        .eh-logo {
            background: linear-gradient(135deg, #2563eb, #4f46e5);
            width: 48px;
            height: 48px;
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            box-shadow: 0 4px 6px -1px rgba(37,99,235,0.3);
        }
        .eh-title {
            margin: 0;
            font-size: 24px;
            font-weight: 800;
            letter-spacing: -0.025em;
            color: #0f172a;
        }
        .eh-section-title {
            margin: 0 0 20px;
            font-size: 18px;
            font-weight: 800;
            color: #0f172a;
            display: flex;
            align-items: center;
            letter-spacing: -0.015em;
            gap: 12px;
        }
        .eh-form-group {
            margin-bottom: 24px;
        }
        .eh-label {
            display: block;
            font-size: 12px;
            font-weight: 700;
            margin-bottom: 8px;
            color: #334155;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }
        .eh-input, .eh-select, .eh-textarea {
            width: 100%;
            padding: 10px 14px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            background: #f8fafc;
            font-size: 14px;
            color: #0f172a;
            transition: border-color 0.2s, box-shadow 0.2s;
        }
        .eh-input:focus, .eh-select:focus, .eh-textarea:focus {
            border-color: #3b82f6;
            outline: none;
            box-shadow: 0 0 0 3px rgba(59,130,246,0.1);
            background: #fff;
        }
        .eh-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 24px;
        }
        .eh-submit-btn {
            background: #2563eb;
            color: #fff;
            border: none;
            padding: 12px 28px;
            border-radius: 8px;
            font-weight: 700;
            cursor: pointer;
            font-size: 15px;
            box-shadow: 0 4px 6px -1px rgba(37, 99, 235, 0.2);
            transition: background 0.2s, transform 0.1s;
        }
        .eh-submit-btn:hover {
            background: #1d4ed8;
        }
        .eh-submit-btn:active {
            transform: translateY(1px);
        }
        .eh-toggle {
            display: flex;
            align-items: center;
            gap: 12px;
            background: #eff6ff;
            padding: 16px 20px;
            border-radius: 12px;
            margin-bottom: 25px;
            border: 1px solid #bfdbfe;
        }
        .eh-table {
            width: 100%;
            border-collapse: separate;
            border-spacing: 0;
            background: white;
            border-radius: 12px;
            overflow: hidden;
            border: 1px solid #e2e8f0;
        }
        .eh-table th {
            text-align: left;
            padding: 14px 20px;
            background: #f8fafc;
            border-bottom: 2px solid #e2e8f0;
            font-size: 12px;
            text-transform: uppercase;
            color: #475569;
            letter-spacing: 0.05em;
            font-weight: 800;
        }
        .eh-table td {
            padding: 14px 20px;
            border-bottom: 1px solid #f1f5f9;
            font-size: 14px;
            vertical-align: middle;
            color: #334155;
        }
        .eh-row:last-child td {
             border-bottom: none;
        }
        .eh-row:hover {
            background: #f1f5f9 !important;
        }
        .eh-badge {
            background: #eff6ff;
            color: #1d4ed8;
            padding: 6px 14px;
            border-radius: 8px;
            font-size: 12px;
            font-weight: 700;
            display: inline-flex;
            flex-direction: column;
            line-height: 1.3;
            border: 1px solid #bfdbfe;
            box-shadow: 0 1px 2px rgba(0,0,0,0.02);
        }
        .eh-badge.external {
            background: #f8fafc;
            border: 1px solid #cbd5e1;
            color: #475569;
        }
        .eh-badge-sub {
            font-size: 9px;
            font-weight: 800;
            opacity: 0.7;
            margin-top: 2px;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }
        .eh-view-btn {
            background: #fff;
            border: 1px solid #cbd5e1;
            padding: 0;
            height: 36px;
            line-height: 34px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 700;
            color: #2563eb;
            cursor: pointer;
            text-decoration: none;
            display: inline-block;
            width: 140px;
            text-align: center;
            box-sizing: border-box;
            transition: all 0.2s;
            box-shadow: 0 1px 2px rgba(0,0,0,0.02);
        }
        .eh-view-btn:hover {
            background: #f8fafc;
            border-color: #94a3b8;
            color: #1d4ed8;
        }
        
        .page-numbers {
            display: inline-block;
            padding: 6px 12px;
            background: white;
            border: 1px solid #e2e8f0;
            border-radius: 6px;
            font-weight: 600;
            color: #334155;
            text-decoration: none;
        }
        .page-numbers:hover {
            background: #f8fafc;
        }
        .page-numbers.current, span.page-numbers.current span {
            background: #2563eb;
            border-color: #2563eb;
            color: white;
        }

        .eh-star {
            cursor: pointer;
            font-size: 18px;
            color: #cbd5e1;
            transition: color 0.1s;
            text-decoration: none;
        }
        .eh-star.active {
            color: #f59e0b;
        }

        .eh-bulk-bar {
            display: none;
            background: #1e293b;
            color: white;
            padding: 15px 25px;
            border-radius: 12px;
            margin-bottom: 20px;
            align-items: center;
            justify-content: space-between;
            box-shadow: 0 10px 15px -3px rgba(0,0,0,0.1);
        }
        .eh-bulk-select {
            background: #334155 !important;
            border: 1px solid #475569 !important;
            color: white !important;
            padding: 0 12px !important;
            height: 36px !important;
            border-radius: 6px !important;
            font-size: 13px !important;
            font-weight: 500 !important;
            cursor: pointer;
            box-sizing: border-box;
        }
        .eh-apply-btn {
            background: #2563eb !important;
            color: white !important;
            border: none !important;
            height: 36px !important;
            line-height: 36px !important;
            width: 100px !important;
            font-weight: 700 !important;
            border-radius: 6px !important;
            cursor: pointer;
            padding: 0 !important;
            font-size: 13px !important;
        }
        .eh-apply-btn:hover {
            background: #1d4ed8 !important;
        }
        
        /* Modal Styles */
        .eh-modal-overlay {
            display: none;
            position: fixed;
            top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0,0,0,0.5);
            z-index: 9999;
            justify-content: center;
            align-items: center;
        }
        .eh-modal {
            background: #fff;
            width: 90%;
            max-width: 600px;
            border-radius: 16px;
            overflow: hidden;
            box-shadow: 0 20px 25px -5px rgba(0,0,0,0.1);
            animation: ehModalPop 0.3s ease-out;
        }
        @keyframes ehModalPop {
            from { transform: scale(0.95); opacity: 0; }
            to { transform: scale(1); opacity: 1; }
        }
        .eh-modal-header {
            padding: 20px 25px;
            background: #f8fafc;
            border-bottom: 1px solid #edf2f7;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .eh-modal-body {
            padding: 25px;
            max-height: 70vh;
            overflow-y: auto;
        }
        .eh-modal-footer {
            padding: 15px 25px;
            background: #f8fafc;
            border-top: 1px solid #edf2f7;
            text-align: right;
        }
        .eh-detail-row {
            display: flex;
            padding: 12px 0;
            border-bottom: 1px solid #f1f5f9;
        }
        .eh-detail-label {
            width: 35%;
            font-weight: 700;
            color: #64748b;
            font-size: 12px;
            text-transform: uppercase;
        }
        .eh-detail-value {
            width: 65%;
            color: #1e293b;
            font-size: 14px;
        }
        #eh-search-pop.active {
            display: block !important;
            animation: ehFadeDown 0.2s ease-out;
        }
        @keyframes ehFadeDown {
            from { opacity: 0; transform: translateY(-10px); }
            to { opacity: 1; transform: translateY(0); }
        }
    </style>

    <script>
    const ehSmtpPdfBranding = <?php echo wp_json_encode(array(
        'logo'      => $logo_base64,
        'color'     => isset($settings['pdf_color']) ? $settings['pdf_color'] : '#2563eb',
        'signature' => isset($settings['pdf_signature']) ? $settings['pdf_signature'] : '',
    ), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT); ?>;
    </script>

    <div class="eh-hub-container">
        <div class="eh-header">
            <div class="eh-header-left">
                <div class="eh-logo">
                    <span class="dashicons dashicons-email-alt" style="font-size: 28px; width: 28px; height: 28px;"></span>
                </div>
                <div>
                    <h1 class="eh-title">SMTP Hub for Elementor</h1>
                </div>
            </div>
            
            <div class="eh-author-profile">
                <!-- SVG Avatar compliant with WordPress.org guidelines (No external asset load) -->
                <svg class="eh-author-avatar" id="eh-dev-avatar" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" style="background: #eff6ff; color: #2563eb; width: 50px; height: 50px; border-radius: 50%; border: 2px solid #2563eb; padding: 2px; cursor: default;">
                    <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 3c1.66 0 3 1.34 3 3s-1.34 3-3 3-3-1.34-3-3 1.34-3 3-3zm0 14.2c-2.5 0-4.71-1.28-6-3.22.03-1.99 4-3.08 6-3.08 1.99 0 5.97 1.09 6 3.08-1.29 1.94-3.5 3.22-6 3.22z" fill="currentColor"/>
                </svg>

                <div class="eh-author-info">
                    <span class="eh-author-name">Abu Abdullah Akash</span>
                    <span class="eh-author-role">WordPress Plugin Author</span>
                    <div class="eh-author-links">
                        <a href="https://www.linkedin.com/in/akash-wpexpert" target="_blank" rel="noopener noreferrer" title="LinkedIn">
                            <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg"><path d="M19 0h-14c-2.761 0-5 2.239-5 5v14c0 2.761 2.239 5 5 5h14c2.762 0 5-2.239 5-5v-14c0-2.761-2.238-5-5-5zm-11 19h-3v-11h3v11zm-1.5-12.268c-.966 0-1.75-.79-1.75-1.764s.784-1.764 1.75-1.764 1.75.79 1.75 1.764-.783 1.764-1.75 1.764zm13.5 12.268h-3v-5.604c0-3.368-4-3.113-4 0v5.604h-3v-11h3v1.765c1.396-2.586 7-2.777 7 2.476v6.759z"/></svg>
                        </a>
                    </div>
                </div>
            </div>
        </div>

        <div class="eh-tabs">
            <a href="?page=eh-smtp-hub&tab=submissions" class="eh-tab <?php echo $active_tab == 'submissions' ? 'active' : ''; ?>">Submissions</a>
            <?php if (isset($settings['enable_templates']) && $settings['enable_templates'] === '1'): ?>
                <a href="?page=eh-smtp-hub&tab=templates" class="eh-tab <?php echo $active_tab == 'templates' ? 'active' : ''; ?>">Form Templates</a>
            <?php endif; ?>
            <a href="?page=eh-smtp-hub&tab=settings" class="eh-tab <?php echo $active_tab == 'settings' ? 'active' : ''; ?>">SMTP Settings</a>
        </div>

        <?php if ($active_tab == 'settings'): ?>
            <form method="post" action="">
                <?php wp_nonce_field('eh_smtp_action', 'eh_smtp_nonce'); ?>
                <div class="eh-toggle">
                    <input type="checkbox" name="active" value="1" <?php checked($settings['active'], '1'); ?> style="width: 18px; height: 18px;">
                    <span style="font-weight: 600; font-size: 14px; color: #0369a1;">SMTP Service is Active</span>
                </div>

                <div class="eh-card">
                    <h2 class="eh-section-title">SMTP Configuration</h2>
                    <div class="eh-grid">
                        <div class="eh-form-group">
                            <label class="eh-label">Provider</label>
                            <select name="provider" class="eh-select" id="eh_provider_select" onchange="eh_update_provider_ui()">
                                <option value="google" <?php selected($settings['provider'], 'google'); ?>>Gmail/Google Workspace</option>
                                <option value="outlook" <?php selected($settings['provider'], 'outlook'); ?>>Outlook/Office 365</option>
                                <option value="custom" <?php selected($settings['provider'], 'custom'); ?>>Custom SMTP</option>
                            </select>
                        </div>
                        <div class="eh-form-group" id="eh_custom_host_group" style="display: <?php echo $settings['provider'] === 'custom' ? 'block' : 'none'; ?>;">
                            <label class="eh-label">
                                Custom SMTP Host <span style="font-weight:normal; font-size:11px; color:#64748b;">(Optional)</span>
                                <div class="eh-tooltip-wrap">
                                    <span class="eh-info-icon">?</span>
                                    <div class="eh-tooltip-content">Leave empty to auto-discover using your email domain! Or enter your Outgoing Server (e.g. mail.yourdomain.com).</div>
                                </div>
                            </label>
                            <input type="text" name="custom_host" value="<?php echo esc_attr($settings['custom_host'] ?? ''); ?>" class="eh-input" placeholder="Leave empty for Smart Auto-Discovery">
                        </div>
                        <div class="eh-form-group">
                            <label class="eh-label">Sender Name</label>
                            <input type="text" name="sender_name" value="<?php echo esc_attr($settings['sender_name']); ?>" class="eh-input">
                        </div>
                    </div>
                    <div class="eh-grid">
                        <div class="eh-form-group">
                            <label class="eh-label">
                                <span id="eh_email_label_text">Auth Email</span>
                                <div class="eh-tooltip-wrap">
                                    <span class="eh-info-icon">?</span>
                                    <div class="eh-tooltip-content">Enter your <strong>full email address</strong> (e.g. yourname@yourdomain.com).</div>
                                </div>
                            </label>
                            <input type="email" name="email" id="eh_auth_email_input" value="<?php echo esc_attr($settings['email']); ?>" class="eh-input" required>
                        </div>
                        <div class="eh-form-group">
                            <label class="eh-label">
                                <span id="eh_password_label_text">App Password</span>
                                <div class="eh-tooltip-wrap">
                                    <span class="eh-info-icon">?</span>
                                    <div class="eh-tooltip-content">Enter the <strong>password</strong> for this email account (e.g. your cPanel password). For Google/Outlook, use an App Password.</div>
                                </div>
                            </label>
                            <input type="password" name="password" id="eh_auth_password_input" value="<?php echo !empty($settings['password']) ? '***************' : ''; ?>" class="eh-input" required>
                            <p id="eh_app_password_links" style="font-size: 11px; margin-top: 5px; display: <?php echo $settings['provider'] === 'custom' ? 'none' : 'block'; ?>;">
                                <a href="<?php echo esc_url($google_pass_link); ?>" target="_blank" rel="noopener noreferrer">Google App Password</a> | 
                                <a href="<?php echo esc_url($outlook_pass_link); ?>" target="_blank" rel="noopener noreferrer">Microsoft App Password</a>
                            </p>
                        </div>
                    </div>
                    
                    <script>
                        function eh_update_provider_ui() {
                            var provider = document.getElementById('eh_provider_select').value;
                            var isCustom = (provider === 'custom');
                            var isGoogle = (provider === 'google');
                            var googleLink = <?php echo wp_json_encode($google_pass_link); ?>;
                            var outlookLink = <?php echo wp_json_encode($outlook_pass_link); ?>;
                            
                            document.getElementById('eh_custom_host_group').style.display = isCustom ? 'block' : 'none';
                            document.getElementById('eh_app_password_links').style.display = isCustom ? 'none' : 'block';
                            document.getElementById('eh_email_label_text').innerText = isCustom ? 'Webmail / SMTP Email' : 'Auth Email';
                            document.getElementById('eh_password_label_text').innerText = isCustom ? 'Email / SMTP Password' : 'App Password';
                            
                            if (!isCustom) {
                                var wrap = document.getElementById('eh_app_password_links');
                                var a1 = document.createElement('a');
                                a1.href = googleLink;
                                a1.target = '_blank';
                                a1.rel = 'noopener noreferrer';
                                a1.textContent = 'Google App Password';
                                if (isGoogle) {
                                    a1.style.fontWeight = 'bold';
                                    a1.style.color = '#2563eb';
                                }

                                var a2 = document.createElement('a');
                                a2.href = outlookLink;
                                a2.target = '_blank';
                                a2.rel = 'noopener noreferrer';
                                a2.textContent = 'Microsoft App Password';
                                if (!isGoogle) {
                                    a2.style.fontWeight = 'bold';
                                    a2.style.color = '#2563eb';
                                }

                                wrap.replaceChildren(a1, document.createTextNode(' | '), a2);
                            }
                        }
                        
                        document.addEventListener("DOMContentLoaded", function() {
                            eh_update_provider_ui();
                        });
                    </script>

                    <div class="eh-grid" style="align-items: end;">
                        <div class="eh-form-group">
                            <label class="eh-label">
                                Custom SMTP Port (Optional)
                                <div class="eh-tooltip-wrap">
                                    <span class="eh-info-icon">?</span>
                                    <div class="eh-tooltip-content">Enter the <strong>Outgoing SMTP Port</strong> (usually 465 for SSL or 587 for TLS). This is only needed if our auto-scan doesn't pick it up.</div>
                                </div>
                            </label>
                            <input type="text" name="custom_port" value="<?php echo esc_attr($settings['custom_port']); ?>" class="eh-input" placeholder="e.g. 587, 465, 2525">
                            <input type="hidden" name="working_port" value="<?php echo esc_attr($settings['working_port']); ?>">
                        </div>
                        <div class="eh-form-group">
                            <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; display: flex; align-items: center; gap: 10px;">
                                <div style="width: 8px; height: 8px; border-radius: 50%; background: <?php echo !empty($settings['working_port']) ? '#22c55e' : '#ef4444'; ?>;"></div>
                                <div style="font-size: 12px; font-weight: 600; color: #475569;">
                                    <?php 
                                    if (!empty($settings['working_port'])) {
                                        echo "Active Connection: Port " . esc_html($settings['working_port']);
                                    } else {
                                        echo "Connection Status: No working port found";
                                    }
                                    ?>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="eh-card">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
                        <h2 class="eh-section-title" style="margin-bottom: 0;">Automated Responses</h2>
                        <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 20px; padding: 4px 12px; display: flex; align-items: center; gap: 8px;">
                            <input type="checkbox" name="enable_templates" value="1" <?php checked($settings['enable_templates'], '1'); ?> style="margin: 0; width: 14px; height: 14px;">
                            <span style="font-size: 11px; font-weight: 700; color: #475569; text-transform: uppercase; letter-spacing: 0.5px;">Enable Form Templates</span>
                        </div>
                    </div>
                    <div class="eh-form-group">
                        <label class="eh-label">Admin Notification Email(s)</label>
                        <input type="text" name="admin_email" value="<?php echo esc_attr($settings['admin_email']); ?>" class="eh-input" placeholder="e.g. admin@domain.com, manager@domain.com">
                        <p style="font-size: 11px; color: #64748b; margin-top: 5px;">Separate multiple emails with commas.</p>
                    </div>
                    <div class="eh-grid">
                        <div class="eh-form-group">
                            <label class="eh-label">CC Email(s)</label>
                            <input type="text" name="admin_cc" value="<?php echo esc_attr($settings['admin_cc']); ?>" class="eh-input" placeholder="e.g. boss@domain.com">
                        </div>
                        <div class="eh-form-group">
                            <label class="eh-label">BCC Email(s)</label>
                            <input type="text" name="admin_bcc" value="<?php echo esc_attr($settings['admin_bcc']); ?>" class="eh-input" placeholder="e.g. secret@domain.com">
                        </div>
                    </div>
                    <div class="eh-grid">
                        <div class="eh-form-group">
                            <label class="eh-label">Customer From Email (Optional)</label>
                            <input type="email" name="customer_from_email" value="<?php echo esc_attr($settings['customer_from_email']); ?>" class="eh-input" placeholder="e.g. support@domain.com">
                            <p style="font-size: 11px; color: #64748b; margin-top: 5px;">If left blank, the SMTP Auth email will be used.</p>
                        </div>
                        <div class="eh-form-group">
                            <label class="eh-label">Customer Subject</label>
                            <input type="text" name="customer_subject" value="<?php echo esc_attr($settings['customer_subject']); ?>" class="eh-input">
                        </div>
                    </div>
                    <div class="eh-form-group">
                        <label class="eh-label">Submission Log Retention</label>
                        <select name="log_retention" class="eh-select">
                            <option value="0" <?php selected($settings['log_retention'], '0'); ?>>Keep Forever</option>
                            <option value="15" <?php selected($settings['log_retention'], '15'); ?>>15 Days</option>
                            <option value="30" <?php selected($settings['log_retention'], '30'); ?>>30 Days</option>
                            <option value="60" <?php selected($settings['log_retention'], '60'); ?>>60 Days</option>
                        </select>
                    </div>
                    <div class="eh-form-group">
                        <label class="eh-label">Customer Message</label>
                        <?php 
                        wp_editor($settings['customer_template'], 'customer_template', [
                            'textarea_name' => 'customer_template',
                            'editor_class' => 'eh-textarea',
                            'media_buttons' => true,
                            'textarea_rows' => 10,
                        ]); 
                        ?>
                        <p style="font-size: 11px; color: #64748b;">Use <strong>{{name}}</strong> to personalize.</p>
                    </div>
                    <div class="eh-form-group">
                        <label class="eh-label">Global Email Footer Text</label>
                        <input type="text" name="footer_text" value="<?php echo esc_attr(isset($settings['footer_text']) ? $settings['footer_text'] : "© " . wp_date('Y') . " " . get_bloginfo('name') . ". All rights reserved."); ?>" class="eh-input">
                        <p style="font-size: 11px; color: #64748b;">This will appear at the bottom of all emails if not overridden in Form Templates.</p>
                    </div>
                </div>

                <div class="eh-card" style="margin-top: 30px; border-top: 4px solid #3b82f6;">
                    <h2 class="eh-section-title">PDF Branding & Customizer</h2>
                    <p style="font-size: 13px; color: #475569; margin-bottom: 20px;">Customize the appearance of your downloadable submission PDFs. Set your company logo, main brand color, and a sign-off signature.</p>
                    
                    <div class="eh-form-group">
                        <label class="eh-label">PDF Header Logo</label>
                        <div style="display: flex; gap: 10px; align-items: center;">
                            <input type="hidden" name="pdf_logo" id="eh_pdf_logo_val" value="<?php echo esc_attr($settings['pdf_logo'] ?? ''); ?>">
                            <div id="eh_pdf_logo_preview" style="width: 100px; height: 50px; background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 6px; display: flex; align-items: center; justify-content: center; overflow: hidden;">
                                <?php if (!empty($settings['pdf_logo'])): ?>
                                    <img src="<?php echo esc_url(wp_get_attachment_url($settings['pdf_logo'])); ?>" style="max-width: 100%; max-height: 100%; object-fit: contain;">
                                <?php else: ?>
                                    <span style="font-size: 10px; color: #94a3b8;">No Logo</span>
                                <?php endif; ?>
                            </div>
                            <button type="button" id="eh_pdf_logo_btn" class="eh-view-btn" style="width: 120px; font-size: 12px; height: 36px; line-height: 34px;">Select Logo</button>
                            <button type="button" id="eh_pdf_logo_remove" class="eh-view-btn" style="width: 80px; font-size: 12px; height: 36px; line-height: 34px; border-color: #ef4444; color: #ef4444; <?php echo empty($settings['pdf_logo']) ? 'display:none;' : ''; ?>">Remove</button>
                        </div>
                        <p style="font-size: 11px; color: #64748b; margin-top: 5px;">Recommended image width: 200px - 400px (PNG/JPG format).</p>
                    </div>

                    <div class="eh-grid">
                        <div class="eh-form-group">
                            <label class="eh-label">PDF Brand Color</label>
                            <div style="display: flex; gap: 10px; align-items: center;">
                                <input type="color" name="pdf_color" value="<?php echo esc_attr($settings['pdf_color'] ?? '#2563eb'); ?>" style="width: 48px; height: 40px; border: 1px solid #cbd5e1; border-radius: 8px; cursor: pointer; padding: 0;">
                                <input type="text" id="eh_pdf_color_text" value="<?php echo esc_attr($settings['pdf_color'] ?? '#2563eb'); ?>" class="eh-input" style="max-width: 120px;" readonly>
                            </div>
                        </div>
                        <div class="eh-form-group">
                            <label class="eh-label">PDF Signature / Sign-off Text</label>
                            <input type="text" name="pdf_signature" value="<?php echo esc_attr($settings['pdf_signature'] ?? ''); ?>" class="eh-input" placeholder="e.g. Best regards, Team SMTP Hub">
                        </div>
                    </div>
                </div>

                <script>
                document.addEventListener('DOMContentLoaded', function() {
                    // Media Library Logo Selector
                    var file_frame;
                    var selectBtn = document.getElementById('eh_pdf_logo_btn');
                    var removeBtn = document.getElementById('eh_pdf_logo_remove');
                    var inputField = document.getElementById('eh_pdf_logo_val');
                    var previewContainer = document.getElementById('eh_pdf_logo_preview');

                    if (selectBtn) {
                        selectBtn.addEventListener('click', function(event) {
                            event.preventDefault();
                            if (file_frame) {
                                file_frame.open();
                                return;
                            }
                            file_frame = wp.media.frames.file_frame = wp.media({
                                title: 'Select PDF Header Logo',
                                button: { text: 'Use Logo' },
                                multiple: false
                            });
                            file_frame.on('select', function() {
                                var attachment = file_frame.state().get('selection').first().toJSON();
                                inputField.value = attachment.id;
                                var img = document.createElement('img');
                                img.src = attachment.url;
                                img.style.cssText = 'max-width:100%; max-height:100%; object-fit:contain;';
                                previewContainer.replaceChildren(img);
                                removeBtn.style.display = 'inline-block';
                            });
                            file_frame.open();
                        });
                    }

                    if (removeBtn) {
                        removeBtn.addEventListener('click', function(event) {
                            event.preventDefault();
                            inputField.value = '';
                            var span = document.createElement('span');
                            span.style.cssText = 'font-size: 10px; color: #94a3b8;';
                            span.textContent = 'No Logo';
                            previewContainer.replaceChildren(span);
                            removeBtn.style.display = 'none';
                        });
                    }

                    // Color picker sync
                    var colorPicker = document.querySelector('input[type="color"][name="pdf_color"]');
                    var colorText = document.getElementById('eh_pdf_color_text');
                    if (colorPicker && colorText) {
                        colorPicker.addEventListener('input', function() {
                            colorText.value = colorPicker.value;
                        });
                    }
                });
                </script>

                <div style="margin-top: 20px; text-align: right;">
                    <button type="submit" name="submit_eh_settings" class="eh-submit-btn">Save Settings</button>
                </div>
            </form>

            <form method="post" action="">
                <?php wp_nonce_field('eh_smtp_action', 'eh_smtp_nonce'); ?>
                <div class="eh-card" style="margin-top: 30px; border-top: 4px solid #10b981;">
                    <h2 class="eh-section-title">Test Email Configuration</h2>
                    <p style="font-size: 13px; color: #475569; margin-bottom: 15px;">Send a test email to verify that your SMTP settings are configured correctly. Save your settings above before testing.</p>
                    <div class="eh-grid" style="align-items: end;">
                        <div class="eh-form-group" style="margin-bottom: 0;">
                            <label class="eh-label">Send To Email</label>
                            <input type="email" name="test_email_to" class="eh-input" placeholder="e.g. yourmail@gmail.com" required>
                        </div>
                        <div class="eh-form-group" style="margin-bottom: 0;">
                            <button type="submit" name="submit_eh_test_email" class="eh-submit-btn" style="background-color: #10b981; width: 100%;">Send Test Email</button>
                        </div>
                    </div>
                    <?php
                    $debug_log = get_transient('eh_smtp_test_log');
                    if ($debug_log !== false):
                        delete_transient('eh_smtp_test_log');
                    ?>
                        <div style="margin-top: 20px; border-top: 1px solid #e2e8f0; padding-top: 20px;">
                            <label class="eh-label" style="color: #64748b;">SMTP Debug Connection Log</label>
                            <textarea readonly style="width: 100%; height: 200px; font-family: monospace; font-size: 11px; background: #0f172a; color: #38bdf8; border: 1px solid #334155; border-radius: 8px; padding: 12px; margin-top: 8px; line-height: 1.4;" placeholder="No log capture."><?php echo esc_textarea($debug_log); ?></textarea>
                        </div>
                    <?php endif; ?>
                </div>
            </form>

        <?php elseif ($active_tab == 'templates'): ?>
            <?php
            $all_forms = eh_scan_all_forms();
            $templates = get_option('eh_form_templates', []);
            $first_form_key = !empty($all_forms) ? array_keys($all_forms)[0] : '';
            $selected_form = isset($_GET['form_id']) ? sanitize_text_field(wp_unslash($_GET['form_id'])) : $first_form_key;
            $current_template = isset($templates[$selected_form]) ? $templates[$selected_form] : [
                'admin_to' => $settings['admin_email'],
                'admin_subject' => 'New Form Submission',
                'admin_message' => "You have a new form submission.\n\n[all-fields]",
                'customer_subject' => $settings['customer_subject'],
                'customer_message' => $settings['customer_template'],
                'sender_name' => $settings['sender_name'],
                'footer_text' => isset($settings['footer_text']) ? $settings['footer_text'] : "© " . wp_date('Y') . " " . get_bloginfo('name') . ". All rights reserved.",
            ];
            ?>
            <div style="display: flex; gap: 25px;">
                <div style="width: 250px;">
                    <div class="eh-card" style="padding: 15px;">
                        <h2 class="eh-section-title" style="font-size: 14px; margin-bottom: 15px;">Your Forms</h2>
                        <div style="display: flex; flex-direction: column; gap: 5px;">
                            <?php if (empty($all_forms)): ?>
                                <p style="font-size: 12px; color: #94a3b8;">No forms detected yet. Create a form in Elementor to list it here.</p>
                            <?php endif; ?>
                            <?php foreach($all_forms as $key => $form): ?>
                                <a href="?page=eh-smtp-hub&tab=templates&form_id=<?php echo urlencode($key); ?>" 
                                   class="eh-sub-tab <?php echo $selected_form == $key ? 'active' : ''; ?>" 
                                   style="display: block; text-align: left; margin: 0;">
                                   <?php echo esc_html($form); ?>
                                </a>
                            <?php endforeach; ?>
                        </div>
                    </div>
                </div>
                
                <div style="flex: 1;">
                    <?php if ($selected_form): ?>
                    <form method="post">
                        <?php wp_nonce_field('eh_smtp_action', 'eh_smtp_nonce'); ?>
                        <input type="hidden" name="form_id" value="<?php echo esc_attr($selected_form); ?>">
                        <div class="eh-card">
                            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
                                <h2 class="eh-section-title" style="margin: 0;">Editing: <?php echo esc_html($selected_form); ?></h2>
                                <span class="eh-badge">Active Template</span>
                            </div>
                            
                            <div style="border-bottom: 1px solid #e2e8f0; padding-bottom: 25px; margin-bottom: 25px;">
                                <h3 style="font-size: 14px; font-weight: 700; color: #6366f1; margin: 0 0 15px; text-transform: uppercase;">1. Admin Notification</h3>
                                <div class="eh-form-group">
                                    <label class="eh-label">Send Notification To</label>
                                    <input type="text" name="admin_to" value="<?php echo esc_attr($current_template['admin_to']); ?>" class="eh-input" placeholder="admin@example.com">
                                </div>
                                <div class="eh-grid">
                                    <div class="eh-form-group">
                                        <label class="eh-label">Admin Email Subject</label>
                                        <input type="text" name="admin_subject" value="<?php echo esc_attr($current_template['admin_subject']); ?>" class="eh-input">
                                    </div>
                                    <div class="eh-form-group">
                                        <label class="eh-label">Sender Name</label>
                                        <input type="text" name="sender_name_custom" value="<?php echo esc_attr($current_template['sender_name']); ?>" class="eh-input">
                                    </div>
                                </div>
                                <div class="eh-form-group">
                                    <label class="eh-label">Admin Email Message</label>
                                    <?php 
                                    wp_editor($current_template['admin_message'], 'admin_message', [
                                        'textarea_name' => 'admin_message',
                                        'editor_class' => 'eh-textarea',
                                        'media_buttons' => true,
                                        'textarea_rows' => 10,
                                    ]); 
                                    ?>
                                    <p style="font-size: 11px; color: #64748b;">Use <strong>[all-fields]</strong> or specific field tags.</p>
                                </div>
                            </div>

                            <div>
                                <h3 style="font-size: 14px; font-weight: 700; color: #10b981; margin: 0 0 15px; text-transform: uppercase;">2. Customer Auto-Reply</h3>
                                <div class="eh-form-group">
                                    <label class="eh-label">Customer Email Subject</label>
                                    <input type="text" name="customer_subject" value="<?php echo esc_attr($current_template['customer_subject']); ?>" class="eh-input">
                                </div>
                                <div class="eh-form-group">
                                    <label class="eh-label">Reply Message</label>
                                    <?php 
                                    wp_editor($current_template['customer_message'], 'customer_message', [
                                        'textarea_name' => 'customer_message',
                                        'editor_class' => 'eh-textarea',
                                        'media_buttons' => true,
                                        'textarea_rows' => 10,
                                    ]); 
                                    ?>
                                    <p style="font-size: 11px; color: #64748b;">This will be wrapped in our professional email design automatically.</p>
                                </div>
                                <div class="eh-form-group">
                                    <label class="eh-label">Custom Footer / Copyright Text</label>
                                    <input type="text" name="footer_text" value="<?php echo esc_attr(isset($current_template['footer_text']) ? $current_template['footer_text'] : ""); ?>" class="eh-input" placeholder="e.g. © 2026 Your Brand. All rights reserved.">
                                    <p style="font-size: 11px; color: #64748b;">Leave blank to use Global Footer settings.</p>
                                </div>
                            </div>

                            <div style="border-top: 1px solid #e2e8f0; padding-top: 25px; margin-top: 25px; margin-bottom: 25px;">
                                <h3 style="font-size: 14px; font-weight: 700; color: #f59e0b; margin: 0 0 15px; text-transform: uppercase;">3. Conditional Logic Rules</h3>
                                <p style="font-size: 13px; color: #64748b; margin-bottom: 15px;">Override notification routing or customer messages dynamically based on field values.</p>
                                
                                <div id="eh-rules-container" style="display: flex; flex-direction: column; gap: 15px;">
                                    <!-- Rules will be injected here by JS -->
                                </div>
                                
                                <div style="margin-top: 15px;">
                                    <button type="button" id="eh-add-rule-btn" class="eh-view-btn" style="width: auto; padding: 0 15px; background: #f1f5f9; color: #475569; border-color: #cbd5e1;">+ Add Conditional Rule</button>
                                </div>
                            </div>

                            <?php
                            $rules_json = !empty($current_template['conditional_rules'])
                                ? wp_json_encode($current_template['conditional_rules'], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)
                                : '[]';
                            ?>
                            <script>
                            document.addEventListener('DOMContentLoaded', function() {
                                var container = document.getElementById('eh-rules-container');
                                var addBtn = document.getElementById('eh-add-rule-btn');
                                var rules = <?php echo $rules_json; ?>;
                                var ruleIndex = 0;

                                function createRuleRow(rule = {}) {
                                    var idx = ruleIndex++;
                                    var fieldName = rule.field_name || '';
                                    var operator = rule.operator || 'equals';
                                    var value = rule.value || '';
                                    var action = rule.action || 'admin_to';
                                    var actionValue = rule.action_value || '';

                                    var row = document.createElement('div');
                                    row.className = 'eh-rule-row';
                                    row.style.cssText = 'display: flex; gap: 15px; align-items: start; background: #f8fafc; border: 1px solid #e2e8f0; padding: 15px; border-radius: 8px; position: relative; flex-wrap: wrap;';
                                     var layoutHtml = `
                                        <div style="flex: 1; min-width: 280px; display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px;">
                                            <div>
                                                <label class="eh-label" style="font-size: 10px; margin-bottom: 4px;">If Field Name</label>
                                                <input type="text" name="rules[${idx}][field_name]" value="${escapeHtml(fieldName)}" class="eh-input" placeholder="e.g. Department" required style="padding: 6px 10px; font-size: 13px;">
                                            </div>
                                            <div>
                                                <label class="eh-label" style="font-size: 10px; margin-bottom: 4px;">Operator</label>
                                                <select name="rules[${idx}][operator]" class="eh-select" style="padding: 6px 10px; font-size: 13px; height: 34px;">
                                                    <option value="equals" ${operator === 'equals' ? 'selected' : ''}>Equals</option>
                                                    <option value="contains" ${operator === 'contains' ? 'selected' : ''}>Contains</option>
                                                </select>
                                            </div>
                                            <div>
                                                <label class="eh-label" style="font-size: 10px; margin-bottom: 4px;">Value</label>
                                                <input type="text" name="rules[${idx}][value]" value="${escapeHtml(value)}" class="eh-input" placeholder="e.g. Sales" required style="padding: 6px 10px; font-size: 13px;">
                                            </div>
                                        </div>
                                        <div style="flex: 1.2; min-width: 320px; display: grid; grid-template-columns: 1.2fr 2fr; gap: 10px;">
                                            <div>
                                                <label class="eh-label" style="font-size: 10px; margin-bottom: 4px;">Then Action</label>
                                                <select name="rules[${idx}][action]" class="eh-select" style="padding: 6px 10px; font-size: 13px; height: 34px;">
                                                    <option value="admin_to" ${action === 'admin_to' ? 'selected' : ''}>Send Admin To</option>
                                                    <option value="customer_subject" ${action === 'customer_subject' ? 'selected' : ''}>Customize Subject</option>
                                                    <option value="customer_message" ${action === 'customer_message' ? 'selected' : ''}>Customize Message</option>
                                                </select>
                                            </div>
                                            <div>
                                                <label class="eh-label" style="font-size: 10px; margin-bottom: 4px;">Action Value</label>
                                                <textarea name="rules[${idx}][action_value]" class="eh-textarea" placeholder="e.g. sales@domain.com" required style="height: 34px; min-height: 34px; padding: 6px 10px; font-size: 13px; line-height: 1.4; resize: vertical;">${escapeHtml(actionValue)}</textarea>
                                            </div>
                                        </div>
                                    `;

                                    row.innerHTML = layoutHtml;

                                    var removeBtn = document.createElement('button');
                                    removeBtn.type = 'button';
                                    removeBtn.className = 'eh-view-btn';
                                    removeBtn.style.cssText = 'width: auto; padding: 0 12px; margin-top: 18px; border-color: #ef4444; color: #ef4444; height: 34px; line-height: 32px; font-size: 12px;';
                                    removeBtn.textContent = 'Remove';
                                    removeBtn.addEventListener('click', function() {
                                        row.remove();
                                    });

                                    row.appendChild(removeBtn);
                                    container.appendChild(row);
                                }

                                function escapeHtml(text) {
                                    return text
                                        .replace(/&/g, "&amp;")
                                        .replace(/</g, "&lt;")
                                        .replace(/>/g, "&gt;")
                                        .replace(/"/g, "&quot;")
                                        .replace(/'/g, "&#039;");
                                }

                                // Render existing rules
                                if (rules && rules.length > 0) {
                                    rules.forEach(function(r) {
                                        createRuleRow(r);
                                    });
                                }

                                // Add new rule trigger
                                addBtn.addEventListener('click', function(e) {
                                    e.preventDefault();
                                    createRuleRow();
                                });
                            });
                            </script>

                            <div style="margin-top: 30px; text-align: right;">
                                <button type="submit" name="submit_eh_template" class="eh-submit-btn" style="background: #2563eb;">Update Form Template</button>
                            </div>
                        </div>
                    </form>
                    <?php else: ?>
                        <div class="eh-card" style="text-align: center; padding: 50px;">
                            <span class="dashicons dashicons-forms" style="font-size: 48px; width: 48px; height: 48px; color: #cbd5e1;"></span>
                            <h2 style="color: #64748b; margin-top: 20px;">No Forms Selected</h2>
                            <p style="color: #94a3b8;">Please select a form from the left sidebar or submit a form on your site to see it here.</p>
                        </div>
                    <?php endif; ?>
                </div>
            </div>

        <?php elseif ($active_tab == 'submissions'): ?>
            <?php
            global $wpdb;
            $table_name = esc_sql($wpdb->prefix . 'eh_submissions');
            
            // Filters
            $current_filter = isset($_GET['form_filter']) ? sanitize_text_field(wp_unslash($_GET['form_filter'])) : '';
            $date_filter = isset($_GET['date_filter']) ? sanitize_key(wp_unslash($_GET['date_filter'])) : 'all';
            $status_tab = isset($_GET['status']) ? sanitize_key(wp_unslash($_GET['status'])) : 'active';
            $search_term = isset($_GET['e_search']) ? sanitize_text_field(wp_unslash($_GET['e_search'])) : '';

            // Get dynamic mapping from Elementor + DB names
            $all_forms = eh_scan_all_forms();

            // Analytics Stats (Prepared)
            $today_start = current_time('Y-m-d') . ' 00:00:00';
            $total_count = absint($wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM `{$table_name}` WHERE status != %s AND is_spam = %d", 'trash', 0)));
            $success_count = absint($wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM `{$table_name}` WHERE status != %s AND delivery_status IN (%s, %s) AND is_spam = %d", 'trash', 'success', 'sent', 0)));
            $fail_count = absint($wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM `{$table_name}` WHERE status != %s AND delivery_status = %s AND is_spam = %d", 'trash', 'failed', 0)));
            $spam_today = absint($wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM `{$table_name}` WHERE is_spam = %d AND time >= %s", 1, $today_start)));
            $total_blocked = absint($wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM `{$table_name}` WHERE is_spam = %d", 1)));
            $success_rate = $total_count > 0 ? round(($success_count / $total_count) * 100) : 0;
            ?>
            
            <div class="eh-grid" style="margin-bottom: 25px; grid-template-columns: repeat(5, 1fr);">
                <div class="eh-card" style="padding: 15px; margin-bottom: 0; text-align: center; border-bottom: 4px solid #2563eb;">
                    <div style="font-size: 10px; font-weight: 800; color: #94a3b8; text-transform: uppercase;">Total Active</div>
                    <div style="font-size: 20px; font-weight: 800; color: #1e293b; margin-top: 5px;"><?php echo esc_html($total_count); ?></div>
                </div>
                <div class="eh-card" style="padding: 15px; margin-bottom: 0; text-align: center; border-bottom: 4px solid #22c55e;">
                    <div style="font-size: 10px; font-weight: 800; color: #94a3b8; text-transform: uppercase;">Sent Successfully</div>
                    <div style="font-size: 20px; font-weight: 800; color: #1e293b; margin-top: 5px;"><?php echo esc_html($success_count); ?></div>
                </div>
                <div class="eh-card" style="padding: 15px; margin-bottom: 0; text-align: center; border-bottom: 4px solid #ef4444;">
                    <div style="font-size: 10px; font-weight: 800; color: #94a3b8; text-transform: uppercase;">Delivery Failed</div>
                    <div style="font-size: 20px; font-weight: 800; color: #1e293b; margin-top: 5px;"><?php echo esc_html($fail_count); ?></div>
                </div>
                <div class="eh-card" style="padding: 15px; margin-bottom: 0; text-align: center; border-bottom: 4px solid #f59e0b;">
                    <div style="font-size: 10px; font-weight: 800; color: #94a3b8; text-transform: uppercase;">Spam Today</div>
                    <div style="font-size: 20px; font-weight: 800; color: #1e293b; margin-top: 5px;"><?php echo esc_html($spam_today); ?> / <?php echo esc_html($total_blocked); ?></div>
                    <div style="font-size: 8px; color: #94a3b8; margin-top: 2px;">TODAY / TOTAL BLOCKED</div>
                </div>
                <div class="eh-card" style="padding: 15px; margin-bottom: 0; text-align: center; border-bottom: 4px solid #8b5cf6;">
                    <div style="font-size: 10px; font-weight: 800; color: #94a3b8; text-transform: uppercase;">Success Rate</div>
                    <div style="font-size: 20px; font-weight: 800; color: #1e293b; margin-top: 5px;"><?php echo esc_html($success_rate); ?>%</div>
                </div>
            </div>

            <div style="display: flex; gap: 15px; margin-bottom: 25px;">
                <a href="?page=eh-smtp-hub&tab=submissions&status=active" class="eh-tab <?php echo $status_tab == 'active' ? 'active' : ''; ?>" style="font-size: 12px; padding: 8px 15px;">Inbox</a>
                <a href="?page=eh-smtp-hub&tab=submissions&status=starred" class="eh-tab <?php echo $status_tab == 'starred' ? 'active' : ''; ?>" style="font-size: 12px; padding: 8px 15px;">Starred</a>
                <a href="?page=eh-smtp-hub&tab=submissions&status=spam" class="eh-tab <?php echo $status_tab == 'spam' ? 'active' : ''; ?>" style="font-size: 12px; padding: 8px 15px;">Spam</a>
                <a href="?page=eh-smtp-hub&tab=submissions&status=trash" class="eh-tab <?php echo $status_tab == 'trash' ? 'active' : ''; ?>" style="font-size: 12px; padding: 8px 15px;">Trash</a>
            </div>

            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 25px; flex-wrap: wrap; gap: 15px;">
                <div style="display: flex; gap: 15px; align-items: center; flex: 1; min-width: 300px;">
                    <div class="eh-sub-tabs" style="margin-bottom: 0; display: flex; align-items: center; gap: 8px;">
                        <a href="?page=eh-smtp-hub&tab=submissions&status=<?php echo esc_attr($status_tab); ?>&date_filter=<?php echo esc_attr($date_filter); ?>" class="eh-sub-tab <?php echo $current_filter == '' ? 'active' : ''; ?>">All Forms</a>
                        <?php 
                        foreach($all_forms as $key => $form): 
                            if(empty($form)) continue;
                        ?>
                            <a href="?page=eh-smtp-hub&tab=submissions&form_filter=<?php echo rawurlencode($key); ?>&status=<?php echo esc_attr($status_tab); ?>&date_filter=<?php echo esc_attr($date_filter); ?>" class="eh-sub-tab <?php echo $current_filter == $key ? 'active' : ''; ?>"><?php echo esc_html($form); ?></a>
                        <?php endforeach; ?>

                        <!-- Search Popup Toggle -->
                        <div style="position: relative; margin-left: 5px;">
                            <button type="button" onclick="document.getElementById('eh-search-pop').classList.toggle('active')" class="eh-sub-tab" style="cursor: pointer; display: flex; align-items: center; justify-content: center; width: 32px; height: 32px; padding: 0; <?php echo $search_term !== '' ? 'background: #eff6ff; border-color: #2563eb; color: #2563eb;' : ''; ?>">
                                <span class="dashicons dashicons-search" style="font-size: 16px; width: 16px; height: 16px; margin-top: 2px;"></span>
                            </button>
                            <div id="eh-search-pop" style="display: none; position: absolute; left: 0; top: 100%; margin-top: 8px; background: white; border: 1px solid #c3c4c7; border-radius: 8px; box-shadow: 0 10px 15px -3px rgba(0,0,0,0.1); padding: 12px; z-index: 100; min-width: 250px;">
                                <div style="font-size: 11px; font-weight: 700; color: #64748b; text-transform: uppercase; margin-bottom: 8px;">Search Submissions</div>
                                <form method="get" action="" style="display: flex; gap: 5px;">
                                    <input type="hidden" name="page" value="eh-smtp-hub">
                                    <input type="hidden" name="tab" value="submissions">
                                    <input type="hidden" name="status" value="<?php echo esc_attr($status_tab); ?>">
                                    <input type="hidden" name="date_filter" value="<?php echo esc_attr($date_filter); ?>">
                                    <input type="hidden" name="form_filter" value="<?php echo esc_attr($current_filter); ?>">
                                    <input type="text" name="e_search" value="<?php echo esc_attr($search_term); ?>" placeholder="Name or email..." class="eh-input" style="height: 32px; font-size: 12px; flex: 1;" autofocus>
                                    <button type="submit" class="eh-view-btn" style="width: 50px; height: 32px; padding: 0; background: #2563eb; color: white; border: none; line-height: 32px;">Go</button>
                                </form>
                                <?php if($search_term !== ''): ?>
                                    <div style="margin-top: 10px; border-top: 1px solid #f1f5f9; padding-top: 10px;">
                                        <a href="?page=eh-smtp-hub&tab=submissions&status=<?php echo esc_attr($status_tab); ?>&date_filter=<?php echo esc_attr($date_filter); ?>&form_filter=<?php echo rawurlencode($current_filter); ?>" style="font-size: 11px; color: #ef4444; text-decoration: none; font-weight: 600;">&times; Clear Search Results</a>
                                    </div>
                                <?php endif; ?>
                            </div>
                        </div>
                    </div>
                </div>

                <div style="display: flex; gap: 15px; align-items: center;">
                    <div style="background: white; border: 1px solid #e2e8f0; padding: 4px; border-radius: 10px; display: flex; gap: 4px; box-shadow: 0 1px 2px rgba(0,0,0,0.05);">
                        <?php 
                        $dates = ['all' => 'All Time', 'today' => 'Today', '7d' => '7 Days', '30d' => '30 Days'];
                        foreach($dates as $key => $label): 
                        ?>
                            <a href="?page=eh-smtp-hub&tab=submissions&date_filter=<?php echo esc_attr($key); ?>&form_filter=<?php echo rawurlencode($current_filter); ?>&status=<?php echo esc_attr($status_tab); ?><?php echo $search_term !== '' ? '&e_search=' . rawurlencode($search_term) : ''; ?>" 
                               style="padding: 6px 14px; border-radius: 8px; text-decoration: none; font-size: 11px; font-weight: 700; transition: all 0.2s; <?php echo $date_filter == $key ? 'background:#2563eb; color:white;' : 'color:#64748b;'; ?>">
                               <?php echo esc_html($label); ?>
                            </a>
                        <?php endforeach; ?>
                    </div>

                    <a href="<?php echo esc_url(wp_nonce_url(add_query_arg('eh_export_csv', '1'), 'eh_smtp_export_csv')); ?>" class="eh-view-btn" style="background:#10b981; color:white; border:none; width: 120px;">EXPORT TO CSV</a>
                </div>
            </div>

            <form method="post" id="eh_bulk_form" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <input type="hidden" name="action" value="eh_bulk_action_process">
                <input type="hidden" name="redirect_to" value="<?php echo esc_attr(isset($_SERVER['REQUEST_URI']) ? esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'])) : admin_url('admin.php?page=eh-smtp-hub&tab=submissions')); ?>">
                <?php wp_nonce_field('eh_smtp_bulk', 'eh_smtp_nonce'); ?>
                <div id="eh_bulk_bar" class="eh-bulk-bar">
                    <div style="font-weight: 600; font-size: 14px;"><span id="eh_selected_count">0</span> items selected</div>
                    <div style="display: flex; gap: 12px; align-items: center;">
                        <select name="eh_bulk_action" class="eh-bulk-select">
                            <option value="">Bulk Actions</option>
                            <?php if ($status_tab != 'trash'): ?>
                                <option value="trash">Move to Trash</option>
                            <?php else: ?>
                                <option value="active">Restore to Inbox</option>
                            <?php endif; ?>
                            <option value="delete">Delete Permanently</option>
                        </select>
                        <button type="submit" class="eh-apply-btn">Apply</button>
                    </div>
                </div>

                <div class="eh-card" style="padding: 0; overflow: hidden; border: none; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1);">
                    <table class="eh-table">
                        <thead>
                            <tr>
                                <th style="width: 40px; padding-right: 0;"><input type="checkbox" id="eh_select_all"></th>
                                <th style="width: 20px; padding: 0;"></th>
                                <th>Date & Time</th>
                                <th>Form Source</th>
                                <th>Customer Identity</th>
                                <th style="text-align: right;">Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php
                            // Build Parameterized SQL Query with Real SQL LIMIT/OFFSET Pagination
                            $where_clauses = [];
                            $where_params  = [];
                            if ($current_filter !== '') {
                                $readable_name   = isset($all_forms[$current_filter]) ? $all_forms[$current_filter] : $current_filter;
                                $where_clauses[] = '(form_id = %s OR form_name = %s OR form_name = %s OR form_name = %s OR form_name = %s OR form_name = %s)';
                                array_push(
                                    $where_params,
                                    $current_filter,
                                    $readable_name,
                                    'Elementor: ' . $readable_name,
                                    'CF7: ' . $readable_name,
                                    'WPForms: ' . $readable_name,
                                    'FluentForms: ' . $readable_name
                                );
                            }
                            
                            if ($status_tab === 'starred') {
                                $where_clauses[] = 'is_starred = %d';
                                $where_params[]  = 1;
                                $where_clauses[] = 'status != %s';
                                $where_params[]  = 'trash';
                                $where_clauses[] = 'is_spam = %d';
                                $where_params[]  = 0;
                            } elseif ($status_tab === 'spam') {
                                $where_clauses[] = 'is_spam = %d';
                                $where_params[]  = 1;
                                $where_clauses[] = 'status != %s';
                                $where_params[]  = 'trash';
                            } elseif ($status_tab === 'trash') {
                                $where_clauses[] = 'status = %s';
                                $where_params[]  = 'trash';
                            } else {
                                $where_clauses[] = 'status != %s';
                                $where_params[]  = 'trash';
                                $where_clauses[] = 'is_spam = %d';
                                $where_params[]  = 0;
                            }

                            if ($date_filter === 'today') {
                                $today_start_local = current_time('Y-m-d') . ' 00:00:00';
                                $where_clauses[]   = 'time >= %s';
                                $where_params[]    = $today_start_local;
                            } elseif ($date_filter === '7d') {
                                $date_limit      = wp_date('Y-m-d H:i:s', time() - (7 * DAY_IN_SECONDS));
                                $where_clauses[] = 'time >= %s';
                                $where_params[]  = $date_limit;
                            } elseif ($date_filter === '30d') {
                                $date_limit      = wp_date('Y-m-d H:i:s', time() - (30 * DAY_IN_SECONDS));
                                $where_clauses[] = 'time >= %s';
                                $where_params[]  = $date_limit;
                            }

                            if ($search_term !== '') {
                                $like_val        = '%' . $wpdb->esc_like($search_term) . '%';
                                $where_clauses[] = '(customer_name LIKE %s OR customer_email LIKE %s OR form_data LIKE %s)';
                                array_push($where_params, $like_val, $like_val, $like_val);
                            }

                            $where_sql = !empty($where_clauses) ? ' WHERE ' . implode(' AND ', $where_clauses) : '';

                            $count_sql = "SELECT COUNT(*) FROM `{$table_name}` {$where_sql}";
                            if (!empty($where_params)) {
                                $count_sql = $wpdb->prepare($count_sql, $where_params);
                            }
                            $total_items = absint($wpdb->get_var($count_sql));

                            $per_page    = 20;
                            $paged       = isset($_GET['paged']) ? max(1, absint($_GET['paged'])) : 1;
                            $total_pages = $total_items > 0 ? (int) ceil($total_items / $per_page) : 1;
                            $offset      = ($paged - 1) * $per_page;

                            $list_sql = $wpdb->prepare(
                                "SELECT * FROM `{$table_name}` {$where_sql} ORDER BY time DESC LIMIT %d OFFSET %d",
                                array_merge($where_params, array($per_page, $offset))
                            );
                            $submissions = $wpdb->get_results($list_sql);

                            if ($submissions):
                                 foreach ($submissions as $sub):
                                    $sub_id = isset($sub->is_external) ? "E-" . absint($sub->id) : absint($sub->id);
                                    $is_starred = isset($sub->is_starred) && $sub->is_starred;
                                    ?>
                                    <tr class="eh-row" style="<?php echo isset($sub->is_external) ? 'background: #fafafc;' : ''; ?>">
                                        <td style="padding-right: 0;">
                                            <input type="checkbox" name="selected_ids[]" value="<?php echo absint($sub->id); ?>" class="eh-item-checkbox">
                                        </td>
                                        <td style="padding: 0;">
                                            <?php if(!isset($sub->is_external)): ?>
                                                <a href="<?php echo esc_url(wp_nonce_url("?page=eh-smtp-hub&tab=submissions&star_submission=" . absint($sub->id), "eh_smtp_submission_action")); ?>" class="eh-star <?php echo $is_starred ? 'active' : ''; ?>">&#9733;</a>
                                            <?php endif; ?>
                                        </td>
                                        <td style="white-space: nowrap; color: #64748b; font-weight: 500;">
                                            <span class="eh-time-display" data-utc="<?php echo esc_attr(get_gmt_from_date($sub->time) . 'Z'); ?>">
                                                <?php echo esc_html(wp_date('M d, Y', strtotime($sub->time))); ?><br>
                                                <small style="opacity: 0.7;"><?php echo esc_html(wp_date('h:i A', strtotime($sub->time))); ?></small>
                                            </span>
                                        </td>
                                        <td>
                                            <div class="eh-badge <?php echo isset($sub->is_external) ? 'external' : ''; ?>">
                                                <?php 
                                                    $form_name_cleaned = trim(str_replace(['Elementor: ', 'CF7: ', 'WPForms: ', 'FluentForms: '], '', $sub->form_name));
                                                    $form_name_display = ($sub->form_id && isset($all_forms[$sub->form_id])) 
                                                        ? $all_forms[$sub->form_id] 
                                                        : (isset($all_forms[$form_name_cleaned]) ? $all_forms[$form_name_cleaned] : $form_name_cleaned);
                                                    echo esc_html($form_name_display); 
                                                ?>
                                                <?php if(isset($sub->is_external)): ?>
                                                    <span class="eh-badge-sub">EXTERNAL RECORD</span>
                                                <?php endif; ?>
                                            </div>
                                        </td>
                                        <td>
                                            <div style="font-weight: 700; color: #334155;"><?php echo esc_html(!empty($sub->customer_name) ? $sub->customer_name : 'No Name Provided'); ?></div>
                                            <div style="font-size: 12px; color: #94a3b8;"><?php echo esc_html(!empty($sub->customer_email) ? $sub->customer_email : 'No Email Provided'); ?></div>
                                            <?php if (isset($sub->delivery_status)): ?>
                                                <div style="margin-top: 5px;">
                                                    <span style="font-size: 9px; font-weight: 800; text-transform: uppercase; padding: 2px 6px; border-radius: 4px; background: <?php echo ($sub->delivery_status === 'success' || $sub->delivery_status === 'sent') ? '#dcfce7' : '#fee2e2'; ?>; color: <?php echo ($sub->delivery_status === 'success' || $sub->delivery_status === 'sent') ? '#166534' : '#991b1b'; ?>;">
                                                        Delivery: <?php echo esc_html($sub->delivery_status); ?>
                                                     </span>
                                                </div>
                                            <?php endif; ?>
                                        </td>
                                        <td style="text-align: right; white-space: nowrap;">
                                            <div style="display: flex; align-items: center; justify-content: flex-end;">
                                                <button type="button" class="eh-view-btn" onclick="ehShowDetails(<?php echo esc_attr(wp_json_encode([
                                                    "id" => $sub_id,
                                                    "time" => get_gmt_from_date($sub->time) . 'Z',
                                                    "fallback_time" => wp_date('M d, Y \a\t h:i:s A', strtotime($sub->time)),
                                                    "form" => $form_name_display,
                                                    "name" => !empty($sub->customer_name) ? $sub->customer_name : 'Customer',
                                                    "email" => $sub->customer_email,
                                                    "status" => isset($sub->delivery_status) ? $sub->delivery_status : 'unknown',
                                                    "error" => isset($sub->error_log) ? $sub->error_log : '',
                                                    "data" => json_decode($sub->form_data, true),
                                                    "nonce" => wp_create_nonce("eh_smtp_submission_action")
                                                ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)); ?>)">VIEW DETAILS</button>
                                            </div>
                                        </td>
                                    </tr>
                                    <?php
                                endforeach;
                            else:
                                echo '<tr><td colspan="6" style="text-align:center; padding:60px; color: #94a3b8;">No submissions found.</td></tr>';
                            endif;
                            ?>
                        </tbody>
                    </table>
                </div>
                
                <?php if ($total_pages > 1): ?>
                <div style="padding: 20px 0; display: flex; justify-content: center; gap: 8px;">
                    <?php
                    echo wp_kses_post(paginate_links([
                        'base' => add_query_arg('paged', '%#%'),
                        'format' => '',
                        'prev_text' => '&laquo; Prev',
                        'next_text' => 'Next &raquo;',
                        'total' => $total_pages,
                        'current' => $paged,
                        'type' => 'plain',
                        'before_page_number' => '<span style="display:inline-block; padding: 6px 12px; background: white; border: 1px solid #e2e8f0; border-radius: 6px; font-weight: 600; color: #334155;">',
                        'after_page_number' => '</span>'
                    ]));
                    ?>
                </div>
                <?php endif; ?>
            </form>
        <?php endif; ?>
    </div> <!-- End .eh-hub-container -->
    <div id="ehViewModal" class="eh-modal-overlay" onclick="if(event.target == this) ehCloseModal()">
        <div class="eh-modal">
            <div class="eh-modal-header">
                <h3 style="margin:0; font-size: 16px; font-weight: 800; color: #1e293b;">Submission Details</h3>
                <button onclick="ehCloseModal()" style="background:none; border:none; font-size: 24px; cursor:pointer; color: #94a3b8;">&times;</button>
            </div>
            <div id="ehModalBody" class="eh-modal-body">
                <!-- Injected via JS -->
            </div>
            <div class="eh-modal-footer">
                <div style="display: flex; justify-content: space-between; align-items: center; width: 100%;">
                    <div id="eh_modal_resend_container">
                        <!-- Injected via JS -->
                    </div>
                    <div>
                        <button onclick="ehDownloadDetails()" class="eh-view-btn" style="background:#2563eb; color:white; border:none; width: 150px;">Download .PDF</button>
                        <button onclick="ehCloseModal()" class="eh-view-btn" style="width: 150px; margin-left:10px;">Close Window</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- jsPDF Library is enqueued locally via admin_enqueue_scripts -->

    <script>
        let currentSub = null;

        function ehEscapeHtml(val) {
            if (val === null || val === undefined) return '';
            return String(val)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#039;');
        }
        
        // Convert static time elements when DOM is ready
        document.addEventListener('DOMContentLoaded', function() {
            document.querySelectorAll('.eh-time-display').forEach(function(el) {
                var d = new Date(el.getAttribute('data-utc'));
                if (!isNaN(d.getTime())) {
                    var dateStr = d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
                    var timeStr = d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', hour12: true });
                    var small = document.createElement('small');
                    small.style.opacity = '0.7';
                    small.textContent = timeStr;
                    el.replaceChildren(document.createTextNode(dateStr), document.createElement('br'), small);
                }
            });
        });

        function ehShowDetails(sub) {
            if (!sub) return;
            const fieldsData = (sub.data && typeof sub.data === 'object') ? sub.data : {};
            document.body.style.overflow = 'hidden';
            currentSub = sub;
            const body = document.getElementById('ehModalBody');
            
            // Format time accurately to client's browser local time
            let displayTime = sub.fallback_time || sub.time;
            if (sub.time && sub.time.endsWith('Z')) {
                let d = new Date(sub.time);
                if (!isNaN(d.getTime())) {
                    let dateStr = d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
                    let timeStr = d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit', hour12: true });
                    displayTime = dateStr + ' at ' + timeStr;
                    currentSub.formattedTime = displayTime; // for PDF
                }
            }

            const isSuccess = (sub.status === 'success' || sub.status === 'sent');
            
            let rows = `
                <div style="background: #f8fafc; padding: 15px; border-radius: 8px; margin-bottom: 20px; border: 1px solid #edf2f7;">
                    <div style="display: flex; justify-content: space-between; align-items: flex-start;">
                        <div>
                            <div style="font-size: 11px; text-transform: uppercase; color: #94a3b8; font-weight: 800; margin-bottom: 4px;">Form Name</div>
                            <div style="font-weight: 700; color: #2563eb;">${ehEscapeHtml(sub.form)}</div>
                        </div>
                        <div style="text-align: right;">
                            <div style="font-size: 10px; font-weight: 800; color: ${isSuccess ? '#22c55e' : '#ef4444'}; text-transform: uppercase;">Delivery: ${ehEscapeHtml(sub.status)}</div>
                            ${sub.error ? `<div style="font-size: 9px; color: #ef4444; margin-top: 2px;">${ehEscapeHtml(sub.error)}</div>` : ''}
                        </div>
                    </div>
                    <div style="font-size: 11px; color: #64748b; margin-top: 8px;">Submitted on ${ehEscapeHtml(displayTime)}</div>
                </div>
            `;
            
            for (const [label, value] of Object.entries(fieldsData)) {
                rows += `
                    <div class="eh-detail-row">
                        <div class="eh-detail-label">${ehEscapeHtml(label)}</div>
                        <div class="eh-detail-value">${ehEscapeHtml(value || '-')}</div>
                    </div>
                `;
            }
            
            body.innerHTML = rows;
            const resendContainer = document.getElementById('eh_modal_resend_container');
            if (sub.id && /^\d+$/.test(String(sub.id)) && sub.nonce) {
                const a = document.createElement('a');
                a.href = '?page=eh-smtp-hub&tab=submissions&resend_submission=' + encodeURIComponent(sub.id) + '&_wpnonce=' + encodeURIComponent(sub.nonce);
                a.className = 'eh-view-btn';
                a.style.cssText = 'background: #10b981; color: white; border: none; width: 120px;';
                a.textContent = 'RESEND EMAIL';
                resendContainer.replaceChildren(a);
            } else {
                resendContainer.replaceChildren();
            }
            document.getElementById('ehViewModal').style.display = 'flex';
        }

        function ehCloseModal() {
            document.getElementById('ehViewModal').style.display = 'none';
            document.body.style.overflow = '';
        }

        async function ehDownloadDetails() {
            if(!currentSub) return;
            
            const { jsPDF } = window.jspdf;
            const doc = new jsPDF();
            
            // Brand Color parsing (Hex to RGB)
            const brandHex = (typeof ehSmtpPdfBranding !== 'undefined' && ehSmtpPdfBranding.color) ? ehSmtpPdfBranding.color : '#2563eb';
            const hex2rgb = (hex) => {
                const r = parseInt(hex.slice(1, 3), 16);
                const g = parseInt(hex.slice(3, 5), 16);
                const b = parseInt(hex.slice(5, 7), 16);
                return [r, g, b];
            };
            const [br, bg, bb] = hex2rgb(brandHex);

            // Draw Logo if available (base64)
            if (typeof ehSmtpPdfBranding !== 'undefined' && ehSmtpPdfBranding.logo) {
                try {
                    let format = 'PNG';
                    if (ehSmtpPdfBranding.logo.includes('image/jpeg') || ehSmtpPdfBranding.logo.includes('image/jpg')) {
                        format = 'JPEG';
                    } else if (ehSmtpPdfBranding.logo.includes('image/webp')) {
                        format = 'WEBP';
                    }
                    doc.addImage(ehSmtpPdfBranding.logo, format, 140, 15, 50, 25, undefined, 'FAST');
                } catch (e) {
                    console.error("Error drawing logo in PDF:", e);
                }
            }

            // Header
            doc.setFont("helvetica", "bold");
            doc.setFontSize(22);
            doc.setTextColor(br, bg, bb);
            doc.text("SUBMISSION RECORD", 20, 25);
            
            doc.setFontSize(10);
            doc.setFont("helvetica", "normal");
            doc.setTextColor(100, 116, 139);
            doc.text(`Customer Name: ${currentSub.name || 'Not Provided'}`, 20, 35);
            doc.text(`Form Source: ${currentSub.form}`, 20, 40);
            doc.text(`Logged On: ${currentSub.formattedTime || currentSub.time}`, 20, 45);
            
            doc.setDrawColor(226, 232, 240);
            doc.setLineWidth(0.5);
            doc.line(20, 52, 190, 52);
            
            // Content
            let y = 65;
            doc.setFontSize(10);
            
            for (const [k, v] of Object.entries(currentSub.data)) {
                const labelStr = k.toUpperCase().replace(/_/g, ' ') + ":";
                const valueStr = v ? String(v) : "-";
                
                doc.setFont("helvetica", "bold");
                const splitLabel = doc.splitTextToSize(labelStr, 170);
                
                doc.setFont("helvetica", "normal");
                const splitValue = doc.splitTextToSize(valueStr, 170);
                
                const itemHeight = (splitLabel.length * 6) + (splitValue.length * 6) + 8;
                
                if (y + itemHeight > 275) {
                    doc.addPage();
                    y = 25;
                }
                
                // Draw Label
                doc.setFont("helvetica", "bold");
                doc.setTextColor(100, 116, 139);
                doc.text(splitLabel, 20, y);
                y += (splitLabel.length * 5) + 2;
                
                // Draw Value
                doc.setFont("helvetica", "normal");
                doc.setTextColor(30, 41, 59);
                doc.text(splitValue, 20, y);
                
                y += (splitValue.length * 6) + 6;
                
                // Soft line
                doc.setDrawColor(242, 245, 249);
                doc.line(20, y - 2, 190, y - 2);
                y += 6; 
            }
            
            // Draw Signature / Sign-off
            const signature = (typeof ehSmtpPdfBranding !== 'undefined' && ehSmtpPdfBranding.signature) ? ehSmtpPdfBranding.signature : '';
            if (signature) {
                const splitSig = doc.splitTextToSize(signature, 170);
                if (y + (splitSig.length * 6) + 15 > 275) {
                    doc.addPage();
                    y = 25;
                }
                y += 5;
                doc.setFont("helvetica", "italic");
                doc.setFontSize(10);
                doc.setTextColor(br, bg, bb);
                doc.text(splitSig, 20, y);
                y += (splitSig.length * 5) + 5;
            }

            // Footer
            const pageCount = doc.internal.getNumberOfPages();
            for(let i = 1; i <= pageCount; i++) {
                doc.setPage(i);
                doc.setFontSize(8);
                doc.setTextColor(150, 150, 150);
                doc.text(`Page ${i} of ${pageCount} - SMTP Hub Export`, 190, 285, { align: 'right' });
            }
            
            const safeSubId = String(currentSub.id || 'export').replace(/[^A-Za-z0-9_-]/g, '');
            doc.save(`Submission-${safeSubId}.pdf`);
        }

        // Bulk Selection Logic
        document.addEventListener('DOMContentLoaded', function() {
            const selectAll = document.getElementById('eh_select_all');
            if (selectAll) {
                const checkboxes = document.querySelectorAll('.eh-item-checkbox');
                const bulkBar = document.getElementById('eh_bulk_bar');
                const selectedCount = document.getElementById('eh_selected_count');

                function updateBulkBar() {
                    const checked = document.querySelectorAll('.eh-item-checkbox:checked');
                    selectedCount.textContent = checked.length;
                    bulkBar.style.display = checked.length > 0 ? 'flex' : 'none';
                }

                selectAll.addEventListener('change', function() {
                    checkboxes.forEach(cb => cb.checked = selectAll.checked);
                    updateBulkBar();
                });

                checkboxes.forEach(cb => {
                    cb.addEventListener('change', updateBulkBar);
                });
            }
        });
    </script>
    <?php
}

// Hook into PHPMailer on plugins_loaded when SMTP is active
add_action('plugins_loaded', 'eh_smtp_bootstrap');
function eh_smtp_bootstrap() {
    $eh_active_settings = get_option('eh_smtp_settings');
    if ($eh_active_settings && isset($eh_active_settings['active']) && $eh_active_settings['active'] === '1') {
        add_action('phpmailer_init', 'eh_smtp_mailer_init');
    }
}

// Always Catch Elementor Form Submission to manage actions and tracking
add_action('elementor_pro/forms/new_record', 'eh_catch_elementor_submission', 10, 2);

// Delete submissions when post is deleted
add_action('before_delete_post', 'eh_smtp_delete_post_submissions');
function eh_smtp_delete_post_submissions($post_id) {
    global $wpdb;
    $wpdb->delete($wpdb->prefix . 'eh_submissions', ['post_id' => $post_id]);
}

function eh_smtp_mailer_init($phpmailer) {
    $settings = get_option('eh_smtp_settings');
    if (!$settings || $settings['active'] !== '1' || empty($settings['email']) || empty($settings['password'])) {
        return;
    }

    $phpmailer->isSMTP();
    if ($settings['provider'] === 'custom') {
        if (!empty($settings['custom_host'])) {
            $phpmailer->Host = $settings['custom_host'];
        } else {
            $parts = explode('@', $settings['email']);
            $phpmailer->Host = (count($parts) === 2) ? 'mail.' . $parts[1] : '';
        }
    } else {
        $phpmailer->Host = ($settings['provider'] === 'google') ? 'smtp.gmail.com' : 'smtp.office365.com';
    }
    $phpmailer->SMTPAuth   = true;
    
    // Use working port or custom port or fallback
    $port = 587;
    if (!empty($settings['working_port'])) {
        $port = intval($settings['working_port']);
    } elseif (!empty($settings['custom_port'])) {
        $port = intval($settings['custom_port']);
    }

    $phpmailer->Port       = $port;
    $phpmailer->SMTPSecure = ($port == 465) ? 'ssl' : 'tls';
    $phpmailer->Username   = $settings['email'];
    $phpmailer->Password   = eh_smtp_decrypt($settings['password']);
    $phpmailer->From       = $settings['email'];
    $phpmailer->FromName   = $settings['sender_name'];
}

// Helper to scan all Elementor forms
function eh_scan_all_forms() {
    global $wpdb;
    $live_forms = eh_get_live_elementor_forms();
    
    $table_eh = $wpdb->prefix . 'eh_submissions';
    $unique_forms = [];
    
    if (is_array($live_forms)) {
        foreach ($live_forms as $id => $name) {
            if ($id && is_scalar($id)) {
                $unique_forms[(string)$id] = (string)$name;
            }
        }
    }
    
    $table_eh_escaped = esc_sql($table_eh);
    if ($wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $table_eh))) {
        $db_forms = $wpdb->get_results("SELECT DISTINCT form_id, form_name FROM `{$table_eh_escaped}`");
        if ($db_forms) {
            foreach ($db_forms as $f) {
                if (!empty($f->form_id)) {
                    $id = (string)$f->form_id;
                    if (!isset($unique_forms[$id])) {
                        $unique_forms[$id] = trim(str_replace(['Elementor: ', 'CF7: ', 'WPForms: ', 'FluentForms: '], '', (string)$f->form_name ?: $id));
                    }
                } elseif (!empty($f->form_name)) {
                    $name = trim(str_replace(['Elementor: ', 'CF7: ', 'WPForms: ', 'FluentForms: '], '', (string)$f->form_name));
                    if ($name) {
                        if (!in_array($name, $unique_forms)) { // O(N) but fine for limited forms
                            $unique_forms[$name] = $name;
                        }
                    }
                }
            }
        }
    }
    
    asort($unique_forms);
    return $unique_forms;
}

// Professional Email Template Generator
function eh_get_email_html_template($title, $message, $fields_html = '', $footer_text = '') {
    if (empty($footer_text)) {
        $footer_text = "© " . wp_date('Y') . " " . get_bloginfo('name') . ". All rights reserved.";
    }
    ob_start();
    ?>
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <style>
            body { margin: 0; padding: 0; background-color: #f1f5f9; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
            .container { max-width: 600px; margin: 40px auto; background-color: #ffffff; border-radius: 16px; overflow: hidden; box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.1); }
            .header { background: linear-gradient(135deg, #2563eb, #4f46e5); padding: 40px; text-align: center; color: #ffffff; }
            .header h1 { margin: 0; font-size: 24px; font-weight: 800; letter-spacing: -0.025em; }
            .content { padding: 40px; line-height: 1.6; color: #334155; }
            .content p { margin: 0 0 20px; font-size: 16px; }
            .fields-table { width: 100%; border-collapse: collapse; margin-top: 30px; background-color: #f8fafc; border-radius: 12px; overflow: hidden; border: 1px solid #e2e8f0; }
            .fields-table th, .fields-table td { padding: 16px 20px; text-align: left; font-size: 14px; border-bottom: 1px solid #e2e8f0; }
            .fields-table th { background-color: #f1f5f9; color: #64748b; text-transform: uppercase; font-size: 11px; font-weight: 800; width: 35%; }
            .footer { padding: 25px; text-align: center; background-color: #f8fafc; border-top: 1px solid #f1f5f9; }
            .footer p { margin: 0; font-size: 12px; color: #94a3b8; }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1><?php echo esc_html($title); ?></h1>
            </div>
            <div class="content">
                <div style="margin-bottom: 25px;">
                    <?php echo wpautop(wp_kses_post($message)); ?>
                </div>
                
                <?php if ($fields_html): ?>
                    <table class="fields-table">
                        <?php echo $fields_html; ?>
                    </table>
                <?php endif; ?>
            </div>
            <div class="footer">
                <p><?php echo wp_kses_post($footer_text); ?></p>
                <p style="margin-top: 5px;">Powered by SMTP Hub for Elementor</p>
            </div>
        </div>
    </body>
    </html>
    <?php
    return ob_get_clean();
}

// Tag Replacement Helper
function eh_replace_tags($text, $fields, $form_name = '') {
    $text = str_replace('{{form_name}}', $form_name, $text);
    $text = str_replace('{{site_title}}', get_bloginfo('name'), $text);
    
    foreach ($fields as $title => $value) {
        $safe_title = strtolower(str_replace(' ', '_', $title));
        $text = str_replace('{{' . $safe_title . '}}', $value, $text);
        
        // Human tags
        if (strpos(strtolower($title), 'name') !== false) {
             $text = str_replace('{{name}}', $value, $text);
        }
        if (strpos(strtolower($title), 'email') !== false) {
             $text = str_replace('{{email}}', $value, $text);
        }
    }
    return $text;
}

// Evaluate conditional logic rules to override template settings
function eh_evaluate_conditional_rules($tpl, $submitted_data) {
    if (empty($tpl['conditional_rules']) || !is_array($tpl['conditional_rules']) || empty($submitted_data)) {
        return $tpl;
    }
    
    foreach ($tpl['conditional_rules'] as $rule) {
        $field_name = isset($rule['field_name']) ? $rule['field_name'] : '';
        $operator = isset($rule['operator']) ? $rule['operator'] : 'equals';
        $rule_value = isset($rule['value']) ? $rule['value'] : '';
        $action = isset($rule['action']) ? $rule['action'] : '';
        $action_val = isset($rule['action_value']) ? $rule['action_value'] : '';
        
        if (empty($field_name) || empty($action)) {
            continue;
        }
        
        // Find matching field value in submitted data (case-insensitive key comparison)
        $matched_value = null;
        foreach ($submitted_data as $label => $val) {
            if (strcasecmp(trim($label), trim($field_name)) === 0 || strcasecmp(str_replace(' ', '_', trim($label)), str_replace(' ', '_', trim($field_name))) === 0) {
                $matched_value = $val;
                break;
            }
        }
        
        if ($matched_value === null) {
            continue;
        }
        
        // Check condition
        $is_match = false;
        if ($operator === 'equals') {
            if (strcasecmp(trim($matched_value), trim($rule_value)) === 0) {
                $is_match = true;
            }
        } elseif ($operator === 'contains') {
            if (stripos($matched_value, $rule_value) !== false) {
                $is_match = true;
            }
        }
        
        if ($is_match) {
            // Apply action
            if ($action === 'admin_to') {
                $tpl['admin_to'] = $action_val;
            } elseif ($action === 'customer_subject') {
                $tpl['customer_subject'] = $action_val;
            } elseif ($action === 'customer_message') {
                $tpl['customer_message'] = $action_val;
            }
        }
    }
    
    return $tpl;
}

// Silence Elementor's default Emails to prevent Server Error on broken server mailers
// We force success response to Elementor so it doesn't show Red Error box
add_filter('pre_wp_mail', 'eh_silence_elementor_mail', 10, 2);
function eh_silence_elementor_mail($return, $atts) {
    $settings = get_option('eh_smtp_settings');
    if (isset($settings['active']) && $settings['active'] == '1') {
        // If we have detected spam in this request, block EVERYTHING
        if (defined('EH_BLOCK_ALL_MAIL')) {
            return true;
        }
        
        // Default silencing for Elementor to prevent duplicate/direct mails
        if (isset($_POST['action']) && $_POST['action'] === 'elementor_pro_forms_send_form') {
            return true; 
        }
    }
    return $return;
}

function eh_catch_elementor_submission($record, $handler) {
    global $wpdb;
    
    $settings = get_option('eh_smtp_settings');
    // If SMTP is not active, we don't send anything, but the 'pre_wp_mail' filter above 
    // has already ensured no "Server Error" will happen by mocking wp_mail success.
    if (!$settings || !isset($settings['active']) || $settings['active'] !== '1') return;

    try {
        $raw_fields = $record->get('fields');
        $form_settings = $record->get('form_settings');
        $form_name = isset($form_settings['form_name']) ? $form_settings['form_name'] : "Unnamed Form";
        $form_id = isset($_POST['form_id']) ? sanitize_text_field(wp_unslash($_POST['form_id'])) : (isset($form_settings['id']) ? $form_settings['id'] : "");
        $post_id = isset($_POST['post_id']) ? absint($_POST['post_id']) : 0;
        
        // Dynamic name update: if this form_id exists and has a different name previously, update all past submissions to keep them together
        if (!empty($form_id) && !empty($form_name)) {
            $table_sub = esc_sql($wpdb->prefix . 'eh_submissions');
            $wpdb->query($wpdb->prepare(
                "UPDATE `{$table_sub}` SET form_name = %s WHERE form_id = %s AND form_name != %s",
                $form_name, $form_id, $form_name
            ));
        }
        
        $customer_email = '';
        $customer_name = 'Customer';
        
        $fields_html = "";
        $simple_data = [];
        $uploaded_attachments = [];

        foreach ($raw_fields as $id => $field) {
            $val        = isset($field['value']) ? $field['value'] : '';
            $title      = isset($field['title']) && $field['title'] !== '' ? (string) $field['title'] : (string) $id;
            $field_type = isset($field['type']) ? (string) $field['type'] : '';

            // Security: Only resolve attachments for explicit Elementor upload fields inside realpath($upload_dir['basedir'])
            if (is_array($val)) {
                if ('upload' === $field_type) {
                    foreach ($val as $single_val) {
                        if (is_string($single_val)) {
                            $safe_path = eh_smtp_resolve_safe_upload_path($single_val);
                            if (false !== $safe_path) {
                                $uploaded_attachments[] = $safe_path;
                            }
                        }
                    }
                }
                $val_str = implode(', ', array_map('sanitize_textarea_field', array_map('strval', $val)));
            } else {
                $raw_val_str = (string) $val;
                if ('upload' === $field_type && $raw_val_str !== '') {
                    $urls = array_map('trim', explode(',', $raw_val_str));
                    foreach ($urls as $single_url) {
                        $safe_path = eh_smtp_resolve_safe_upload_path($single_url);
                        if (false !== $safe_path) {
                            $uploaded_attachments[] = $safe_path;
                        }
                    }
                }
                $val_str = sanitize_textarea_field($raw_val_str);
            }

            $clean_title = sanitize_text_field($title);

            $fields_html .= "
            <tr>
                <th style='background-color: #f1f5f9; color: #64748b; text-transform: uppercase; font-size: 11px; font-weight: 800; width: 35%; padding: 16px 20px; text-align: left; border-bottom: 1px solid #e2e8f0;'>" . esc_html($clean_title) . "</th>
                <td style='padding: 16px 20px; text-align: left; font-size: 14px; border-bottom: 1px solid #e2e8f0; color: #334155;'>" . esc_html($val_str) . "</td>
            </tr>";
            
            $simple_data[$clean_title] = $val_str;
            
            if (strpos(strtolower($clean_title), 'email') !== false || strpos(strtolower($id), 'email') !== false) {
                $customer_email = sanitize_email(trim($val_str));
            }
            if (strpos(strtolower($clean_title), 'name') !== false || strpos(strtolower($id), 'name') !== false) {
                $customer_name = sanitize_text_field(trim($val_str));
            }
        }

        // Spam Detection Logic
        $is_spam = 0;
        $spam_keywords = ['casino', 'porn', 'sex', 'viagra', 'weight loss', 'bitcoin', 'crypto', 'loan', 'free money', 'dating', 'singles', 'marketing agency', 'seo service', 'work from home', 'make money online', 'earn extra cash'];
        $combined_text = strtolower($customer_name . ' ' . $customer_email . ' ' . implode(' ', $simple_data));
        
        foreach ($spam_keywords as $keyword) {
            if (strpos($combined_text, $keyword) !== false) {
                $is_spam = 1;
                break;
            }
        }

        // Detect excessive URLs
        $url_count = preg_match_all('/https?:\/\/[^\s]+/', $combined_text, $matches);
        if ($url_count > 2) $is_spam = 1;

        if ($is_spam) {
            if (!defined('EH_BLOCK_ALL_MAIL')) {
                define('EH_BLOCK_ALL_MAIL', true);
            }
        }

        // Save to Database
        $wpdb->insert($wpdb->prefix . 'eh_submissions', [
            'time' => current_time('mysql'),
            'form_name' => sanitize_text_field($form_name),
            'form_id' => sanitize_text_field($form_id),
            'post_id' => $post_id,
            'customer_name' => sanitize_text_field($customer_name),
            'customer_email' => sanitize_email($customer_email),
            'form_data' => wp_json_encode($simple_data),
            'delivery_status' => $is_spam ? 'blocked' : 'pending',
            'is_spam' => $is_spam
        ]);
        $submission_id = $wpdb->insert_id;

        if ($is_spam) return; // Block sending emails for spam

        // Get Custom Template
        $templates = get_option('eh_form_templates', []);
        $enable_templates = isset($settings['enable_templates']) && $settings['enable_templates'] === '1';

        if ($enable_templates && isset($templates[$form_id])) {
            $tpl = $templates[$form_id];
        } elseif ($enable_templates && isset($templates[$form_name])) {
            $tpl = $templates[$form_name];
        } else {
            // Fallback to professional defaults (Global Settings)
            $tpl = [
                'admin_to' => isset($settings['admin_email']) ? $settings['admin_email'] : get_option('admin_email'),
                'admin_subject' => "New submission from $form_name",
                'admin_message' => "You have received a new message from your website.\n\n[all-fields]",
                'customer_subject' => isset($settings['customer_subject']) ? $settings['customer_subject'] : 'Submission Received',
                'customer_message' => isset($settings['customer_template']) ? $settings['customer_template'] : 'Thank you for contacting us.',
                'sender_name' => isset($settings['sender_name']) ? $settings['sender_name'] : get_bloginfo('name'),
            ];
        }

        $tpl = eh_evaluate_conditional_rules($tpl, $simple_data);

        // Process Mail
        $admin_emails = array_map('trim', explode(',', $tpl['admin_to']));
        
        $base_headers = ['Content-Type: text/html; charset=UTF-8'];
        if (!empty($tpl['sender_name'])) {
            $safe_from_name = eh_smtp_sanitize_header_value($tpl['sender_name']);
            $base_headers[] = 'From: ' . $safe_from_name . ' <' . sanitize_email($settings['email']) . '>';
        }

        // Add CC and BCC from global settings
        if (!empty($settings['admin_cc'])) {
            $cc_emails = array_map('trim', explode(',', $settings['admin_cc']));
            foreach ($cc_emails as $cc) {
                if (is_email($cc)) $base_headers[] = 'Cc: ' . $cc;
            }
        }
        if (!empty($settings['admin_bcc'])) {
            $bcc_emails = array_map('trim', explode(',', $settings['admin_bcc']));
            foreach ($bcc_emails as $bcc) {
                if (is_email($bcc)) $base_headers[] = 'Bcc: ' . $bcc;
            }
        }

        // Temporarily remove our silence filter so our OWN mail actually gets sent
        remove_filter('pre_wp_mail', 'eh_silence_elementor_mail', 10);

        $mail_errors = [];
        $capture_error = function($wp_error) use (&$mail_errors) {
            if (is_wp_error($wp_error)) {
                $mail_errors[] = $wp_error->get_error_message();
            }
        };
        add_action('wp_mail_failed', $capture_error);

        $admin_attempted = 0;
        $admin_sent_ok   = true;
        $cust_sent_ok    = true;

        try {
            // 1. Send to Admin (with validated attachments)
            $final_footer = !empty($tpl['footer_text']) ? $tpl['footer_text'] : (isset($settings['footer_text']) ? $settings['footer_text'] : '');
            $final_footer = eh_replace_tags($final_footer, $simple_data, $form_name);

            $admin_subject = eh_smtp_sanitize_header_value(eh_replace_tags($tpl['admin_subject'], $simple_data, $form_name));
            $admin_msg_raw = eh_replace_tags($tpl['admin_message'], $simple_data, $form_name);
            
            $admin_final_msg = str_replace('[all-fields]', '', $admin_msg_raw);
            $admin_fields_html = (strpos($admin_msg_raw, '[all-fields]') !== false || empty($admin_final_msg)) ? $fields_html : '';
            
            $admin_body = eh_get_email_html_template("New Submission", $admin_final_msg, $admin_fields_html, $final_footer);
            
            $admin_headers = $base_headers;
            if (!empty($customer_email) && is_email($customer_email)) {
                $safe_reply_name = eh_smtp_sanitize_header_value($customer_name);
                $admin_headers[] = 'Reply-To: ' . ($safe_reply_name !== '' ? $safe_reply_name . ' <' . $customer_email . '>' : $customer_email);
            }

            foreach ($admin_emails as $admin_target) {
                if (!empty($admin_target) && is_email($admin_target)) {
                    $admin_attempted++;
                    if (!wp_mail($admin_target, $admin_subject, $admin_body, $admin_headers, $uploaded_attachments)) {
                        $admin_sent_ok = false;
                    }
                }
            }

            // 2. Send to Customer (NEVER attach uploaded files back to external submitter)
            if (!empty($customer_email) && is_email($customer_email)) {
                $cust_subject = eh_smtp_sanitize_header_value(eh_replace_tags($tpl['customer_subject'], $simple_data, $form_name));
                $cust_msg_raw = eh_replace_tags($tpl['customer_message'], $simple_data, $form_name);
                
                if (!empty(trim($cust_msg_raw))) {
                    $cust_final_msg = str_replace('[all-fields]', '', $cust_msg_raw);
                    $cust_fields_html = strpos($cust_msg_raw, '[all-fields]') !== false ? $fields_html : '';
                    
                    $cust_body = eh_get_email_html_template($cust_subject, $cust_final_msg, $cust_fields_html, $final_footer);
                    
                    $cust_headers = $base_headers;
                    if (!empty($settings['customer_from_email']) && is_email($settings['customer_from_email'])) {
                        $safe_cust_reply = eh_smtp_sanitize_header_value(isset($tpl['sender_name']) ? $tpl['sender_name'] : '');
                        $cust_headers[] = 'Reply-To: ' . ($safe_cust_reply !== '' ? $safe_cust_reply . ' <' . sanitize_email($settings['customer_from_email']) . '>' : sanitize_email($settings['customer_from_email']));
                    }
                    
                    if (!wp_mail($customer_email, $cust_subject, $cust_body, $cust_headers)) {
                        $cust_sent_ok = false;
                    }
                }
            }
        } finally {
            remove_action('wp_mail_failed', $capture_error);
            add_filter('pre_wp_mail', 'eh_silence_elementor_mail', 10, 2);
        }

        $final_ok = ($admin_attempted === 0 || $admin_sent_ok) && $cust_sent_ok && empty($mail_errors);
        $update_data = ['delivery_status' => $final_ok ? 'success' : 'failed'];
        if (!empty($mail_errors)) {
            $update_data['error_log'] = sanitize_text_field(implode(' | ', array_unique($mail_errors)));
        }

        $wpdb->update(
            $wpdb->prefix . 'eh_submissions',
            $update_data,
            ['id' => $submission_id]
        );
    } catch (Exception $e) {
        if (isset($submission_id)) {
            $wpdb->update($wpdb->prefix . 'eh_submissions', 
                ['delivery_status' => 'failed', 'error_log' => $e->getMessage()], 
                ['id' => $submission_id]
            );
        }
    }
}


// Handle Auto-Cleanup
add_action('admin_init', 'eh_smtp_cleanup_logs');
function eh_smtp_cleanup_logs() {
    $settings = get_option('eh_smtp_settings');
    if (!isset($settings['log_retention']) || $settings['log_retention'] == '0') return;

    $days = intval($settings['log_retention']);
    $last_cleanup = get_option('eh_smtp_last_cleanup', 0);
    
    // Run cleanup once a day
    if (time() - $last_cleanup < 86400) return;

    global $wpdb;
    $date_limit = wp_date('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS));
    $table_cleanup = esc_sql($wpdb->prefix . 'eh_submissions');
    $wpdb->query($wpdb->prepare("DELETE FROM `{$table_cleanup}` WHERE time < %s", $date_limit));
    
    update_option('eh_smtp_last_cleanup', time());
}

function eh_smtp_trigger_resend($sub) {
    global $wpdb;
    $settings = get_option('eh_smtp_settings');
    if (!is_array($settings)) {
        $settings = array();
    }
    $form_data = json_decode($sub->form_data, true);
    if (!is_array($form_data)) {
        $form_data = array();
    }
    $form_name = $sub->form_name;
    
    // Re-extract file upload attachments safely inside wp-content/uploads
    $uploaded_attachments = [];
    foreach ($form_data as $label => $value) {
        if (is_string($value) && $value !== '') {
            $urls = array_map('trim', explode(',', $value));
            foreach ($urls as $single_url) {
                $safe_path = eh_smtp_resolve_safe_upload_path($single_url);
                if (false !== $safe_path) {
                    $uploaded_attachments[] = $safe_path;
                }
            }
        }
    }
    
    $fields_html = "";
    foreach ($form_data as $label => $value) {
        $val_text = is_array($value) ? implode(', ', array_map('strval', $value)) : (string) $value;
        $fields_html .= "
        <tr>
            <th>" . esc_html($label) . "</th>
            <td>" . esc_html($val_text) . "</td>
        </tr>";
    }

    // Get Template
    $templates = get_option('eh_form_templates', []);
    $enable_templates = isset($settings['enable_templates']) && $settings['enable_templates'] === '1';

    $form_id = $sub->form_id;

    if ($enable_templates && isset($templates[$form_id])) {
        $tpl = $templates[$form_id];
    } elseif ($enable_templates && isset($templates[$form_name])) {
        $tpl = $templates[$form_name];
    } else {
        $tpl = [
            'admin_to' => isset($settings['admin_email']) ? $settings['admin_email'] : get_option('admin_email'),
            'admin_subject' => "Resend: New submission from $form_name",
            'admin_message' => "Resending form submission record.\n\n[all-fields]",
            'customer_subject' => isset($settings['customer_subject']) ? $settings['customer_subject'] : 'Submission Received',
            'customer_message' => isset($settings['customer_template']) ? $settings['customer_template'] : '',
            'sender_name' => isset($settings['sender_name']) ? $settings['sender_name'] : get_bloginfo('name'),
        ];
    }

    $tpl = eh_evaluate_conditional_rules($tpl, $form_data);

    $base_headers = ['Content-Type: text/html; charset=UTF-8'];
    if (!empty($tpl['sender_name']) && !empty($settings['email'])) {
        $safe_from_name = eh_smtp_sanitize_header_value($tpl['sender_name']);
        $base_headers[] = 'From: ' . $safe_from_name . ' <' . sanitize_email($settings['email']) . '>';
    }

    if (!empty($settings['admin_cc'])) {
        $cc_emails = array_map('trim', explode(',', $settings['admin_cc']));
        foreach ($cc_emails as $cc) {
            if (is_email($cc)) $base_headers[] = 'Cc: ' . $cc;
        }
    }
    if (!empty($settings['admin_bcc'])) {
        $bcc_emails = array_map('trim', explode(',', $settings['admin_bcc']));
        foreach ($bcc_emails as $bcc) {
            if (is_email($bcc)) $base_headers[] = 'Bcc: ' . $bcc;
        }
    }

    $customer_ok = true;
    $admin_ok = true;

    // Get footer
    $final_footer = !empty($tpl['footer_text']) ? $tpl['footer_text'] : (isset($settings['footer_text']) ? $settings['footer_text'] : '');
    $final_footer = eh_replace_tags($final_footer, $form_data, $form_name);

    // 1. Resend to Admin (with validated attachments)
    $admin_emails = array_map('trim', explode(',', $tpl['admin_to']));
    $admin_subject = eh_smtp_sanitize_header_value(eh_replace_tags($tpl['admin_subject'], $form_data, $form_name));
    $admin_msg_raw = eh_replace_tags($tpl['admin_message'], $form_data, $form_name);
    
    $admin_final_msg = str_replace('[all-fields]', '', $admin_msg_raw);
    $admin_fields_html = strpos($admin_msg_raw, '[all-fields]') !== false ? $fields_html : '';
    
    $admin_body = eh_get_email_html_template("Resend Submission", $admin_final_msg, $admin_fields_html, $final_footer);
    
    $admin_headers = $base_headers;
    if (!empty($sub->customer_email) && is_email($sub->customer_email)) {
        $safe_reply_name = eh_smtp_sanitize_header_value(!empty($sub->customer_name) ? $sub->customer_name : '');
        $admin_headers[] = 'Reply-To: ' . ($safe_reply_name !== '' ? $safe_reply_name . ' <' . sanitize_email($sub->customer_email) . '>' : sanitize_email($sub->customer_email));
    }

    foreach ($admin_emails as $admin_target) {
        if (!empty($admin_target) && is_email($admin_target)) {
            $status = wp_mail($admin_target, $admin_subject, $admin_body, $admin_headers, $uploaded_attachments);
            if (!$status) $admin_ok = false;
        }
    }

    // 2. Resend to Customer (do not send attachments back to external submitter)
    if (!empty($sub->customer_email) && is_email($sub->customer_email)) {
        $cust_subject = eh_smtp_sanitize_header_value(eh_replace_tags($tpl['customer_subject'], $form_data, $form_name));
        $cust_msg_raw = eh_replace_tags($tpl['customer_message'], $form_data, $form_name);
        
        if (!empty(trim($cust_msg_raw))) {
            $cust_final_msg = str_replace('[all-fields]', '', $cust_msg_raw);
            $cust_fields_html = strpos($cust_msg_raw, '[all-fields]') !== false ? $fields_html : '';
            
            $cust_body = eh_get_email_html_template($cust_subject, $cust_final_msg, $cust_fields_html, $final_footer);
            
            $cust_headers = $base_headers;
            if (!empty($settings['customer_from_email']) && is_email($settings['customer_from_email'])) {
                $safe_cust_reply = eh_smtp_sanitize_header_value(!empty($tpl['sender_name']) ? $tpl['sender_name'] : '');
                $cust_headers[] = 'Reply-To: ' . ($safe_cust_reply !== '' ? $safe_cust_reply . ' <' . sanitize_email($settings['customer_from_email']) . '>' : sanitize_email($settings['customer_from_email']));
            }
    
            $customer_ok = wp_mail($sub->customer_email, $cust_subject, $cust_body, $cust_headers);
        } else {
            $customer_ok = true;
        }
    }

    $delivery_ok = ($customer_ok && $admin_ok);
    $status = $delivery_ok ? 'success' : 'failed';
    $wpdb->update($wpdb->prefix . 'eh_submissions', ['delivery_status' => $status], ['id' => $sub->id]);
    return $delivery_ok;
}

// ==========================================
// 3rd Party Form Plugins Integration
// ==========================================

// Helper function to save third-party form submissions
function eh_save_third_party_submission($source, $form_title, $form_id, $posted_data) {
    global $wpdb;
    $table_name = $wpdb->prefix . 'eh_submissions';

    $customer_email = '';
    $customer_name = '';

    foreach (array_filter((array)$posted_data) as $key => $val) {
        if (is_array($val)) $val = implode(', ', $val);
        $lower_key = strtolower($key);
        if (empty($customer_email) && is_string($val) && is_email(trim($val))) {
            $customer_email = sanitize_email(trim($val));
        }
        if (empty($customer_name) && is_string($val) && (strpos($lower_key, 'name') !== false || strpos($lower_key, 'first') !== false) && strpos($lower_key, 'file') === false) {
            $customer_name = sanitize_text_field(trim($val));
        }
    }
    
    if (empty($customer_name) && !empty($customer_email)) {
        $parts = explode('@', $customer_email);
        $customer_name = ucfirst($parts[0]);
    }

    $wpdb->insert(
        $table_name,
        [
            'time' => current_time('mysql'),
            'form_name' => sanitize_text_field($source . ': ' . $form_title),
            'form_id' => sanitize_text_field($form_id),
            'post_id' => 0,
            'customer_name' => sanitize_text_field($customer_name),
            'customer_email' => sanitize_email($customer_email),
            'form_data' => wp_json_encode($posted_data),
            'status' => 'active',
            'delivery_status' => 'success',
            'is_spam' => 0
        ]
    );
}

// 1. Contact Form 7
add_action('wpcf7_mail_sent', 'eh_catch_cf7_submission');
function eh_catch_cf7_submission($contact_form) {
    $submission = WPCF7_Submission::get_instance();
    if ($submission) {
        $posted_data = $submission->get_posted_data();
        $form_id = $contact_form->id();
        $form_title = $contact_form->title();
        eh_save_third_party_submission('CF7', $form_title, $form_id, $posted_data);
    }
}

// 2. WPForms
add_action('wpforms_process_complete', 'eh_catch_wpforms_submission', 10, 4);
function eh_catch_wpforms_submission($fields, $entry, $form_data, $entry_id) {
    $form_id = $form_data['id'];
    $form_title = !empty($form_data['settings']['form_title']) ? $form_data['settings']['form_title'] : 'WPForms ' . $form_id;
    $posted_data = [];
    if (is_array($fields)) {
        foreach ($fields as $field) {
            if (isset($field['name']) && isset($field['value'])) {
                $posted_data[$field['name']] = $field['value'];
            }
        }
    }
    eh_save_third_party_submission('WPForms', $form_title, $form_id, $posted_data);
}

// 3. Gravity Forms
add_action('gform_after_submission', 'eh_catch_gform_submission', 10, 2);
function eh_catch_gform_submission($entry, $form) {
    $form_id = $form['id'];
    $form_title = $form['title'];
    $posted_data = [];
    if (is_array($form['fields'])) {
        foreach ($form['fields'] as $field) {
            $val = rgar($entry, (string)$field->id);
            if (!empty($val)) {
                $posted_data[$field->label] = $val;
            }
        }
    }
    eh_save_third_party_submission('Gravity Forms', $form_title, $form_id, $posted_data);
}

// 4. Fluent Forms
add_action('fluentform/submission_inserted', 'eh_catch_fluent_submission', 10, 3);
function eh_catch_fluent_submission($insertId, $formData, $form) {
    $form_id = $form->id;
    $form_title = $form->title;
    eh_save_third_party_submission('Fluent Forms', $form_title, $form_id, $formData);
}

// SMTP Connection Debug Log Capture Helper
function eh_smtp_enable_test_debug($phpmailer) {
    global $eh_smtp_debug_log;
    $phpmailer->SMTPDebug = 3;
    $phpmailer->Debugoutput = function($str, $level) {
        global $eh_smtp_debug_log;
        $eh_smtp_debug_log .= $str;
    };
}
