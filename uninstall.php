<?php
/**
 * Uninstall Script for SMTP Hub for Elementor
 *
 * Removes plugin options, transients, and custom submission logs table on plugin deletion.
 *
 * @package SMTP_Hub_Elementor
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$eh_options = array(
	'eh_smtp_settings',
	'eh_smtp_version',
	'eh_form_templates',
	'eh_smtp_last_cleanup',
);

foreach ( $eh_options as $eh_opt ) {
	delete_option( $eh_opt );
}

delete_transient( 'eh_smtp_test_log' );
delete_transient( 'eh_smtp_live_forms_cache' );

global $wpdb;
$eh_table = esc_sql( $wpdb->prefix . 'eh_submissions' );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
$wpdb->query( sprintf( 'DROP TABLE IF EXISTS `%s`', $eh_table ) );
