# Changelog

All notable changes to **SMTP Hub for Elementor** are documented in this file.

## [2.3.0] - 2026-12-08
### Security
- **Upload Attachment Sandboxing:** Restricted email file attachments exclusively to explicit `upload` fields verified inside `realpath(wp_upload_dir()['basedir'])` with a strict dangerous-extension denylist, and stopped sending local attachments back in visitor auto-replies.
- **Credential Encryption Upgrade (`v2::`):** Switched SMTP password encryption to 256-bit SHA-256 key derivation over `wp_salt('auth')` with strict 16-byte IV validation and preserved special characters during password submission (`wp_unslash()` without mangling), while maintaining automatic fallback decryption for legacy `v1` records.
- **Injection & SSRF Defenses:** Eliminated Stored XSS in the Submission Details modal (`ehEscapeHtml`), added CRLF email header stripping, CSV formula injection quoting, SSRF public-IP validation on SMTP auto-discovery (`stream_socket_client`), `JSON_HEX_TAG` encoding on inline JSON blobs, and strict capability + nonce checks on all admin endpoints.
- **SQL Hardening:** Replaced deprecated `like_escape()` with `$wpdb->esc_like()` and converted all submission list, analytics, cleanup, and bulk actions queries to parameterized `$wpdb->prepare()` statements.

### Fixed
- Fixed MySQL 8.0 strict-mode schema compatibility (`DEFAULT CURRENT_TIMESTAMP`) with database indexes (`idx_time`, `idx_form_id`, `idx_status_spam`) and true SQL `LIMIT/OFFSET` pagination for large submission logs.
- Fixed false `delivery_status = success` logging by tracking real `wp_mail()` return values and `wp_mail_failed` error messages, and unified `success`/`sent` analytics counts across Elementor and 3rd-party forms.
- Added transient caching (`eh_smtp_live_forms_cache`) for Elementor form discovery, fixed undefined `$all_forms` on unfiltered CSV exports, added UTF-8 BOM to CSV exports, added PRG redirects on single email resend, and removed stray settings form HTML tags.

### Added
- Added `uninstall.php` to cleanly purge plugin options, transients, and the `wp_eh_submissions` table on plugin deletion.

## [2.2.1] - 2026-06-07
- Replaced external jsPDF CDN scripts with locally bundled `assets/js/jspdf.umd.min.js`.
- Replaced external avatar asset with inline SVG for WordPress.org compliance.

## [2.2.0] - 2026-05-01
- Added 3rd-party submission logging support for Contact Form 7, WPForms, Gravity Forms, and Fluent Forms.
- Added automated submission log retention cleanup (`15`/`30`/`60` days) and initial AES-256-CBC password encryption.

## [1.0.0] - 2026-01-15
- Initial release of SMTP Hub for Elementor.
