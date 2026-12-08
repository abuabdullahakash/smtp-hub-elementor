# Changelog

All notable changes to **SMTP Hub for Elementor** are documented in this file.

## [2.3.0] - 2026-12-08
### Security
- Prevented Arbitrary File Disclosure / Path Traversal when resolving Elementor upload attachments by restricting resolution to `upload` field types, verifying canonical `realpath()` boundaries inside `wp_upload_dir()['basedir']`, blocking dangerous extensions (`.php`, `.env`, `.sql`, etc.), and never attaching uploaded files to external customer auto-replies.
- Fixed Stored XSS in the admin Submission Details modal via `ehEscapeHtml()` escaping and safe DOM link/image construction, plus `JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT` encoding for inline JSON payloads.
- Added SSRF protection (`eh_smtp_is_public_smtp_host()`) blocking loopback, private, and link-local IPs during SMTP host/port auto-discovery.
- Added CRLF email header injection sanitization (`eh_smtp_sanitize_header_value()`), CSV Formula Injection neutralization (`eh_smtp_csv_safe()`), `sanitize_callback` on settings registration, explicit `manage_options` capability guards, and full `$wpdb->prepare()` parameterization (replacing deprecated `like_escape()`).
- Upgraded AES-256-CBC credential encryption (`v2::` prefix with `wp_salt('auth')` SHA-256 key derivation and strict 16-byte IV validation) while keeping legacy `v1` decrypt compatibility and preserving special characters in SMTP passwords.

### Fixed
- Replaced invalid `0000-00-00 00:00:00` default datetime with `CURRENT_TIMESTAMP` for MySQL 8.0 strict mode and added composite indexes (`idx_time`, `idx_form_id`, `idx_status_spam`).
- Replaced `LIMIT 1000` in-memory slicing with SQL `COUNT(*)` + `LIMIT/OFFSET` pagination and transient-cached Elementor form scanning (`5 min` TTL, invalidated on `save_post`).
- Fixed inaccurate `delivery_status` logging so `wp_mail()` failures record `'failed'` with the real PHPMailer error message instead of silently reporting `'success'`.
- Unified `'success'` status counting across Elementor and 3rd-party forms, fixed CSV Export undefined `$all_forms` PHP 8 warning (plus UTF-8 BOM), added PRG redirect on email resend, removed stray HTML `</div>`, and added `uninstall.php` cleanup.

## [2.2.1] - 2026-06-07
- Replaced external CDN jsPDF dependency with locally bundled `assets/js/jspdf.umd.min.js`.
- Replaced external developer avatar link with an inline SVG icon.
- Completed WordPress.org compliance cleanup.

## [2.2.0] - 2026-05-01
- Added support for Contact Form 7, WPForms, Gravity Forms, and Fluent Forms submission logging.
- Added configurable automated log retention (`15`, `30`, `60` days).
- Added AES-256-CBC encryption for stored SMTP passwords.

## [1.0.0] - 2026-01-01
- Initial release of SMTP Hub for Elementor.
