=== SMTP Hub for Elementor ===
Contributors: abuabdullahakash
Tags: smtp, elementor, forms, mailer, autoresponder, email
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 2.3.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Clean, automated SMTP and Auto-responder for Elementor Forms. Just type text, we handle the design.

== Description ==

SMTP Hub for Elementor is a clean, automated SMTP mailer and professional auto-responder plugin built specifically for Elementor Forms, Contact Form 7, WPForms, Gravity Forms, and Fluent Forms. 

Tired of configuration errors, complex HTML templates, or server errors when sending emails? SMTP Hub handles everything automatically. Just type the email body in plain text, and the plugin will package it into a beautiful, responsive, and mobile-friendly HTML email template. 

It also saves all form submissions in a clean, local database log inside your WordPress dashboard, offering spam prevention, PDF exports, and easy email resending.

== Features ==

* **Automated SMTP Mailer:** Easily connect your Gmail/Google Workspace, Outlook/Office 365, or Custom SMTP server.
* **Smart Auto-Discovery:** Automatically scans and detects the correct SMTP host and ports for your webmail domains.
* **Secure Encryption:** SMTP credentials are encrypted in the database using robust AES-256-CBC encryption.
* **Beautiful Auto-Replies:** Turns plain text auto-responses into professional, branded HTML templates for customers and admins.
* **Unified Submission Logs:** Track submissions from Elementor, Contact Form 7, WPForms, Gravity Forms, and Fluent Forms in a single inbox.
* **One-Click Email Resend:** Easily resend failed emails directly from the submissions log.
* **Interactive PDF Exports:** View submission details and download them as professional PDFs.
* **CSV Exporting:** Export all or filtered submissions to CSV for external lead management.
* **Integrated Spam Blocker:** Built-in keyword-based filter blocks common spam patterns from clogging your inbox.
* **Auto-Cleanup Logs:** Set logs to automatically purge after 15, 30, or 60 days to keep your database clean.

== Installation ==

1. Upload the `smtp-hub-elementor` folder to the `/wp-content/plugins/` directory, or install the plugin directly through the WordPress admin panel.
2. Activate the plugin through the 'Plugins' menu in WordPress.
3. Navigate to **SMTP Hub** in your dashboard menu.
4. Enter your SMTP configuration (Provider, Auth Email, and App Password) and click "Save Settings".
5. Send a test email to verify your setup.
6. Optional: Enable **Form Templates** to customize notifications and auto-replies for specific forms.

== Frequently Asked Questions ==

= Does this plugin work with other form plugins besides Elementor? =
Yes! Out of the box, it captures submissions from Elementor Forms, Contact Form 7, WPForms, Gravity Forms, and Fluent Forms.

= How does the auto-responder design work? =
You don't need to write any HTML. Just write your text message under "Customer Message" or "Form Templates", and the plugin automatically wraps it in a modern, responsive HTML email layout with your site branding and a structured table of form fields.

= What SMTP providers are supported? =
We support Google/Gmail, Outlook/Office 365, and any custom SMTP server. For Gmail and Outlook, using an App Password is required.

= Can I download submission records? =
Yes! You can view any submission log, resend the notification, or download it as a PDF record. You can also export the entire list to a CSV spreadsheet.

== Screenshots ==

1. **SMTP Configuration Settings** - Manage your SMTP provider details, ports, and custom hosts with an auto-scan check status.
2. **Submissions Inbox** - View submissions in a clean, filterable list with star markings, spam filters, and trash management.
3. **Submission Details Modal** - Review all submitted fields, resend emails, or export the submission as a PDF.
4. **Form Custom Templates** - Configure specific email content and responders for each form dynamically.

== Privacy & External Services ==

SMTP Hub for Elementor stores SMTP configuration (with AES-256-CBC encrypted credentials), per-form auto-responder templates, and submitted form entries locally in your WordPress database (`wp_eh_submissions`).

When SMTP sending is enabled and configured by a site administrator, the plugin connects to the configured outgoing SMTP mail server (for example Google Workspace / Gmail `smtp.gmail.com`, Microsoft Outlook / Office 365 `smtp.office365.com`, or your configured custom SMTP hostname) to deliver form notifications and customer auto-replies. No analytics or third-party tracking servers are contacted.

== Changelog ==

= 2.3.0 =
* Security: Eliminated Arbitrary File Disclosure / Path Traversal in form upload attachment resolution using strict upload-field validation, `realpath()` confinement inside `wp_upload_dir()['basedir']`, executable extension blacklisting, and admin-only attachment routing.
* Security: Fixed Stored XSS in the admin Submission Details modal (`ehEscapeHtml()`), CSV Formula Injection in CSV exports (`eh_smtp_csv_safe()`), CRLF header injection in `From:` / `Reply-To:` headers, SSRF during custom SMTP port discovery, and added `JSON_HEX_TAG` encoding for inline scripts.
* Security & Encryption: Upgraded AES-256-CBC password encryption to derive keys from `wp_salt('auth')` while maintaining backward compatibility for legacy saved passwords and preserving special characters on save.
* Fixed: MySQL 8.0 strict-mode table creation (`CURRENT_TIMESTAMP`), added SQL indexes + real `LIMIT/OFFSET` pagination, accurate real `wp_mail()` delivery/error status tracking, PHP 8 CSV export undefined variable fix, PRG redirect on email resend, and added `uninstall.php` full cleanup.

= 2.2.1 =
* Fixed: Removed external CDN jsPDF scripts and bundled library locally for WordPress.org compliance.
* Fixed: Replaced external ImgBB developer avatar link with an inline SVG placeholder asset.
* Added: Standards-compliant security audits and clean-up of debug test files.

= 2.2.0 =
* Added: Integration with 3rd-party plugins: Contact Form 7, WPForms, Gravity Forms, and Fluent Forms.
* Added: Automated email log retention cleanup (15/30/60 days).
* Improved: Secure AES-256-CBC encryption for SMTP passwords.

= 1.0.0 =
* Initial release of SMTP Hub for Elementor.

== Upgrade Notice ==

= 2.3.0 =
Critical security hardening, MySQL 8.0 strict-mode schema & pagination fixes, and clean uninstall support. Highly recommended upgrade for all sites.
