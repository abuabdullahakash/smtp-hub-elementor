# SMTP Hub for Elementor

Production-hardened WordPress SMTP mailer, branded HTML auto-responder, and unified submission inbox with conditional routing, CSV export, and custom-branded PDF generation for **Elementor Forms**, **Contact Form 7**, **WPForms**, **Gravity Forms**, and **Fluent Forms**.

[![Download Latest Plugin ZIP](https://img.shields.io/badge/%E2%AC%87%EF%B8%8F_Download_Plugin_ZIP-v2.3.0_(1--Click_Install)-2563eb?style=for-the-badge&logo=wordpress&logoColor=white)](https://github.com/abuabdullahakash/smtp-hub-elementor/releases/latest/download/smtp-hub-elementor.zip)

[![CI](https://github.com/abuabdullahakash/smtp-hub-elementor/actions/workflows/ci.yml/badge.svg)](https://github.com/abuabdullahakash/smtp-hub-elementor/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/abuabdullahakash/smtp-hub-elementor?color=10b981)](https://github.com/abuabdullahakash/smtp-hub-elementor/releases/latest)
[![Total Downloads](https://img.shields.io/github/downloads/abuabdullahakash/smtp-hub-elementor/total?color=6366f1)](https://github.com/abuabdullahakash/smtp-hub-elementor/releases)
![WordPress 5.8 - 7.0](https://img.shields.io/badge/WordPress-5.8%20--%207.0-21759b?logo=wordpress&logoColor=white)
![PHP 7.4 - 8.3+](https://img.shields.io/badge/PHP-7.4%20--%208.3%2B-777bb4?logo=php&logoColor=white)
![MySQL 8.0 Compatible](https://img.shields.io/badge/MySQL-8.0%20Strict%20Ready-4479a1?logo=mysql&logoColor=white)
[![License: GPL v2+](https://img.shields.io/badge/License-GPLv2%2B-orange.svg)](./LICENSE)

---

## 1-Click Installation

1. Click the blue **[Download Plugin ZIP](https://github.com/abuabdullahakash/smtp-hub-elementor/releases/latest/download/smtp-hub-elementor.zip)** button above to download `smtp-hub-elementor.zip`.
2. In your WordPress dashboard, go to **Plugins → Add New → Upload Plugin**.
3. Choose `smtp-hub-elementor.zip`, click **Install Now**, and then **Activate**.

---

## Engineering & Security Highlights

- **AES-256-CBC Credential Encryption (`v2::`):** SMTP passwords are encrypted at rest using SHA-256 key derivation over `wp_salt('auth')` and random 16-byte IVs, while preserving seamless backward compatibility with legacy encrypted or plaintext configurations.
- **Upload Attachment Sandboxing:** Form attachments are resolved strictly from explicit `upload` fields using `realpath()` confinement inside `wp_upload_dir()['basedir']` and an executable-extension denylist, and are only attached to admin notifications (never bounced back to external submitters).
- **SSRF-Protected SMTP Auto-Discovery:** Automatic webmail host and port detection validates resolved DNS records against private/reserved IPv4 ranges before probing TCP connectivity.
- **Defense-in-Depth Hardening:** Full protection against Stored XSS in admin modals (`ehEscapeHtml`), CRLF email header injection, CSV formula injection (`=`, `+`, `-`, `@`), and parameterized `$wpdb->prepare()` SQL queries across search, filters, analytics, CSV export, and bulk actions.
- **MySQL 8.0 Strict & Scalable Storage:** Uses `CURRENT_TIMESTAMP` schema defaults, composite DB indexes (`idx_time`, `idx_form_id`, `idx_status_spam`), transient-cached Elementor form discovery, true SQL `LIMIT/OFFSET` pagination, and complete cleanup via `uninstall.php`.

---

## User Manual

### 1. Quick SMTP Setup
1. Open **SMTP Hub → SMTP Settings** in your WordPress admin sidebar.
2. Enable **SMTP Service is Active**.
3. Select your **Provider**:
   - **Gmail / Google Workspace:** Connects via `smtp.gmail.com` using a Google **App Password**.
   - **Outlook / Office 365:** Connects via `smtp.office365.com` using a Microsoft **App Password**.
   - **Custom SMTP:** Leave **Custom SMTP Host** empty for automatic webmail discovery (`mail.domain`, `smtp.domain`), or enter your host and optional port (`587`, `465`, `2525`) manually.
4. Click **Save Settings** and use **Test Email Configuration** below to send a test message and inspect the live PHPMailer debug log.

### 2. Automated Responses & Per-Form Templates
- Configure global **Admin Notification Email(s)**, **CC/BCC**, **Customer From Email (Reply-To)**, **Customer Subject**, rich-text **Customer Message** (`{{name}}`, `{{email}}`, `{{form_name}}`, `{{site_title}}`, or `{{field_slug}}`), and **Global Email Footer Text**.
- Enable **Enable Form Templates** to unlock the **Form Templates** tab, where each detected form can override recipients, subjects, templates, footers, and **Conditional Logic Rules** (`equals` / `contains` rules to reroute `Admin To`, override `Customer Subject`, or customize `Customer Message`).
- Elementor Forms automatically silence broken default server mailer failures so visitors never see false red server errors when SMTP Hub manages delivery.

### 3. Unified Submissions Inbox, PDF & CSV Export
- Open **SMTP Hub → Submissions** to view real-time analytics (**Total Active**, **Sent Successfully**, **Delivery Failed**, **Spam Today**, **Success Rate**).
- Filter by status (**Inbox**, **Starred**, **Spam**, **Trash**), form source, date range (**All Time**, **Today**, **7 Days**, **30 Days**), or keyword search.
- Click **VIEW DETAILS** on any entry to inspect fields in your local timezone, **RESEND EMAIL** with one click, or **Download .PDF** formatted with your **PDF Branding & Customizer** logo, brand hex color, and sign-off signature (generated locally via bundled `jsPDF`).
- Click **EXPORT TO CSV** to download a UTF-8 Excel-ready CSV of the active filtered view.

### 4. Multi-Plugin Form Tracking & Retention
- **Elementor Pro Forms:** Captures submissions, runs spam/URL detection, archives leads, sends branded admin/customer emails, and logs real `wp_mail()` success/failure statuses.
- **3rd-Party Forms:** Automatically logs submissions into the unified inbox from **Contact Form 7**, **WPForms**, **Gravity Forms**, and **Fluent Forms**.
- **Log Retention & Uninstall:** Choose `Keep Forever` or auto-purge logs after `15`, `30`, or `60` days under **SMTP Settings → Submission Log Retention**. Deleting the plugin via WordPress cleanly removes all options, transients, and `wp_eh_submissions`.

---

## Author & License

Built by **Abu Abdullah Akash** — [LinkedIn](https://www.linkedin.com/in/akash-wpexpert)

Licensed under the **GNU General Public License v2.0 or later** ([LICENSE](./LICENSE)).
