# SMTP Hub for Elementor

Automated WordPress SMTP mailer, zero-code responsive HTML auto-responder, conditional routing engine, and unified submissions inbox with PDF & CSV exports for **Elementor Forms**, **Contact Form 7**, **WPForms**, **Gravity Forms**, and **Fluent Forms**.

[![Download Latest Plugin ZIP](https://img.shields.io/badge/%E2%AC%87%EF%B8%8F_Download_Plugin_ZIP-v2.3.0_(1--Click_Install)-2563eb?style=for-the-badge&logo=wordpress&logoColor=white)](https://github.com/abuabdullahakash/smtp-hub-elementor/releases/latest/download/smtp-hub-elementor.zip)

[![CI](https://github.com/abuabdullahakash/smtp-hub-elementor/actions/workflows/ci.yml/badge.svg)](https://github.com/abuabdullahakash/smtp-hub-elementor/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/abuabdullahakash/smtp-hub-elementor?color=10b981)](https://github.com/abuabdullahakash/smtp-hub-elementor/releases/latest)
[![Total Downloads](https://img.shields.io/github/downloads/abuabdullahakash/smtp-hub-elementor/total?color=6366f1)](https://github.com/abuabdullahakash/smtp-hub-elementor/releases)
![WordPress 5.8 - 7.0](https://img.shields.io/badge/WordPress-5.8%20--%207.0-21759b?logo=wordpress&logoColor=white)
![PHP 7.4 - 8.3+](https://img.shields.io/badge/PHP-7.4%20--%208.3%2B-777bb4?logo=php&logoColor=white)
![MySQL 8.0 Strict Ready](https://img.shields.io/badge/MySQL-8.0%20Strict%20Ready-4479a1?logo=mysql&logoColor=white)
[![License: GPL v2+](https://img.shields.io/badge/License-GPLv2%2B-orange.svg)](./LICENSE)

---

## 1-Click Installation

1. Click the blue **[Download Plugin ZIP](https://github.com/abuabdullahakash/smtp-hub-elementor/releases/latest/download/smtp-hub-elementor.zip)** button above to download `smtp-hub-elementor.zip`.
2. In your WordPress admin dashboard, go to **Plugins → Add New → Upload Plugin**.
3. Choose `smtp-hub-elementor.zip`, click **Install Now**, and then **Activate**.

---

## Engineering & Security Highlights

- **Encrypted Credential Vault:** SMTP passwords are encrypted at rest with **AES-256-CBC** using SHA-256 key derivation from WordPress `wp_salt('auth')` and 16-byte CSPRNG IVs, preserving complex special characters (`<`, `>`, `%`, quotes).
- **SSRF-Safe Smart SMTP Discovery:** Automatically detects working outgoing SMTP hosts (`mail.<domain>`, `smtp.<domain>`, Gmail, Microsoft 365) and ports (`587`, `465`, `25`, `2525`) while strictly blocking loopback, RFC1918 private networks, link-local metadata endpoints, and raw IP literals.
- **Hardened Mail & Attachment Pipeline:**
  - Strict `realpath()` confinement inside `wp_upload_dir()['basedir']` for explicit `upload` fields only, blocking traversal and executable/config files (`.php`, `.env`, `.sql`, `.key`), and never reflecting uploaded files back to external submitters.
  - CRLF header injection protection on `From:` / `Reply-To:` / subjects, real `wp_mail()` + `wp_mail_failed` status logging, and built-in Elementor failure silencing (`pre_wp_mail`) so visitors never see red *"Server Error"* boxes from broken server `mail()`.
- **Unified Indexed Database Architecture (`wp_eh_submissions`):**
  - MySQL 8.0 strict-mode compatible schema (`CURRENT_TIMESTAMP`) with `idx_time`, `idx_form_id`, and `idx_status_spam` indexes.
  - True SQL `COUNT(*)` + `LIMIT/OFFSET` pagination, `$wpdb->prepare()` + `$wpdb->esc_like()` queries, transient-cached Elementor form discovery, and Formula-Injection-safe UTF-8 CSV exports (`eh_smtp_csv_safe`).
  - Client-side PDF generation powered by locally bundled **jsPDF v2.5.1** (`assets/js/jspdf.umd.min.js`) with zero external CDN requests.

---

## User Manual

### 1. SMTP Configuration & Smart Auto-Discovery
1. Open **SMTP Hub → SMTP Settings** in the WordPress sidebar.
2. Check **SMTP Service is Active** and select your provider:
   - **Gmail / Google Workspace** (`smtp.gmail.com`, use a 16-character Google App Password)
   - **Outlook / Office 365** (`smtp.office365.com`, use a Microsoft App Password)
   - **Custom SMTP** (leave **Custom SMTP Host** blank to auto-discover `mail.yourdomain.com` / `smtp.yourdomain.com` and open ports, or specify host/port manually)
3. Enter your **Sender Name**, **Auth Email**, **Password**, Admin Recipients (`admin@domain.com`, comma-separated), optional **CC / BCC**, and default customer auto-reply message (supports `{{name}}`, `{{email}}`, `{{form_name}}`, `{{site_title}}`, or any field slug like `{{phone_number}}`).
4. Click **Save Settings**, then test delivery under **Test Email Configuration** with live PHPMailer SMTP debug logs.

---

### 2. Per-Form Templates & Conditional Logic Rules
1. Enable **Enable Form Templates** on the **SMTP Settings** tab and save.
2. Switch to the **Form Templates** tab to select any Elementor or logged form from the left sidebar.
3. Customize per-form **Admin To**, **Admin Subject/Message** (`[all-fields]` inserts the formatted responsive field table), **Customer Auto-Reply Subject/Message**, **Sender Name**, and **Footer Text**.
4. Add **Conditional Logic Rules** (`If Field Name` `Equals` / `Contains` `Value` → override `Send Admin To`, `Customize Subject`, or `Customize Message`).

---

### 3. Unified Submissions Inbox, Resend, CSV & Branded PDF Exports
- Open **SMTP Hub → Submissions** to monitor live KPI cards (**Total Active**, **Sent Successfully**, **Delivery Failed**, **Spam Today / Total Blocked**, **Success Rate**).
- Captures submissions automatically from **Elementor Forms**, **Contact Form 7**, **WPForms**, **Gravity Forms**, and **Fluent Forms**.
- Filter by **Inbox / Starred / Spam / Trash**, **Form Source**, **Date Range** (`All Time`, `Today`, `7 Days`, `30 Days`), or keyword search.
- Click **VIEW DETAILS** on any row to inspect formatted fields in local browser time, click **RESEND EMAIL** to re-dispatch notifications, or **Download .PDF** formatted with your custom header logo, brand accent color, and sign-off signature (configured under **PDF Branding & Customizer**).
- Click **EXPORT TO CSV** to download an Excel-ready UTF-8 CSV matching your active filters.

---

### 4. Log Retention & Clean Uninstall
- Set **Submission Log Retention** (`Keep Forever`, `15`, `30`, or `60` days) for automatic daily log pruning.
- Deleting the plugin via **Plugins → Delete** runs `uninstall.php` to cleanly remove plugin options, transients, and the `wp_eh_submissions` table.

---

## Author & License

Built by **Abu Abdullah Akash** — [LinkedIn](https://www.linkedin.com/in/akash-wpexpert)

Licensed under the **GNU General Public License v2.0 or later** ([LICENSE](./LICENSE)).
