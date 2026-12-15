# HR & Account Management System

A fresh Node.js + Express + PostgreSQL web application designed for Railway deployment.

## Included in this starter release

- Super Admin login and user management (HR, Admin, Editor, Viewer)
- HR, Finding, Chatting, Resources, Work Numbers, Device Lookup, Country and US Holidays modules
- PostgreSQL persistence and automatic schema initialization
- HR-specific share links: Super Admin creates, expires and revokes links; each link is scoped to one HR owner and cannot access other HR records
- Global Search, Dashboard Statistics, Account Assignment, Comments and Audit Logs
- Responsive black-and-gold admin UI
- Railway health check and restart configuration

## Railway deployment

1. Create a new Railway project.
2. Add a PostgreSQL service.
3. Add a Node.js service from this repository or upload the project to a Git repository connected to Railway.
4. Ensure the Node service has `DATABASE_URL` referencing the Railway PostgreSQL service. Railway commonly provides this when the database is attached.
5. Set `JWT_SECRET` to a unique random value of at least 32 characters.
6. Set `SEED_ADMIN_USERNAME` and `SEED_ADMIN_PASSWORD`. The initial password must be at least 12 characters.
7. Set `APP_BASE_URL` to the Railway-generated public URL, e.g. `https://your-service.up.railway.app`.
8. Deploy. Railway uses `npm start`; the app initializes its tables automatically.
9. Open the Railway-generated domain and sign in with the seed admin credentials. Change the seed password after first login by updating the admin user through a secure password-management workflow before production use.

Do not commit `.env` or production secrets to source control. Use Railway Variables.

## Important production hardening before storing real account credentials

This release is a functional foundation, not a security-audited production system. Before importing real credentials, add field-level encryption for account passwords and verification codes, MFA, password reset, session revocation, stricter role/module permissions, CSV import validation, backups and restore testing, and an external security review. Do not store real third-party account passwords in ordinary notes or shared HR fields. HR share links intentionally omit the password field.

## Data model

- `users`: application users and roles
- `records`: module records stored as JSONB with owner and audit metadata
- `share_links`: hashed HR share tokens, expiration and revocation
- `assignments`: one current assignment per account record
- `comments`: record discussion
- `audit_logs`: key activity history

## Notes

- HR shared links are bearer links. Anyone holding an active link can access that HR owner's recruitment list. Share them only with the intended colleague.
- HR users can create and edit only their own HR records through authenticated access. A shared link is additionally scoped to exactly one HR owner.
- The account inventory supports software names as editable text fields. Brand logos and vendor-specific account verification integrations can be added in a later iteration.

## Login recovery and Railway proxy settings (V1.1)

- Railway's ingress proxy is configured as one trusted hop (`app.set('trust proxy', 1)`) so Express rate limiting can read the client IP without `ERR_ERL_UNEXPECTED_X_FORWARDED_FOR`.
- If the initial Super Admin password was changed in Railway after the account had already been seeded, changing `SEED_ADMIN_PASSWORD` alone does not update the existing database hash. For a one-time recovery, set `SEED_ADMIN_RESET=true` in the Account-Management service Variables and set `SEED_ADMIN_USERNAME` to the exact existing admin username and `SEED_ADMIN_PASSWORD` to a new unique password of at least 12 characters. Deploy once, sign in, then immediately remove `SEED_ADMIN_RESET` (or set it to `false`) and redeploy. Do not leave reset enabled in production.
- The app header includes an English/Chinese UI toggle and dark/light theme toggle. Preferences are saved in the browser.
- Keep the PostgreSQL service's existing `postgres-volume`; do not add a second volume to the Node.js service for PostgreSQL data.


## V1.3 UI and reporting update
- HR list now displays the requested full column set: name/nickname, join date, position, employee ID, Gmail/Outlook, software, software usernames, account password, and HR email.
- Privileged administrators can view decrypted account passwords; non-admin users receive masked values.
- All record modules display each configured field as a table column, retaining edit/comment/delete actions.
- Dashboard includes Finding headcount and effective total, combined account record totals, normal/abnormal, in-use and unused totals (based on saved status fields).
- Account Assignment supports a platform nickname on records and assignments, platform-specific filtering, and an all-platform view.
- Language switching no longer forces a page reload; the current authenticated session is retained.
- Added an idempotent migration for assignments.platform_nickname.


## V1.6 targeted fixes

- Preserves imported HR join dates when reopening edit forms.
- Adds recruitment, effective, and cancel counters to HR records.
- Adds multi-account dropdowns with visible account counts in HR, Finding, and Chatting lists.
- Adds direct and bulk status selectors to Resources, Work Numbers, and Device Lookup.
- Adds 20-row pagination to module lists, assignments, HR shares, user management, audit logs, and global search.
- Allows HR share links to target an imported HR profile record without requiring an HR login user.
- Improves CSV/XLS/XLSX character decoding for Chinese and Burmese content.
- Adds English, Chinese, and Burmese interface language selection.
- Keeps administrator password visibility while masking protected account passwords for non-admin users.


## V1.6.1 targeted repair (2026-12-14)

- Fixed the null `onchange` crash on Work Numbers and Device Lookup by rendering bulk controls in a dedicated module toolbar and guarding optional controls.
- Corrected multi-account parsing so usernames are never split at the letter `n` or backslash; a single username is shown in full, and multiple usernames are shown as separate complete entries with a count.
- Added sticky table headers and a frozen first column for wide record lists, plus consistent branded scrollbars and full-width table containers.
- Changed record listing order to insertion order (`created_at ASC`) so CSV/XLSX imports retain top-to-bottom row order and newly created records append at the bottom.
- Added share-link login disable/restore/delete controls. Existing share URLs can be temporarily disabled and restored; deletion permanently removes the share record. The `disabled_at` column is added idempotently by the existing startup migration.
- Kept existing PostgreSQL records and existing deployment environment variables; no destructive database reset is performed.

Validation: Node.js syntax checks passed for `public/app.js` and `server.js`. A live Railway/PostgreSQL integration test was not possible in this environment.


## V1.6.2 security and desktop layout update

- Desktop tables now fit the available viewport, without a sticky first column protruding over the sidebar. Table headers remain frozen while scrolling vertically.
- Multi-account lists open in a viewport-level popover so TG phone and username lists are not clipped by table containers.
- Work Numbers bulk-selection controls stay in a horizontal row on desktop.
- Added authenticator-based TOTP 2FA enrollment, QR setup, verification, and mandatory 6-digit codes on subsequent logins once enabled.
- Added self-service password changes for all signed-in users and administrator password resets for other users (Super Admin only).
- User Management shows each user's 2FA binding status; Super Admin can reset or delete a user's binding.
- New PostgreSQL columns are added with `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`; existing records and passwords are retained.

2FA enrollment is available from **My Account Security**. The QR code is generated locally in the browser using the QRCode.js CDN bundle; if the CDN is unavailable, users can enter the displayed setup key manually in their authenticator app.


## Version 1.6.3 update
- Finding people metric counts distinct employee IDs (falls back to record ID); Finding effective remains the sum of effective values.
- HR and Chatting table text, padding, and row height are increased for desktop readability.
- Record modules now support select-all-on-page, bulk edit (JSON field patch), bulk comment, and admin-only bulk delete; existing bulk status tools remain.
- Platform nicknames are normalized case-insensitively; `xwalle`, `xwallet`, and `XWALLET` are treated as `XWALLET`.
- TOTP QR images are generated server-side with the `qrcode` dependency, avoiding a browser CDN dependency. Employees without 2FA show a Set up 2FA action with binding instructions.


## Version 1.6.4 dashboard and API repair

- Added the missing server-side platform nickname normalizer used by record read, create, update, and assignment routes. This prevents API 500 errors when records contain a platform nickname.
- Finding effective total now uses the distinct Finding employee count (the same deduplicated employee basis as Finding people) instead of summing each record's `effective` field. HR effective totals remain unchanged.
- No database migration or record deletion is included.


## Version 1.6.5 targeted UI and security fixes
- HR, Finding, and Chatting pages now show a top-right platform nickname selector; selecting a platform filters the current module's records. Canonical platform names are used for the selector.
- Chinese translation coverage is expanded for HR, Finding, Chatting, table fields, status controls, and bulk actions; dynamically rendered content is translated after page updates.
- HR recruitment/effective values and Finding effective/bonus values display green; cancel counts display red.
- Normal/in-use status controls render green immediately; abnormal status renders red; available/unused renders yellow, including in edit and bulk-edit forms.
- Bulk edit now presents the same field types and choices as the standard record editor, including HR owner reassignment for admin users. Each field has an Apply checkbox so unchecked fields remain unchanged.
- Super Admin can initialize employee 2FA from User Management. After confirmation, a dedicated QR code and manual key are displayed; the employee's current 6-digit code must be entered to complete binding. Setup secrets remain encrypted in PostgreSQL while pending.
- No schema migration, existing account deletion, or unrelated business workflow change is included.


## V1.6.7 targeted management improvements

- CSV/XLS/XLSX imports now show a live progress indicator immediately to the left of the Import CSV control, including parsing, processed row count, added/updated counts, completion, and failure state.
- All existing paginated management lists use numbered page controls and a direct page-jump input, while retaining the existing 20-record page size.
- Resources now supports platform nickname and resource-type filtering (All, TG phone, TG username, WhatsApp phone). TG phone, TG username, and WhatsApp phone values have individual checkboxes and copy buttons, plus a copy-selected action. Account/usage status columns were removed from Resources only.
- Work Numbers now uses the shorter Category label, labels the phone field TG phone, adds a WS number field, and supports platform and field-type filtering. Existing status and usage controls remain available.
- Country Database and US Holidays row-selection checkboxes are smaller to reduce table-column width.
- No destructive schema migration or PostgreSQL data reset is introduced; the new WhatsApp phone field is stored in the existing JSONB record data.

Validation: Node.js syntax checks passed for `public/app.js` and `server.js`; ZIP integrity was checked. Live Railway behavior and database-backed import throughput must be confirmed after deployment.


## V1.7.0 targeted update (2026-12-15)

- Added the IG account field to Chatting, immediately after TG phone.
- Updated Finding, Chatting and Resources department labels.
- Added direct login-link access to issued HR share links and User Management.
- Improved HR share-list name-column width and audit-log timestamp column width/locking.
- Added administrator-managed custom teams. Each team is stored in PostgreSQL and receives a dedicated module using the Chatting record workflow.
- Added dashboard headcount and account-record metrics for Chatting, Finding and each custom team.
- Added an idempotent custom-team migration. Existing records and existing modules are retained.


## V1.7.1 targeted update

- Custom teams now appear directly beneath Chatting/推广部 in the workspace navigation.
- Added a persistent Payroll / 工资表 module for administrators. Payroll entries link to HR records; employment date, nickname and position are synchronized from HR data, tenure months are calculated automatically, and total salary is base + commission + bonus - fine.
- HR share Login link and User Management Login link now open a centered branded modal with a copy action instead of navigating away.
- Added secure re-issuance for legacy HR share links whose original token was not stored in recoverable form. Revoked or expired links remain unavailable.
- Audit log timestamp column now has a fixed 230px width, a sticky first column and fixed adjacent column widths to prevent overlap while scrolling.
- Increased primary page typography while leaving sidebar/workspace navigation and record-list text compact.
- Light theme now enforces black text for readable contrast.
- Existing account modules, records, HR records, users, and audit history are retained. Added only the payroll migration/table and related API/UI code.


## V1.8.0 — Studio Plans & Permissions

- Added Super Admin-only Studio Management for Starter, Professional and Business plans.
- Added editable monthly, yearly and lifetime USDT prices and employee/administrator account quotas.
- Added studio-level module enablement (all workspace modules except Dashboard), Telegram upgrade contact, and administrator login validity presets from 10 seconds through lifetime.
- Added per-user View/Edit module permissions for Admin and Editor accounts, enforced by the API and refreshed when navigating.
- Added plan upgrade modal when an account quota is reached.
- Renamed US Holidays to Holiday Table.
- Reduced the HR share list and User Management name-column widths.
- Added idempotent PostgreSQL migrations; existing accounts retain their current module access.


## V1.8.3 — Dashboard, localization, tables and login fixes

- Dashboard team directory now provides a department/team dropdown for HR, Finding, Chatting and custom teams.
- Custom teams can be deleted on demand; their records, comments and assignments are removed transactionally after confirmation. Built-in departments cannot be deleted.
- Added Chinese translations for studio/level management, dashboard team controls, payroll and audit-log page labels.
- Renamed Studio Management to Level Management in navigation and page heading.
- HR share list now displays the HR profile nickname and sizes the first column to the nickname content.
- Audit timestamp column is sized for `YYYY/MM/DD HH:mm:ss`; payroll employment date column is sized for `YYYY/MM/DD`.
- Studio module permissions use a four-column desktop grid with aligned rows.
- Login throttling is isolated per username and client IP so one office's staff do not consume a shared IP-wide login quota; explicit rate-limit feedback is returned.
- Failed isolated-session startup clears a rejected token and displays the actual authentication error.
