# Palani Aishah & Co website and client portal

Static website (`public/`) plus a secure client portal API (Cloudflare Pages Functions, D1 database, private R2 file storage).

## Structure
- `public/index.html`, `public/cn.html`: website (English and Simplified Chinese), with a Client Login link in the menu
- `public/portal/index.html`: client portal (login, dashboard, My Profile, My Cases with progress timeline, Documents, Case Updates, Court Dates, Notifications, Change Password)
- `functions/api/[[path]].js` and `functions/_lib/api.js`: the API. All authorisation is checked on the server in SQL.
- `migrations/`: versioned D1 schema migrations
- `scripts/create-admin.mjs`: creates the first Super Administrator
- `tests/access.test.mjs`: automated access-control and security tests (`npm test`, Node 22.5 or later)

## Set up on Cloudflare (one time)
1. `npx wrangler d1 create pa-portal`, then paste the returned `database_id` into `wrangler.toml`.
2. `npx wrangler r2 bucket create pa-portal-files` (keep the bucket private: do NOT enable public access or a custom domain on it).
3. `npx wrangler d1 migrations apply pa-portal --remote`
4. Create the first administrator (run locally, never commit the password):
   `ADMIN_PASSWORD='a-long-unique-passphrase' node scripts/create-admin.mjs you@firm.com "Your Name"`
   then run the SQL it prints: `npx wrangler d1 execute pa-portal --remote --command "<SQL>"`
5. Cloudflare Pages: connect the Git repository, framework None, build command empty, output directory `public`. Under Settings > Functions > Bindings add D1 `DB` (pa-portal) and R2 `FILES` (pa-portal-files), for Production and Preview.
6. Enable Cloudflare encryption defaults (HTTPS, Always Use HTTPS). D1 and R2 are encrypted at rest by Cloudflare.

## Administration
Firm staff sign in separately from clients at `/admin/`. Super Administrators, lawyers, and administrative staff can manage clients and matters through the responsive administration dashboard.

- Create client accounts without requiring an email address. A unique Login ID and temporary password are generated, or staff may provide a custom Login ID and temporary password. Credentials are shown once, the password is stored only as a PBKDF2 hash, expires after seven days, and must be changed at first login. Deliver credentials manually through a secure channel. Contact email is optional; automated email and activation links are not configured.
- Clients sign in at `/client-portal` (redirects to `/portal/`) using their Login ID and password. They only see matters explicitly linked to their account in `case_clients`, plus documents marked client-visible. A matter may have multiple specifically authorised clients.
- Client profiles include their account/contact information and a normal password-change option. Forgot Password directs clients to contact the firm; authorised lawyers and administrators can reset passwords. Client-account internal remarks are restricted to firm administration and are not returned by the client profile or portal APIs.
- Lawyers can create and manage matters assigned to themselves. Administrative staff can manage clients and all matters and assign lawyers. Only Super Administrators can manage firm users and view audit logs.
- The dashboard provides client and matter management, case registration/editing, case updates, private document uploads, court dates, user management (Super Administrator), and audit logs (Super Administrator).
- Client password reset generates a new one-time password, expires in seven days, requires replacement at first login, and revokes existing sessions. Suspending/deactivating an account revokes its sessions.

Useful API routes (authenticated requests must include `X-Requested-With: portal`):
- `POST /api/admin/clients` creates a client and returns one-time credentials. Optional fields: `client_ref`, `login_id`, `password`, `client_internal_remarks`, `contact_email`, `phone`, `correspondence_address`, `client_type`, `registration_no`, `contact_person`.
- `GET /api/admin/clients`, `POST /api/admin/clients/:id` (profile, reset password, suspend, activate)
- `GET /api/admin/cases`, `POST /api/admin/cases` (supports `client_ids`, `lawyer_id`, `ref`, and full case details); `POST /api/admin/cases/:id/edit`
- `POST /api/admin/cases/:id/updates`, `/deadlines`, `/stages`, `/settings`, `/documents`
- `GET /api/admin/users` and `/audit` are Super Administrator only

## Roles
- Super Administrator: full administration. Lawyer: client and matter management, scoped to assigned cases. Staff: client and matter operations across the firm, but no user management or audit-log access. Client: only cases explicitly assigned to that account and documents marked client-visible.
- Not-allowed and not-found both return 404, so IDs cannot be probed.

## Not yet implemented (needed before real client data)
- Multi-factor authentication, email verification, email activation links, and email password resets (no email provider is configured; client credentials must currently be delivered manually)
- Secure client-to-lawyer messaging and email/SMS reminders (in-portal notifications work)
- Document preview beyond the browser's built-in PDF viewer
- Backup and recovery procedure (use D1 Time Travel and scheduled R2 exports), data retention policy, and a PDPA review by the firm
- Penetration test and review by a qualified security professional

## Public website notes
- WhatsApp button uses the firm's landline: replace the `wa.me` number in `public/index.html` and `public/cn.html`.
- Add canonical URLs, hreflang and `sitemap.xml` once the final domain is known.
