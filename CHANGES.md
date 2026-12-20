# FYP2 - Step 1: what changed and why (reuse in Chapter 4)

Each row is a weakness found in the FYP1 prototype, the fix, and the OWASP Top 10 (2021) category.
Take a "before" screenshot from the old code and an "after" screenshot from this version.

| # | Weakness in the FYP1 prototype | Fix in this version | OWASP 2021 |
|---|---|---|---|
| 1 | A Student could open `students.php` and see **every** student's record | Students see only the record linked to their own account (`students.user_id`) | A01 Broken Access Control |
| 2 | Denied actions were silently ignored and not logged | `require_role()` returns 403 and writes an `access_denied` log entry | A01 / A09 |
| 3 | No CSRF protection on the add-student form or logout | CSRF token on every POST form; logout is POST-only | A01 (CWE-352) |
| 4 | Output printed raw (`echo $row['name']`); data was HTML-encoded **before** saving instead | Validate on input, store clean data, escape on output with `e()` everywhere | A03 Injection (XSS) |
| 5 | Unlimited password guesses | Account locks for 15 minutes after 5 failed logins; counter resets on success | A04 / A07 |
| 6 | Different error handling could reveal if a username exists | One generic message, plus a dummy `password_verify` so timing is the same | A07 |
| 7 | Session ID not renewed at login; no timeout | `session_regenerate_id(true)` at login, 15 min idle timeout, 8 h maximum, strict mode | A07 |
| 8 | Session cookie flags not set | HttpOnly, SameSite=Strict, and Secure (turns on automatically under HTTPS) | A02 / A05 |
| 9 | No security headers | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, no-store cache, HSTS under HTTPS | A05 Security Misconfiguration |
| 10 | DB connection with `root` and no password copied into 5 files | One `db()` function and one `config.php`; errors go to the error log, not the browser | A05 |
| 11 | `config/` and `includes/` reachable by URL; directory listing possible | `.htaccess` denies direct access and listing | A05 |
| 12 | Logs only had user, action, IP; any failure to log was invisible | `event_type` + `user_id` columns, failures written to the PHP error log, log page has a filter and pagination | A09 Logging Failures |
| 13 | No input rules on the student form | Server-side rules for name, student ID, email, course; duplicate student ID check | A03 / A04 |
| 14 | Dead "Settings" card on the dashboard | Removed | - |

## Still to do (next steps)
- Enable HTTPS in XAMPP (the Secure cookie flag and HSTS switch on by themselves).
- Create the `sms_app` database account and switch `config.php` to it (see `database/fyp2_schema.sql`, section 4).
- Modules: Student Profiles edit, Attendance, Assignments, Exam Reports, Announcements.
- Lecturer access limited to the students in their own subjects (uses `enrollments`).
- PHP hardening in `php.ini`: `expose_php = Off`, `display_errors = Off`.

## Step 2 - Subjects and Attendance (new)
| # | Feature | Security control | OWASP 2021 |
|---|---|---|---|
| 15 | `subjects.php`: Admin creates subjects, assigns a lecturer, enrolls students | Admin-only (`require_role`), CSRF token, input validation, prepared statements | A01 / A03 |
| 16 | `attendance.php`: lecturer marks attendance | A lecturer can only open subjects assigned to them; asking for another subject returns 403 and logs `access_denied` (object-level check, prevents IDOR) | A01 |
| 17 | Attendance save | Only students enrolled in that subject are accepted; status checked against a whitelist; date validated and future dates refused; saved in one transaction | A03 / A04 |
| 18 | Student attendance view | A student only sees rows linked to their own account | A01 |

## Step 3 - Exam Reports (new)
| # | Feature | Security control | OWASP 2021 |
|---|---|---|---|
| 19 | `exam_reports.php`: lecturer enters marks per subject and exam type | Lecturer limited to own subjects (403 + `access_denied` log otherwise); only students enrolled in that subject are accepted | A01 |
| 20 | Marks and grades | Marks validated (0-100, 2 decimals); the grade is computed on the server, never read from the browser; one invalid value rejects the whole sheet | A03 / A04 |
| 21 | Grade changes | Every change is written to the audit log with the old and new value; unique key stops duplicate result rows | A09 / A04 |
| 22 | Student results view | A student sees only results linked to their own account | A01 |

## Step 4 - Assignments, Announcements, Profile, Users (new)
| # | Feature | Security control | OWASP 2021 |
|---|---|---|---|
| 23 | `assignments.php` | Lecturer creates and deletes only in own subjects (403 + `access_denied` log otherwise); a student sees only the subjects they are enrolled in; delete is POST + CSRF | A01 |
| 24 | `announcements.php` | Audience rules by role (students cannot post, lecturers cannot post to lecturers); each role reads only its audience; a lecturer deletes only their own posts; messages are escaped on output | A01 / A03 |
| 25 | `profile.php` | A student edits only email and phone of their OWN record (record id comes from the session, not the URL); name, ID and course are admin-only (field whitelist, prevents mass assignment) | A01 / A04 |
| 26 | `users.php` | Admin-only user creation; password policy (10+ chars, upper, lower, digit); bcrypt cost 12; a student record can be linked only once; admin can unlock locked accounts | A07 |
| 27 | `students.php` | Lecturer now sees only students enrolled in their own subjects (least privilege) | A01 |
| 28 | Error handling | `display_errors` is off, PHP errors go to the log file, not to the visitor | A05 |
| 29 | HTTPS | `FORCE_HTTPS` switch in `config.php`; with HTTPS the cookie `Secure` flag and HSTS turn on automatically | A02 |
| 30 | Database account | `step6_db_account.sql`: app uses `sms_app` instead of root; the log table is INSERT + SELECT only | A05 / A09 |
