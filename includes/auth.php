<?php
/**
 * Shared security layer. Every page starts with:
 *     require_once __DIR__ . '/includes/auth.php';
 * It starts the session, sends security headers, and provides the helpers
 * for output escaping, CSRF, role checks, and audit logging.
 */
define('SMS_APP', true);
require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/db.php';

// Never show PHP errors or paths to visitors. They go to the PHP error log
// (XAMPP: C:\xampp\php\logs\php_error_log).
ini_set('display_errors', '0');
ini_set('log_errors', '1');
ini_set('expose_php', '0');

// ---------------------------------------------------------------------
// Basic helpers
// ---------------------------------------------------------------------

/** Escape a value for HTML output (XSS protection). */
function e($value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function is_https(): bool
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? '') === '443');
}

/** Only REMOTE_ADDR is trusted. X-Forwarded-For can be forged by the client. */
function client_ip(): string
{
    return substr((string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown'), 0, 45);
}

/** Internal redirects only. Never pass user input to this function. */
function redirect(string $path): void
{
    header('Location: ' . $path);
    exit;
}

// ---------------------------------------------------------------------
// Security headers and session
// ---------------------------------------------------------------------

function send_security_headers(): void
{
    header_remove('X-Powered-By');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: geolocation=(), camera=(), microphone=()');
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; "
        . "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'");
    // Pages show private data, so the browser must not cache them (back button after logout).
    header('Cache-Control: no-store, no-cache, must-revalidate');
    header('Pragma: no-cache');
    if (is_https()) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
}

function start_secure_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');
    session_name('SMSSESSID');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => is_https(),   // becomes true automatically once HTTPS is enabled
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
}

function destroy_session(): void
{
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires'  => time() - 42000,
            'path'     => $p['path'],
            'domain'   => $p['domain'],
            'secure'   => $p['secure'],
            'httponly' => $p['httponly'],
            'samesite' => $p['samesite'] ?? 'Strict',
        ]);
    }
    session_destroy();
}

/** Ends the session when it has been idle or open for too long. */
function enforce_session_limits(): void
{
    $now = time();
    $idle = $now - (int) ($_SESSION['last_activity'] ?? $now);
    $age  = $now - (int) ($_SESSION['login_time'] ?? $now);

    if ($idle > SESSION_IDLE_TIMEOUT || $age > SESSION_ABSOLUTE_TIMEOUT) {
        log_event('logout', 'Session expired (' . ($idle > SESSION_IDLE_TIMEOUT ? 'idle' : 'max age') . ')');
        destroy_session();
        redirect('login.php?timeout=1');
    }
    $_SESSION['last_activity'] = $now;
}

// ---------------------------------------------------------------------
// Audit logging
// ---------------------------------------------------------------------

/**
 * Writes one row to activity_logs. A logging failure never breaks the page,
 * but it is written to the PHP error log so it is not silent.
 */
function log_event(string $type, string $action, ?string $user = null, ?int $user_id = null): void
{
    static $allowed = ['login_success', 'login_failed', 'access_denied', 'create',
                       'update', 'delete', 'view', 'logout'];
    if (!in_array($type, $allowed, true)) {
        $type = 'view';
    }
    try {
        $user    = mb_substr($user ?? (string) ($_SESSION['user'] ?? 'anonymous'), 0, 50);
        $user_id = $user_id ?? (isset($_SESSION['user_id']) ? (int) $_SESSION['user_id'] : null);
        $action  = mb_substr($action, 0, 250);
        $ip      = client_ip();

        $stmt = db()->prepare(
            'INSERT INTO activity_logs (user_id, user, action, event_type, ip_address) VALUES (?, ?, ?, ?, ?)'
        );
        $stmt->bind_param('issss', $user_id, $user, $action, $type, $ip);
        $stmt->execute();
    } catch (Throwable $ex) {
        error_log('Audit log write failed: ' . $ex->getMessage());
    }
}

// ---------------------------------------------------------------------
// CSRF protection
// ---------------------------------------------------------------------

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

function csrf_verify(): bool
{
    $sent = $_POST['csrf_token'] ?? '';
    return is_string($sent)
        && !empty($_SESSION['csrf'])
        && hash_equals($_SESSION['csrf'], $sent);
}

/** Stops the request if the CSRF token is missing or wrong. */
function require_csrf(): void
{
    if (!csrf_verify()) {
        log_event('access_denied', 'CSRF token validation failed on ' . basename($_SERVER['SCRIPT_NAME']));
        http_response_code(403);
        exit('Invalid or expired request. Go back, refresh the page, and try again.');
    }
}

// ---------------------------------------------------------------------
// Authentication and authorization
// ---------------------------------------------------------------------

function require_login(): void
{
    if (empty($_SESSION['user_id']) || empty($_SESSION['role'])
        || !in_array($_SESSION['role'], VALID_ROLES, true)) {
        redirect('login.php');
    }
    enforce_session_limits();
}

/** Allows the request only for the listed roles. Denied attempts are logged. */
function require_role(array $roles): void
{
    require_login();
    if (!in_array($_SESSION['role'], $roles, true)) {
        log_event('access_denied', 'Denied access to ' . basename($_SERVER['SCRIPT_NAME'])
            . ' (role: ' . $_SESSION['role'] . ')');
        http_response_code(403);
        $page_title = 'Access denied';
        require __DIR__ . '/header.php';
        echo '<div class="alert alert-error">Access denied. You do not have permission to open this page.</div>';
        require __DIR__ . '/footer.php';
        exit;
    }
}

// Optional: send everything over HTTPS (switch on in config/config.php)
if (FORCE_HTTPS && !is_https()) {
    header('Location: https://' . HTTPS_HOST . ($_SERVER['REQUEST_URI'] ?? '/'), true, 301);
    exit;
}

send_security_headers();
start_secure_session();
