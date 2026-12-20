<?php
require_once __DIR__ . '/includes/auth.php';

if (!empty($_SESSION['user_id'])) {
    redirect('dashboard.php');
}

$error  = '';
$notice = '';
if (isset($_GET['timeout'])) {
    $notice = 'Your session expired. Please log in again.';
} elseif (isset($_GET['loggedout'])) {
    $notice = 'You have been logged out.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $generic = 'Invalid username or password.';

    if (!csrf_verify()) {
        // Stale form (for example the session expired while the page was open).
        log_event('access_denied', 'Login form submitted with invalid CSRF token', 'anonymous');
        $error = 'The form expired. Please try again.';
    } else {
        $username = trim((string) ($_POST['username'] ?? ''));
        $password = (string) ($_POST['password'] ?? '');

        if ($username === '' || $password === '' || strlen($username) > 50 || strlen($password) > 200) {
            $error = $generic;
            log_event('login_failed', 'Failed login attempt (invalid input)', 'anonymous');
        } else {
            $stmt = db()->prepare(
                'SELECT id, username, password, role, failed_attempts,
                        (locked_until IS NOT NULL AND locked_until > NOW()) AS is_locked
                 FROM users WHERE username = ? LIMIT 1'
            );
            $stmt->bind_param('s', $username);
            $stmt->execute();
            $user = $stmt->get_result()->fetch_assoc();

            if ($user && (int) $user['is_locked'] === 1) {
                // Checked before the password so a locked account cannot be guessed against.
                log_event('login_failed', 'Login blocked: account locked', $username, (int) $user['id']);
                $error = 'Too many failed attempts. Please try again in ' . LOCKOUT_MINUTES . ' minutes.';
            } else {
                // Always run password_verify, even for unknown users, so the response time
                // does not reveal whether the username exists.
                $hash     = $user['password'] ?? DUMMY_HASH;
                $pwd_ok   = password_verify($password, $hash);
                $role_ok  = $user && in_array($user['role'], VALID_ROLES, true);

                if ($user && $pwd_ok && $role_ok) {
                    // Success: new session ID (prevents session fixation) and a fresh CSRF token.
                    session_regenerate_id(true);
                    unset($_SESSION['csrf']);
                    $_SESSION['user_id']       = (int) $user['id'];
                    $_SESSION['user']          = $user['username'];
                    $_SESSION['role']          = $user['role'];
                    $_SESSION['login_time']    = time();
                    $_SESSION['last_activity'] = time();

                    $reset = db()->prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?');
                    $uid = (int) $user['id'];
                    $reset->bind_param('i', $uid);
                    $reset->execute();

                    if (password_needs_rehash($user['password'], PASSWORD_BCRYPT)) {
                        $new  = password_hash($password, PASSWORD_BCRYPT);
                        $upd  = db()->prepare('UPDATE users SET password = ? WHERE id = ?');
                        $upd->bind_param('si', $new, $uid);
                        $upd->execute();
                    }

                    log_event('login_success', 'User logged in', $user['username'], $uid);
                    redirect('dashboard.php');
                }

                // Failure
                $error = $generic;
                if ($user) {
                    $uid  = (int) $user['id'];
                    $max  = MAX_FAILED_LOGINS;
                    $mins = LOCKOUT_MINUTES;
                    // locked_until is set first so it still sees the old counter value.
                    $upd = db()->prepare(
                        'UPDATE users SET
                            locked_until    = IF(failed_attempts + 1 >= ?, DATE_ADD(NOW(), INTERVAL ? MINUTE), locked_until),
                            failed_attempts = IF(failed_attempts + 1 >= ?, 0, failed_attempts + 1)
                         WHERE id = ?'
                    );
                    $upd->bind_param('iiii', $max, $mins, $max, $uid);
                    $upd->execute();

                    $locked_now = ((int) $user['failed_attempts'] + 1) >= MAX_FAILED_LOGINS;
                    log_event('login_failed',
                        $locked_now ? 'Failed login attempt: account locked for ' . LOCKOUT_MINUTES . ' minutes'
                                    : 'Failed login attempt',
                        $username, $uid);
                } else {
                    log_event('login_failed', 'Failed login attempt (unknown username)', $username);
                }
            }
        }
    }
}

$page_title = 'Login';
$show_nav   = false;
$body_class = 'login-page';
require __DIR__ . '/includes/header.php';
?>
<div class="login-box">
    <h2>🔐 Secure SMS</h2>
    <?php if ($notice): ?><div class="alert alert-info"><?= e($notice) ?></div><?php endif; ?>
    <?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>
    <form method="POST" action="login.php" autocomplete="off">
        <?= csrf_field() ?>
        <input type="text" name="username" placeholder="Username" maxlength="50" required>
        <input type="password" name="password" placeholder="Password" maxlength="200" required>
        <button type="submit">Login</button>
    </form>
</div>
<?php require __DIR__ . '/includes/footer.php'; ?>
