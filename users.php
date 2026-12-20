<?php
require_once __DIR__ . '/includes/auth.php';
require_role(['admin']);   // user management is Admin only

$error   = '';
$success = '';
if (isset($_GET['ok'])) {
    $success = $_GET['ok'] === 'unlocked' ? 'Account unlocked.' : 'User created.';
}

/** Password rule: 10+ characters with an upper-case letter, a lower-case letter and a digit. */
function strong_password(string $p): bool
{
    return strlen($p) >= 10 && strlen($p) <= 100
        && preg_match('/[A-Z]/', $p) && preg_match('/[a-z]/', $p) && preg_match('/\d/', $p);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_csrf();
    $action = $_POST['action'] ?? '';

    try {
        if ($action === 'create') {
            $username = trim((string) ($_POST['username'] ?? ''));
            $role     = (string) ($_POST['role'] ?? '');
            $password = (string) ($_POST['password'] ?? '');
            $link     = (int) ($_POST['student_link'] ?? 0);

            if (!preg_match('/^[A-Za-z0-9_.\-]{3,30}$/', $username)) {
                $error = 'Username must be 3-30 letters, digits, dot, dash or underscore.';
            } elseif (!in_array($role, VALID_ROLES, true)) {
                $error = 'Invalid role.';
            } elseif (!strong_password($password)) {
                $error = 'Password needs at least 10 characters with upper-case, lower-case and a digit.';
            } else {
                $chk = db()->prepare('SELECT 1 FROM users WHERE username = ? LIMIT 1');
                $chk->bind_param('s', $username);
                $chk->execute();
                if ($chk->get_result()->fetch_row()) {
                    $error = 'This username is already taken.';
                } else {
                    db()->begin_transaction();
                    $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
                    $ins  = db()->prepare('INSERT INTO users (username, password, role) VALUES (?, ?, ?)');
                    $ins->bind_param('sss', $username, $hash, $role);
                    $ins->execute();
                    $new_id = (int) db()->insert_id;

                    if ($role === 'student' && $link > 0) {
                        // Only a student record that has no account yet can be linked
                        $up = db()->prepare('UPDATE students SET user_id = ? WHERE id = ? AND user_id IS NULL');
                        $up->bind_param('ii', $new_id, $link);
                        $up->execute();
                        if ($up->affected_rows !== 1) {
                            db()->rollback();
                            $error = 'That student record is not available for linking.';
                        }
                    }
                    if ($error === '') {
                        db()->commit();
                        log_event('create', "Created user '$username' (role: $role)");
                        redirect('users.php?ok=created');
                    }
                }
            }
        } elseif ($action === 'unlock') {
            $id  = (int) ($_POST['id'] ?? 0);
            $upd = db()->prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?');
            $upd->bind_param('i', $id);
            $upd->execute();
            log_event('update', "Unlocked user account #$id");
            redirect('users.php?ok=unlocked');
        } else {
            $error = 'Unknown action.';
        }
    } catch (mysqli_sql_exception $ex) {
        try { db()->rollback(); } catch (Throwable $t) {}
        error_log('Users error: ' . $ex->getMessage());
        $error = 'Could not save. Please try again.';
    }
}

log_event('view', 'Viewed users page');

$users = db()->query(
    "SELECT u.id, u.username, u.role, (u.locked_until IS NOT NULL AND u.locked_until > NOW()) AS locked,
            st.name AS student_name
     FROM users u LEFT JOIN students st ON st.user_id = u.id
     ORDER BY FIELD(u.role, 'admin', 'lecturer', 'student'), u.username"
)->fetch_all(MYSQLI_ASSOC);

$free_students = db()->query('SELECT id, name, student_id FROM students WHERE user_id IS NULL ORDER BY name')
                    ->fetch_all(MYSQLI_ASSOC);

$page_title = 'Users';
require __DIR__ . '/includes/header.php';
?>
<h2>🔑 Users</h2>

<?php if ($success): ?><div class="alert alert-success"><?= e($success) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<div class="form-box">
    <h3>Create user</h3>
    <form method="POST" action="users.php" autocomplete="off">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="create">
        <input type="text" name="username" placeholder="Username" maxlength="30" required>
        <input type="password" name="password" placeholder="Password (10+ chars)" maxlength="100" required autocomplete="new-password">
        <select name="role">
            <?php foreach (VALID_ROLES as $r): ?><option value="<?= e($r) ?>"><?= e($r) ?></option><?php endforeach; ?>
        </select>
        <select name="student_link">
            <option value="0">Link to student record (students only)</option>
            <?php foreach ($free_students as $s): ?>
            <option value="<?= e($s['id']) ?>"><?= e($s['name'] . ' (' . $s['student_id'] . ')') ?></option>
            <?php endforeach; ?>
        </select>
        <button type="submit">Create</button>
    </form>
</div>

<table>
    <tr><th>Username</th><th>Role</th><th>Linked student</th><th>Status</th><th></th></tr>
    <?php foreach ($users as $u): ?>
    <tr>
        <td><?= e($u['username']) ?></td>
        <td><?= e($u['role']) ?></td>
        <td><?= e($u['student_name'] ?? '-') ?></td>
        <td><?= (int) $u['locked'] === 1 ? '<span class="status status-absent">locked</span>' : '<span class="status status-present">active</span>' ?></td>
        <td>
            <?php if ((int) $u['locked'] === 1): ?>
            <form method="POST" action="users.php" class="inline-form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="unlock">
                <input type="hidden" name="id" value="<?= e($u['id']) ?>">
                <button type="submit">Unlock</button>
            </form>
            <?php endif; ?>
        </td>
    </tr>
    <?php endforeach; ?>
</table>

<?php require __DIR__ . '/includes/footer.php'; ?>
