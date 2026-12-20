<?php
require_once __DIR__ . '/includes/auth.php';
require_login();

$role    = $_SESSION['role'];
$user_id = (int) $_SESSION['user_id'];
$error   = '';
$success = '';
if (isset($_GET['ok'])) {
    $success = $_GET['ok'] === 'deleted' ? 'Assignment deleted.' : 'Assignment created.';
}

// =====================================================================
// STUDENT: assignments of the subjects they are enrolled in (read-only)
// =====================================================================
if ($role === 'student') {
    log_event('view', 'Viewed assignments');

    $stmt = db()->prepare(
        'SELECT a.title, a.description, a.due_date, sub.code, sub.name AS subject_name
         FROM assignments a
         JOIN subjects sub    ON sub.id = a.subject_id
         JOIN enrollments e   ON e.subject_id = a.subject_id
         JOIN students st     ON st.id = e.student_id
         WHERE st.user_id = ?
         ORDER BY a.due_date IS NULL, a.due_date'
    );
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $items = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $now   = date('Y-m-d H:i:s');

    $page_title = 'My Assignments';
    require __DIR__ . '/includes/header.php';
    ?>
    <h2>📌 My Assignments</h2>
    <table>
        <tr><th>Subject</th><th>Title</th><th>Details</th><th>Due</th></tr>
        <?php if (!$items): ?><tr><td colspan="4" class="muted">No assignments yet.</td></tr><?php endif; ?>
        <?php foreach ($items as $a): ?>
        <tr>
            <td><?= e($a['code']) ?></td>
            <td><?= e($a['title']) ?></td>
            <td><?= nl2br(e($a['description'] ?? '')) ?></td>
            <td>
                <?= e($a['due_date'] ?? 'No due date') ?>
                <?php if ($a['due_date'] !== null && $a['due_date'] < $now): ?><span class="status status-absent">past due</span><?php endif; ?>
            </td>
        </tr>
        <?php endforeach; ?>
    </table>
    <?php
    require __DIR__ . '/includes/footer.php';
    exit;
}

// =====================================================================
// ADMIN / LECTURER: create and delete. Lecturers only in their own subjects.
// =====================================================================
if ($role === 'lecturer') {
    $stmt = db()->prepare('SELECT id, code, name FROM subjects WHERE lecturer_id = ? ORDER BY code');
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $my_subjects = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
} else {
    $my_subjects = db()->query('SELECT id, code, name FROM subjects ORDER BY code')->fetch_all(MYSQLI_ASSOC);
}
$allowed_ids = array_map('intval', array_column($my_subjects, 'id'));

function deny_subject(string $what): void
{
    log_event('access_denied', $what);
    http_response_code(403);
    $page_title = 'Access denied';
    require __DIR__ . '/includes/header.php';
    echo '<div class="alert alert-error">Access denied. This subject is not assigned to you.</div>';
    require __DIR__ . '/includes/footer.php';
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_csrf();
    $action = $_POST['action'] ?? '';

    try {
        if ($action === 'create') {
            $subject_id = (int) ($_POST['subject_id'] ?? 0);
            if (!in_array($subject_id, $allowed_ids, true)) {
                deny_subject("Attempted to create an assignment in subject #$subject_id without permission");
            }
            $title = trim((string) ($_POST['title'] ?? ''));
            $desc  = trim((string) ($_POST['description'] ?? ''));
            $due_r = trim((string) ($_POST['due_date'] ?? ''));
            $due   = null;

            if (!preg_match("/^[\p{L}\p{N} .,:;!?'\"()\-\/&#]{3,200}$/u", $title)) {
                $error = 'Title must be 3-200 characters (letters, digits and basic punctuation).';
            } elseif (mb_strlen($desc) > 2000) {
                $error = 'Description is too long (2000 characters maximum).';
            } else {
                if ($due_r !== '') {
                    $dt  = DateTime::createFromFormat('Y-m-d\TH:i', $due_r);
                    $err = DateTime::getLastErrors();
                    if (!$dt || ($err && ($err['warning_count'] || $err['error_count'])) || $dt->format('Y-m-d\TH:i') !== $due_r) {
                        $error = 'Invalid due date.';
                    } else {
                        $due = $dt->format('Y-m-d H:i:00');
                    }
                }
                if ($error === '') {
                    $stmt = db()->prepare('INSERT INTO assignments (subject_id, title, description, due_date, created_by) VALUES (?, ?, ?, ?, ?)');
                    $stmt->bind_param('isssi', $subject_id, $title, $desc, $due, $user_id);
                    $stmt->execute();
                    log_event('create', "Created assignment \"$title\" (subject #$subject_id)");
                    redirect('assignments.php?ok=created');
                }
            }
        } elseif ($action === 'delete') {
            $aid  = (int) ($_POST['id'] ?? 0);
            $stmt = db()->prepare('SELECT subject_id, title FROM assignments WHERE id = ?');
            $stmt->bind_param('i', $aid);
            $stmt->execute();
            $row = $stmt->get_result()->fetch_assoc();
            if (!$row) {
                $error = 'Assignment not found.';
            } elseif (!in_array((int) $row['subject_id'], $allowed_ids, true)) {
                deny_subject("Attempted to delete assignment #$aid of another lecturer's subject");
            } else {
                $del = db()->prepare('DELETE FROM assignments WHERE id = ?');
                $del->bind_param('i', $aid);
                $del->execute();
                log_event('delete', "Deleted assignment \"{$row['title']}\" (#$aid)");
                redirect('assignments.php?ok=deleted');
            }
        } else {
            $error = 'Unknown action.';
        }
    } catch (mysqli_sql_exception $ex) {
        error_log('Assignments error: ' . $ex->getMessage());
        $error = 'Could not save. Please try again.';
    }
}

log_event('view', 'Viewed assignments page');

$items = [];
if ($allowed_ids) {
    $in = implode(',', $allowed_ids);   // integers only (cast above), safe to inline
    $items = db()->query(
        "SELECT a.id, a.title, a.due_date, sub.code
         FROM assignments a JOIN subjects sub ON sub.id = a.subject_id
         WHERE a.subject_id IN ($in)
         ORDER BY a.due_date IS NULL, a.due_date DESC"
    )->fetch_all(MYSQLI_ASSOC);
}

$page_title = 'Assignments';
require __DIR__ . '/includes/header.php';
?>
<h2>📌 Assignments</h2>

<?php if ($success): ?><div class="alert alert-success"><?= e($success) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<?php if (!$my_subjects): ?>
<div class="alert alert-warn">
    <?= $role === 'lecturer' ? 'No subjects are assigned to you yet. Please contact the Admin.' : 'No subjects exist yet. Add one on the Subjects page.' ?>
</div>
<?php else: ?>
<div class="form-box">
    <h3>New assignment</h3>
    <form method="POST" action="assignments.php">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="create">
        <select name="subject_id" required>
            <?php foreach ($my_subjects as $s): ?>
            <option value="<?= e($s['id']) ?>"><?= e($s['code'] . ' - ' . $s['name']) ?></option>
            <?php endforeach; ?>
        </select>
        <input type="text" name="title" placeholder="Title" maxlength="200" required><br>
        <textarea name="description" placeholder="Details (optional)" maxlength="2000" rows="3"></textarea><br>
        <label class="muted">Due date (optional)</label>
        <input type="datetime-local" name="due_date"><br><br>
        <button type="submit">Create</button>
    </form>
</div>

<table>
    <tr><th>Subject</th><th>Title</th><th>Due</th><th></th></tr>
    <?php if (!$items): ?><tr><td colspan="4" class="muted">No assignments yet.</td></tr><?php endif; ?>
    <?php foreach ($items as $a): ?>
    <tr>
        <td><?= e($a['code']) ?></td>
        <td><?= e($a['title']) ?></td>
        <td><?= e($a['due_date'] ?? '-') ?></td>
        <td>
            <form method="POST" action="assignments.php" class="inline-form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="delete">
                <input type="hidden" name="id" value="<?= e($a['id']) ?>">
                <button type="submit" class="btn-danger">Delete</button>
            </form>
        </td>
    </tr>
    <?php endforeach; ?>
</table>
<?php endif; ?>

<?php require __DIR__ . '/includes/footer.php'; ?>
