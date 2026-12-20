<?php
require_once __DIR__ . '/includes/auth.php';
require_role(['admin']);   // only Admin manages subjects and enrollments

$error   = '';
$success = '';
if (isset($_GET['ok'])) {
    $success = $_GET['ok'] === 'enrolled' ? 'Student enrolled.' : 'Subject created.';
}

// Lecturers available to assign
$lecturers = db()->query("SELECT id, username FROM users WHERE role = 'lecturer' ORDER BY username")
                 ->fetch_all(MYSQLI_ASSOC);
$lecturer_ids = array_map('intval', array_column($lecturers, 'id'));

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_csrf();
    $action = $_POST['action'] ?? '';

    try {
        if ($action === 'create') {
            $code = strtoupper(trim((string) ($_POST['code'] ?? '')));
            $name = trim((string) ($_POST['name'] ?? ''));
            $lid  = (int) ($_POST['lecturer_id'] ?? 0);

            if (!preg_match('/^[A-Z0-9\-]{3,20}$/', $code)) {
                $error = 'Subject code must be 3-20 letters, digits or hyphens.';
            } elseif (!preg_match("/^[\p{L}\p{N} &().,\/\-]{3,150}$/u", $name)) {
                $error = 'Subject name contains invalid characters (3-150 characters allowed).';
            } elseif ($lid !== 0 && !in_array($lid, $lecturer_ids, true)) {
                $error = 'Please choose a valid lecturer.';
            } else {
                $lecturer = $lid === 0 ? null : $lid;
                $stmt = db()->prepare('INSERT INTO subjects (code, name, lecturer_id) VALUES (?, ?, ?)');
                $stmt->bind_param('ssi', $code, $name, $lecturer);
                $stmt->execute();
                log_event('create', 'Created subject: ' . $code);
                redirect('subjects.php?ok=created');
            }
        } elseif ($action === 'enroll') {
            $sid = (int) ($_POST['subject_id'] ?? 0);
            $stu = (int) ($_POST['student_id'] ?? 0);

            $chk = db()->prepare('SELECT (SELECT COUNT(*) FROM subjects WHERE id = ?) AS s,
                                         (SELECT COUNT(*) FROM students WHERE id = ?) AS t');
            $chk->bind_param('ii', $sid, $stu);
            $chk->execute();
            $r = $chk->get_result()->fetch_assoc();
            if ((int) $r['s'] === 0 || (int) $r['t'] === 0) {
                $error = 'Invalid subject or student.';
            } else {
                $ins = db()->prepare('INSERT IGNORE INTO enrollments (student_id, subject_id) VALUES (?, ?)');
                $ins->bind_param('ii', $stu, $sid);
                $ins->execute();
                log_event('create', "Enrolled student #$stu in subject #$sid");
                redirect('subjects.php?ok=enrolled');
            }
        } else {
            $error = 'Unknown action.';
        }
    } catch (mysqli_sql_exception $ex) {
        error_log('Subjects error: ' . $ex->getMessage());
        // 1062 = duplicate entry (subject code already exists)
        $error = ((int) $ex->getCode() === 1062) ? 'This subject code already exists.'
                                                  : 'Could not save. Please try again.';
    }
}

log_event('view', 'Viewed subjects page');

$subjects = db()->query(
    'SELECT s.id, s.code, s.name, u.username AS lecturer,
            (SELECT COUNT(*) FROM enrollments e WHERE e.subject_id = s.id) AS enrolled
     FROM subjects s LEFT JOIN users u ON u.id = s.lecturer_id ORDER BY s.code'
)->fetch_all(MYSQLI_ASSOC);

$students = db()->query('SELECT id, name, student_id FROM students ORDER BY name')->fetch_all(MYSQLI_ASSOC);

$page_title = 'Subjects';
require __DIR__ . '/includes/header.php';
?>
<h2>📚 Subjects</h2>

<?php if ($success): ?><div class="alert alert-success"><?= e($success) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<div class="form-box">
    <h3>Add subject</h3>
    <form method="POST" action="subjects.php">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="create">
        <input type="text" name="code" placeholder="Code (e.g. SEC101)" maxlength="20" required>
        <input type="text" name="name" placeholder="Subject name" maxlength="150" required>
        <select name="lecturer_id">
            <option value="0">No lecturer yet</option>
            <?php foreach ($lecturers as $l): ?>
            <option value="<?= e($l['id']) ?>"><?= e($l['username']) ?></option>
            <?php endforeach; ?>
        </select>
        <button type="submit">Add</button>
    </form>
</div>

<?php if ($subjects && $students): ?>
<div class="form-box">
    <h3>Enroll a student</h3>
    <form method="POST" action="subjects.php">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="enroll">
        <select name="subject_id" required>
            <?php foreach ($subjects as $s): ?>
            <option value="<?= e($s['id']) ?>"><?= e($s['code'] . ' - ' . $s['name']) ?></option>
            <?php endforeach; ?>
        </select>
        <select name="student_id" required>
            <?php foreach ($students as $st): ?>
            <option value="<?= e($st['id']) ?>"><?= e($st['name'] . ' (' . $st['student_id'] . ')') ?></option>
            <?php endforeach; ?>
        </select>
        <button type="submit">Enroll</button>
    </form>
</div>
<?php endif; ?>

<table>
    <tr><th>Code</th><th>Name</th><th>Lecturer</th><th>Enrolled</th></tr>
    <?php if (!$subjects): ?><tr><td colspan="4" class="muted">No subjects yet.</td></tr><?php endif; ?>
    <?php foreach ($subjects as $s): ?>
    <tr>
        <td><?= e($s['code']) ?></td>
        <td><?= e($s['name']) ?></td>
        <td><?= e($s['lecturer'] ?? '-') ?></td>
        <td><?= e($s['enrolled']) ?></td>
    </tr>
    <?php endforeach; ?>
</table>

<?php require __DIR__ . '/includes/footer.php'; ?>
