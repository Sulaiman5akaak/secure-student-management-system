<?php
require_once __DIR__ . '/includes/auth.php';
require_login();

$role    = $_SESSION['role'];
$user_id = (int) $_SESSION['user_id'];
$error   = '';
$success = '';
if (isset($_GET['ok'])) {
    $success = $_GET['ok'] === 'deleted' ? 'Announcement deleted.' : 'Announcement posted.';
}

// Who may post to which audience
$post_audiences = $role === 'admin' ? ['all', 'lecturer', 'student']
                : ($role === 'lecturer' ? ['all', 'student'] : []);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!$post_audiences) {
        // Students cannot post or delete. Logged and refused.
        require_role(['admin', 'lecturer']);
    }
    require_csrf();
    $action = $_POST['action'] ?? '';

    try {
        if ($action === 'create') {
            $title    = trim((string) ($_POST['title'] ?? ''));
            $body     = trim((string) ($_POST['body'] ?? ''));
            $audience = (string) ($_POST['audience'] ?? '');

            if (!in_array($audience, $post_audiences, true)) {
                log_event('access_denied', "Tried to post an announcement to audience '$audience' as $role");
                $error = 'You are not allowed to post to that audience.';
            } elseif (!preg_match("/^[\p{L}\p{N} .,:;!?'\"()\-\/&#]{3,200}$/u", $title)) {
                $error = 'Title must be 3-200 characters (letters, digits and basic punctuation).';
            } elseif (mb_strlen($body) < 3 || mb_strlen($body) > 2000) {
                $error = 'The message must be 3-2000 characters.';
            } else {
                $stmt = db()->prepare('INSERT INTO announcements (title, body, audience, created_by) VALUES (?, ?, ?, ?)');
                $stmt->bind_param('sssi', $title, $body, $audience, $user_id);
                $stmt->execute();
                log_event('create', "Posted announcement \"$title\" to $audience");
                redirect('announcements.php?ok=posted');
            }
        } elseif ($action === 'delete') {
            $id   = (int) ($_POST['id'] ?? 0);
            $stmt = db()->prepare('SELECT created_by, title FROM announcements WHERE id = ?');
            $stmt->bind_param('i', $id);
            $stmt->execute();
            $row = $stmt->get_result()->fetch_assoc();
            if (!$row) {
                $error = 'Announcement not found.';
            } elseif ($role !== 'admin' && (int) $row['created_by'] !== $user_id) {
                log_event('access_denied', "Tried to delete announcement #$id posted by someone else");
                http_response_code(403);
                $error = 'You can only delete your own announcements.';
            } else {
                $del = db()->prepare('DELETE FROM announcements WHERE id = ?');
                $del->bind_param('i', $id);
                $del->execute();
                log_event('delete', "Deleted announcement \"{$row['title']}\" (#$id)");
                redirect('announcements.php?ok=deleted');
            }
        } else {
            $error = 'Unknown action.';
        }
    } catch (mysqli_sql_exception $ex) {
        error_log('Announcements error: ' . $ex->getMessage());
        $error = 'Could not save. Please try again.';
    }
}

log_event('view', 'Viewed announcements');

// Each role only reads the announcements meant for it (plus its own posts)
$sql = 'SELECT n.id, n.title, n.body, n.audience, n.created_at, n.created_by, u.username
        FROM announcements n LEFT JOIN users u ON u.id = n.created_by ';
if ($role === 'admin') {
    $stmt = db()->prepare($sql . 'ORDER BY n.created_at DESC LIMIT 100');
} elseif ($role === 'lecturer') {
    $stmt = db()->prepare($sql . "WHERE n.audience IN ('all','lecturer') OR n.created_by = ? ORDER BY n.created_at DESC LIMIT 100");
    $stmt->bind_param('i', $user_id);
} else {
    $stmt = db()->prepare($sql . "WHERE n.audience IN ('all','student') ORDER BY n.created_at DESC LIMIT 100");
}
$stmt->execute();
$items = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);

$page_title = 'Announcements';
require __DIR__ . '/includes/header.php';
?>
<h2>📢 Announcements</h2>

<?php if ($success): ?><div class="alert alert-success"><?= e($success) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-error"><?= e($error) ?></div><?php endif; ?>

<?php if ($post_audiences): ?>
<div class="form-box">
    <h3>New announcement</h3>
    <form method="POST" action="announcements.php">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="create">
        <input type="text" name="title" placeholder="Title" maxlength="200" required>
        <select name="audience">
            <?php foreach ($post_audiences as $a): ?>
            <option value="<?= e($a) ?>">For: <?= e($a) ?></option>
            <?php endforeach; ?>
        </select><br>
        <textarea name="body" placeholder="Message" maxlength="2000" rows="4" required></textarea><br><br>
        <button type="submit">Post</button>
    </form>
</div>
<?php endif; ?>

<?php if (!$items): ?><div class="alert alert-info">No announcements.</div><?php endif; ?>
<?php foreach ($items as $n): ?>
<div class="form-box">
    <h3><?= e($n['title']) ?></h3>
    <p><?= nl2br(e($n['body'])) ?></p>
    <p class="muted">
        <?= e($n['created_at']) ?> · by <?= e($n['username'] ?? 'unknown') ?> · for <?= e($n['audience']) ?>
    </p>
    <?php if ($role === 'admin' || ($role === 'lecturer' && (int) $n['created_by'] === $user_id)): ?>
    <form method="POST" action="announcements.php" class="inline-form">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="delete">
        <input type="hidden" name="id" value="<?= e($n['id']) ?>">
        <button type="submit" class="btn-danger">Delete</button>
    </form>
    <?php endif; ?>
</div>
<?php endforeach; ?>

<?php require __DIR__ . '/includes/footer.php'; ?>
