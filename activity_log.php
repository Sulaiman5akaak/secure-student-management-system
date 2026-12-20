<?php
require_once __DIR__ . '/includes/auth.php';
require_role(['admin']);   // non-admins get a 403 and a logged "access_denied" event

$types  = ['login_success', 'login_failed', 'access_denied', 'create', 'update', 'delete', 'view', 'logout'];
$filter = $_GET['type'] ?? '';
if (!in_array($filter, $types, true)) {
    $filter = '';   // whitelist: anything else is ignored
}

$per_page = 50;
$page     = max(1, (int) ($_GET['page'] ?? 1));
$offset   = ($page - 1) * $per_page;

if ($filter !== '') {
    $stmt = db()->prepare(
        'SELECT id, user, action, event_type, ip_address, created_at FROM activity_logs
         WHERE event_type = ? ORDER BY id DESC LIMIT ? OFFSET ?'
    );
    $stmt->bind_param('sii', $filter, $per_page, $offset);
} else {
    $stmt = db()->prepare(
        'SELECT id, user, action, event_type, ip_address, created_at FROM activity_logs
         ORDER BY id DESC LIMIT ? OFFSET ?'
    );
    $stmt->bind_param('ii', $per_page, $offset);
}
$stmt->execute();
$logs = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);

$page_title = 'Activity Log';
require __DIR__ . '/includes/header.php';
?>
<h2>📋 Activity Log</h2>

<form method="GET" action="activity_log.php" class="filters">
    <select name="type">
        <option value="">All events</option>
        <?php foreach ($types as $t): ?>
        <option value="<?= e($t) ?>" <?= $t === $filter ? 'selected' : '' ?>><?= e($t) ?></option>
        <?php endforeach; ?>
    </select>
    <button type="submit">Filter</button>
</form>

<table>
    <tr><th>#</th><th>User</th><th>Event</th><th>Action</th><th>IP Address</th><th>Date &amp; Time</th></tr>
    <?php if (!$logs): ?>
    <tr><td colspan="6" class="muted">No log entries.</td></tr>
    <?php endif; ?>
    <?php foreach ($logs as $row): ?>
    <tr>
        <td><?= e($row['id']) ?></td>
        <td><?= e($row['user']) ?></td>
        <td><?= e($row['event_type']) ?></td>
        <td><?= e($row['action']) ?></td>
        <td><?= e($row['ip_address']) ?></td>
        <td><?= e($row['created_at']) ?></td>
    </tr>
    <?php endforeach; ?>
</table>

<div class="pager">
    <?php $q = $filter !== '' ? '&type=' . urlencode($filter) : ''; ?>
    <?php if ($page > 1): ?><a href="?page=<?= e(($page - 1) . $q) ?>">&laquo; Newer</a><?php endif; ?>
    <?php if (count($logs) === $per_page): ?><a href="?page=<?= e(($page + 1) . $q) ?>">Older &raquo;</a><?php endif; ?>
</div>

<?php require __DIR__ . '/includes/footer.php'; ?>
