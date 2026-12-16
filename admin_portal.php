<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
requireAdminLogin();
require_once __DIR__ . '/db.php';

function adminPortalEscape(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$stats = [
    'students' => 0,
    'staff' => 0,
    'programmes' => 0,
    'modules' => 0,
    'enrollments' => 0,
];
$programmes = [];
$statuses = [];
$connectionError = null;

try {
    $pdo = db();
    $stats = $pdo->query(
        'SELECT
            (SELECT COUNT(*) FROM student) AS students,
            (SELECT COUNT(*) FROM staff) AS staff,
            (SELECT COUNT(*) FROM program) AS programmes,
            (SELECT COUNT(*) FROM course_module) AS modules,
            (SELECT COUNT(*) FROM enrollment) AS enrollments'
    )->fetch();

    $programmes = $pdo->query(
        'SELECT p.programName, COUNT(s.RegNumber) AS student_count
         FROM program p
         LEFT JOIN student s ON s.ProgramID = p.ProgramID
         GROUP BY p.ProgramID, p.programName
         ORDER BY p.programName'
    )->fetchAll();

    $statuses = $pdo->query(
        'SELECT COALESCE(academicStatus, \'Not set\') AS status, COUNT(*) AS student_count
         FROM student
         GROUP BY academicStatus
         ORDER BY student_count DESC, status'
    )->fetchAll();
} catch (Throwable $exception) {
    error_log($exception->getMessage());
    $connectionError = 'Could not load the administrator overview. Check that MySQL is running and db.php is configured. If this is an existing database, run admin_migration.sql first.';
}

$csrf = requireCsrfToken();
$totalStudents = (int) ($stats['students'] ?? 0);
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Admin overview | MUBAS Records</title>
    <link rel="stylesheet" href="students.css">
    <link rel="stylesheet" href="admin.css">
</head>
<body>
<div class="app-shell">
    <aside class="sidebar admin-sidebar">
        <a class="brand" href="admin_portal.php" aria-label="MUBAS administrator portal">
            <img class="mubas-brand-logo" src="mubas-logo.png?v=2" width="39" height="39" alt="MUBAS logo">
            <span><strong>MUBAS</strong><small>ADMIN PORTAL</small></span>
        </a>
        <div class="sidebar-label">ADMINISTRATION</div>
        <a class="nav-link active" href="admin_portal.php" aria-current="page"><span class="nav-icon">▥</span> Overview</a>
        <a class="nav-link" href="students.php"><span class="nav-icon">▦</span> Students</a>
        <a class="nav-link" href="admin_users.php"><span class="nav-icon">◉</span> Lecturers</a>
        <a class="nav-link" href="admin_accounts.php"><span class="nav-icon">⚙</span> Admin accounts</a>
        <div class="sidebar-note"><span class="status-dot"></span><span>Administrator access<br><strong>Institution management</strong></span></div>
        <div class="sidebar-footer">Malawi University of<br>Business and Applied Sciences</div>
    </aside>

    <main class="main-content">
        <header class="topbar">
            <div class="breadcrumb">Administration <span>/</span> <strong>Overview</strong></div>
            <div class="topbar-right"><span class="secure-dot"></span><span><?= adminPortalEscape($_SESSION['user_name'] ?? 'Administrator') ?></span><form method="post" action="logout.php" class="logout-form"><input type="hidden" name="csrf_token" value="<?= adminPortalEscape($csrf) ?>"><button type="submit">Sign out</button></form></div>
        </header>

        <section class="page-wrap admin-page">
            <?php if ($connectionError !== null): ?>
                <div class="alert alert-error" role="alert"><strong>Overview unavailable</strong><br><?= adminPortalEscape($connectionError) ?></div>
            <?php else: ?>
                <div class="page-heading">
                    <div><p class="eyebrow">MUBAS RECORDS PORTAL</p><h1>Administrator overview</h1><p class="subtitle">Manage student and staff accounts across the institution.</p></div>
                    <span class="admin-date"><?= date('l, j F Y') ?></span>
                </div>

                <section class="stats-grid admin-stats" aria-label="Institution totals">
                    <article class="stat-card"><span class="stat-icon indigo">▦</span><div><span class="stat-label">STUDENTS</span><strong><?= number_format((int) $stats['students']) ?></strong><small>student records</small></div></article>
                    <article class="stat-card"><span class="stat-icon green">◉</span><div><span class="stat-label">STAFF</span><strong><?= number_format((int) $stats['staff']) ?></strong><small>staff accounts</small></div></article>
                    <article class="stat-card"><span class="stat-icon amber">▤</span><div><span class="stat-label">PROGRAMMES</span><strong><?= number_format((int) $stats['programmes']) ?></strong><small>academic programmes</small></div></article>
                    <article class="stat-card"><span class="stat-icon violet">▥</span><div><span class="stat-label">MODULES</span><strong><?= number_format((int) $stats['modules']) ?></strong><small><?= number_format((int) $stats['enrollments']) ?> enrolments</small></div></article>
                </section>

                <div class="admin-panels">
                    <section class="panel">
                        <div class="panel-header"><div><h2>Students by programme</h2><p>Enrolment totals across academic programmes</p></div></div>
                        <div class="table-scroll"><table><thead><tr><th>PROGRAMME</th><th>STUDENTS</th></tr></thead><tbody>
                            <?php foreach ($programmes as $programme): ?>
                                <tr><td><?= adminPortalEscape($programme['programName']) ?></td><td><strong class="admin-count"><?= number_format((int) $programme['student_count']) ?></strong></td></tr>
                            <?php endforeach; ?>
                            <?php if (!$programmes): ?><tr><td class="empty-state" colspan="2"><strong>No programmes found</strong></td></tr><?php endif; ?>
                        </tbody></table></div>
                    </section>

                    <section class="panel">
                        <div class="panel-header"><div><h2>Student status</h2><p>Current academic standing</p></div></div>
                        <div class="status-list">
                            <?php foreach ($statuses as $status): ?>
                                <?php $count = (int) $status['student_count']; $share = $totalStudents > 0 ? ($count / $totalStudents) * 100 : 0; ?>
                                <div class="status-row"><div class="status-row-label"><span><?= adminPortalEscape($status['status']) ?></span><strong><?= number_format($count) ?></strong></div><div class="status-track"><span style="width: <?= number_format($share, 2, '.', '') ?>%"></span></div></div>
                            <?php endforeach; ?>
                            <?php if (!$statuses): ?><p class="status-empty">No student status records found.</p><?php endif; ?>
                        </div>
                    </section>
                </div>
                <p class="admin-footnote">Use the administration menu to manage student records, staff accounts and administrator access.</p>
            <?php endif; ?>
        </section>
    </main>
</div>
</body>
</html>
