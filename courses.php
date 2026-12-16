<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
requireStaffLogin();
require_once __DIR__ . '/db.php';

function coursesEscape(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$pdo = null;
$connectionError = null;
$courses = [];

try {
    $pdo = db();
    $statement = $pdo->prepare(
        'SELECT o.OfferingID, o.ModuleCode, cm.moduleTitle, cm.creditHours,
                o.academicYear, o.Semester,
                (SELECT COUNT(*) FROM enrollment e WHERE e.OfferingID = o.OfferingID) AS student_count
         FROM staff s
         INNER JOIN offering o ON o.StaffID = s.StaffID
         INNER JOIN course_module cm ON cm.ModuleCode = o.ModuleCode
         WHERE s.UserID = :user_id
         ORDER BY o.academicYear DESC, o.Semester, cm.moduleTitle'
    );
    $statement->execute(['user_id' => (int) $_SESSION['user_id']]);
    $courses = $statement->fetchAll();
} catch (Throwable $exception) {
    error_log($exception->getMessage());
    $connectionError = 'Could not load your courses. Check that MySQL is running and db.php has the correct connection settings.';
}

$csrf = requireCsrfToken();
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Courses | MUBAS Records</title>
    <link rel="stylesheet" href="students.css">
</head>
<body>
<div class="app-shell">
    <aside class="sidebar">
        <a class="brand" href="students.php" aria-label="MUBAS student records home">
            <img class="mubas-brand-logo" src="mubas-logo.png?v=2" width="39" height="39" alt="MUBAS logo">
            <span><strong>MUBAS</strong><small>RECORDS PORTAL</small></span>
        </a>
        <div class="sidebar-label">MANAGEMENT</div>
        <a class="nav-link" href="lecturer_profile.php"><span class="nav-icon">◉</span> My Profile</a>
        <a class="nav-link" href="students.php"><span class="nav-icon">▦</span> Students</a>
        <a class="nav-link active" href="courses.php" aria-current="page"><span class="nav-icon">▤</span> Courses</a>
        <a class="nav-link" href="analytics.php"><span class="nav-icon">▥</span> Analytics &amp; Reports</a>
        <div class="sidebar-note"><span class="status-dot"></span><span>Academic records<br><strong>Lecturer courses</strong></span></div>
        <div class="sidebar-footer">Malawi University of<br>Business and Applied Sciences</div>
    </aside>

    <main class="main-content">
        <header class="topbar">
            <div class="breadcrumb">Records <span>/</span> <strong>Courses</strong></div>
            <div class="topbar-right"><span class="secure-dot"></span><span><?= coursesEscape($_SESSION['user_name'] ?? 'Staff') ?></span><form method="post" action="logout.php" class="logout-form"><input type="hidden" name="csrf_token" value="<?= coursesEscape($csrf) ?>"><button type="submit">Sign out</button></form></div>
        </header>

        <section class="page-wrap">
            <?php if ($connectionError): ?>
                <div class="alert alert-error"><strong>Course list unavailable</strong><br><?= coursesEscape($connectionError) ?> Import mubas.sql into MySQL if the database has not been created.</div>
            <?php else: ?>
                <div class="page-heading">
                    <div><p class="eyebrow">ACADEMIC ADMINISTRATION</p><h1>Courses I teach</h1><p class="subtitle">Course offerings assigned to your lecturer account.</p></div>
                </div>

                <section class="panel">
                    <div class="panel-header">
                        <div><h2>My courses</h2><p><?= count($courses) ?> course<?= count($courses) === 1 ? '' : 's' ?> assigned to you</p></div>
                    </div>
                    <div class="table-scroll">
                        <table>
                            <thead><tr><th>COURSE</th><th>MODULE</th><th>ACADEMIC YEAR</th><th>SEMESTER</th><th>CREDIT HOURS</th><th>STUDENTS</th></tr></thead>
                            <tbody>
                            <?php foreach ($courses as $course): ?>
                                <tr>
                                    <td class="mono"><?= coursesEscape($course['ModuleCode']) ?></td>
                                    <td><?= coursesEscape($course['moduleTitle']) ?></td>
                                    <td><?= coursesEscape($course['academicYear']) ?></td>
                                    <td><?= (int) $course['Semester'] ?></td>
                                    <td><?= (int) $course['creditHours'] ?></td>
                                    <td><?= (int) $course['student_count'] ?></td>
                                </tr>
                            <?php endforeach; ?>
                            <?php if (!$courses): ?><tr><td class="empty-state" colspan="6"><strong>No courses assigned</strong><small>There are no course offerings assigned to your account.</small></td></tr><?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </section>
            <?php endif; ?>
        </section>
    </main>
</div>
</body>
</html>
