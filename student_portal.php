<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
if (($_SESSION['user_role'] ?? '') === 'admin' && !empty($_SESSION['admin_id'])) {
    header('Location: admin_portal.php');
    exit;
}
requireUserLogin();

if (($_SESSION['user_role'] ?? '') !== 'student') {
    header('Location: ' . (($_SESSION['user_role'] ?? '') === 'staff' ? 'students.php' : 'admin_portal.php'));
    exit;
}

require_once __DIR__ . '/db.php';

function portalEscape(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$activeSection = (string) ($_GET['section'] ?? 'profile');
if (!in_array($activeSection, ['profile', 'modules'], true)) {
    $activeSection = 'profile';
}

$pdo = db();
$statement = $pdo->prepare(
    'SELECT s.RegNumber, s.admissionYear, s.academicStatus,
            u.firstName, u.lastName, u.email, u.gender, u.phone,
            p.programName, p.durationYears
     FROM student s
     INNER JOIN `user` u ON u.UserID = s.UserID
     INNER JOIN program p ON p.ProgramID = s.ProgramID
     WHERE s.UserID = :user_id
     LIMIT 1'
);
$statement->execute(['user_id' => (int) $_SESSION['user_id']]);
$student = $statement->fetch();

if (!$student) {
    http_response_code(403);
    exit('This account does not have a student profile. Contact the system administrator.');
}

$statement = $pdo->prepare(
    'SELECT o.ModuleCode, cm.moduleTitle, o.academicYear, o.Semester, e.finalGrade
     FROM enrollment e
     INNER JOIN offering o ON o.OfferingID = e.OfferingID
     INNER JOIN course_module cm ON cm.ModuleCode = o.ModuleCode
     WHERE e.RegNumber = :registration
     ORDER BY o.academicYear DESC, o.Semester, cm.moduleTitle'
);
$statement->execute(['registration' => $student['RegNumber']]);
$courses = $statement->fetchAll();
$csrfToken = requireCsrfToken();
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>My student portal | MUBAS Records</title>
    <link rel="stylesheet" href="students.css">
    <link rel="stylesheet" href="login.css">
</head>
<body class="student-portal-page">
<div class="portal-shell">
    <header class="portal-topbar">
        <a class="brand portal-brand" href="student_portal.php"><img class="mubas-brand-logo" src="mubas-logo.png?v=2" width="39" height="39" alt="MUBAS logo"><span><strong>MUBAS</strong><small>STUDENT PORTAL</small></span></a>
        <div class="portal-account"><span class="portal-welcome">Signed in as <strong><?= portalEscape($student['firstName'] . ' ' . $student['lastName']) ?></strong></span><form method="post" action="logout.php"><input type="hidden" name="csrf_token" value="<?= portalEscape($csrfToken) ?>"><button type="submit">Log out</button></form></div>
    </header>
    <div class="portal-body">
        <aside class="portal-sidebar" aria-label="Student portal navigation">
            <p class="portal-sidebar-label">MY ACADEMICS</p>
            <nav>
                <a class="portal-nav-link<?= $activeSection === 'profile' ? ' active' : '' ?>" href="student_portal.php?section=profile"<?= $activeSection === 'profile' ? ' aria-current="page"' : '' ?>><span aria-hidden="true">◉</span> Account Profile</a>
                <a class="portal-nav-link<?= $activeSection === 'modules' ? ' active' : '' ?>" href="student_portal.php?section=modules"<?= $activeSection === 'modules' ? ' aria-current="page"' : '' ?>><span aria-hidden="true">▤</span> Modules</a>
            </nav>
        </aside>
        <main class="portal-main">
            <div class="portal-heading"><div><p class="eyebrow">STUDENT DASHBOARD</p><h1>Welcome, <?= portalEscape($student['firstName']) ?></h1><p>Your student profile and academic records.</p></div><span class="badge badge-<?= portalEscape(strtolower((string) $student['academicStatus'])) ?>"><i></i><?= portalEscape($student['academicStatus']) ?></span></div>

            <?php if ($activeSection === 'profile'): ?>
            <section class="panel portal-section" id="profile">
                <div class="panel-header"><div><h2>Account Profile</h2><p>Your personal and programme details</p></div></div>
                <div class="portal-profile-grid">
                    <div><small>FULL NAME</small><strong><?= portalEscape($student['firstName'] . ' ' . $student['lastName']) ?></strong></div>
                    <div><small>REGISTRATION NUMBER</small><strong class="mono"><?= portalEscape($student['RegNumber']) ?></strong></div>
                    <div><small>EMAIL ADDRESS</small><strong><?= portalEscape($student['email']) ?></strong></div>
                    <div><small>PHONE NUMBER</small><strong><?= portalEscape($student['phone'] ?: 'Not set') ?></strong></div>
                    <div><small>GENDER</small><strong><?= portalEscape(['M' => 'Male', 'F' => 'Female', 'Other' => 'Other'][$student['gender']] ?? 'Not specified') ?></strong></div>
                    <div><small>PROGRAMME</small><strong><?= portalEscape($student['programName']) ?></strong></div>
                    <div><small>ADMISSION YEAR</small><strong><?= portalEscape($student['admissionYear'] ?: 'Not set') ?></strong></div>
                    <div><small>ACADEMIC STATUS</small><strong><?= portalEscape($student['academicStatus']) ?></strong></div>
                </div>
                <div class="portal-notice">For corrections to your profile, please contact your department.</div>
            </section>
            <?php endif; ?>

            <?php if ($activeSection === 'modules'): ?>
            <section class="panel portal-section" id="modules">
                <div class="panel-header"><div><h2>Modules</h2><p><?= count($courses) ?> module<?= count($courses) === 1 ? '' : 's' ?> registered</p></div></div>
                <div class="table-scroll"><table><thead><tr><th>MODULE CODE</th><th>MODULE</th><th>ACADEMIC YEAR</th><th>SEMESTER</th></tr></thead><tbody>
                <?php foreach ($courses as $course): ?>
                    <tr><td class="mono"><?= portalEscape($course['ModuleCode']) ?></td><td><?= portalEscape($course['moduleTitle']) ?></td><td><?= portalEscape($course['academicYear']) ?></td><td><?= (int) $course['Semester'] ?></td></tr>
                <?php endforeach; ?>
                <?php if (!$courses): ?><tr><td class="empty-state" colspan="4"><strong>No modules found</strong><small>Contact your department if you think this is incorrect.</small></td></tr><?php endif; ?>
                </tbody></table></div>
            </section>
            <?php endif; ?>

        </main>
    </div>
</div>
</body>
</html>
