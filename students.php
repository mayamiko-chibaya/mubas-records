<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
requireStaffOrAdminLogin();
require_once __DIR__ . '/db.php';
$isAdmin = ($_SESSION['user_role'] ?? '') === 'admin';

function e(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function redirectTo(string $url): never
{
    header('Location: ' . $url);
    exit;
}

function csrfToken(): string
{
    return requireCsrfToken();
}

function studentByRegistration(PDO $pdo, string $registration): ?array
{
    $statement = $pdo->prepare(
        'SELECT s.RegNumber, s.UserID, s.ProgramID, s.admissionYear, s.academicStatus,
                u.NationalID, u.firstName, u.lastName, u.gender, u.email, u.phone,
                p.programName,
                (SELECT COUNT(*) FROM enrollment e WHERE e.RegNumber = s.RegNumber) AS enrollment_count
         FROM student s
         JOIN `user` u ON u.UserID = s.UserID
         JOIN program p ON p.ProgramID = s.ProgramID
         WHERE s.RegNumber = :registration'
    );
    $statement->execute(['registration' => $registration]);
    $student = $statement->fetch();

    return $student ?: null;
}

function validateStudentInput(array $input, bool $isCreate): array
{
    $data = [
        'RegNumber' => trim((string) ($input['RegNumber'] ?? '')),
        'ProgramID' => filter_var($input['ProgramID'] ?? null, FILTER_VALIDATE_INT),
        'admissionYear' => trim((string) ($input['admissionYear'] ?? '')),
        'academicStatus' => trim((string) ($input['academicStatus'] ?? 'Active')),
        'NationalID' => trim((string) ($input['NationalID'] ?? '')),
        'firstName' => trim((string) ($input['firstName'] ?? '')),
        'lastName' => trim((string) ($input['lastName'] ?? '')),
        'gender' => trim((string) ($input['gender'] ?? '')),
        'email' => trim((string) ($input['email'] ?? '')),
        'phone' => trim((string) ($input['phone'] ?? '')),
        'password' => (string) ($input['password'] ?? ''),
    ];
    $errors = [];

    if ($data['RegNumber'] === '' || mb_strlen($data['RegNumber']) > 20) {
        $errors[] = 'Registration number is required and must be 20 characters or fewer.';
    }
    if (!$data['ProgramID']) {
        $errors[] = 'Choose a valid programme.';
    }
    if ($data['admissionYear'] !== '' && (!ctype_digit($data['admissionYear']) || (int) $data['admissionYear'] < 1900 || (int) $data['admissionYear'] > 2100)) {
        $errors[] = 'Admission year must be a four-digit year between 1900 and 2100.';
    }
    if (!in_array($data['academicStatus'], ['Active', 'Graduated', 'Suspended', 'Withdrawn'], true)) {
        $errors[] = 'Choose a valid academic status.';
    }
    if ($data['NationalID'] === '' || mb_strlen($data['NationalID']) > 20) {
        $errors[] = 'National ID is required and must be 20 characters or fewer.';
    }
    if ($data['firstName'] === '' || mb_strlen($data['firstName']) > 50) {
        $errors[] = 'First name is required and must be 50 characters or fewer.';
    }
    if ($data['lastName'] === '' || mb_strlen($data['lastName']) > 50) {
        $errors[] = 'Last name is required and must be 50 characters or fewer.';
    }
    if (!in_array($data['gender'], ['', 'M', 'F', 'Other'], true)) {
        $errors[] = 'Choose a valid gender option.';
    }
    if (!filter_var($data['email'], FILTER_VALIDATE_EMAIL) || mb_strlen($data['email']) > 100) {
        $errors[] = 'Enter a valid email address (maximum 100 characters).';
    }
    if (mb_strlen($data['phone']) > 15) {
        $errors[] = 'Phone number must be 15 characters or fewer.';
    }
    if ($isCreate && strlen($data['password']) < 8) {
        $errors[] = 'A password of at least 8 characters is required for a new student account.';
    }
    if (!$isCreate && $data['password'] !== '' && strlen($data['password']) < 8) {
        $errors[] = 'If changing the password, use at least 8 characters.';
    }

    return [$data, $errors];
}

$pdo = null;
$connectionError = null;
try {
    $pdo = db();
} catch (Throwable $exception) {
    error_log($exception->getMessage());
    $connectionError = 'Could not connect to the database. Check that MySQL is running and db.php has the correct connection settings.';
}

$action = (string) ($_GET['action'] ?? 'list');
$registration = trim((string) ($_GET['reg'] ?? ''));
$errors = [];
$success = (string) ($_SESSION['flash_success'] ?? '');
unset($_SESSION['flash_success']);
$formData = [];
$student = null;
$programs = [];

if ($_SERVER['REQUEST_METHOD'] !== 'POST' && !$isAdmin && in_array($action, ['create', 'edit'], true)) {
    $errors[] = $action === 'create'
        ? 'Only administrators can add new students.'
        : 'Only administrators can edit student records.';
    $action = 'list';
}

if ($pdo instanceof PDO) {
    $programs = $pdo->query('SELECT ProgramID, programName FROM program ORDER BY programName')->fetchAll();

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $postedToken = (string) ($_POST['csrf_token'] ?? '');
        if (!hash_equals(csrfToken(), $postedToken)) {
            $errors[] = 'Your form session expired. Refresh the page and try again.';
        } else {
            $postAction = (string) ($_POST['form_action'] ?? '');
            try {
                if ($postAction === 'create' && !$isAdmin) {
                    $action = 'list';
                    throw new RuntimeException('Only administrators can add new students.');
                }
                if ($postAction === 'update' && !$isAdmin) {
                    $action = 'list';
                    throw new RuntimeException('Only administrators can edit student records.');
                }

                if ($postAction === 'delete') {
                    $registration = trim((string) ($_POST['RegNumber'] ?? ''));
                    $statement = $pdo->prepare('SELECT UserID FROM student WHERE RegNumber = :registration');
                    $statement->execute(['registration' => $registration]);
                    $userId = (int) $statement->fetchColumn();
                    if ($userId === 0) {
                        throw new RuntimeException('Student record was not found or was already deleted.');
                    }
                    $statement = $pdo->prepare('SELECT COUNT(*) FROM enrollment WHERE RegNumber = :registration');
                    $statement->execute(['registration' => $registration]);
                    if ((int) $statement->fetchColumn() > 0) {
                        throw new RuntimeException('This student has course enrollments and cannot be deleted safely. Change the academic status instead.');
                    }
                    $statement = $pdo->prepare('DELETE FROM student WHERE RegNumber = :registration');
                    $statement->execute(['registration' => $registration]);
                    if ($statement->rowCount() === 0) {
                        throw new RuntimeException('Student record was not found or was already deleted.');
                    }
                    if ($isAdmin) {
                        $statement = $pdo->prepare(
                            'SELECT (SELECT COUNT(*) FROM staff WHERE UserID = :staff_user_id)
                                  + (SELECT COUNT(*) FROM student WHERE UserID = :student_user_id)'
                        );
                        $statement->execute(['staff_user_id' => $userId, 'student_user_id' => $userId]);
                        if ((int) $statement->fetchColumn() === 0) {
                            $statement = $pdo->prepare('DELETE FROM `user` WHERE UserID = :user_id');
                            $statement->execute(['user_id' => $userId]);
                        }
                        $_SESSION['flash_success'] = 'Student record and its user account deleted when no other staff profile was linked.';
                    } else {
                        $_SESSION['flash_success'] = 'Student record deleted. The linked user account was kept.';
                    }
                    redirectTo('students.php');
                }

                if ($postAction !== 'create' && $postAction !== 'update') {
                    throw new RuntimeException('Unknown form action.');
                }

                $isCreate = $postAction === 'create';
                [$formData, $errors] = validateStudentInput($_POST, $isCreate);

                if (!$errors) {
                    $programCheck = $pdo->prepare('SELECT COUNT(*) FROM program WHERE ProgramID = :program');
                    $programCheck->execute(['program' => $formData['ProgramID']]);
                    if ((int) $programCheck->fetchColumn() === 0) {
                        $errors[] = 'The selected programme no longer exists.';
                    }
                }

                if (!$errors && !$isCreate) {
                    $oldRegistration = trim((string) ($_POST['original_RegNumber'] ?? ''));
                    $current = studentByRegistration($pdo, $oldRegistration);
                    if (!$current) {
                        $errors[] = 'Student record was not found.';
                    } else {
                        $formData['UserID'] = (int) $current['UserID'];
                        $count = $pdo->prepare('SELECT COUNT(*) FROM enrollment WHERE RegNumber = :registration');
                        $count->execute(['registration' => $oldRegistration]);
                        if ($oldRegistration !== $formData['RegNumber'] && (int) $count->fetchColumn() > 0) {
                            $errors[] = 'Registration number cannot be changed while this student has course enrollments.';
                        }
                        if ($oldRegistration !== $formData['RegNumber']) {
                            $duplicate = $pdo->prepare('SELECT COUNT(*) FROM student WHERE RegNumber = :registration');
                            $duplicate->execute(['registration' => $formData['RegNumber']]);
                            if ((int) $duplicate->fetchColumn() > 0) {
                                $errors[] = 'That registration number is already in use.';
                            }
                        }
                    }
                }

                if (!$errors && $isCreate) {
                    $statement = $pdo->prepare('SELECT COUNT(*) FROM student WHERE RegNumber = :registration');
                    $statement->execute(['registration' => $formData['RegNumber']]);
                    if ((int) $statement->fetchColumn() > 0) {
                        $errors[] = 'That registration number is already in use.';
                    }
                }

                if (!$errors && $isCreate) {
                    $statement = $pdo->prepare(
                        'INSERT INTO `user` (NationalID, firstName, lastName, gender, email, phone, passwordHash)
                         VALUES (:national_id, :first_name, :last_name, :gender, :email, :phone, :password_hash)'
                    );
                    $statement->execute([
                        'national_id' => $formData['NationalID'],
                        'first_name' => $formData['firstName'],
                        'last_name' => $formData['lastName'],
                        'gender' => $formData['gender'] !== '' ? $formData['gender'] : null,
                        'email' => $formData['email'],
                        'phone' => $formData['phone'] !== '' ? $formData['phone'] : null,
                        'password_hash' => password_hash($formData['password'], PASSWORD_DEFAULT),
                    ]);
                    $newUserId = (int) $pdo->lastInsertId();

                    try {
                        $statement = $pdo->prepare(
                            'INSERT INTO student (RegNumber, UserID, ProgramID, admissionYear, academicStatus)
                             VALUES (:registration, :user_id, :program_id, :admission_year, :status)'
                        );
                        $statement->execute([
                            'registration' => $formData['RegNumber'],
                            'user_id' => $newUserId,
                            'program_id' => $formData['ProgramID'],
                            'admission_year' => $formData['admissionYear'] !== '' ? (int) $formData['admissionYear'] : null,
                            'status' => $formData['academicStatus'],
                        ]);
                    } catch (Throwable $exception) {
                        $cleanup = $pdo->prepare('DELETE FROM `user` WHERE UserID = :user_id');
                        $cleanup->execute(['user_id' => $newUserId]);
                        throw $exception;
                    }

                    $_SESSION['flash_success'] = 'Student and user account created successfully.';
                    redirectTo('students.php');
                }

                if (!$errors && !$isCreate) {
                    $statement = $pdo->prepare(
                        'UPDATE `user`
                         SET NationalID = :national_id, firstName = :first_name, lastName = :last_name,
                             gender = :gender, email = :email, phone = :phone
                         WHERE UserID = :user_id'
                    );
                    $statement->execute([
                        'national_id' => $formData['NationalID'],
                        'first_name' => $formData['firstName'],
                        'last_name' => $formData['lastName'],
                        'gender' => $formData['gender'] !== '' ? $formData['gender'] : null,
                        'email' => $formData['email'],
                        'phone' => $formData['phone'] !== '' ? $formData['phone'] : null,
                        'user_id' => $formData['UserID'],
                    ]);
                    if ($formData['password'] !== '') {
                        $statement = $pdo->prepare('UPDATE `user` SET passwordHash = :password_hash WHERE UserID = :user_id');
                        $statement->execute([
                            'password_hash' => password_hash($formData['password'], PASSWORD_DEFAULT),
                            'user_id' => $formData['UserID'],
                        ]);
                    }
                    $statement = $pdo->prepare(
                        'UPDATE student
                         SET RegNumber = :registration, ProgramID = :program_id,
                             admissionYear = :admission_year, academicStatus = :status
                         WHERE RegNumber = :original_registration'
                    );
                    $statement->execute([
                        'registration' => $formData['RegNumber'],
                        'program_id' => $formData['ProgramID'],
                        'admission_year' => $formData['admissionYear'] !== '' ? (int) $formData['admissionYear'] : null,
                        'status' => $formData['academicStatus'],
                        'original_registration' => $oldRegistration,
                    ]);
                    $_SESSION['flash_success'] = 'Student record updated successfully.';
                    redirectTo('students.php');
                }

                $action = $isCreate ? 'create' : 'edit';
                $registration = $isCreate ? '' : (string) ($_POST['original_RegNumber'] ?? '');
            } catch (RuntimeException $exception) {
                $errors[] = $exception->getMessage();
            } catch (PDOException $exception) {
                error_log($exception->getMessage());
                $errors[] = $exception->getCode() === '23000'
                    ? 'A unique value such as registration number, National ID, or email is already in use.'
                    : 'The database could not save this change. Check the database schema and try again.';
            } catch (Throwable $exception) {
                error_log($exception->getMessage());
                $errors[] = 'An unexpected error occurred while saving the student.';
            }
        }
    }

    if (in_array($action, ['view', 'edit'], true) && !$formData) {
        $student = studentByRegistration($pdo, $registration);
        if (!$student) {
            $errors[] = 'Student record was not found.';
        }
    }
}

if ($action === 'create' && !$formData) {
    $formData = [
        'RegNumber' => '', 'ProgramID' => '', 'admissionYear' => date('Y'), 'academicStatus' => 'Active',
        'NationalID' => '', 'firstName' => '', 'lastName' => '', 'gender' => '', 'email' => '', 'phone' => '', 'password' => '',
    ];
}
if ($action === 'edit' && $student && !$formData) {
    $formData = $student;
    $formData['password'] = '';
}

$csrf = csrfToken();
$search = trim((string) ($_GET['q'] ?? ''));
$students = [];
$studentCount = 0;
$statusCounts = ['Active' => 0, 'Graduated' => 0];

if ($pdo instanceof PDO && $action === 'list') {
    $query = 'SELECT s.RegNumber, s.admissionYear, s.academicStatus,
                     u.firstName, u.lastName, u.email, p.programName,
                     (SELECT COUNT(*) FROM enrollment e WHERE e.RegNumber = s.RegNumber) AS enrollment_count
              FROM student s
              JOIN `user` u ON u.UserID = s.UserID
              JOIN program p ON p.ProgramID = s.ProgramID';
    $params = [];
    if ($search !== '') {
        $query .= ' WHERE CONCAT_WS(" ", s.RegNumber, u.firstName, u.lastName, u.email, p.programName) LIKE :search';
        $params['search'] = '%' . $search . '%';
    }
    $query .= ' ORDER BY u.lastName, u.firstName LIMIT 500';
    $statement = $pdo->prepare($query);
    $statement->execute($params);
    $students = $statement->fetchAll();

    $counts = $pdo->query("SELECT COUNT(*) AS total, SUM(academicStatus = 'Active') AS active, SUM(academicStatus = 'Graduated') AS graduated FROM student")->fetch();
    $studentCount = (int) ($counts['total'] ?? 0);
    $statusCounts['Active'] = (int) ($counts['active'] ?? 0);
    $statusCounts['Graduated'] = (int) ($counts['graduated'] ?? 0);
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Students | MUBAS Records</title>
    <link rel="stylesheet" href="students.css">
</head>
<body>
<div class="app-shell">
    <aside class="sidebar">
        <a class="brand" href="<?= $isAdmin ? 'admin_portal.php' : 'students.php' ?>" aria-label="MUBAS student records home">
            <img class="mubas-brand-logo" src="mubas-logo.png?v=2" width="39" height="39" alt="MUBAS logo">
            <span><strong>MUBAS</strong><small>RECORDS PORTAL</small></span>
        </a>
        <?php if ($isAdmin): ?>
            <div class="sidebar-label">ADMINISTRATION</div>
            <a class="nav-link" href="admin_portal.php"><span class="nav-icon">▥</span> Overview</a>
            <a class="nav-link active" href="students.php"><span class="nav-icon">▦</span> Students</a>
            <a class="nav-link" href="admin_users.php"><span class="nav-icon">◉</span> Lecturers</a>
            <a class="nav-link" href="admin_accounts.php"><span class="nav-icon">⚙</span> Admin accounts</a>
            <div class="sidebar-note"><span class="status-dot"></span><span>Administrator access<br><strong>Student management</strong></span></div>
        <?php else: ?>
            <div class="sidebar-label">MANAGEMENT</div>
            <a class="nav-link" href="lecturer_profile.php"><span class="nav-icon">◉</span> My Profile</a>
            <a class="nav-link active" href="students.php"><span class="nav-icon">▦</span> Students</a>
            <a class="nav-link" href="courses.php"><span class="nav-icon">▤</span> Courses</a>
            <a class="nav-link" href="analytics.php"><span class="nav-icon">▥</span> Analytics &amp; Reports</a>
            <div class="sidebar-note"><span class="status-dot"></span><span>Academic records<br><strong>Student directory</strong></span></div>
        <?php endif; ?>
        <div class="sidebar-footer">Malawi University of<br>Business and Applied Sciences</div>
    </aside>

    <main class="main-content">
        <header class="topbar">
            <div class="breadcrumb">Records <span>/</span> <strong>Students</strong></div>
            <div class="topbar-right"><span class="secure-dot"></span><span><?= e($_SESSION['user_name'] ?? 'Staff') ?></span><form method="post" action="logout.php" class="logout-form"><input type="hidden" name="csrf_token" value="<?= e($csrf ?? csrfToken()) ?>"><button type="submit">Sign out</button></form></div>
        </header>

        <section class="page-wrap">
            <?php if ($connectionError): ?>
                <div class="alert alert-error"><strong>Connection problem</strong><br><?= e($connectionError) ?> Import mubas.sql into MySQL if the database has not been created.</div>
            <?php endif; ?>

            <?php if ($success !== ''): ?>
                <div class="alert alert-success"><span>✓</span><?= e($success) ?></div>
            <?php endif; ?>

            <?php if ($errors): ?>
                <div class="alert alert-error"><strong>Please review:</strong><ul><?php foreach ($errors as $error): ?><li><?= e($error) ?></li><?php endforeach; ?></ul></div>
            <?php endif; ?>

            <?php if ($action === 'list'): ?>
                <div class="page-heading">
                    <div><p class="eyebrow">ACADEMIC ADMINISTRATION</p><h1>Student directory</h1><p class="subtitle">Manage student profiles, programme details and account information.</p></div>
                    <?php if ($isAdmin): ?><a class="button button-primary" href="students.php?action=create"><span class="button-plus">＋</span> Add student</a><?php endif; ?>
                </div>

                <div class="stats-grid">
                    <article class="stat-card"><span class="stat-icon indigo">▦</span><div><span class="stat-label">TOTAL STUDENTS</span><strong><?= $studentCount ?></strong><small>Student records</small></div></article>
                    <article class="stat-card"><span class="stat-icon green">✓</span><div><span class="stat-label">ACTIVE</span><strong><?= $statusCounts['Active'] ?></strong><small>Currently enrolled</small></div></article>
                    <article class="stat-card"><span class="stat-icon amber">▤</span><div><span class="stat-label">GRADUATED</span><strong><?= $statusCounts['Graduated'] ?></strong><small>Completed programme</small></div></article>
                </div>

                <section class="panel">
                    <div class="panel-header">
                        <div><h2>All students</h2><p><?= count($students) ?> record<?= count($students) === 1 ? '' : 's' ?><?= $search !== '' ? ' matching your search' : ' in this view' ?></p></div>
                        <form class="search-form" method="get" action="students.php">
                            <label class="search-box"><span>⌕</span><input type="search" name="q" value="<?= e($search) ?>" placeholder="Search name, ID, programme..."><button type="submit">Search</button></label>
                        </form>
                    </div>
                    <div class="table-scroll">
                        <table>
                            <thead><tr><th>STUDENT</th><th>REGISTRATION NO.</th><th>PROGRAMME</th><th>ADMISSION</th><th>STATUS</th><th class="actions-heading">ACTIONS</th></tr></thead>
                            <tbody>
                            <?php foreach ($students as $row): ?>
                                <tr>
                                    <td><div class="student-cell"><span class="avatar"><?= e(strtoupper(mb_substr($row['firstName'], 0, 1) . mb_substr($row['lastName'], 0, 1))) ?></span><span><strong><?= e($row['firstName'] . ' ' . $row['lastName']) ?></strong><small><?= e($row['email']) ?></small></span></div></td>
                                    <td class="mono"><?= e($row['RegNumber']) ?></td>
                                    <td><?= e($row['programName']) ?></td>
                                    <td><?= e($row['admissionYear'] ?: '—') ?></td>
                                    <td><span class="badge badge-<?= e(strtolower((string) $row['academicStatus'])) ?>"><i></i><?= e($row['academicStatus']) ?></span></td>
                                    <td><div class="row-actions"><a class="icon-button" href="students.php?action=view&amp;reg=<?= rawurlencode($row['RegNumber']) ?>" aria-label="View student" title="View">◉</a><?php if ($isAdmin): ?><a class="icon-button" href="students.php?action=edit&amp;reg=<?= rawurlencode($row['RegNumber']) ?>" aria-label="Edit student" title="Edit">✎</a><?php endif; ?>
                                        <?php if ((int) $row['enrollment_count'] === 0): ?><form method="post" onsubmit="return confirm(<?= e(json_encode($isAdmin ? 'Delete this student and linked user account? Course-enrolled students cannot be deleted.' : 'Delete this student record? The linked user account will be kept.')) ?>);"><input type="hidden" name="csrf_token" value="<?= e($csrf) ?>"><input type="hidden" name="form_action" value="delete"><input type="hidden" name="RegNumber" value="<?= e($row['RegNumber']) ?>"><button class="icon-button danger-button" type="submit" aria-label="Delete student" title="Delete">⌫</button></form><?php else: ?><span class="icon-button disabled-button" title="Cannot delete: student has course enrollments" aria-label="Student has enrollments">⌫</span><?php endif; ?>
                                    </div></td>
                                </tr>
                            <?php endforeach; ?>
                            <?php if (!$students): ?><tr><td class="empty-state" colspan="6"><span>⌕</span><strong>No students found</strong><small>Try another search or add a new student record.</small></td></tr><?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                    <div class="table-footer"><span>Showing <?= count($students) ?><?= $studentCount > 500 && $search === '' ? ' of first 500' : '' ?> student records</span><span>Student data is linked to the account and programme tables.</span></div>
                </section>
                <p class="footnote">Student records with course enrollments cannot be deleted to protect related academic history. Change the student's status instead.</p>

            <?php elseif (in_array($action, ['create', 'edit'], true)): ?>
                <?php $isEdit = $action === 'edit'; ?>
                <div class="page-heading compact-heading"><div><a class="back-link" href="students.php">← Back to directory</a><p class="eyebrow"><?= $isEdit ? 'UPDATE RECORD' : 'NEW RECORD' ?></p><h1><?= $isEdit ? 'Edit student' : 'Add a student' ?></h1><p class="subtitle"><?= $isEdit ? 'Update profile and academic details.' : 'Create the student profile and their login account.' ?></p></div></div>
                <form class="form-panel" method="post" action="students.php?action=<?= $isEdit ? 'edit' : 'create' ?><?= $isEdit ? '&amp;reg=' . rawurlencode($registration) : '' ?>">
                    <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
                    <input type="hidden" name="form_action" value="<?= $isEdit ? 'update' : 'create' ?>">
                    <?php if ($isEdit): ?><input type="hidden" name="original_RegNumber" value="<?= e($registration) ?>"><?php endif; ?>
                    <div class="form-section"><div class="section-title"><span>01</span><div><h2>Student information</h2><p>Registration and programme details.</p></div></div>
                        <div class="form-grid">
                            <label class="field"><span>Registration number <b>*</b></span><input name="RegNumber" maxlength="20" required value="<?= e($formData['RegNumber'] ?? '') ?>" placeholder="e.g. BIS/26/SS/001"><small>Maximum 20 characters.</small></label>
                            <label class="field"><span>Programme <b>*</b></span><select name="ProgramID" required><option value="">Select a programme</option><?php foreach ($programs as $program): ?><option value="<?= (int) $program['ProgramID'] ?>" <?= (string) ($formData['ProgramID'] ?? '') === (string) $program['ProgramID'] ? 'selected' : '' ?>><?= e($program['programName']) ?></option><?php endforeach; ?></select></label>
                            <label class="field"><span>Admission year</span><input type="number" name="admissionYear" min="1900" max="2100" value="<?= e($formData['admissionYear'] ?? '') ?>" placeholder="e.g. 2026"></label>
                            <label class="field"><span>Academic status <b>*</b></span><select name="academicStatus" required><?php foreach (['Active', 'Graduated', 'Suspended', 'Withdrawn'] as $status): ?><option value="<?= e($status) ?>" <?= ($formData['academicStatus'] ?? 'Active') === $status ? 'selected' : '' ?>><?= e($status) ?></option><?php endforeach; ?></select></label>
                        </div>
                    </div>
                    <div class="form-section"><div class="section-title"><span>02</span><div><h2>Account profile</h2><p>Contact details for the linked user account.</p></div></div>
                        <div class="form-grid">
                            <label class="field"><span>First name <b>*</b></span><input name="firstName" maxlength="50" required value="<?= e($formData['firstName'] ?? '') ?>" autocomplete="given-name"></label>
                            <label class="field"><span>Last name <b>*</b></span><input name="lastName" maxlength="50" required value="<?= e($formData['lastName'] ?? '') ?>" autocomplete="family-name"></label>
                            <label class="field"><span>National ID <b>*</b></span><input name="NationalID" maxlength="20" required value="<?= e($formData['NationalID'] ?? '') ?>"></label>
                            <label class="field"><span>Email address <b>*</b></span><input type="email" name="email" maxlength="100" required value="<?= e($formData['email'] ?? '') ?>" autocomplete="email"></label>
                            <label class="field"><span>Gender</span><select name="gender"><option value="">Not specified</option><?php foreach (['M' => 'Male', 'F' => 'Female', 'Other' => 'Other'] as $value => $label): ?><option value="<?= e($value) ?>" <?= ($formData['gender'] ?? '') === $value ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></label>
                            <label class="field"><span>Phone</span><input name="phone" maxlength="15" value="<?= e($formData['phone'] ?? '') ?>" autocomplete="tel"></label>
                            <label class="field field-wide"><span><?= $isEdit ? 'New password' : 'Initial password' ?><?= $isEdit ? '' : ' <b>*</b>' ?></span><input type="password" name="password" minlength="8" <?= $isEdit ? '' : 'required' ?> autocomplete="new-password" placeholder="<?= $isEdit ? 'Leave blank to keep current password' : 'At least 8 characters' ?>"><small><?= $isEdit ? 'Only enter a value if the password needs to be changed.' : 'The password is securely hashed before it is stored.' ?></small></label>
                        </div>
                    </div>
                    <div class="form-actions"><a class="button button-light" href="students.php">Cancel</a><button class="button button-primary" type="submit"><?= $isEdit ? 'Save changes' : 'Create student' ?></button></div>
                </form>

            <?php elseif ($action === 'view' && $student): ?>
                <div class="page-heading compact-heading"><div><a class="back-link" href="students.php">← Back to directory</a><p class="eyebrow">STUDENT PROFILE</p><h1><?= e($student['firstName'] . ' ' . $student['lastName']) ?></h1><p class="subtitle">Registration <?= e($student['RegNumber']) ?></p></div><a class="button button-primary" href="students.php?action=edit&amp;reg=<?= rawurlencode($student['RegNumber']) ?>">✎ Edit student</a></div>
                <section class="profile-card"><div class="profile-banner"><span class="profile-avatar"><?= e(strtoupper(mb_substr($student['firstName'], 0, 1) . mb_substr($student['lastName'], 0, 1))) ?></span><div><h2><?= e($student['firstName'] . ' ' . $student['lastName']) ?></h2><p><?= e($student['programName']) ?></p></div><span class="badge badge-<?= e(strtolower((string) $student['academicStatus'])) ?>"><i></i><?= e($student['academicStatus']) ?></span></div>
                    <div class="detail-grid"><div><span>Registration number</span><strong class="mono"><?= e($student['RegNumber']) ?></strong></div><div><span>Programme</span><strong><?= e($student['programName']) ?></strong></div><div><span>Admission year</span><strong><?= e($student['admissionYear'] ?: 'Not set') ?></strong></div><div><span>National ID</span><strong><?= e($student['NationalID']) ?></strong></div><div><span>Email</span><strong><?= e($student['email']) ?></strong></div><div><span>Phone</span><strong><?= e($student['phone'] ?: 'Not set') ?></strong></div><div><span>Gender</span><strong><?= e(['M' => 'Male', 'F' => 'Female', 'Other' => 'Other'][$student['gender']] ?? 'Not specified') ?></strong></div><div><span>Course enrollments</span><strong><?= (int) $student['enrollment_count'] ?></strong></div></div>
                    <p class="profile-note"><?= $isAdmin ? 'Student accounts with course enrollments are protected from deletion. When no other staff profile is linked, deleting a student also deletes the user login.' : 'Deleting a student never deletes the linked user account. Records with course enrollments are protected from deletion.' ?></p>
                </section>
            <?php else: ?>
                <div class="page-heading"><div><p class="eyebrow">ACADEMIC ADMINISTRATION</p><h1>Student records</h1><p class="subtitle">Choose a valid page or return to the student directory.</p></div><a class="button button-primary" href="students.php">Open directory</a></div>
            <?php endif; ?>
        </section>
    </main>
</div>
</body>
</html>
