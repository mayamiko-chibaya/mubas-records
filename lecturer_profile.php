<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
requireStaffLogin();
require_once __DIR__ . '/db.php';

function lecturerProfileEscape(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$userId = (int) $_SESSION['user_id'];
$profile = null;
$errors = [];
$connectionError = null;
$success = (string) ($_SESSION['flash_success'] ?? '');
unset($_SESSION['flash_success']);
$formData = [];
$csrf = requireCsrfToken();

try {
    $pdo = db();
    $statement = $pdo->prepare(
        'SELECT u.NationalID, u.firstName, u.lastName, u.gender, u.email, u.phone, s.designation
         FROM `user` u
         INNER JOIN staff s ON s.UserID = u.UserID
         WHERE u.UserID = :user_id
         LIMIT 1'
    );
    $statement->execute(['user_id' => $userId]);
    $profile = $statement->fetch();

    if (!$profile) {
        $errors[] = 'Your lecturer profile could not be found. Contact the administrator.';
    } elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $formData = [
            'NationalID' => trim((string) ($_POST['NationalID'] ?? '')),
            'firstName' => trim((string) ($_POST['firstName'] ?? '')),
            'lastName' => trim((string) ($_POST['lastName'] ?? '')),
            'gender' => trim((string) ($_POST['gender'] ?? '')),
            'email' => trim((string) ($_POST['email'] ?? '')),
            'phone' => trim((string) ($_POST['phone'] ?? '')),
        ];

        if (!hash_equals($csrf, (string) ($_POST['csrf_token'] ?? ''))) {
            $errors[] = 'Your form session expired. Refresh the page and try again.';
        } else {
            if ($formData['NationalID'] === '' || mb_strlen($formData['NationalID']) > 20) {
                $errors[] = 'National ID is required and must be 20 characters or fewer.';
            }
            if ($formData['firstName'] === '' || mb_strlen($formData['firstName']) > 50) {
                $errors[] = 'First name is required and must be 50 characters or fewer.';
            }
            if ($formData['lastName'] === '' || mb_strlen($formData['lastName']) > 50) {
                $errors[] = 'Last name is required and must be 50 characters or fewer.';
            }
            if (!in_array($formData['gender'], ['', 'M', 'F', 'Other'], true)) {
                $errors[] = 'Choose a valid gender option.';
            }
            if (!filter_var($formData['email'], FILTER_VALIDATE_EMAIL) || mb_strlen($formData['email']) > 100) {
                $errors[] = 'Enter a valid email address (maximum 100 characters).';
            }
            if (mb_strlen($formData['phone']) > 15) {
                $errors[] = 'Phone number must be 15 characters or fewer.';
            }

            if (!$errors) {
                $duplicate = $pdo->prepare(
                    'SELECT NationalID, email FROM `user`
                     WHERE UserID <> :user_id
                       AND (NationalID = :national_id OR email = :email)'
                );
                $duplicate->execute([
                    'user_id' => $userId,
                    'national_id' => $formData['NationalID'],
                    'email' => $formData['email'],
                ]);
                foreach ($duplicate->fetchAll() as $existing) {
                    if (strcasecmp((string) $existing['NationalID'], $formData['NationalID']) === 0) {
                        $errors[] = 'That National ID is already associated with another account.';
                    }
                    if (strcasecmp((string) $existing['email'], $formData['email']) === 0) {
                        $errors[] = 'That email address is already associated with another account.';
                    }
                }
            }

            if (!$errors) {
                $update = $pdo->prepare(
                    'UPDATE `user`
                     SET NationalID = :national_id, firstName = :first_name, lastName = :last_name,
                         gender = :gender, email = :email, phone = :phone
                     WHERE UserID = :user_id'
                );
                $update->execute([
                    'national_id' => $formData['NationalID'],
                    'first_name' => $formData['firstName'],
                    'last_name' => $formData['lastName'],
                    'gender' => $formData['gender'] === '' ? null : $formData['gender'],
                    'email' => $formData['email'],
                    'phone' => $formData['phone'] === '' ? null : $formData['phone'],
                    'user_id' => $userId,
                ]);
                $_SESSION['user_name'] = trim($formData['firstName'] . ' ' . $formData['lastName']);
                $_SESSION['flash_success'] = 'Your profile has been updated.';
                header('Location: lecturer_profile.php');
                exit;
            }
        }
    }
} catch (Throwable $exception) {
    error_log($exception->getMessage());
    $connectionError = 'Could not load or save your profile. Check that MySQL is running and db.php has the correct connection settings.';
}

if ($profile && !$formData) {
    $formData = $profile;
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>My Profile | MUBAS Records</title>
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
        <a class="nav-link active" href="lecturer_profile.php" aria-current="page"><span class="nav-icon">◉</span> My Profile</a>
        <a class="nav-link" href="students.php"><span class="nav-icon">▦</span> Students</a>
        <a class="nav-link" href="courses.php"><span class="nav-icon">▤</span> Courses</a>
        <a class="nav-link" href="analytics.php"><span class="nav-icon">▥</span> Analytics &amp; Reports</a>
        <div class="sidebar-note"><span class="status-dot"></span><span>Academic records<br><strong>Lecturer profile</strong></span></div>
        <div class="sidebar-footer">Malawi University of<br>Business and Applied Sciences</div>
    </aside>

    <main class="main-content">
        <header class="topbar">
            <div class="breadcrumb">Records <span>/</span> <strong>My Profile</strong></div>
            <div class="topbar-right"><span class="secure-dot"></span><span><?= lecturerProfileEscape($_SESSION['user_name'] ?? 'Staff') ?></span><form method="post" action="logout.php" class="logout-form"><input type="hidden" name="csrf_token" value="<?= lecturerProfileEscape($csrf) ?>"><button type="submit">Sign out</button></form></div>
        </header>

        <section class="page-wrap">
            <?php if ($connectionError): ?>
                <div class="alert alert-error"><strong>Profile unavailable</strong><br><?= lecturerProfileEscape($connectionError) ?></div>
            <?php endif; ?>
            <?php if ($success !== ''): ?>
                <div class="alert alert-success"><span>✓</span><?= lecturerProfileEscape($success) ?></div>
            <?php endif; ?>
            <?php if ($errors): ?>
                <div class="alert alert-error"><strong>Please review:</strong><ul><?php foreach ($errors as $error): ?><li><?= lecturerProfileEscape($error) ?></li><?php endforeach; ?></ul></div>
            <?php endif; ?>
            <div class="page-heading">
                <div><p class="eyebrow">LECTURER ACCOUNT</p><h1>My profile</h1><p class="subtitle">View and update your personal and contact information.</p></div>
            </div>
            <?php if ($profile): ?>
                <form class="form-panel" method="post" action="lecturer_profile.php">
                    <input type="hidden" name="csrf_token" value="<?= lecturerProfileEscape($csrf) ?>">
                    <div class="form-section">
                        <div class="section-title"><span>01</span><div><h2>Personal information</h2><p>Your lecturer role is managed by the administrator.</p></div></div>
                        <div class="form-grid">
                            <label class="field"><span>First name <b>*</b></span><input name="firstName" maxlength="50" required value="<?= lecturerProfileEscape($formData['firstName'] ?? '') ?>" autocomplete="given-name"></label>
                            <label class="field"><span>Last name <b>*</b></span><input name="lastName" maxlength="50" required value="<?= lecturerProfileEscape($formData['lastName'] ?? '') ?>" autocomplete="family-name"></label>
                            <label class="field"><span>National ID <b>*</b></span><input name="NationalID" maxlength="20" required value="<?= lecturerProfileEscape($formData['NationalID'] ?? '') ?>"></label>
                            <label class="field"><span>Gender</span><select name="gender"><option value="">Not specified</option><?php foreach (['M' => 'Male', 'F' => 'Female', 'Other' => 'Other'] as $value => $label): ?><option value="<?= lecturerProfileEscape($value) ?>" <?= ($formData['gender'] ?? '') === $value ? 'selected' : '' ?>><?= lecturerProfileEscape($label) ?></option><?php endforeach; ?></select></label>
                            <label class="field"><span>Email address <b>*</b></span><input type="email" name="email" maxlength="100" required value="<?= lecturerProfileEscape($formData['email'] ?? '') ?>" autocomplete="email"></label>
                            <label class="field"><span>Phone</span><input name="phone" maxlength="15" value="<?= lecturerProfileEscape($formData['phone'] ?? '') ?>" autocomplete="tel"></label>
                            <label class="field"><span>Designation</span><input value="<?= lecturerProfileEscape($profile['designation']) ?>" readonly></label>
                        </div>
                    </div>
                    <div class="form-actions"><button class="button button-primary" type="submit">Save changes</button></div>
                </form>
            <?php endif; ?>
        </section>
    </main>
</div>
</body>
</html>
