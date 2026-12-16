<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
requireAdminLogin();
require_once __DIR__ . '/db.php';

function adminUsersEscape(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$errors = [];
$success = '';
$connectionError = null;
$accounts = [];
$departments = [];
$staffAccount = null;
$formData = [];
$action = (string) ($_GET['action'] ?? 'list');
$staffId = filter_var($_GET['id'] ?? null, FILTER_VALIDATE_INT) ?: 0;
$csrf = requireCsrfToken();

try {
    $pdo = db();
    $departments = $pdo->query('SELECT DepartmentID, departmentName FROM department ORDER BY departmentName')->fetchAll();

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        if (!hash_equals($csrf, (string) ($_POST['csrf_token'] ?? ''))) {
            $errors[] = 'Your form session expired. Refresh the page and try again.';
        } else {
            $postAction = (string) ($_POST['form_action'] ?? '');
            try {
                if ($postAction === 'delete') {
                    $staffId = filter_var($_POST['staff_id'] ?? null, FILTER_VALIDATE_INT) ?: 0;
                    $statement = $pdo->prepare(
                        'SELECT s.UserID,
                                (SELECT COUNT(*) FROM offering o WHERE o.StaffID = s.StaffID) AS offering_count
                         FROM staff s WHERE s.StaffID = :staff_id'
                    );
                    $statement->execute(['staff_id' => $staffId]);
                    $record = $statement->fetch();
                    if (!$record) {
                        throw new RuntimeException('Staff account was not found.');
                    }
                    if ((int) $record['offering_count'] > 0) {
                        throw new RuntimeException('This staff member has course offerings and cannot be deleted safely. Update the staff account instead.');
                    }
                    $statement = $pdo->prepare('DELETE FROM staff WHERE StaffID = :staff_id');
                    $statement->execute(['staff_id' => $staffId]);
                    $statement = $pdo->prepare('SELECT COUNT(*) FROM student WHERE UserID = :user_id');
                    $statement->execute(['user_id' => (int) $record['UserID']]);
                    if ((int) $statement->fetchColumn() === 0) {
                        $statement = $pdo->prepare('DELETE FROM `user` WHERE UserID = :user_id');
                        $statement->execute(['user_id' => (int) $record['UserID']]);
                        $success = 'Staff account and linked user record deleted.';
                    } else {
                        $success = 'Staff profile deleted. The linked student login was kept.';
                    }
                } elseif ($postAction === 'delete_unassigned') {
                    $userId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT) ?: 0;
                    $statement = $pdo->prepare(
                        'SELECT
                            (SELECT COUNT(*) FROM staff WHERE UserID = :staff_user_id)
                            + (SELECT COUNT(*) FROM student WHERE UserID = :student_user_id)'
                    );
                    $statement->execute(['staff_user_id' => $userId, 'student_user_id' => $userId]);
                    if ($userId === 0 || (int) $statement->fetchColumn() !== 0) {
                        throw new RuntimeException('This account has a profile or could not be found; refresh the page and try again.');
                    }
                    $statement = $pdo->prepare('DELETE FROM `user` WHERE UserID = :user_id');
                    $statement->execute(['user_id' => $userId]);
                    $success = $statement->rowCount() === 1 ? 'Unassigned user account deleted.' : 'User account was not found.';
                } elseif ($postAction === 'save') {
                    $isCreate = (string) ($_POST['mode'] ?? '') === 'create';
                    $staffId = filter_var($_POST['staff_id'] ?? null, FILTER_VALIDATE_INT) ?: 0;
                    $formData = [
                        'NationalID' => trim((string) ($_POST['NationalID'] ?? '')),
                        'firstName' => trim((string) ($_POST['firstName'] ?? '')),
                        'lastName' => trim((string) ($_POST['lastName'] ?? '')),
                        'gender' => trim((string) ($_POST['gender'] ?? '')),
                        'email' => trim((string) ($_POST['email'] ?? '')),
                        'phone' => trim((string) ($_POST['phone'] ?? '')),
                        'designation' => trim((string) ($_POST['designation'] ?? '')),
                        'DepartmentID' => filter_var($_POST['DepartmentID'] ?? null, FILTER_VALIDATE_INT),
                        'password' => (string) ($_POST['password'] ?? ''),
                    ];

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
                    if ($formData['designation'] === '' || mb_strlen($formData['designation']) > 50) {
                        $errors[] = 'Designation is required and must be 50 characters or fewer.';
                    }
                    if (!$formData['DepartmentID']) {
                        $errors[] = 'Choose a department.';
                    }
                    if ($isCreate && strlen($formData['password']) < 8) {
                        $errors[] = 'A password of at least 8 characters is required for a new staff account.';
                    }
                    if (!$isCreate && $formData['password'] !== '' && strlen($formData['password']) < 8) {
                        $errors[] = 'If changing the password, use at least 8 characters.';
                    }

                    $departmentCheck = $pdo->prepare('SELECT COUNT(*) FROM department WHERE DepartmentID = :id');
                    $departmentCheck->execute(['id' => $formData['DepartmentID']]);
                    if (!$formData['DepartmentID'] || (int) $departmentCheck->fetchColumn() === 0) {
                        $errors[] = 'Choose a valid department.';
                    }

                    $targetUserId = 0;
                    if (!$isCreate) {
                        $statement = $pdo->prepare('SELECT UserID FROM staff WHERE StaffID = :staff_id');
                        $statement->execute(['staff_id' => $staffId]);
                        $targetUserId = (int) $statement->fetchColumn();
                        if ($targetUserId === 0) {
                            $errors[] = 'Staff account was not found.';
                        }
                    }

                    if (!$errors) {
                        $duplicate = $pdo->prepare(
                            'SELECT NationalID, email FROM `user`
                             WHERE UserID <> :user_id
                               AND (NationalID = :national_id OR email = :email)'
                        );
                        $duplicate->execute([
                            'user_id' => $targetUserId,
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
                        $targetUserId = (int) $pdo->lastInsertId();
                        try {
                            $statement = $pdo->prepare(
                                'INSERT INTO staff (UserID, DepartmentID, designation)
                                 VALUES (:user_id, :department_id, :designation)'
                            );
                            $statement->execute([
                                'user_id' => $targetUserId,
                                'department_id' => $formData['DepartmentID'],
                                'designation' => $formData['designation'],
                            ]);
                        } catch (Throwable $exception) {
                            $cleanup = $pdo->prepare('DELETE FROM `user` WHERE UserID = :user_id');
                            $cleanup->execute(['user_id' => $targetUserId]);
                            throw $exception;
                        }
                        $success = 'Staff account created successfully.';
                        $action = 'list';
                    } elseif (!$errors) {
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
                            'user_id' => $targetUserId,
                        ]);
                        if ($formData['password'] !== '') {
                            $statement = $pdo->prepare('UPDATE `user` SET passwordHash = :hash WHERE UserID = :user_id');
                            $statement->execute([
                                'hash' => password_hash($formData['password'], PASSWORD_DEFAULT),
                                'user_id' => $targetUserId,
                            ]);
                        }
                        $statement = $pdo->prepare(
                            'UPDATE staff SET DepartmentID = :department_id, designation = :designation
                             WHERE StaffID = :staff_id'
                        );
                        $statement->execute([
                            'department_id' => $formData['DepartmentID'],
                            'designation' => $formData['designation'],
                            'staff_id' => $staffId,
                        ]);
                        $success = 'Staff account updated successfully.';
                        $action = 'list';
                    }
                } else {
                    $errors[] = 'Unknown staff account action.';
                }
            } catch (RuntimeException $exception) {
                $errors[] = $exception->getMessage();
            } catch (PDOException $exception) {
                error_log($exception->getMessage());
                $errors[] = $exception->getCode() === '23000'
                    ? 'A unique value such as National ID or email is already in use.'
                    : 'The database could not save this change. Check the database and try again.';
            } catch (Throwable $exception) {
                error_log($exception->getMessage());
                $errors[] = 'An unexpected error occurred while updating the staff account.';
            }
        }
    }

    if (in_array($action, ['edit'], true) && !$formData) {
        $statement = $pdo->prepare(
            'SELECT s.StaffID, s.DepartmentID, s.designation,
                    u.NationalID, u.firstName, u.lastName, u.gender, u.email, u.phone
             FROM staff s JOIN `user` u ON u.UserID = s.UserID
             WHERE s.StaffID = :staff_id'
        );
        $statement->execute(['staff_id' => $staffId]);
        $staffAccount = $statement->fetch();
        if (!$staffAccount) {
            $errors[] = 'Staff account was not found.';
        } else {
            $formData = $staffAccount;
            $formData['password'] = '';
        }
    }
    if ($action === 'create' && !$formData) {
        $formData = [
            'NationalID' => '', 'firstName' => '', 'lastName' => '', 'gender' => '',
            'email' => '', 'phone' => '', 'designation' => '', 'DepartmentID' => '', 'password' => '',
        ];
    }

    if ($action === 'list') {
        $search = trim((string) ($_GET['q'] ?? ''));
         $query = 'SELECT u.UserID, u.firstName, u.lastName, u.email,
                    s.StaffID, s.designation, d.departmentName
                FROM `user` u
                INNER JOIN staff s ON s.UserID = u.UserID
                LEFT JOIN department d ON d.DepartmentID = s.DepartmentID';
        $params = [];
        if ($search !== '') {
            $query .= ' WHERE CONCAT_WS(" ", u.firstName, u.lastName, u.email, s.designation, d.departmentName) LIKE :search';
            $params['search'] = '%' . $search . '%';
        }
        $query .= ' ORDER BY u.lastName, u.firstName LIMIT 1000';
        $statement = $pdo->prepare($query);
        $statement->execute($params);
        $accounts = $statement->fetchAll();
    }
} catch (Throwable $exception) {
    error_log($exception->getMessage());
    $connectionError = 'Could not load lecturer accounts. Check that MySQL is running and db.php is configured.';
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Lecturers | MUBAS Records</title>
    <link rel="stylesheet" href="students.css">
    <link rel="stylesheet" href="admin.css">
</head>
<body>
<div class="app-shell">
    <aside class="sidebar admin-sidebar">
        <a class="brand" href="admin_portal.php"><img class="mubas-brand-logo" src="mubas-logo.png?v=2" width="39" height="39" alt="MUBAS logo"><span><strong>MUBAS</strong><small>ADMIN PORTAL</small></span></a>
        <div class="sidebar-label">ADMINISTRATION</div>
        <a class="nav-link" href="admin_portal.php"><span class="nav-icon">▥</span> Overview</a>
        <a class="nav-link" href="students.php"><span class="nav-icon">▦</span> Students</a>
        <a class="nav-link active" href="admin_users.php" aria-current="page"><span class="nav-icon">◉</span> Lecturers</a>
        <a class="nav-link" href="admin_accounts.php"><span class="nav-icon">⚙</span> Admin accounts</a>
        <div class="sidebar-note"><span class="status-dot"></span><span>Administrator access<br><strong>User management</strong></span></div>
        <div class="sidebar-footer">Malawi University of<br>Business and Applied Sciences</div>
    </aside>
    <main class="main-content">
        <header class="topbar"><div class="breadcrumb">Administration <span>/</span> <strong>Lecturers</strong></div><div class="topbar-right"><span class="secure-dot"></span><span><?= adminUsersEscape($_SESSION['admin_name'] ?? 'Administrator') ?></span><form method="post" action="logout.php" class="logout-form"><input type="hidden" name="csrf_token" value="<?= adminUsersEscape($csrf) ?>"><button type="submit">Sign out</button></form></div></header>
        <section class="page-wrap admin-page">
            <?php if ($connectionError !== null): ?><div class="alert alert-error" role="alert"><?= adminUsersEscape($connectionError) ?></div><?php else: ?>
                <?php if ($success !== ''): ?><div class="alert alert-success" role="status"><span>✓</span><?= adminUsersEscape($success) ?></div><?php endif; ?>
                <?php if ($errors): ?><div class="alert alert-error" role="alert"><strong>Please review:</strong><ul><?php foreach ($errors as $error): ?><li><?= adminUsersEscape($error) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
                <?php if (in_array($action, ['create', 'edit'], true)): ?>
                    <?php $isCreate = $action === 'create'; ?>
                    <div class="page-heading compact-heading"><div><a class="back-link" href="admin_users.php">← Back to lecturers</a><p class="eyebrow"><?= $isCreate ? 'NEW LECTURER ACCOUNT' : 'UPDATE LECTURER ACCOUNT' ?></p><h1><?= $isCreate ? 'Add lecturer' : 'Edit lecturer' ?></h1><p class="subtitle">Manage a lecturer login and department assignment.</p></div></div>
                    <form class="form-panel admin-user-form" method="post" action="admin_users.php?action=<?= $isCreate ? 'create' : 'edit' ?><?= $isCreate ? '' : '&amp;id=' . (int) $staffId ?>">
                        <input type="hidden" name="csrf_token" value="<?= adminUsersEscape($csrf) ?>"><input type="hidden" name="form_action" value="save"><input type="hidden" name="mode" value="<?= $isCreate ? 'create' : 'edit' ?>"><input type="hidden" name="staff_id" value="<?= (int) $staffId ?>">
                        <div class="admin-form-grid">
                            <label>National ID<input type="text" name="NationalID" maxlength="20" value="<?= adminUsersEscape($formData['NationalID'] ?? '') ?>" required></label>
                            <label>First name<input type="text" name="firstName" maxlength="50" value="<?= adminUsersEscape($formData['firstName'] ?? '') ?>" required></label>
                            <label>Last name<input type="text" name="lastName" maxlength="50" value="<?= adminUsersEscape($formData['lastName'] ?? '') ?>" required></label>
                            <label>Gender<select name="gender"><option value="">Not specified</option><?php foreach (['M' => 'Male', 'F' => 'Female', 'Other' => 'Other'] as $value => $label): ?><option value="<?= $value ?>" <?= ($formData['gender'] ?? '') === $value ? 'selected' : '' ?>><?= $label ?></option><?php endforeach; ?></select></label>
                            <label>Email address<input type="email" name="email" maxlength="100" value="<?= adminUsersEscape($formData['email'] ?? '') ?>" required></label>
                            <label>Phone<input type="text" name="phone" maxlength="15" value="<?= adminUsersEscape($formData['phone'] ?? '') ?>"></label>
                            <label>Lecturer designation<input type="text" name="designation" maxlength="50" value="<?= adminUsersEscape($formData['designation'] ?? '') ?>" required></label>
                            <label>Department<select name="DepartmentID" required><option value="">Choose department</option><?php foreach ($departments as $department): ?><option value="<?= (int) $department['DepartmentID'] ?>" <?= (string) ($formData['DepartmentID'] ?? '') === (string) $department['DepartmentID'] ? 'selected' : '' ?>><?= adminUsersEscape($department['departmentName']) ?></option><?php endforeach; ?></select></label>
                            <label class="admin-password-field">Password<?= $isCreate ? ' (required, at least 8 characters)' : ' (leave blank to keep current)' ?><input type="password" name="password" minlength="8" autocomplete="new-password" <?= $isCreate ? 'required' : '' ?>></label>
                        </div>
                        <div class="form-actions"><a class="button button-light" href="admin_users.php">Cancel</a><button class="button button-primary" type="submit"><?= $isCreate ? 'Create lecturer account' : 'Save changes' ?></button></div>
                    </form>
                <?php else: ?>
                    <div class="page-heading"><div><p class="eyebrow">ACCOUNT MANAGEMENT</p><h1>Lecturers</h1><p class="subtitle">Manage lecturer accounts and department assignments.</p></div><a class="button button-primary" href="admin_users.php?action=create"><span class="button-plus">＋</span> Add lecturer</a></div>
                    <section class="panel">
                        <div class="panel-header"><div><h2>Lecturer accounts</h2><p><?= count($accounts) ?> lecturer<?= count($accounts) === 1 ? '' : 's' ?> listed</p></div><form class="search-form" method="get" action="admin_users.php"><label class="search-box"><span>⌕</span><input type="search" name="q" value="<?= adminUsersEscape($search ?? '') ?>" placeholder="Search lecturer, email or department"><button type="submit">Search</button></label></form></div>
                        <div class="table-scroll"><table><thead><tr><th>USER</th><th>ACCOUNT TYPE</th><th>DETAILS</th><th>ACTION</th></tr></thead><tbody>
                            <?php foreach ($accounts as $account): ?>
                                <tr>
                                    <td><div class="student-cell"><span class="avatar"><?= adminUsersEscape(strtoupper(mb_substr($account['firstName'], 0, 1) . mb_substr($account['lastName'], 0, 1))) ?></span><span><strong><?= adminUsersEscape($account['firstName'] . ' ' . $account['lastName']) ?></strong><small><?= adminUsersEscape($account['email']) ?></small></span></div></td>
                                    <td>Lecturer</td>
                                    <td><?= adminUsersEscape($account['designation'] . ' · ' . $account['departmentName']) ?></td>
                                    <td><div class="row-actions"><a class="button button-light admin-small-button" href="admin_users.php?action=edit&amp;id=<?= (int) $account['StaffID'] ?>">Edit</a><form method="post" onsubmit="return confirm('Delete this lecturer profile? Accounts with assigned courses cannot be deleted.');"><input type="hidden" name="csrf_token" value="<?= adminUsersEscape($csrf) ?>"><input type="hidden" name="form_action" value="delete"><input type="hidden" name="staff_id" value="<?= (int) $account['StaffID'] ?>"><button class="button button-light admin-small-button admin-delete-button" type="submit">Delete</button></form></div></td>
                                </tr>
                            <?php endforeach; ?>
                            <?php if (!$accounts): ?><tr><td class="empty-state" colspan="4"><strong>No lecturer accounts found</strong><small>Add a lecturer account to see it here.</small></td></tr><?php endif; ?>
                        </tbody></table></div>
                        <div class="table-footer"><span>Showing <?= count($accounts) ?> lecturer records</span><span>Student records are managed in the student directory.</span></div>
                    </section>
                    <p class="admin-footnote">Student accounts with course enrollments are protected from deletion in the student directory. Staff with assigned course offerings cannot be deleted.</p>
                <?php endif; ?>
            <?php endif; ?>
        </section>
    </main>
</div>
</body>
</html>
