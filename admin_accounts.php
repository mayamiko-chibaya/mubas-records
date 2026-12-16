<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
requireAdminLogin();
require_once __DIR__ . '/db.php';

function adminAccountsEscape(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$errors = [];
$success = '';
$accounts = [];
$connectionError = null;
$csrf = requireCsrfToken();

try {
    $pdo = db();
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        if (!hash_equals($csrf, (string) ($_POST['csrf_token'] ?? ''))) {
            $errors[] = 'Your form session expired. Refresh the page and try again.';
        } else {
            $action = (string) ($_POST['form_action'] ?? '');
            try {
                if ($action === 'create') {
                    $name = trim((string) ($_POST['fullName'] ?? ''));
                    $email = trim((string) ($_POST['email'] ?? ''));
                    $password = (string) ($_POST['password'] ?? '');

                    if ($name === '' || mb_strlen($name) > 100) {
                        $errors[] = 'Enter a name up to 100 characters long.';
                    }
                    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 100) {
                        $errors[] = 'Enter a valid email address (maximum 100 characters).';
                    }
                    if (strlen($password) < 12) {
                        $errors[] = 'Use a password of at least 12 characters.';
                    }
                    if (!$errors) {
                        $statement = $pdo->prepare(
                            'INSERT INTO admin_account (fullName, email, passwordHash)
                             VALUES (:name, :email, :password_hash)'
                        );
                        $statement->execute([
                            'name' => $name,
                            'email' => $email,
                            'password_hash' => password_hash($password, PASSWORD_DEFAULT),
                        ]);
                        $success = 'Administrator account created.';
                    }
                } elseif ($action === 'reset_password') {
                    $targetId = filter_var($_POST['admin_id'] ?? null, FILTER_VALIDATE_INT);
                    $newPassword = (string) ($_POST['new_password'] ?? '');
                    $confirmation = (string) ($_POST['password_confirmation'] ?? '');

                    if (!$targetId || $targetId === (int) $_SESSION['admin_id']) {
                        $errors[] = 'Choose another administrator account to reset.';
                    } elseif (strlen($newPassword) < 12) {
                        $errors[] = 'Use a new password of at least 12 characters.';
                    } elseif (!hash_equals($newPassword, $confirmation)) {
                        $errors[] = 'The password confirmation does not match.';
                    } else {
                        $statement = $pdo->prepare(
                            'UPDATE admin_account SET passwordHash = :hash WHERE AdminID = :id'
                        );
                        $statement->execute([
                            'hash' => password_hash($newPassword, PASSWORD_DEFAULT),
                            'id' => $targetId,
                        ]);
                        $success = $statement->rowCount() === 1
                            ? 'Administrator password reset.'
                            : 'Administrator account was not found.';
                    }
                } elseif ($action === 'password') {
                    $currentPassword = (string) ($_POST['current_password'] ?? '');
                    $newPassword = (string) ($_POST['new_password'] ?? '');
                    $confirmation = (string) ($_POST['password_confirmation'] ?? '');
                    $statement = $pdo->prepare('SELECT passwordHash FROM admin_account WHERE AdminID = :id');
                    $statement->execute(['id' => (int) $_SESSION['admin_id']]);
                    $currentHash = $statement->fetchColumn();

                    if (!is_string($currentHash) || !password_verify($currentPassword, $currentHash)) {
                        $errors[] = 'Your current password is incorrect.';
                    } elseif (strlen($newPassword) < 12) {
                        $errors[] = 'Use a new password of at least 12 characters.';
                    } elseif (!hash_equals($newPassword, $confirmation)) {
                        $errors[] = 'The new password confirmation does not match.';
                    } else {
                        $statement = $pdo->prepare('UPDATE admin_account SET passwordHash = :hash WHERE AdminID = :id');
                        $statement->execute([
                            'hash' => password_hash($newPassword, PASSWORD_DEFAULT),
                            'id' => (int) $_SESSION['admin_id'],
                        ]);
                        $success = 'Your administrator password has been updated.';
                    }
                } elseif ($action === 'delete') {
                    $targetId = filter_var($_POST['admin_id'] ?? null, FILTER_VALIDATE_INT);
                    if (!$targetId || $targetId === (int) $_SESSION['admin_id']) {
                        $errors[] = 'You cannot remove your own administrator account.';
                    } else {
                        $count = (int) $pdo->query('SELECT COUNT(*) FROM admin_account')->fetchColumn();
                        if ($count <= 1) {
                            $errors[] = 'At least one administrator account must remain.';
                        } else {
                            $statement = $pdo->prepare('DELETE FROM admin_account WHERE AdminID = :id');
                            $statement->execute(['id' => $targetId]);
                            $success = $statement->rowCount() === 1
                                ? 'Administrator account removed.'
                                : 'Administrator account was not found.';
                        }
                    }
                } else {
                    $errors[] = 'Unknown administrator account action.';
                }
            } catch (PDOException $exception) {
                error_log($exception->getMessage());
                $errors[] = $exception->getCode() === '23000'
                    ? 'That email address already belongs to an administrator account.'
                    : 'The database could not save this change. Check the database and try again.';
            } catch (Throwable $exception) {
                error_log($exception->getMessage());
                $errors[] = 'An unexpected error occurred while updating administrator accounts.';
            }
        }
    }

    $accounts = $pdo->query(
        'SELECT AdminID, fullName, email, grantedAt
         FROM admin_account
         ORDER BY fullName, email'
    )->fetchAll();
} catch (Throwable $exception) {
    error_log($exception->getMessage());
    $connectionError = 'Could not load administrator accounts. Check that MySQL is running and run admin_migration.sql if needed.';
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Admin accounts | MUBAS Records</title>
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
        <a class="nav-link" href="admin_users.php"><span class="nav-icon">◉</span> Lecturers</a>
        <a class="nav-link active" href="admin_accounts.php" aria-current="page"><span class="nav-icon">⚙</span> Admin accounts</a>
        <div class="sidebar-note"><span class="status-dot"></span><span>Administrator access<br><strong>Account management</strong></span></div>
        <div class="sidebar-footer">Malawi University of<br>Business and Applied Sciences</div>
    </aside>
    <main class="main-content">
        <header class="topbar"><div class="breadcrumb">Administration <span>/</span> <strong>Admin accounts</strong></div><div class="topbar-right"><span class="secure-dot"></span><span><?= adminAccountsEscape($_SESSION['admin_name'] ?? 'Administrator') ?></span><form method="post" action="logout.php" class="logout-form"><input type="hidden" name="csrf_token" value="<?= adminAccountsEscape($csrf) ?>"><button type="submit">Sign out</button></form></div></header>
        <section class="page-wrap admin-page">
            <?php if ($connectionError !== null): ?><div class="alert alert-error" role="alert"><?= adminAccountsEscape($connectionError) ?></div><?php else: ?>
                <?php if ($success !== ''): ?><div class="alert alert-success" role="status"><span>✓</span><?= adminAccountsEscape($success) ?></div><?php endif; ?>
                <?php if ($errors): ?><div class="alert alert-error" role="alert"><strong>Please review:</strong><ul><?php foreach ($errors as $error): ?><li><?= adminAccountsEscape($error) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
                <div class="page-heading"><div><p class="eyebrow">SECURE ACCESS</p><h1>Administrator accounts</h1><p class="subtitle">Create and manage separate admin sign-ins. At least one account must remain.</p></div></div>
                <div class="admin-panels admin-account-panels">
                    <section class="panel">
                        <div class="panel-header"><div><h2>Admin users</h2><p><?= count($accounts) ?> administrator account<?= count($accounts) === 1 ? '' : 's' ?></p></div></div>
                        <div class="table-scroll"><table><thead><tr><th>NAME</th><th>EMAIL</th><th>CREATED</th><th>ACTION</th></tr></thead><tbody>
                            <?php foreach ($accounts as $account): ?>
                                <tr><td><?= adminAccountsEscape($account['fullName']) ?><?= (int) $account['AdminID'] === (int) $_SESSION['admin_id'] ? ' (you)' : '' ?></td><td><?= adminAccountsEscape($account['email']) ?></td><td><?= adminAccountsEscape($account['grantedAt']) ?></td><td><?php if ((int) $account['AdminID'] !== (int) $_SESSION['admin_id']): ?><form method="post" onsubmit="return confirm('Remove this administrator account?');"><input type="hidden" name="csrf_token" value="<?= adminAccountsEscape($csrf) ?>"><input type="hidden" name="form_action" value="delete"><input type="hidden" name="admin_id" value="<?= (int) $account['AdminID'] ?>"><button class="button button-light admin-remove" type="submit">Remove</button></form><?php else: ?><span class="mono">Current account</span><?php endif; ?></td></tr>
                            <?php endforeach; ?>
                            <?php if (!$accounts): ?><tr><td class="empty-state" colspan="4"><strong>No administrator accounts found</strong></td></tr><?php endif; ?>
                        </tbody></table></div>
                    </section>
                    <section class="panel admin-form-panel">
                        <div class="panel-header"><div><h2>Add administrator</h2><p>New accounts use a separate admin sign-in.</p></div></div>
                        <form method="post" class="admin-form"><input type="hidden" name="csrf_token" value="<?= adminAccountsEscape($csrf) ?>"><input type="hidden" name="form_action" value="create">
                            <label>Full name<input type="text" name="fullName" maxlength="100" required></label>
                            <label>Email address<input type="email" name="email" maxlength="100" required></label>
                            <label>Password (at least 12 characters)<input type="password" name="password" minlength="12" autocomplete="new-password" required></label>
                            <button class="button button-primary" type="submit">Create admin account</button>
                        </form>
                    </section>
                    <?php if (count($accounts) > 1): ?>
                        <section class="panel admin-form-panel">
                            <div class="panel-header"><div><h2>Reset another admin's password</h2><p>Choose an account and set a new password for its next sign-in.</p></div></div>
                            <form method="post" class="admin-form"><input type="hidden" name="csrf_token" value="<?= adminAccountsEscape($csrf) ?>"><input type="hidden" name="form_action" value="reset_password">
                                <label>Administrator<select name="admin_id" required><option value="">Select an administrator</option><?php foreach ($accounts as $account): ?><?php if ((int) $account['AdminID'] !== (int) $_SESSION['admin_id']): ?><option value="<?= (int) $account['AdminID'] ?>"><?= adminAccountsEscape($account['fullName']) ?> (<?= adminAccountsEscape($account['email']) ?>)</option><?php endif; ?><?php endforeach; ?></select></label>
                                <label>New password (at least 12 characters)<input type="password" name="new_password" minlength="12" autocomplete="new-password" required></label>
                                <label>Confirm new password<input type="password" name="password_confirmation" minlength="12" autocomplete="new-password" required></label>
                                <button class="button button-primary" type="submit">Reset admin password</button>
                            </form>
                        </section>
                    <?php endif; ?>
                    <section class="panel admin-form-panel">
                        <div class="panel-header"><div><h2>Change your password</h2><p>Confirm your current password before changing it.</p></div></div>
                        <form method="post" class="admin-form"><input type="hidden" name="csrf_token" value="<?= adminAccountsEscape($csrf) ?>"><input type="hidden" name="form_action" value="password">
                            <label>Current password<input type="password" name="current_password" autocomplete="current-password" required></label>
                            <label>New password (at least 12 characters)<input type="password" name="new_password" minlength="12" autocomplete="new-password" required></label>
                            <label>Confirm new password<input type="password" name="password_confirmation" minlength="12" autocomplete="new-password" required></label>
                            <button class="button button-primary" type="submit">Update password</button>
                        </form>
                    </section>
                </div>
            <?php endif; ?>
        </section>
    </main>
</div>
</body>
</html>
