<?php

declare(strict_types=1);

require_once __DIR__ . '/auth.php';
requireStaffLogin();
require_once __DIR__ . '/db.php';

function analyticsEscape(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$genderLabels = [
    'M' => 'Male',
    'F' => 'Female',
    'Other' => 'Other',
    'Unknown' => 'Not specified',
];
$classes = [];
$connectionError = null;

try {
    $pdo = db();
    $courseStatement = $pdo->prepare(
        'SELECT o.OfferingID, o.ModuleCode, cm.moduleTitle, o.academicYear, o.Semester,
                (SELECT COUNT(*) FROM enrollment e WHERE e.OfferingID = o.OfferingID) AS student_count
         FROM staff s
         INNER JOIN offering o ON o.StaffID = s.StaffID
         INNER JOIN course_module cm ON cm.ModuleCode = o.ModuleCode
         WHERE s.UserID = :user_id
         ORDER BY o.academicYear DESC, o.Semester, cm.moduleTitle'
    );
    $courseStatement->execute(['user_id' => (int) $_SESSION['user_id']]);

    foreach ($courseStatement->fetchAll() as $course) {
        $classes[(int) $course['OfferingID']] = [
            'course' => $course,
            'genders' => [
                'M' => ['enrolled' => 0, 'graded' => 0, 'score_total' => 0.0],
                'F' => ['enrolled' => 0, 'graded' => 0, 'score_total' => 0.0],
                'Other' => ['enrolled' => 0, 'graded' => 0, 'score_total' => 0.0],
                'Unknown' => ['enrolled' => 0, 'graded' => 0, 'score_total' => 0.0],
            ],
            'distinctions' => [],
            'enrollments' => [],
        ];
    }

    if ($classes) {
        $marksStatement = $pdo->prepare(
            'SELECT o.OfferingID, e.EnrollmentID, s.RegNumber, u.firstName, u.lastName, u.gender,
                    a.AssessmentID, a.totalMarks, a.weightPercentage,
                    me.EntryID, me.ScoreObtained
             FROM staff st
             INNER JOIN offering o ON o.StaffID = st.StaffID
             INNER JOIN enrollment e ON e.OfferingID = o.OfferingID
             INNER JOIN student s ON s.RegNumber = e.RegNumber
             INNER JOIN `user` u ON u.UserID = s.UserID
             LEFT JOIN assessment a ON a.OfferingID = o.OfferingID
             LEFT JOIN mark_entry me ON me.EnrollmentID = e.EnrollmentID AND me.AssessmentID = a.AssessmentID
             WHERE st.UserID = :user_id
             ORDER BY o.OfferingID, e.EnrollmentID, a.AssessmentID, me.EntryID DESC'
        );
        $marksStatement->execute(['user_id' => (int) $_SESSION['user_id']]);

        foreach ($marksStatement->fetchAll() as $row) {
            $offeringId = (int) $row['OfferingID'];
            $enrollmentId = (int) $row['EnrollmentID'];
            $gender = (string) ($row['gender'] ?? '');
            if (!isset($genderLabels[$gender])) {
                $gender = 'Unknown';
            }

            if (!isset($classes[$offeringId]['enrollments'][$enrollmentId])) {
                $classes[$offeringId]['enrollments'][$enrollmentId] = [
                    'registration' => (string) $row['RegNumber'],
                    'name' => trim($row['firstName'] . ' ' . $row['lastName']),
                    'gender' => $gender,
                    'assessments' => [],
                ];
            }

            if ($row['AssessmentID'] === null) {
                continue;
            }

            $assessmentId = (int) $row['AssessmentID'];
            if (!isset($classes[$offeringId]['enrollments'][$enrollmentId]['assessments'][$assessmentId])) {
                $classes[$offeringId]['enrollments'][$enrollmentId]['assessments'][$assessmentId] = [
                    'total' => (float) $row['totalMarks'],
                    'weight' => (float) $row['weightPercentage'],
                    'score' => null,
                    'entry_loaded' => false,
                ];
            }

            $assessment = &$classes[$offeringId]['enrollments'][$enrollmentId]['assessments'][$assessmentId];
            if (!$assessment['entry_loaded'] && $row['EntryID'] !== null) {
                $assessment['entry_loaded'] = true;
                if ($row['ScoreObtained'] !== null) {
                    $assessment['score'] = (float) $row['ScoreObtained'];
                }
            }
            unset($assessment);
        }

        foreach ($classes as &$class) {
            foreach ($class['enrollments'] as $enrollment) {
                $gender = $enrollment['gender'];
                $class['genders'][$gender]['enrolled']++;
                $assessments = $enrollment['assessments'];
                if (!$assessments) {
                    continue;
                }

                $weightedScore = 0.0;
                $totalWeight = 0.0;
                $complete = true;
                foreach ($assessments as $assessment) {
                    if ($assessment['score'] === null || $assessment['total'] <= 0) {
                        $complete = false;
                        break;
                    }
                    $weightedScore += ($assessment['score'] / $assessment['total']) * $assessment['weight'];
                    $totalWeight += $assessment['weight'];
                }
                if (!$complete || $totalWeight <= 0) {
                    continue;
                }

                $percentage = ($weightedScore / $totalWeight) * 100;
                $class['genders'][$gender]['graded']++;
                $class['genders'][$gender]['score_total'] += $percentage;
                if ($percentage >= 80) {
                    $class['distinctions'][] = [
                        'name' => $enrollment['name'],
                        'registration' => $enrollment['registration'],
                        'percentage' => $percentage,
                    ];
                }
            }
            usort($class['distinctions'], static function (array $left, array $right): int {
                return ($right['percentage'] <=> $left['percentage']) ?: strcasecmp($left['name'], $right['name']);
            });
        }
        unset($class);
    }
} catch (Throwable $exception) {
    error_log($exception->getMessage());
    $connectionError = 'Could not load analytics. Check that MySQL is running and db.php is configured.';
}

$csrf = requireCsrfToken();
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Analytics &amp; Reports | MUBAS Records</title>
    <link rel="stylesheet" href="students.css">
    <link rel="stylesheet" href="analytics.css">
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
        <a class="nav-link" href="courses.php"><span class="nav-icon">▤</span> Courses</a>
        <a class="nav-link active" href="analytics.php" aria-current="page"><span class="nav-icon">▥</span> Analytics &amp; Reports</a>
        <div class="sidebar-note"><span class="status-dot"></span><span>Academic records<br><strong>Lecturer reports</strong></span></div>
        <div class="sidebar-footer">Malawi University of<br>Business and Applied Sciences</div>
    </aside>

    <main class="main-content">
        <header class="topbar">
            <div class="breadcrumb">Records <span>/</span> <strong>Analytics &amp; Reports</strong></div>
            <div class="topbar-right"><span class="secure-dot"></span><span><?= analyticsEscape($_SESSION['user_name'] ?? 'Staff') ?></span><form method="post" action="logout.php" class="logout-form"><input type="hidden" name="csrf_token" value="<?= analyticsEscape($csrf) ?>"><button type="submit">Sign out</button></form></div>
        </header>

        <section class="page-wrap">
            <?php if ($connectionError): ?>
                <div class="alert alert-error"><strong>Analytics unavailable</strong><br><?= analyticsEscape($connectionError) ?></div>
            <?php else: ?>
                <div class="page-heading">
                    <div><p class="eyebrow">LECTURER REPORTS</p><h1>Analytics &amp; Reports</h1><p class="subtitle">Gender performance and distinction results for your classes.</p></div>
                </div>
                <p class="analytics-note">Gender performance shows average weighted scores for students with marks recorded for every assessment. Distinction lists include fully graded students scoring 80% or above.</p>

                <?php if (!$classes): ?>
                    <section class="panel"><div class="empty-state"><strong>No classes assigned</strong><small>There are no course offerings assigned to your lecturer account.</small></div></section>
                <?php else: ?>
                    <div class="analytics-classes">
                    <?php foreach ($classes as $class): ?>
                        <section class="panel analytics-class">
                            <div class="panel-header">
                                <div><h2><?= analyticsEscape($class['course']['ModuleCode']) ?> — <?= analyticsEscape($class['course']['moduleTitle']) ?></h2><p><?= analyticsEscape($class['course']['academicYear']) ?> · Semester <?= (int) $class['course']['Semester'] ?> · <?= (int) $class['course']['student_count'] ?> enrolled</p></div>
                            </div>
                            <div class="analytics-section">
                                <h3>Performance by gender</h3>
                                <div class="table-scroll">
                                    <table>
                                        <thead><tr><th>GENDER</th><th>AVERAGE SCORE</th></tr></thead>
                                        <tbody>
                                        <?php foreach ($genderLabels as $gender => $label): ?>
                                            <?php $summary = $class['genders'][$gender]; ?>
                                            <?php if ($summary['enrolled'] > 0): ?>
                                                <tr><td><?= analyticsEscape($label) ?></td><td><?= $summary['graded'] > 0 ? number_format($summary['score_total'] / $summary['graded'], 1) . '%' : '—' ?></td></tr>
                                            <?php endif; ?>
                                        <?php endforeach; ?>
                                        <?php if (!(int) $class['course']['student_count']): ?><tr><td class="empty-state" colspan="2"><strong>No students enrolled</strong><small>There are no student enrollments for this class.</small></td></tr><?php endif; ?>
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                            <div class="analytics-section distinction-section">
                                <h3>Distinction list <span>80% and above</span></h3>
                                <?php if ($class['distinctions']): ?>
                                    <div class="table-scroll">
                                        <table>
                                            <thead><tr><th>STUDENT</th><th>REGISTRATION NUMBER</th><th>FINAL SCORE</th></tr></thead>
                                            <tbody>
                                            <?php foreach ($class['distinctions'] as $student): ?>
                                                <tr><td><?= analyticsEscape($student['name']) ?></td><td class="mono"><?= analyticsEscape($student['registration']) ?></td><td><strong class="distinction-score"><?= number_format($student['percentage'], 1) ?>%</strong></td></tr>
                                            <?php endforeach; ?>
                                            </tbody>
                                        </table>
                                    </div>
                                <?php else: ?>
                                    <p class="no-distinctions">No fully graded students have reached 80% in this class.</p>
                                <?php endif; ?>
                            </div>
                        </section>
                    <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            <?php endif; ?>
        </section>
    </main>
</div>
</body>
</html>
