const fs = require('fs');
const path = require('path');

const inputPath = path.join(__dirname, 'data.csv');
const outputPath = path.join(__dirname, 'marks_import.sql');
const registrationMap = {
  'BIS/24/ODL/027': 'BIS/24/DDL/027',
  'BIS/24/ODL/031': 'BIS/24/DDL/031',
  'BIS/24/ODL/034': 'BIS/24/DDL/034',
  'BIS/24/ODL/035': 'BIS/24/DDL/035',
};

const columnMap = {
  'DBMS As1': ['DMS-201', 'Assignment 1'],
  'DBMS As2': ['DMS-201', 'Assignment 2'],
  'DBMS As3': ['DMS-201', 'Assignment 3'],
  'DBMS Mid T': ['DMS-201', 'Midterm Exam'],
  'DBMS Exam': ['DMS-201', 'Final Exam'],
  'Operating Systems 1 Mid T': ['OPS-201', 'Midterm Exam'],
  'Operating Systems 1 Exam': ['OPS-201', 'Final Exam'],
  'WEB-301 Exam': ['WEB-201', 'Final Exam'],
  'DSA-301 Exam': ['DSA-201', 'Final Exam'],
  'HWS-302 Exam': ['HWS-202', 'Final Exam'],
  'TEL-301 Exam': ['TEL-201', 'Final Exam'],
  'OPS-302 Exam': ['OPS-202', 'Final Exam'],
  'PRG-306 Exam': ['PRG-206', 'Final Exam'],
  'HWS-303 Mid T': ['HWS-203', 'Midterm Exam'],
  'HWS-303 Exam': ['HWS-203', 'Final Exam'],
  'RES-301 Exam': ['RES-201', 'Final Exam'],
  'ELE-305 Ass1': ['ELE-205', 'Assignment 1'],
  'ELE-305 Mid T': ['ELE-205', 'Midterm Exam'],
  'ELE-305 Exam': ['ELE-205', 'Final Exam'],
  'TEL-302 Mid T': ['TEL-202', 'Midterm Exam'],
  'TEL-302 Exam': ['TEL-202', 'Final Exam'],
  'DMS-201 As1': ['DMS-201', 'Assignment 1'],
  'DMS-201 As2': ['DMS-201', 'Assignment 2'],
  'DMS-201 As3': ['DMS-201', 'Assignment 3'],
  'DMS-201 Mid T': ['DMS-201', 'Midterm Exam'],
  'DMS-201 Exam': ['DMS-201', 'Final Exam'],
  'OPS-301 Mid T': ['OPS-201', 'Midterm Exam'],
  'OPS-301 Exam': ['OPS-201', 'Final Exam'],
  'COA-301 Exam': ['COA-201', 'Final Exam'],
  'FIN-301 Exam': ['FIN-201', 'Final Exam'],
  'SYS-301 Mid T': ['SYS-201', 'Midterm Exam'],
  'SYS-301 Exam': ['SYS-201', 'Final Exam'],
  'FIN-302 Ass1': ['FIN-202', 'Assignment 1'],
  'FIN-302 Mid T': ['FIN-202', 'Midterm Exam'],
  'FIN-302 Exam': ['FIN-202', 'Final Exam'],
  'COA-302 Mid T': ['COA-202', 'Midterm Exam'],
  'COA-302 Exam': ['COA-202', 'Final Exam'],
};

function parseCsvLine(line) {
  const fields = [];
  let value = '';
  let quoted = false;
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (char === '"') {
      if (quoted && line[i + 1] === '"') {
        value += '"';
        i += 1;
      } else {
        quoted = !quoted;
      }
    } else if (char === ',' && !quoted) {
      fields.push(value);
      value = '';
    } else {
      value += char;
    }
  }
  fields.push(value);
  return fields.map((field) => field.trim());
}

function sqlString(value) {
  return `'${String(value).replace(/\\/g, '\\\\').replace(/'/g, "''")}'`;
}

const lines = fs.readFileSync(inputPath, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/);
let headers = null;
const normalized = [];
const warnings = [];
let dataRows = 0;

for (const line of lines) {
  if (!line.trim()) continue;
  const fields = parseCsvLine(line);
  if (fields[0].toLowerCase() === 'no' && fields[1].toLowerCase() === 'reg no') {
    headers = fields;
    continue;
  }
  if (!headers || !/^\d+$/.test(fields[0] || '')) continue;
  dataRows += 1;
  if (fields.length !== headers.length) {
    warnings.push(`CSV row ${dataRows}: expected ${headers.length} columns, found ${fields.length}; row skipped`);
    continue;
  }

  const record = Object.fromEntries(headers.map((header, index) => [header, fields[index]]));
  const sourceReg = record['Reg No'];
  const targetReg = registrationMap[sourceReg] || sourceReg;
  const lastName = record['L.Name'];
  const firstName = record['F.Name'];

  for (const [column, value] of Object.entries(record)) {
    const spec = columnMap[column];
    if (!spec || value === '' || /^NULL$/i.test(value)) continue;
    if (!/^\d+$/.test(value) || Number(value) < 0 || Number(value) > 100) {
      warnings.push(`CSV row ${dataRows}, ${sourceReg}, ${column}: invalid mark '${value}'; mark skipped`);
      continue;
    }
    normalized.push({ sourceReg, targetReg, lastName, firstName, moduleCode: spec[0], assessmentName: spec[1], score: Number(value) });
  }
}

if (normalized.length === 0) {
  console.error('No marks were parsed. Check the CSV headers and file location.');
  process.exit(1);
}

const valueRows = normalized.map((mark) => `(${[
  sqlString(mark.sourceReg),
  sqlString(mark.targetReg),
  sqlString(mark.lastName),
  sqlString(mark.firstName),
  sqlString(mark.moduleCode),
  sqlString(mark.assessmentName),
  mark.score,
].join(', ')})`);

const sql = `-- Generated from data.csv. Review the diagnostics result before relying on the import.
-- Four confirmed ODL registrations are mapped to DDL; the student's first and last names must also match.
-- Course suffixes in the source are mapped to the configured 201/202 semester offerings.
-- Blank and NULL cells are left unentered. Existing marks are not overwritten on rerun.

SET NAMES utf8mb4;
DROP TEMPORARY TABLE IF EXISTS tmp_mark_import;
CREATE TEMPORARY TABLE tmp_mark_import (
  sourceReg VARCHAR(20) NOT NULL,
  targetReg VARCHAR(20) NOT NULL,
  lastName VARCHAR(100) NOT NULL,
  firstName VARCHAR(100) NOT NULL,
  ModuleCode VARCHAR(15) NOT NULL,
  assessmentName VARCHAR(100) NOT NULL,
  score INT NOT NULL
) ENGINE=InnoDB;

INSERT INTO tmp_mark_import (sourceReg, targetReg, lastName, firstName, ModuleCode, assessmentName, score) VALUES
${valueRows.join(',\n')};

-- Review any rows that cannot be safely matched. These rows will not be imported.
SELECT DISTINCT
  t.sourceReg, t.targetReg, t.lastName, t.firstName, t.ModuleCode, t.assessmentName, t.score,
  CASE
    WHEN s.RegNumber IS NULL THEN 'Student registration not found'
    WHEN u.UserID IS NULL OR LOWER(TRIM(u.firstName)) <> LOWER(TRIM(t.firstName)) OR LOWER(TRIM(u.lastName)) <> LOWER(TRIM(t.lastName)) THEN 'Student name does not match'
    WHEN e.EnrollmentID IS NULL THEN 'Student is not enrolled in this offering'
    WHEN a.AssessmentID IS NULL THEN 'Assessment not configured for this offering'
    WHEN t.score > a.totalMarks THEN 'Score exceeds assessment total'
    ELSE 'Check mapping'
  END AS issue
FROM tmp_mark_import AS t
LEFT JOIN student AS s ON s.RegNumber = t.targetReg
LEFT JOIN user AS u ON u.UserID = s.UserID
LEFT JOIN offering AS o ON o.ModuleCode = t.ModuleCode
LEFT JOIN enrollment AS e ON e.RegNumber = s.RegNumber AND e.OfferingID = o.OfferingID
LEFT JOIN assessment AS a ON a.OfferingID = o.OfferingID AND a.assessmentName = t.assessmentName
WHERE s.RegNumber IS NULL
   OR u.UserID IS NULL
   OR LOWER(TRIM(u.firstName)) <> LOWER(TRIM(t.firstName))
   OR LOWER(TRIM(u.lastName)) <> LOWER(TRIM(t.lastName))
   OR e.EnrollmentID IS NULL
   OR a.AssessmentID IS NULL
   OR t.score > a.totalMarks;

-- Insert only fully matched marks; leave any existing mark unchanged.
INSERT INTO mark_entry (EnrollmentID, AssessmentID, ScoreObtained)
SELECT e.EnrollmentID, a.AssessmentID, t.score
FROM tmp_mark_import AS t
JOIN student AS s ON s.RegNumber = t.targetReg
JOIN user AS u ON u.UserID = s.UserID
  AND LOWER(TRIM(u.firstName)) = LOWER(TRIM(t.firstName))
  AND LOWER(TRIM(u.lastName)) = LOWER(TRIM(t.lastName))
JOIN enrollment AS e ON e.RegNumber = s.RegNumber
JOIN offering AS o ON o.OfferingID = e.OfferingID AND o.ModuleCode = t.ModuleCode
JOIN assessment AS a ON a.OfferingID = o.OfferingID AND a.assessmentName = t.assessmentName
WHERE t.score <= a.totalMarks
  AND NOT EXISTS (
    SELECT 1 FROM mark_entry AS existing
    WHERE existing.EnrollmentID = e.EnrollmentID
      AND existing.AssessmentID = a.AssessmentID
  );
SET @marks_inserted = ROW_COUNT();
SELECT @marks_inserted AS marks_inserted,
       (SELECT COUNT(*) FROM tmp_mark_import) AS marks_in_csv,
       (SELECT COUNT(*)
        FROM tmp_mark_import AS t
        JOIN student AS s ON s.RegNumber = t.targetReg
        JOIN user AS u ON u.UserID = s.UserID
          AND LOWER(TRIM(u.firstName)) = LOWER(TRIM(t.firstName))
          AND LOWER(TRIM(u.lastName)) = LOWER(TRIM(t.lastName))
        JOIN enrollment AS e ON e.RegNumber = s.RegNumber
        JOIN offering AS o ON o.OfferingID = e.OfferingID AND o.ModuleCode = t.ModuleCode
        JOIN assessment AS a ON a.OfferingID = o.OfferingID AND a.assessmentName = t.assessmentName
        WHERE t.score <= a.totalMarks
          AND NOT EXISTS (
            SELECT 1 FROM mark_entry AS existing
            WHERE existing.EnrollmentID = e.EnrollmentID
              AND existing.AssessmentID = a.AssessmentID
          )) AS valid_marks_not_inserted;
`;

fs.writeFileSync(outputPath, sql, 'utf8');
console.log(`Parsed ${dataRows} student rows and ${normalized.length} non-NULL marks.`);
console.log(`Generated ${path.basename(outputPath)}.`);
if (warnings.length) {
  console.log('Warnings:');
  for (const warning of warnings) console.log(`- ${warning}`);
}
