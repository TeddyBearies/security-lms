-- Aggregate Queries ( viii part 1)

-- Query 1: counts number of students
-- Uses: COUNT()
SELECT
    COUNT(*) AS total_number_of_students
FROM
    Student;

-- Query 2: counts number of courses.
-- Uses: COUNT()
SELECT
    COUNT(*) AS total_number_of_courses
FROM
    Course;


-- Query 3: number of modules of with each course.
-- Uses: COUNT(), GROUP BY
SELECT
    CourseID,
    COUNT(ModuleID) AS number_of_modules
FROM
    Module
GROUP BY
    CourseID
ORDER BY
    CourseID;

-- Query 4: Count how many courses each instructor is assigned to.
-- Uses: COUNT(), GROUP BY
SELECT
    InstructorID,
    COUNT(CourseID) AS number_of_courses_assigned
FROM
    Course
WHERE
    InstructorID IS NOT NULL
GROUP BY
    InstructorID
ORDER BY
    number_of_courses_assigned DESC;


-- Trigger Implementation (viii part 2)

ALTER TABLE Course
ADD COLUMN last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP;


DELIMITER // 

CREATE TRIGGER BeforeCourseUpdateSetTimestamp
BEFORE UPDATE ON Course
FOR EACH ROW 
BEGIN
    SET NEW.last_updated = CURRENT_TIMESTAMP;
END; //

DELIMITER ; 

