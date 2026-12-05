-- SkillSphere database report, pages 35–38. Optional fields follow the original forms.
CREATE TABLE Admin (
    AdminID INT AUTO_INCREMENT PRIMARY KEY,
    FName VARCHAR(50) NOT NULL,
    MName VARCHAR(50),
    LName VARCHAR(50) NOT NULL,
    Email VARCHAR(100) UNIQUE NOT NULL,
    Password VARCHAR(255) NOT NULL,
    JoinDate DATETIME NOT NULL,
    PhoneNum VARCHAR(15)
);

CREATE TABLE Instructor (
    InstructorID INT AUTO_INCREMENT PRIMARY KEY,
    FName VARCHAR(50) NOT NULL,
    MName VARCHAR(50),
    LName VARCHAR(50) NOT NULL,
    Email VARCHAR(100) UNIQUE NOT NULL,
    Expertise VARCHAR(255),
    Password VARCHAR(255) NOT NULL,
    HireDate DATE NOT NULL
);

CREATE TABLE Course (
    CourseID INT AUTO_INCREMENT PRIMARY KEY,
    Title VARCHAR(255) NOT NULL,
    Description TEXT,
    StartDate DATE,
    EndDate DATE,
    InstructorID INT,
    FOREIGN KEY (InstructorID) REFERENCES Instructor(InstructorID) ON DELETE SET NULL
);

CREATE TABLE Student (
    StudentID INT AUTO_INCREMENT PRIMARY KEY,
    FName VARCHAR(50) NOT NULL,
    MName VARCHAR(50),
    LName VARCHAR(50) NOT NULL,
    Email VARCHAR(100) UNIQUE NOT NULL,
    Password VARCHAR(255) NOT NULL,
    JoinDate DATETIME NOT NULL,
    CourseID INT,
    FOREIGN KEY (CourseID) REFERENCES Course(CourseID) ON DELETE SET NULL
);

CREATE TABLE Module (
    ModuleID INT AUTO_INCREMENT PRIMARY KEY,
    Title VARCHAR(255) NOT NULL,
    Description TEXT,
    InstructorID INT,
    CourseID INT NOT NULL,
    FOREIGN KEY (InstructorID) REFERENCES Instructor(InstructorID) ON DELETE SET NULL,
    FOREIGN KEY (CourseID) REFERENCES Course(CourseID)
);

CREATE TABLE Discussion (
    DiscussionID INT AUTO_INCREMENT PRIMARY KEY,
    Title VARCHAR(255) NOT NULL,
    Content TEXT NOT NULL,
    Author VARCHAR(100) NOT NULL,
    DateCreated DATE NOT NULL,
    InstructorID INT NOT NULL,
    CourseID INT NOT NULL,
    FOREIGN KEY (InstructorID) REFERENCES Instructor(InstructorID),
    FOREIGN KEY (CourseID) REFERENCES Course(CourseID)
);

CREATE TABLE Content (
    Title VARCHAR(255) NOT NULL,
    ContentType VARCHAR(50) NOT NULL,
    FilePath VARCHAR(255) NOT NULL,
    ModuleID INT NOT NULL,
    PRIMARY KEY (Title, ModuleID),
    FOREIGN KEY (ModuleID) REFERENCES Module(ModuleID)
);

CREATE TABLE Submission (
    SubmissionID INT AUTO_INCREMENT PRIMARY KEY,
    Title VARCHAR(255) NOT NULL,
    FilePath VARCHAR(255) NOT NULL,
    DateLive DATETIME NOT NULL,
    SubmissionDeadline DATETIME NOT NULL,
    StudentID INT NOT NULL,
    ModuleID INT NOT NULL,
    FOREIGN KEY (StudentID) REFERENCES Student(StudentID),
    FOREIGN KEY (ModuleID) REFERENCES Module(ModuleID)
);

CREATE TABLE Grade (
    GradeID INT AUTO_INCREMENT PRIMARY KEY,
    Score INT NOT NULL,
    Weight INT NOT NULL,
    InstructorID INT NOT NULL,
    CourseID INT NOT NULL,
    StudentID INT NOT NULL,
    FOREIGN KEY (InstructorID) REFERENCES Instructor(InstructorID),
    FOREIGN KEY (CourseID) REFERENCES Course(CourseID),
    FOREIGN KEY (StudentID) REFERENCES Student(StudentID)
);

CREATE TABLE Attendance (
    AttendanceID INT AUTO_INCREMENT PRIMARY KEY,
    Status VARCHAR(50) NOT NULL,
    Percentage INT NOT NULL,
    Excuse BOOLEAN,
    Date DATE NOT NULL,
    InstructorID INT,
    FOREIGN KEY (InstructorID) REFERENCES Instructor(InstructorID) ON DELETE SET NULL
);

CREATE TABLE Quiz (
    QuizID INT AUTO_INCREMENT PRIMARY KEY,
    DateLive DATETIME NOT NULL,
    Duration INT NOT NULL,
    MaxGrade INT NOT NULL,
    StudentID INT NOT NULL,
    ModuleID INT NOT NULL,
    FOREIGN KEY (StudentID) REFERENCES Student(StudentID),
    FOREIGN KEY (ModuleID) REFERENCES Module(ModuleID)
);

CREATE TABLE Assignment (
    AssignmentID INT AUTO_INCREMENT PRIMARY KEY,
    Title VARCHAR(255) NOT NULL,
    SubmissionDeadline DATETIME NOT NULL,
    DateLive DATETIME NOT NULL,
    Grade INT NOT NULL,
    FilePath VARCHAR(255),
    ModuleID INT NOT NULL,
    StudentID INT NOT NULL,
    FOREIGN KEY (ModuleID) REFERENCES Module(ModuleID),
    FOREIGN KEY (StudentID) REFERENCES Student(StudentID)
);

CREATE TABLE Enrollment (
    EnrollmentID INT AUTO_INCREMENT PRIMARY KEY,
    EnrollmentDate DATE NOT NULL,
    Status VARCHAR(20) NOT NULL DEFAULT 'Enrolled',
    Role VARCHAR(50) NOT NULL DEFAULT 'Student',
    AdminID INT,
    StudentID INT,
    InstructorID INT,
    FOREIGN KEY (AdminID) REFERENCES Admin(AdminID) ON DELETE SET NULL,
    FOREIGN KEY (StudentID) REFERENCES Student(StudentID) ON DELETE SET NULL,
    FOREIGN KEY (InstructorID) REFERENCES Instructor(InstructorID) ON DELETE SET NULL,
    CourseID INT NOT NULL,
    FOREIGN KEY (CourseID) REFERENCES Course(CourseID),
    UNIQUE KEY (StudentID, CourseID)
);

CREATE TABLE Student_Discussion (
    StudentID INT NOT NULL,
    DiscussionID INT NOT NULL,
    PRIMARY KEY (StudentID, DiscussionID),
    FOREIGN KEY (StudentID) REFERENCES Student(StudentID),
    FOREIGN KEY (DiscussionID) REFERENCES Discussion(DiscussionID)
);

CREATE TABLE Admin_Enrollment_Student (
    AdminID INT NOT NULL,
    EnrollmentID INT NOT NULL,
    StudentID INT NOT NULL,
    PRIMARY KEY (AdminID, EnrollmentID, StudentID),
    FOREIGN KEY (AdminID) REFERENCES Admin(AdminID),
    FOREIGN KEY (EnrollmentID) REFERENCES Enrollment(EnrollmentID),
    FOREIGN KEY (StudentID) REFERENCES Student(StudentID)
);

CREATE TABLE Admin_Enrollment_Instructor (
    AdminID INT NOT NULL,
    EnrollmentID INT NOT NULL,
    InstructorID INT NOT NULL,
    PRIMARY KEY (AdminID, EnrollmentID, InstructorID),
    FOREIGN KEY (AdminID) REFERENCES Admin(AdminID),
    FOREIGN KEY (EnrollmentID) REFERENCES Enrollment(EnrollmentID),
    FOREIGN KEY (InstructorID) REFERENCES Instructor(InstructorID)
);

CREATE TABLE Enrollment_Status (
    EnrollmentID INT NOT NULL,
    Role VARCHAR(50) NOT NULL,
    Status VARCHAR(20) NOT NULL,
    PRIMARY KEY (EnrollmentID, Role),
    FOREIGN KEY (EnrollmentID) REFERENCES Enrollment(EnrollmentID)
);

CREATE TABLE Admin_PhoneNum (
    AdminID INT NOT NULL,
    PhoneType VARCHAR(50) NOT NULL,
    PhoneNum VARCHAR(15) NOT NULL,
    PRIMARY KEY (PhoneType, PhoneNum),
    FOREIGN KEY (AdminID) REFERENCES Admin(AdminID)
);
