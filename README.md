# Employee Payroll System

> Java Swing desktop application for managing salaried and hourly employees, calculating payroll and exporting reports to CSV.

![Java](https://img.shields.io/badge/Java-17+-ED8B00?logo=openjdk&logoColor=white)
![Swing](https://img.shields.io/badge/UI-Swing-5382A1)

## Features

- **Two employee types** (`SalariedEmployee`, `HourlyEmployee`) built on an abstract `Employee` class (OOP: inheritance and polymorphism)
- **Automatic allowances and deductions**: HRA 15 %, social security 5 %, health tax 10 %, flat bonus for hourly staff, plus manual allowances/deductions and insurance
- **Secure user management**: salted **PBKDF2** password hashing, registration dialog, user-management dialog, registration log
- **CSV export** of monthly payroll (`payroll_YYYY_MM.csv`) and general exports
- Swing GUI with an employee table and dialogs for adding and managing staff

## Project structure

```
java-project/
├── src/
│   └── EmployeePayrollSystem_Complete.java   # application (main class)
├── legacy/
│   └── PayrollApp.java                       # earlier version, kept for reference
├── data/sample/
│   └── payroll_sample.csv                    # example export
├── source/                                   # runtime data (created on first run, not tracked)
└── README.md
```

## Run

Requires JDK 17 or newer. Run from the repository root, because the app stores its data in `./source`.

```bash
javac -d out src/EmployeePayrollSystem_Complete.java
java -cp out EmployeePayrollSystem_Complete
```

## Payroll formula

```
Gross  = salaried: basic salary (50 % if part-time)
         hourly:   hourly rate x hours worked
Net    = Gross + auto allowance + manual allowance
              - auto deduction - manual deduction - insurance
```

Automatic allowance is HRA (15 % of gross) for salaried staff and a flat bonus for hourly staff; automatic deductions are social security (5 %) plus health tax (10 %). All rates live in `PayrollConstants`.

## Data and privacy

User credentials (`users_secure.csv`) and the registration log are generated locally and excluded from version control.
