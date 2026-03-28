import java.awt.*;
import java.io.*;
import java.nio.file.*;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.List;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.swing.*;
import javax.swing.event.*;
import javax.swing.table.*;

class PayrollConstants {
    public static final double SOCIAL_SECURITY_RATE = 0.05; // 5%
    public static final double HEALTH_TAX_RATE = 0.10; // 10%
    public static final double HRA_RATE = 0.15; // 15% of gross for salaried
    public static final double HOURLY_BONUS = 50.0; // flat bonus for hourly
}

abstract class Employee {
    protected String type; // "Salaried" or "Hourly"
    protected String name;
    protected String id;
    protected double manualAllowance;
    protected double manualDeduction;
    protected double insurance;

    // cached computed values (useful for table)
    protected double grossPay;
    protected double computedAllowances;
    protected double computedDeductions;
    protected double netPay;     // clamped net (>= 0)
    protected double rawNet;     // actual earnings - deductions (may be negative)

    public Employee(String type, String name, String id) {
        this.type = type;
        this.name = name;
        this.id = id;
    }

    public abstract double calculateGrossPay();
    public abstract double calculateComputedAllowances();

    public double calculateComputedDeductions() {
        double gross = calculateGrossPay();
        return gross * (PayrollConstants.SOCIAL_SECURITY_RATE + PayrollConstants.HEALTH_TAX_RATE);
    }

    /**
     * Calculates and caches values.
     * Returns rawNet (earnings - deductions) which may be negative.
     * netPay is clamped to >= 0 (for display/storage).
     */
    public final double calculateAll() {
        grossPay = calculateGrossPay();
        computedAllowances = calculateComputedAllowances();
        computedDeductions = calculateComputedDeductions();

        double totalEarnings = grossPay + computedAllowances + manualAllowance;
        double totalDeductions = computedDeductions + manualDeduction + insurance;

        rawNet = totalEarnings - totalDeductions;
        netPay = Math.max(0.0, rawNet);
        return rawNet;
    }

    // setters/getters for manual fields
    public void setManualAllowance(double a) { this.manualAllowance = a; }
    public void setManualDeduction(double d) { this.manualDeduction = d; }
    public void setInsurance(double i) { this.insurance = i; }

    public String getType() { return type; }
    public String getName() { return name; }
    public String getId() { return id; }
    public double getGrossPay() { return grossPay; }
    public double getComputedAllowances() { return computedAllowances; }
    public double getComputedDeductions() { return computedDeductions; }
    public double getManualAllowance() { return manualAllowance; }
    public double getManualDeduction() { return manualDeduction; }
    public double getInsurance() { return insurance; }
    public double getNetPay() { return netPay; }
    public double getRawNet() { return rawNet; }
}

class SalariedEmployee extends Employee {
    private double basicSalary;
    private boolean partTime;
    public SalariedEmployee(String name, String id, double basicSalary, boolean partTime) {
        super("Salaried", name, id);
        this.basicSalary = basicSalary;
        this.partTime = partTime;
    }

    @Override
    public double calculateGrossPay() {
        return partTime ? basicSalary * 0.5 : basicSalary;
    }

    @Override
    public double calculateComputedAllowances() {
        return calculateGrossPay() * PayrollConstants.HRA_RATE;
    }

    public void setBasicSalary(double s) { this.basicSalary = s; }
    public double getBasicSalary() { return basicSalary; }
    public boolean isPartTime() { return partTime; }
    public void setPartTime(boolean p) { this.partTime = p; }
}

class HourlyEmployee extends Employee {
    private double hourlyRate;
    private double hoursWorked;
    public HourlyEmployee(String name, String id, double hourlyRate, double hoursWorked) {
        super("Hourly", name, id);
        this.hourlyRate = hourlyRate;
        this.hoursWorked = hoursWorked;
    }

    @Override
    public double calculateGrossPay() {
        return hourlyRate * hoursWorked;
    }

    @Override
    public double calculateComputedAllowances() {
        return PayrollConstants.HOURLY_BONUS;
    }

    public double getHourlyRate() { return hourlyRate; }
    public double getHoursWorked() { return hoursWorked; }
    public void setHourlyRate(double r) { this.hourlyRate = r; }
    public void setHoursWorked(double h) { this.hoursWorked = h; }
}

/* =========================
   Secure user manager
   ========================= */
class UserManagerSecure {
    private final Path usersFile;
    private final Path regLogFile;
    private final Path errorLog;
    private static final SecureRandom RNG = new SecureRandom();
    private static final String ALGO = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 100_000;
    private static final int KEY_LEN = 256; // bits
    private static final DateTimeFormatter LOG_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    public UserManagerSecure(Path sourceDir) {
        usersFile = sourceDir.resolve("users_secure.csv");
        regLogFile = sourceDir.resolve("registration_log.csv");
        errorLog = sourceDir.resolve("register_error.log");
        try {
            if (Files.notExists(sourceDir)) Files.createDirectories(sourceDir);
            if (Files.notExists(usersFile)) {
                try (BufferedWriter bw = Files.newBufferedWriter(usersFile, StandardOpenOption.CREATE_NEW)) {
                    bw.write("username,salt,hash");
                    bw.newLine();
                }
            }
            if (Files.notExists(regLogFile)) {
                try (BufferedWriter bw = Files.newBufferedWriter(regLogFile, StandardOpenOption.CREATE_NEW)) {
                    bw.write("username,created_on,created_by");
                    bw.newLine();
                }
            }
            // ensure admin exists
            if (!readAllUsers().containsKey("admin")) addUser("admin", "admin", "system");
        } catch (Exception e) {
            logError("Constructor error", e);
        }
    }

    private void logError(String msg, Exception e) {
        try {
            if (errorLog.getParent() != null && Files.notExists(errorLog.getParent())) Files.createDirectories(errorLog.getParent());
            String ts = LocalDateTime.now().format(LOG_FMT);
            try (BufferedWriter bw = Files.newBufferedWriter(errorLog, StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                bw.write(ts + " - " + msg + " - " + e.toString());
                bw.newLine();
                StringWriter sw = new StringWriter();
                e.printStackTrace(new PrintWriter(sw));
                bw.write(sw.toString());
                bw.newLine();
            }
        } catch (IOException ignore) {}
    }

    private byte[] newSalt() {
        byte[] s = new byte[16];
        RNG.nextBytes(s);
        return s;
    }

    private byte[] pbkdf2(char[] password, byte[] salt) throws Exception {
        KeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, KEY_LEN);
        SecretKeyFactory skf = SecretKeyFactory.getInstance(ALGO);
        return skf.generateSecret(spec).getEncoded();
    }

    private synchronized Map<String, String[]> readAllUsers() throws IOException {
        Map<String, String[]> m = new LinkedHashMap<>();
        if (Files.notExists(usersFile)) return m;
        try (BufferedReader br = Files.newBufferedReader(usersFile)) {
            String header = br.readLine();
            String line;
            while ((line = br.readLine()) != null) {
                String[] p = line.split(",", 3);
                if (p.length == 3) m.put(p[0], new String[] { p[1], p[2] });
            }
        }
        return m;
    }

    public synchronized String addUser(String username, String password, String createdBy) {
        if (username == null || password == null) return "Username or password empty";
        username = username.trim();
        if (username.length() < 3 || username.length() > 32) return "Username must be 3–32 characters";
        if (!username.matches("^[A-Za-z0-9._-]+$")) return "Username contains invalid characters";
        if (password.length() < 6) return "Password must be at least 6 characters";
        try {
            Path dir = usersFile.getParent();
            if (dir != null && Files.notExists(dir)) Files.createDirectories(dir);
            if (Files.notExists(usersFile)) {
                try (BufferedWriter bw = Files.newBufferedWriter(usersFile, StandardOpenOption.CREATE_NEW)) {
                    bw.write("username,salt,hash");
                    bw.newLine();
                }
            }
            if (Files.notExists(regLogFile)) {
                try (BufferedWriter bw = Files.newBufferedWriter(regLogFile, StandardOpenOption.CREATE_NEW)) {
                    bw.write("username,created_on,created_by");
                    bw.newLine();
                }
            }

            Map<String, String[]> all = readAllUsers();
            if (all.containsKey(username)) return "User already exists";

            byte[] salt = newSalt();
            byte[] hash = pbkdf2(password.toCharArray(), salt);
            String userLine = username + "," + Base64.getEncoder().encodeToString(salt) + "," + Base64.getEncoder().encodeToString(hash);
            try (BufferedWriter bw = Files.newBufferedWriter(usersFile, StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                bw.write(userLine);
                bw.newLine();
            } catch (IOException ioe) {
                logError("Failed to write users file", ioe);
                return "I/O error writing users file: " + ioe.getMessage();
            }

            String now = LocalDateTime.now().format(LOG_FMT);
            String creator = (createdBy == null || createdBy.isEmpty()) ? "self" : createdBy;
            String logLine = username + "," + now + "," + creator;
            try (BufferedWriter bw = Files.newBufferedWriter(regLogFile, StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                bw.write(logLine);
                bw.newLine();
            } catch (IOException ioe) {
                logError("User created but failed to write registration log", ioe);
                return "OK (user created, but failed to write registration log: " + ioe.getMessage() + ")";
            }

            return "OK";
        } catch (Exception ex) {
            logError("addUser error for " + username, ex);
            return "Registration failed: " + ex.getMessage();
        }
    }

    public synchronized boolean authenticate(String username, String password) {
        try {
            Map<String, String[]> all = readAllUsers();
            if (!all.containsKey(username)) return false;
            String[] p = all.get(username);
            byte[] salt = Base64.getDecoder().decode(p[0]);
            byte[] expected = Base64.getDecoder().decode(p[1]);
            byte[] actual = pbkdf2(password.toCharArray(), salt);
            return Arrays.equals(expected, actual);
        } catch (Exception ex) {
            logError("authenticate error", ex);
            return false;
        }
    }

    public synchronized List<String> listUsers() {
        try {
            return new ArrayList<>(readAllUsers().keySet());
        } catch (IOException e) {
            return Collections.emptyList();
        }
    }

    public synchronized boolean removeUser(String username) throws IOException {
        Map<String, String[]> all = readAllUsers();
        if (!all.containsKey(username)) return false;
        all.remove(username);
        try (BufferedWriter bw = Files.newBufferedWriter(usersFile)) {
            bw.write("username,salt,hash");
            bw.newLine();
            for (Map.Entry<String, String[]> en : all.entrySet()) {
                bw.write(en.getKey() + "," + en.getValue()[0] + "," + en.getValue()[1]);
                bw.newLine();
            }
        }
        return true;
    }
}

/* =========================
   Registration dialog (fixed, robust)
   ========================= */
class RegistrationDialog extends JDialog {
    private final UserManagerSecure um;
    private final JTextField usernameField = new JTextField();
    private final JPasswordField passwordField = new JPasswordField();
    private final JPasswordField confirmField = new JPasswordField();
    private final JLabel userErr = new JLabel(" ");
    private final JLabel passErr = new JLabel(" ");
    private final JLabel confirmErr = new JLabel(" ");
    private final JLabel strengthLbl = new JLabel(" ");
    private final JButton registerBtn = new JButton("Register");
    public RegistrationDialog(Frame owner, UserManagerSecure um) {
        super(owner, "Register New User", true);
        this.um = um;
        initUI();
    }

    private void initUI() {
        setSize(480, 320);
        setLocationRelativeTo(getOwner());
        JPanel p = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(6, 6, 6, 6);
        g.fill = GridBagConstraints.HORIZONTAL;

        g.gridx = 0;
        g.gridy = 0;
        g.gridwidth = 2;
        JLabel title = new JLabel("Create a new account");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 16f));
        p.add(title, g);
        g.gridwidth = 1;

        g.gridy++;
        g.gridx = 0;
        p.add(new JLabel("Username:"), g);
        g.gridx = 1;
        p.add(usernameField, g);
        g.gridy++;
        g.gridx = 1;
        userErr.setForeground(Color.RED);
        p.add(userErr, g);

        g.gridy++;
        g.gridx = 0;
        p.add(new JLabel("Password:"), g);
        g.gridx = 1;
        p.add(passwordField, g);
        g.gridy++;
        g.gridx = 1;
        passErr.setForeground(Color.RED);
        p.add(passErr, g);

        g.gridy++;
        g.gridx = 0;
        p.add(new JLabel("Strength:"), g);
        g.gridx = 1;
        strengthLbl.setForeground(Color.DARK_GRAY);
        p.add(strengthLbl, g);

        g.gridy++;
        g.gridx = 0;
        p.add(new JLabel("Confirm password:"), g);
        g.gridx = 1;
        p.add(confirmField, g);
        g.gridy++;
        g.gridx = 1;
        confirmErr.setForeground(Color.RED);
        p.add(confirmErr, g);

        JPanel bottom = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        registerBtn.setEnabled(false);
        JButton cancel = new JButton("Cancel");
        bottom.add(registerBtn);
        bottom.add(cancel);
        getContentPane().setLayout(new BorderLayout());
        getContentPane().add(p, BorderLayout.CENTER);
        getContentPane().add(bottom, BorderLayout.SOUTH);

        DocumentListener doc = new SimpleDocListener(this::validateAll);
        usernameField.getDocument().addDocumentListener(doc);
        passwordField.getDocument().addDocumentListener(doc);
        confirmField.getDocument().addDocumentListener(doc);

        registerBtn.addActionListener(e -> doRegister());
        cancel.addActionListener(e -> setVisible(false));
        getRootPane().setDefaultButton(registerBtn);

        SwingUtilities.invokeLater(this::validateAll);
    }

    private void validateAll() {
        String raw = usernameField.getText();
        String u = raw == null ? "" : raw.trim();
        String p = new String(passwordField.getPassword());
        String c = new String(confirmField.getPassword());
        boolean uNonEmpty = !u.isEmpty();
        boolean uLen = u.length() >= 3 && u.length() <= 32;
        boolean uChars = u.matches("^[A-Za-z0-9._-]+$");
        boolean pNonEmpty = !p.isEmpty();
        boolean pLen = p.length() >= 6;
        boolean match = p.equals(c);

        if (!uNonEmpty) userErr.setText("Username required.");
        else if (!uLen) userErr.setText("3–32 characters required.");
        else if (!uChars) userErr.setText("Allowed: letters,digits,._-");
        else userErr.setText(" ");

        if (!pNonEmpty) {
            passErr.setText("Password required.");
            strengthLbl.setText(" ");
        } else {
            passErr.setText(pLen ? " " : "At least 6 characters.");
            strengthLbl.setText(passwordStrength(p));
        }

        confirmErr.setText(match ? " " : "Passwords do not match.");
        boolean enable = uNonEmpty && uLen && uChars && pNonEmpty && pLen && match;
        registerBtn.setEnabled(enable);
    }

    private String passwordStrength(String p) {
        if (p == null || p.isEmpty()) return "";
        int s = 0;
        if (p.length() >= 8) s++;
        if (p.matches(".*\\d.*")) s++;
        if (p.matches(".*[a-z].*") && p.matches(".*[A-Z].*")) s++;
        if (p.matches(".*[^A-Za-z0-9].*")) s++;
        switch (s) {
            case 0:
                return "Very weak";
            case 1:
                return "Weak";
            case 2:
                return "Medium";
            case 3:
                return "Strong";
            case 4:
                return "Very strong";
            default:
                return "";
        }
    }

    private void doRegister() {
        String u = usernameField.getText() == null ?
            "" : usernameField.getText().trim();
        String p = new String(passwordField.getPassword());
        String c = new String(confirmField.getPassword());
        if (u.isEmpty() || p.isEmpty() || !p.equals(c)) {
            JOptionPane.showMessageDialog(this, "Complete and correct the form before registering.", "Validation", JOptionPane.WARNING_MESSAGE);
            return;
        }
        String res = um.addUser(u, p, "self");
        if ("OK".equals(res)) {
            JOptionPane.showMessageDialog(this, "Registration successful. You can now log in.", "Registered", JOptionPane.INFORMATION_MESSAGE);
            setVisible(false);
        } else {
            JOptionPane.showMessageDialog(this, "Registration failed: " + res, "Error", JOptionPane.ERROR_MESSAGE);
            validateAll();
        }
    }

    private static class SimpleDocListener implements DocumentListener {
        private final Runnable r;
        SimpleDocListener(Runnable r) { this.r = r; }
        public void insertUpdate(DocumentEvent e) { SwingUtilities.invokeLater(r); }
        public void removeUpdate(DocumentEvent e) { SwingUtilities.invokeLater(r); }
        public void changedUpdate(DocumentEvent e) { SwingUtilities.invokeLater(r); }
    }
}

/* =========================
   Admin user management
   ========================= */
class UserManagementDialog extends JDialog {
    private final UserManagerSecure um;
    private final DefaultListModel<String> lm = new DefaultListModel<>();
    private final String adminUser;
    public UserManagementDialog(Frame owner, UserManagerSecure um, String adminUser) {
        super(owner, "User Management (Admin)", true);
        this.um = um;
        this.adminUser = adminUser;
        setSize(480, 360);
        setLocationRelativeTo(owner);

        JPanel main = new JPanel(new BorderLayout(8, 8));
        JList<String> list = new JList<>(lm);
        main.add(new JScrollPane(list), BorderLayout.CENTER);

        JPanel controls = new JPanel(new GridLayout(3, 2, 6, 6));
        JTextField newUser = new JTextField();
        JPasswordField newPass = new JPasswordField();
        controls.add(new JLabel("New username:"));
        controls.add(newUser);
        controls.add(new JLabel("Password:"));
        controls.add(newPass);
        JButton addBtn = new JButton("Add User");
        JButton delBtn = new JButton("Delete Selected");
        controls.add(addBtn);
        controls.add(delBtn);
        main.add(controls, BorderLayout.SOUTH);
        add(main);

        for (String u : um.listUsers()) lm.addElement(u);
        addBtn.addActionListener(a -> {
            String un = newUser.getText().trim();
            String pw = new String(newPass.getPassword());
            if (un.isEmpty() || pw.isEmpty()) {
                JOptionPane.showMessageDialog(this, "Provide username & password.", "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            String res = um.addUser(un, pw, adminUser);
            if ("OK".equals(res)) {
                lm.addElement(un);
                newUser.setText("");
                newPass.setText("");
            } else JOptionPane.showMessageDialog(this, "Add failed: " +
                res, "Error", JOptionPane.ERROR_MESSAGE);
        });
        delBtn.addActionListener(a -> {
            String sel = list.getSelectedValue();
            if (sel == null) {
                JOptionPane.showMessageDialog(this, "Select user to delete.", "Info", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            if (sel.equals("admin")) {
                JOptionPane.showMessageDialog(this, "Cannot remove default admin.", "Info", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            int ok = JOptionPane.showConfirmDialog(this, "Delete user " + sel + "?", "Confirm", JOptionPane.YES_NO_OPTION);

            if (ok != JOptionPane.YES_OPTION) return;
            try {
                if (um.removeUser(sel)) lm.removeElement(sel);
                else JOptionPane.showMessageDialog(this, "Delete failed.", "Error", JOptionPane.ERROR_MESSAGE);
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, "Delete error: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            }

        });
    }
}

/* =========================
   Payroll main UI with edit/save/export
   ========================= */
public class EmployeePayrollSystem_Complete extends JFrame {
    private static final Path SOURCE_DIR = Paths.get("source");
    private final UserManagerSecure userManager;
    private final String loggedInUser;

    // form components
    private JComboBox<String> typeCombo;
    private JComboBox<String> employmentCombo;
    private JTextField nameField, idField, basicRateField, hoursField;
    private JTextField manualAllowanceField, manualDeductionField, insuranceField;
    private JLabel nameErrorLbl, idErrorLbl, basicRateErrorLbl, hoursErrorLbl, manualAllowErr, manualDedErr, insuranceErr;
    private DefaultTableModel tableModel;
    private List<Employee> employees = new ArrayList<>();
    private int editingIndex = -1;
    public EmployeePayrollSystem_Complete(UserManagerSecure um, String user) {
        super("Payroll App — User: " + user);
        this.userManager = um;
        this.loggedInUser = user;
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setSize(1100, 760);
        setLocationRelativeTo(null);
        initUI();
    }

    private void initUI() {
        JPanel header = new JPanel(new BorderLayout(8, 8));
        header.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        JLabel title = new JLabel("Employee Payroll System", SwingConstants.LEFT);
        title.setFont(new Font("SansSerif", Font.BOLD, 20));
        header.add(title, BorderLayout.WEST);
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        right.add(new JLabel("User: " + loggedInUser));
        if ("admin".equals(loggedInUser)) {
            JButton manage = new JButton("Manage Users");
            manage.addActionListener(e -> new UserManagementDialog(this, userManager, loggedInUser).setVisible(true));
            right.add(manage);
        }
        header.add(right, BorderLayout.EAST);
        // form
        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(6, 6, 6, 6);
        g.fill = GridBagConstraints.HORIZONTAL;

        // Row 1: type & employment
        g.gridx = 0;
        g.gridy = 0;
        form.add(new JLabel("Type:"), g);
        g.gridx = 1;
        typeCombo = new JComboBox<>(new String[] { "Salaried", "Hourly" });
        form.add(typeCombo, g);
        g.gridx = 2;
        form.add(new JLabel("Employment:"), g);
        g.gridx = 3;
        employmentCombo = new JComboBox<>(new String[] { "Full-Time", "Part-Time" });
        form.add(employmentCombo, g);

        // Row 2: Name, ID
        g.gridx = 0;
        g.gridy = 1;
        form.add(new JLabel("Name:"), g);
        g.gridx = 1;
        g.gridwidth = 3;
        nameField = new JTextField();
        form.add(nameField, g);
        g.gridwidth = 1;
        g.gridx = 1;
        g.gridy = 2;
        nameErrorLbl = new JLabel(" ");
        nameErrorLbl.setForeground(Color.RED);
        form.add(nameErrorLbl, g);

        g.gridx = 0;
        g.gridy = 3;
        form.add(new JLabel("ID:"), g);
        g.gridx = 1;
        idField = new JTextField();
        form.add(idField, g);
        g.gridx = 1;
        g.gridy = 4;
        idErrorLbl = new JLabel(" ");
        idErrorLbl.setForeground(Color.RED);
        form.add(idErrorLbl, g);

        // Row 3: Basic/Rate and Hours
        g.gridx = 0;
        g.gridy = 5;
        form.add(new JLabel("Basic Salary / Hourly Rate:"), g);
        g.gridx = 1;
        basicRateField = new JTextField();
        form.add(basicRateField, g);
        g.gridx = 2;
        form.add(new JLabel("Hours (Hourly only):"), g);
        g.gridx = 3;
        hoursField = new JTextField();
        form.add(hoursField, g);
        g.gridx = 1;
        g.gridy = 6;
        basicRateErrorLbl = new JLabel(" ");
        basicRateErrorLbl.setForeground(Color.RED);
        form.add(basicRateErrorLbl, g);
        g.gridx = 3;
        hoursErrorLbl = new JLabel(" ");
        hoursErrorLbl.setForeground(Color.RED);
        form.add(hoursErrorLbl, g);
        // Row 4: Manual Allowance / Deduction / Insurance
        g.gridx = 0;
        g.gridy = 7;
        form.add(new JLabel("Manual Allowance:"), g);
        g.gridx = 1;
        manualAllowanceField = new JTextField();
        form.add(manualAllowanceField, g);
        g.gridx = 2;
        manualAllowErr = new JLabel(" ");
        manualAllowErr.setForeground(Color.RED);
        form.add(manualAllowErr, g);
        g.gridx = 0;
        g.gridy = 8;
        form.add(new JLabel("Manual Deductions:"), g);
        g.gridx = 1;
        manualDeductionField = new JTextField();
        form.add(manualDeductionField, g);
        g.gridx = 2;
        manualDedErr = new JLabel(" ");
        manualDedErr.setForeground(Color.RED);
        form.add(manualDedErr, g);

        g.gridx = 0;
        g.gridy = 9;
        form.add(new JLabel("Insurance:"), g);
        g.gridx = 1;
        insuranceField = new JTextField();
        form.add(insuranceField, g);
        g.gridx = 2;
        insuranceErr = new JLabel(" ");
        insuranceErr.setForeground(Color.RED);
        form.add(insuranceErr, g);

        // Buttons row
        JPanel btns = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JButton addBtn = new JButton("Add Employee");
        JButton editBtn = new JButton("Edit Selected");
        JButton saveChangesBtn = new JButton("Save Changes");
        JButton removeBtn = new JButton("Remove Selected");
        JButton clearBtn = new JButton("Clear Fields");
        JButton saveMonthlyBtn = new JButton("Save Monthly Payroll");
        JButton exportBtn = new JButton("Export Table CSV");
        btns.add(addBtn);
        btns.add(editBtn);
        btns.add(saveChangesBtn);
        btns.add(removeBtn);
        btns.add(clearBtn);
        btns.add(saveMonthlyBtn);
        btns.add(exportBtn);
        // Table
        String[] cols = { "Type", "Name", "ID", "GrossPay", "AutoAllow", "ManualAllow", "AutoDeduct", "ManualDeduction", "Insurance", "NetPay" };
        tableModel = new DefaultTableModel(cols, 0) {
            @Override
            public boolean isCellEditable(int r, int c) {
                return false;
            }
        };
        JTable table = new JTable(tableModel);
        JScrollPane sp = new JScrollPane(table);

        // Layout assembly
        getContentPane().setLayout(new BorderLayout(8, 8));
        getContentPane().add(header, BorderLayout.NORTH);

        JPanel center = new JPanel(new BorderLayout(8, 8));
        JPanel topArea = new JPanel(new BorderLayout(8, 8));
        topArea.add(form, BorderLayout.NORTH);
        topArea.add(btns, BorderLayout.SOUTH);
        center.add(topArea, BorderLayout.NORTH);
        center.add(sp, BorderLayout.CENTER);
        getContentPane().add(center, BorderLayout.CENTER);

        // Validation listeners
        nameField.getDocument().addDocumentListener(new SimpleDocListener(this::validateName));
        idField.getDocument().addDocumentListener(new SimpleDocListener(this::validateId));
        basicRateField.getDocument().addDocumentListener(new SimpleDocListener(this::validateBasicRate));
        hoursField.getDocument().addDocumentListener(new SimpleDocListener(this::validateHours));
        manualAllowanceField.getDocument().addDocumentListener(new SimpleDocListener(this::validateManualAllow));
        manualDeductionField.getDocument().addDocumentListener(new SimpleDocListener(this::validateManualDed));
        insuranceField.getDocument().addDocumentListener(new SimpleDocListener(this::validateInsurance));
        typeCombo.addActionListener(e -> updateDynamicFields());
        // Button actions
        addBtn.addActionListener(e -> onAdd());
        editBtn.addActionListener(e -> onEditSelected(table));
        saveChangesBtn.addActionListener(e -> onSaveChanges());
        removeBtn.addActionListener(e -> onRemoveSelected(table));
        clearBtn.addActionListener(e -> clearFields());
        saveMonthlyBtn.addActionListener(e -> saveMonthlyPayroll());
        exportBtn.addActionListener(e -> exportTableCSV());

        try {
            if (Files.notExists(SOURCE_DIR)) Files.createDirectories(SOURCE_DIR);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Cannot create source folder: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
        }

        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignore) {}
    }

    private void updateDynamicFields() {
        boolean isHourly = "Hourly".equals(typeCombo.getSelectedItem());
        hoursField.setEnabled(isHourly);
        employmentCombo.setEnabled(!isHourly);
        if (!isHourly) hoursField.setText("");
        // clear allowance error when changing type
        manualAllowErr.setText(" ");
    }

    // Field validation (basic)
    private boolean validateName() {
        String name = nameField.getText().trim();
        if (name.isEmpty()) {
            nameErrorLbl.setText("Name required.");
            return false;
        }
        if (!name.matches("^[A-Za-z ]+$")) {
            nameErrorLbl.setText("Only letters and spaces allowed.");
            return false;
        }
        nameErrorLbl.setText(" ");
        return true;
    }

    private boolean validateId() {
        String id = idField.getText().trim();
        if (id.isEmpty()) {
            idErrorLbl.setText("ID required.");
            return false;
        }
        if (!id.matches("^[0-9]+$")) {
            idErrorLbl.setText("Only digits allowed.");
            return false;
        }
        idErrorLbl.setText(" ");
        return true;
    }

    private boolean validateBasicRate() {
        String s = basicRateField.getText().trim();
        if (s.isEmpty()) {
            basicRateErrorLbl.setText("Required.");
            return false;
        }
        try {
            double v = Double.parseDouble(s);
            if (v <= 0) {
                basicRateErrorLbl.setText("Must be positive.");
                return false;
            }
            basicRateErrorLbl.setText(" ");
            return true;
        } catch (NumberFormatException e) {
            basicRateErrorLbl.setText("Must be numeric.");
            return false;
        }
    }

    private boolean validateHours() {
        if (!"Hourly".equals(typeCombo.getSelectedItem())) {
            hoursErrorLbl.setText(" ");
            return true;
        }
        String s = hoursField.getText().trim();
        if (s.isEmpty()) {
            hoursErrorLbl.setText("Hours required for hourly.");
            return false;
        }
        try {
            double v = Double.parseDouble(s);
            if (v < 0) {
                hoursErrorLbl.setText("Cannot be negative.");
                return false;
            }
            hoursErrorLbl.setText(" ");
            return true;
        } catch (NumberFormatException e) {
            hoursErrorLbl.setText("Must be numeric.");
            return false;
        }
    }

    private boolean validateManualAllow() {
        String s = manualAllowanceField.getText().trim();
        if (s.isEmpty()) {
            manualAllowErr.setText(" ");
            return true;
        }
        try {
            double v = Double.parseDouble(s);
            if (v < 0) {
                manualAllowErr.setText("Cannot be negative.");
                return false;
            }
            manualAllowErr.setText(" ");
            return true;
        } catch (NumberFormatException e) {
            manualAllowErr.setText("Must be numeric.");
            return false;
        }
    }

    private boolean validateManualDed() {
        String s = manualDeductionField.getText().trim();
        if (s.isEmpty()) {
            manualDedErr.setText(" ");
            return true;
        }
        try {
            double v = Double.parseDouble(s);
            if (v < 0) {
                manualDedErr.setText("Cannot be negative.");
                return false;
            }
            manualDedErr.setText(" ");
            return true;
        } catch (NumberFormatException e) {
            manualDedErr.setText("Must be numeric.");
            return false;
        }
    }

    private boolean validateInsurance() {
        String s = insuranceField.getText().trim();
        if (s.isEmpty()) {
            insuranceErr.setText(" ");
            return true;
        }
        try {
            double v = Double.parseDouble(s);
            if (v < 0) {
                insuranceErr.setText("Cannot be negative.");
                return false;
            }
            insuranceErr.setText(" ");
            return true;
        } catch (NumberFormatException e) {
            insuranceErr.setText("Must be numeric.");
            return false;
        }
    }

    private boolean runAllValidations() {
        boolean vName = validateName();
        boolean vId = validateId();
        boolean vBasic = validateBasicRate();
        boolean vHours = validateHours();
        boolean vAllow = validateManualAllow();
        boolean vDed = validateManualDed();
        boolean vIns = validateInsurance();

        if (!(vName && vId && vBasic && vHours && vAllow && vDed && vIns)) {
            StringBuilder sb = new StringBuilder("Fix errors:\n");
            if (!vName) sb.append("- Name invalid\n");
            if (!vId) sb.append("- ID invalid\n");
            if (!vBasic) sb.append("- Basic/Rate invalid\n");
            if (!vHours) sb.append("- Hours invalid\n");
            if (!vAllow) sb.append("- Manual Allow invalid\n");
            if (!vDed) sb.append("- Manual Ded invalid\n");
            if (!vIns) sb.append("- Insurance invalid\n");

            JOptionPane.showMessageDialog(this, sb.toString(), "Validation Errors", JOptionPane.ERROR_MESSAGE);
            return false;
        }
        return true;
    }

    /**
     * Business rule validator that enforces your requirements.
     *
     * - For Salaried: totalAllowances (computed + manual) must be <= basicSalary.
     * - For Hourly: totalAllowances must be <= gross (hourlyRate * hours).
     * - manualDeduction must be provided (> 0). If missing or zero -> fail.
     * - If manualDeduction > referenceAmount AND manualDeduction > totalAllowances -> fail.
     * - raw net (earnings - deductions) must be >= 0 (we block if negative).
     *
     * Returns null on success, or an error message string on failure (caller shows popup).
     */
    private String businessRuleCheckPreCreate(String type, double basicOrRate, double hours, double manualAllow, double manualDed, double insurance) {
        boolean isHourly = "Hourly".equals(type);
        double gross = isHourly ? basicOrRate * hours : (employmentCombo.getSelectedItem().equals("Part-Time") ? basicOrRate * 0.5 : basicOrRate);
        double computedAllow = (isHourly ? PayrollConstants.HOURLY_BONUS : (gross * PayrollConstants.HRA_RATE));
        double totalAllowances = computedAllow + manualAllow;

        double reference = isHourly ? gross : basicOrRate; // what to compare allowances/deductions against

        // allowance check
        if (totalAllowances > reference) {
            return String.format("<html><b>Allowance check failed</b><br/>Total allowances (computed %.2f + manual %.2f = %.2f) exceed the reference amount %.2f.<br/>Record will not be added/saved.</html>",
                    computedAllow, manualAllow, totalAllowances, reference);
        }

        // manual deduction must be present and > 0
        if (Double.isNaN(manualDed) || manualDed <= 0.0) {
            return "Manual deduction must be provided and greater than 0. Record will not be added/saved.";
        }

        // deduction too large check (must not be larger than both reference and total allowances)
        if (manualDed > reference && manualDed > totalAllowances) {
            return String.format("<html><b>Deduction check failed</b><br/>Manual deduction %.2f is greater than reference %.2f and greater than total allowances %.2f.<br/>Record will not be added/saved.</html>",
                    manualDed, reference, totalAllowances);
        }

        // All pre-create checks passed
        return null;
    }

    // After employee creation we compute rawNet and do final checks (defense-in-depth).
    private String businessRuleCheckPostCreate(Employee emp, double referenceAmount) {
        // emp.calculateAll() must have been called
        double computedAllow = emp.getComputedAllowances();
        double totalAllowances = computedAllow + emp.getManualAllowance();
        double manualDed = emp.getManualDeduction();
        double gross = emp.getGrossPay();

        // allowance vs reference
        if (totalAllowances > referenceAmount) {
            return String.format("<html><b>Allowance check failed (after calc)</b><br/>Total allowances (computed %.2f + manual %.2f = %.2f) exceed reference %.2f.<br/>Record will not be added/saved.</html>",
                    computedAllow, emp.getManualAllowance(), totalAllowances, referenceAmount);
        }

        // manual deduction presence
        if (manualDed <= 0.0) {
            return "Manual deduction must be greater than 0. Update/save canceled.";
        }

        // deduction too large
        if (manualDed > referenceAmount && manualDed > totalAllowances) {
            return String.format("<html><b>Deduction check failed (after calc)</b><br/>Manual deduction %.2f exceeds reference %.2f and total allowances %.2f.<br/>Update canceled.</html>",
                    manualDed, referenceAmount, totalAllowances);
        }

        // raw net check: block if negative
        if (emp.getRawNet() < 0.0) {
            return String.format("<html><b>Net pay negative</b><br/>Calculated net (earnings - deductions) is %.2f which is negative.<br/>Record will not be added/saved.</html>",
                    emp.getRawNet());
        }

        return null;
    }

    // Add employee
    private void onAdd() {
        if (!runAllValidations()) return;

        String type = (String) typeCombo.getSelectedItem();
        String name = nameField.getText().trim();
        String id = idField.getText().trim();

        double basicOrRate = Double.parseDouble(basicRateField.getText().trim());
        double hours = hoursField.getText().trim().isEmpty() ? 0.0 : Double.parseDouble(hoursField.getText().trim());
        double manualAllow = manualAllowanceField.getText().trim().isEmpty() ? 0.0 : Double.parseDouble(manualAllowanceField.getText().trim());
        double manualDed = manualDeductionField.getText().trim().isEmpty() ? Double.NaN : Double.parseDouble(manualDeductionField.getText().trim());
        double insurance = insuranceField.getText().trim().isEmpty() ? 0.0 : Double.parseDouble(insuranceField.getText().trim());

        // PRE-CREATE business checks
        String preErr = businessRuleCheckPreCreate(type, basicOrRate, hours, manualAllow, manualDed, insurance);
        if (preErr != null) {
            manualAllowErr.setText(" ");
            JOptionPane.showMessageDialog(this, preErr, "Business Rule Violation", JOptionPane.ERROR_MESSAGE);
            return;
        }

        // create employee
        Employee emp;
        if ("Salaried".equals(type)) {
            boolean part = employmentCombo.getSelectedItem().equals("Part-Time");
            emp = new SalariedEmployee(name, id, basicOrRate, part);
        } else {
            emp = new HourlyEmployee(name, id, basicOrRate, hours);
        }
        emp.setManualAllowance(manualAllow);
        emp.setManualDeduction(manualDed);
        emp.setInsurance(insurance);
        emp.calculateAll();

        // determine reference amount for post-check (basic for salaried, gross for hourly)
        double reference = "Hourly".equals(type) ? emp.getGrossPay() : basicOrRate;

        // POST-CREATE final checks (defense in depth)
        String postErr = businessRuleCheckPostCreate(emp, reference);
        if (postErr != null) {
            JOptionPane.showMessageDialog(this, postErr, "Business Rule Violation", JOptionPane.ERROR_MESSAGE);
            return; // do not add
        }

        // all good -> add to list and table
        employees.add(emp);
        tableModel.addRow(new Object[] {
                emp.getType(),
                emp.getName(),
                emp.getId(),
                String.format("%.2f", emp.getGrossPay()),
                String.format("%.2f", emp.getComputedAllowances()),
                String.format("%.2f", emp.getManualAllowance()),
                String.format("%.2f", emp.getComputedDeductions()),
                String.format("%.2f", emp.getManualDeduction()),
                String.format("%.2f", emp.getInsurance()),
                String.format("%.2f", emp.getNetPay())
        });

        clearFields();
    }

    private void onEditSelected(JTable table) {
        int sel = table.getSelectedRow();
        if (sel < 0) {
            JOptionPane.showMessageDialog(this, "Select a row to edit.", "Info", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        editingIndex = sel;
        if (sel < employees.size()) {
            Employee emp = employees.get(sel);
            typeCombo.setSelectedItem(emp.getType());
            nameField.setText(emp.getName());
            idField.setText(emp.getId());
            manualAllowanceField.setText(String.format("%.2f", emp.getManualAllowance()));
            manualDeductionField.setText(String.format("%.2f", emp.getManualDeduction()));
            insuranceField.setText(String.format("%.2f", emp.getInsurance()));
            if (emp instanceof SalariedEmployee) {
                SalariedEmployee s = (SalariedEmployee) emp;
                basicRateField.setText(String.format("%.2f", s.getBasicSalary()));
                employmentCombo.setSelectedItem(s.isPartTime() ? "Part-Time" : "Full-Time");
                hoursField.setText("");
            } else if (emp instanceof HourlyEmployee) {
                HourlyEmployee h = (HourlyEmployee) emp;
                basicRateField.setText(String.format("%.2f", h.getHourlyRate()));
                hoursField.setText(String.format("%.2f", h.getHoursWorked()));
            }
            updateDynamicFields();
            return;
        } else {
            typeCombo.setSelectedItem(tableModel.getValueAt(sel, 0).toString());
            nameField.setText(tableModel.getValueAt(sel, 1).toString());
            idField.setText(tableModel.getValueAt(sel, 2).toString());
            basicRateField.setText(tableModel.getValueAt(sel, 3).toString());
            manualAllowanceField.setText(tableModel.getValueAt(sel, 5).toString());
            manualDeductionField.setText(tableModel.getValueAt(sel, 7).toString());
            insuranceField.setText(tableModel.getValueAt(sel, 8).toString());
            hoursField.setText("");
            updateDynamicFields();
        }
    }

    private void onSaveChanges() {
        if (editingIndex < 0) {
            JOptionPane.showMessageDialog(this, "No edit in progress. Use Edit Selected first.", "Info", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (!runAllValidations()) return;

        String type = (String) typeCombo.getSelectedItem();
        String name = nameField.getText().trim();
        String id = idField.getText().trim();
        double basicOrRate = Double.parseDouble(basicRateField.getText().trim());
        double hours = hoursField.getText().trim().isEmpty() ? 0.0 : Double.parseDouble(hoursField.getText().trim());
        double manualAllow = manualAllowanceField.getText().trim().isEmpty() ? 0.0 : Double.parseDouble(manualAllowanceField.getText().trim());
        double manualDed = manualDeductionField.getText().trim().isEmpty() ? Double.NaN : Double.parseDouble(manualDeductionField.getText().trim());
        double insurance = insuranceField.getText().trim().isEmpty() ? 0.0 : Double.parseDouble(insuranceField.getText().trim());

        // PRE-CREATE check
        String preErr = businessRuleCheckPreCreate(type, basicOrRate, hours, manualAllow, manualDed, insurance);
        if (preErr != null) {
            manualAllowErr.setText(" ");
            JOptionPane.showMessageDialog(this, preErr, "Business Rule Violation", JOptionPane.ERROR_MESSAGE);
            return;
        }

        // recreate employee object for save
        Employee emp;
        if ("Salaried".equals(type)) {
            boolean part = employmentCombo.getSelectedItem().equals("Part-Time");
            emp = new SalariedEmployee(name, id, basicOrRate, part);
        } else {
            emp = new HourlyEmployee(name, id, basicOrRate, hours);
        }
        emp.setManualAllowance(manualAllow);
        emp.setManualDeduction(manualDed);
        emp.setInsurance(insurance);
        emp.calculateAll();

        double reference = "Hourly".equals(type) ? emp.getGrossPay() : basicOrRate;

        String postErr = businessRuleCheckPostCreate(emp, reference);
        if (postErr != null) {
            JOptionPane.showMessageDialog(this, postErr, "Business Rule Violation", JOptionPane.ERROR_MESSAGE);
            return;
        }

        // update memory & table
        if (editingIndex < employees.size()) employees.set(editingIndex, emp);
        tableModel.setValueAt(emp.getType(), editingIndex, 0);
        tableModel.setValueAt(emp.getName(), editingIndex, 1);
        tableModel.setValueAt(emp.getId(), editingIndex, 2);
        tableModel.setValueAt(String.format("%.2f", emp.getGrossPay()), editingIndex, 3);
        tableModel.setValueAt(String.format("%.2f", emp.getComputedAllowances()), editingIndex, 4);
        tableModel.setValueAt(String.format("%.2f", emp.getManualAllowance()), editingIndex, 5);
        tableModel.setValueAt(String.format("%.2f", emp.getComputedDeductions()), editingIndex, 6);
        tableModel.setValueAt(String.format("%.2f", emp.getManualDeduction()), editingIndex, 7);
        tableModel.setValueAt(String.format("%.2f", emp.getInsurance()), editingIndex, 8);
        tableModel.setValueAt(String.format("%.2f", emp.getNetPay()), editingIndex, 9);
        editingIndex = -1;
        clearFields();
    }

    private void onRemoveSelected(JTable table) {
        int sel = table.getSelectedRow();
        if (sel >= 0) {
            tableModel.removeRow(sel);
            if (sel < employees.size()) employees.remove(sel);
        } else {
            JOptionPane.showMessageDialog(this, "Select a row to remove.", "Info", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void clearFields() {
        nameField.setText("");
        idField.setText("");
        basicRateField.setText("");
        hoursField.setText("");
        manualAllowanceField.setText("");
        manualDeductionField.setText("");
        insuranceField.setText("");
        nameErrorLbl.setText(" ");
        idErrorLbl.setText(" ");
        basicRateErrorLbl.setText(" ");
        hoursErrorLbl.setText(" ");
        manualAllowErr.setText(" ");
        manualDedErr.setText(" ");
        insuranceErr.setText(" ");
        typeCombo.setSelectedItem("Salaried");
        employmentCombo.setSelectedItem("Full-Time");
        editingIndex = -1;
    }

    private void saveMonthlyPayroll() {
        if (tableModel.getRowCount() == 0) {
            JOptionPane.showMessageDialog(this, "No records to save.", "Info", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        // Defensive check for negative net pay before saving.
        for (int i = 0; i < tableModel.getRowCount(); i++) {
            try {
                double netPay = Double.parseDouble(tableModel.getValueAt(i, 9).toString());
                if (netPay < 0) {
                    String name = tableModel.getValueAt(i, 1).toString();
                    JOptionPane.showMessageDialog(this,
                            String.format("<html><b>Save Error:</b> Record for '%s' has a negative net pay (%.2f).<br/>Please correct the record before saving.</html>", name, netPay),
                            "Negative Net Pay Error",
                            JOptionPane.ERROR_MESSAGE);
                    return; // Abort save
                }
            } catch (NumberFormatException e) {
                 JOptionPane.showMessageDialog(this, "Invalid net pay value in table. Save aborted.", "Data Error", JOptionPane.ERROR_MESSAGE);
                 return;
            }
        }

        LocalDateTime now = LocalDateTime.now();
        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("yyyy-MM");
        DateTimeFormatter dt = DateTimeFormatter.ofPattern("yyyy-MM-dd");
        String filename = "payroll_" + now.format(fmt) + ".csv";
        Path file = SOURCE_DIR.resolve(filename);
        try (BufferedWriter bw = Files.newBufferedWriter(file, StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            if (Files.size(file) == 0) {
                bw.write("Type,Name,ID,GrossPay,AutoAllow,ManualAllow,AutoDeduct,ManualDeduct,Insurance,NetPay,SavedOn");
                bw.newLine();
            }
            for (int i = 0; i < tableModel.getRowCount(); i++) {
                String line = String.join(",",
                        tableModel.getValueAt(i, 0).toString(),
                        tableModel.getValueAt(i, 1).toString(),
                        tableModel.getValueAt(i, 2).toString(),
                        tableModel.getValueAt(i, 3).toString(),
                        tableModel.getValueAt(i, 4).toString(),
                        tableModel.getValueAt(i, 5).toString(),
                        tableModel.getValueAt(i, 6).toString(),
                        tableModel.getValueAt(i, 7).toString(),
                        tableModel.getValueAt(i, 8).toString(),
                        tableModel.getValueAt(i, 9).toString(),
                        LocalDate.now().format(dt)
                );
                bw.write(line);
                bw.newLine();
            }
            JOptionPane.showMessageDialog(this, "Saved " + tableModel.getRowCount() + " records to " + file.toString(), "Saved", JOptionPane.INFORMATION_MESSAGE);
            tableModel.setRowCount(0);
            employees.clear();
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Save error: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void exportTableCSV() {
        if (tableModel.getRowCount() == 0) {
            JOptionPane.showMessageDialog(this, "No records to export.", "Info", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        // Defensive check for negative net pay before exporting.
        for (int i = 0; i < tableModel.getRowCount(); i++) {
            try {
                double netPay = Double.parseDouble(tableModel.getValueAt(i, 9).toString());
                if (netPay < 0) {
                    String name = tableModel.getValueAt(i, 1).toString();
                    JOptionPane.showMessageDialog(this,
                            String.format("<html><b>Export Error:</b> Record for '%s' has a negative net pay (%.2f).<br/>Please correct the record before exporting.</html>", name, netPay),
                            "Negative Net Pay Error",
                            JOptionPane.ERROR_MESSAGE);
                    return; // Abort export
                }
            } catch (NumberFormatException e) {
                 JOptionPane.showMessageDialog(this, "Invalid net pay value in table. Export aborted.", "Data Error", JOptionPane.ERROR_MESSAGE);
                 return;
            }
        }

        LocalDateTime now = LocalDateTime.now();
        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss");
        String filename = "export_" + now.format(fmt) + ".csv";
        Path file = SOURCE_DIR.resolve(filename);
        try (BufferedWriter bw = Files.newBufferedWriter(file)) {
            bw.write("Type,Name,ID,GrossPay,AutoAllow,ManualAllow,AutoDeduct,ManualDeduction,Insurance,NetPay");
            bw.newLine();
            for (int i = 0; i < tableModel.getRowCount(); i++) {
                String line = String.join(",",
                        tableModel.getValueAt(i, 0).toString(),
                        tableModel.getValueAt(i, 1).toString(),
                        tableModel.getValueAt(i, 2).toString(),
                        tableModel.getValueAt(i, 3).toString(),
                        tableModel.getValueAt(i, 4).toString(),
                        tableModel.getValueAt(i, 5).toString(),
                        tableModel.getValueAt(i, 6).toString(),
                        tableModel.getValueAt(i, 7).toString(),
                        tableModel.getValueAt(i, 8).toString(),
                        tableModel.getValueAt(i, 9).toString()
                );
                bw.write(line);
                bw.newLine();
            }
            JOptionPane.showMessageDialog(this, "Exported to " + file.toString(), "Exported", JOptionPane.INFORMATION_MESSAGE);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Export error: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private static class SimpleDocListener implements DocumentListener {
        private final Runnable r;
        SimpleDocListener(Runnable r) { this.r = r; }
        public void insertUpdate(DocumentEvent e) { SwingUtilities.invokeLater(r); }
        public void removeUpdate(DocumentEvent e) { SwingUtilities.invokeLater(r); }
        public void changedUpdate(DocumentEvent e) { SwingUtilities.invokeLater(r); }
    }

    /* ---------------- main: login & start ---------------- */
    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignore) {}
        try {
            if (Files.notExists(SOURCE_DIR)) Files.createDirectories(SOURCE_DIR);
        } catch (IOException ignore) {}

        UserManagerSecure um = new UserManagerSecure(SOURCE_DIR);
        while (true) {
            JPanel p = new JPanel(new GridLayout(2, 2, 6, 6));
            JTextField userField = new JTextField();
            JPasswordField passField = new JPasswordField();
            p.add(new JLabel("Username:"));
            p.add(userField);
            p.add(new JLabel("Password:"));
            p.add(passField);

            Object[] options = { "Login", "Register", "Exit" };
            int choice = JOptionPane.showOptionDialog(null, p, "Login", JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null, options, options[0]);
            if (choice == 1) { // Register
                RegistrationDialog rd = new RegistrationDialog(null, um);
                rd.setVisible(true);
                continue;
            } else if (choice == 0) { // Login
                String u = userField.getText().trim();
                String pw = new String(passField.getPassword());
                if (!um.authenticate(u, pw)) {
                    JOptionPane.showMessageDialog(null, "Invalid credentials. Try again or Register.", "Login failed", JOptionPane.ERROR_MESSAGE);
                    continue;
                }
                SwingUtilities.invokeLater(() -> new EmployeePayrollSystem_Complete(um, u).setVisible(true));
                break;
            } else { // Exit
                System.exit(0);
            }
        }
    }
}

