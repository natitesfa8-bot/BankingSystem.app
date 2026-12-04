import java.io.Console;
import java.io.BufferedWriter;
import java.io.IOException;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.YearMonth;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Scanner;
import java.util.TreeMap;
import java.util.UUID;
import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.ListCellRenderer;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class Account{
    private static final int PASSWORD_ITERATIONS = 120000;
    private static final int PASSWORD_KEY_LENGTH = 256;
    private static final int PASSWORD_SALT_LENGTH = 16;
    private static final int MAX_FAILED_LOGIN_ATTEMPTS = 5;
    private static final long LOCKOUT_DURATION_MILLIS = 30_000L;
    private static final SecureRandom PASSWORD_RANDOM = new SecureRandom();
    private static final int DATABASE_SCHEMA_VERSION = 2;
    private static final double SAVINGS_APY =
            readRateProperty("banking.savings.apy", 0.02);
    private static final double LOAN_APR =
            readRateProperty("banking.loan.apr", 0.08);
    private static final int DEFAULT_LOAN_TERM_MONTHS =
            readIntegerProperty("banking.loan.termMonths", 12, 1, 60);

    private static final DateTimeFormatter TRANSACTION_TIME_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final String DATABASE_PATH =
            System.getProperty("banking.database.path", "banking.db");

    private String accountNumber;
    private String ownerName;
    private double balance;
    private final AccountType accountType;
    private AccountStatus status = AccountStatus.ACTIVE;
    private YearMonth lastInterestMonth = YearMonth.now();
    private final List<Transaction> transactionHistory = new ArrayList<>();

    public Account(String accountNumber, String ownerName, double initialBalance) {
        this(accountNumber, ownerName, initialBalance, AccountType.SAVINGS);
    }

    public Account(String accountNumber, String ownerName, double initialBalance,
                   AccountType accountType) {
        this.accountNumber = requireNonBlank(accountNumber, "Account number");
        this.ownerName = requireNonBlank(ownerName, "Owner name");
        if (!Double.isFinite(initialBalance) || initialBalance < 0) {
            throw new IllegalArgumentException("Opening balance must be finite and non-negative.");
        }
        this.balance = initialBalance;
        this.accountType = Objects.requireNonNull(accountType, "accountType");
    }

    public String getAccountNumber() {
        return accountNumber;
    }

    public String getOwnerName() {
        return ownerName;
    }

    public AccountType getAccountType() {
        return accountType;
    }

    public void setOwnerName(String ownerName) {
        this.ownerName = requireNonBlank(ownerName, "Owner name");
    }

    public double getBalance() {
        return balance;
    }

    public boolean deposit(double amount) {
        if (status != AccountStatus.ACTIVE || !Double.isFinite(amount) || amount <= 0) {
            return false;
        }

        double updatedBalance = balance + amount;
        if (!Double.isFinite(updatedBalance)) {
            return false;
        }

        balance = updatedBalance;
        recordTransaction("Deposit", amount, "Cash deposit");
        return true;
    }

    public boolean withdraw(double amount) {
        if (status != AccountStatus.ACTIVE
                || !Double.isFinite(amount) || amount <= 0 || amount > balance) {
            return false;
        }

        balance -= amount;
        recordTransaction("Withdrawal", amount, "Cash withdrawal");
        return true;
    }

    public boolean transfer(Account recipient, double amount) {
        if (recipient == null || recipient == this
                || status != AccountStatus.ACTIVE || recipient.status != AccountStatus.ACTIVE
                || !Double.isFinite(amount) || amount <= 0 || amount > balance
                || !Double.isFinite(recipient.balance + amount)) {
            return false;
        }

        balance -= amount;
        recipient.balance += amount;
        recordTransaction("Transfer sent", amount, "To account " + recipient.accountNumber);
        recipient.recordTransaction("Transfer received", amount, "From account " + accountNumber);
        return true;
    }

    public boolean transferTo(Account recipient, double amount) {
        return transfer(recipient, amount);
    }

    public List<Transaction> getTransactionHistory() {
        return Collections.unmodifiableList(new ArrayList<>(transactionHistory));
    }

    private void recordTransaction(String type, double amount, String description) {
        transactionHistory.add(new Transaction(
                LocalDateTime.now(), type, amount, balance, description));
    }

    public enum AccountStatus {
        ACTIVE,
        FROZEN,
        CLOSED
    }

    private static String requireNonBlank(String value, String fieldName) {
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException(fieldName + " cannot be blank.");
        }
        return value.trim();
    }

    private static byte[] hashPassword(char[] password, byte[] salt) {
        PBEKeySpec keySpec = new PBEKeySpec(
                password, salt, PASSWORD_ITERATIONS, PASSWORD_KEY_LENGTH);
        try {
            SecretKeyFactory keyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return keyFactory.generateSecret(keySpec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Password hashing is unavailable.", e);
        } finally {
            keySpec.clearPassword();
        }
    }

    private enum Role {
        ADMIN,
        CUSTOMER
    }

    private static final class User {
        private final String username;
        private final Role role;
        private final byte[] passwordSalt;
        private final byte[] passwordHash;
        private final List<String> accountNumbers = new ArrayList<>();
        private boolean active = true;
        private int failedLoginAttempts;
        private long lockedUntilEpochMillis;

        private User(String username, char[] password, Role role) {
            this.username = username;
            this.role = role;
            passwordSalt = new byte[PASSWORD_SALT_LENGTH];
            PASSWORD_RANDOM.nextBytes(passwordSalt);
            passwordHash = hashPassword(password, passwordSalt);
        }

        private User(String username, byte[] passwordSalt, byte[] passwordHash,
                     Role role, boolean active, int failedLoginAttempts,
                     long lockedUntilEpochMillis) {
            this.username = username;
            this.passwordSalt = passwordSalt.clone();
            this.passwordHash = passwordHash.clone();
            this.role = role;
            this.active = active;
            this.failedLoginAttempts = failedLoginAttempts;
            this.lockedUntilEpochMillis = lockedUntilEpochMillis;
        }

        private boolean verifyPassword(char[] password) {
            byte[] candidateHash = hashPassword(password, passwordSalt);
            try {
                return MessageDigest.isEqual(passwordHash, candidateHash);
            } finally {
                Arrays.fill(candidateHash, (byte) 0);
            }
        }

        private void addAccount(Account account) {
            accountNumbers.add(account.getAccountNumber());
        }

        private long getLockoutSecondsRemaining() {
            if (lockedUntilEpochMillis == 0) {
                return 0;
            }
            long remainingMillis = lockedUntilEpochMillis - System.currentTimeMillis();
            if (remainingMillis <= 0) {
                lockedUntilEpochMillis = 0;
                failedLoginAttempts = 0;
                return 0;
            }
            return (remainingMillis + 999L) / 1_000L;
        }

        private boolean recordFailedLogin() {
            if (getLockoutSecondsRemaining() > 0) {
                return true;
            }
            failedLoginAttempts++;
            if (failedLoginAttempts >= MAX_FAILED_LOGIN_ATTEMPTS) {
                lockedUntilEpochMillis = System.currentTimeMillis() + LOCKOUT_DURATION_MILLIS;
                failedLoginAttempts = 0;
                return true;
            }
            return false;
        }

        private void recordSuccessfulLogin() {
            failedLoginAttempts = 0;
            lockedUntilEpochMillis = 0;
        }
    }

    public enum AccountType {
        CHECKING("Checking"),
        SAVINGS("Savings"),
        BUSINESS("Business");

        private final String displayName;

        AccountType(String displayName) {
            this.displayName = displayName;
        }

        public String getDisplayName() {
            return displayName;
        }
    }

    public static final class Transaction {
        private final LocalDateTime timestamp;
        private final String type;
        private final double amount;
        private final double balanceAfter;
        private final String description;

        private Transaction(LocalDateTime timestamp, String type, double amount,
                            double balanceAfter, String description) {
            this.timestamp = timestamp;
            this.type = type;
            this.amount = amount;
            this.balanceAfter = balanceAfter;
            this.description = description;
        }

        public LocalDateTime getTimestamp() {
            return timestamp;
        }

        public String getType() {
            return type;
        }

        public double getAmount() {
            return amount;
        }

        public double getBalanceAfter() {
            return balanceAfter;
        }

        public String getDescription() {
            return description;
        }
    }

    private static final class LoanPayment {
        private final int paymentNumber;
        private final LocalDate dueDate;
        private final double amount;
        private final double principal;
        private final double interest;
        private boolean paid;

        private LoanPayment(int paymentNumber, LocalDate dueDate, double amount,
                            double principal, double interest, boolean paid) {
            this.paymentNumber = paymentNumber;
            this.dueDate = dueDate;
            this.amount = amount;
            this.principal = principal;
            this.interest = interest;
            this.paid = paid;
        }
    }

    private static final class Loan {
        private final String loanId;
        private final String accountNumber;
        private final double principal;
        private final double annualRate;
        private final int termMonths;
        private final double monthlyPayment;
        private double outstandingBalance;
        private final List<LoanPayment> payments = new ArrayList<>();

        private Loan(String loanId, String accountNumber, double principal,
                     double annualRate, int termMonths, double monthlyPayment,
                     double outstandingBalance) {
            this.loanId = loanId;
            this.accountNumber = accountNumber;
            this.principal = principal;
            this.annualRate = annualRate;
            this.termMonths = termMonths;
            this.monthlyPayment = monthlyPayment;
            this.outstandingBalance = outstandingBalance;
        }
    }

    private static final class ScheduledTransfer {
        private final String transferId;
        private final String fromAccount;
        private final String toAccount;
        private final double amount;
        private final String description;
        private LocalDate nextDueDate;
        private final int frequencyMonths;
        private boolean active = true;

        private ScheduledTransfer(String transferId, String fromAccount, String toAccount,
                                  double amount, String description, LocalDate nextDueDate,
                                  int frequencyMonths, boolean active) {
            this.transferId = transferId;
            this.fromAccount = fromAccount;
            this.toAccount = toAccount;
            this.amount = amount;
            this.description = description;
            this.nextDueDate = nextDueDate;
            this.frequencyMonths = frequencyMonths;
            this.active = active;
        }
    }

    private static double roundMoney(double amount) {
        return BigDecimal.valueOf(amount).setScale(2, RoundingMode.HALF_UP).doubleValue();
    }

    private static double readRateProperty(String property, double defaultValue) {
        String value = System.getProperty(property);
        if (value == null) {
            return defaultValue;
        }
        try {
            double rate = Double.parseDouble(value);
            if (Double.isFinite(rate) && rate >= 0 && rate <= 1) {
                return rate;
            }
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                    property + " must be a decimal rate between 0 and 1.", e);
        }
        throw new IllegalArgumentException(property + " must be a decimal rate between 0 and 1.");
    }

    private static int readIntegerProperty(String property, int defaultValue,
                                           int minimum, int maximum) {
        String value = System.getProperty(property);
        if (value == null) {
            return defaultValue;
        }
        try {
            int parsed = Integer.parseInt(value);
            if (parsed >= minimum && parsed <= maximum) {
                return parsed;
            }
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                    property + " must be between " + minimum + " and " + maximum + ".", e);
        }
        throw new IllegalArgumentException(
                property + " must be between " + minimum + " and " + maximum + ".");
    }

    private static void accrueMonthlyInterest(Map<String, Account> accounts) {
        YearMonth lastCompletedMonth = YearMonth.now().minusMonths(1);
        double monthlyRate = Math.pow(1.0 + SAVINGS_APY, 1.0 / 12.0) - 1.0;
        for (Account account : accounts.values()) {
            while (account.lastInterestMonth.isBefore(lastCompletedMonth)) {
                account.lastInterestMonth = account.lastInterestMonth.plusMonths(1);
                if (account.accountType == AccountType.SAVINGS
                        && account.status != AccountStatus.CLOSED) {
                    double interest = roundMoney(account.balance * monthlyRate);
                    if (interest > 0 && Double.isFinite(account.balance + interest)) {
                        account.balance += interest;
                        account.recordTransaction("Interest", interest,
                                String.format(Locale.ROOT,
                                        "Monthly interest at %.2f%% APY for ",
                                        SAVINGS_APY * 100)
                                        + account.lastInterestMonth);
                    }
                }
            }
        }
    }

    private static double calculateMonthlyPayment(double principal, double annualRate,
                                                  int termMonths) {
        double monthlyRate = annualRate / 12.0;
        if (monthlyRate == 0) {
            return roundMoney(principal / termMonths);
        }
        double factor = Math.pow(1.0 + monthlyRate, termMonths);
        return roundMoney(principal * monthlyRate * factor / (factor - 1.0));
    }

    private static Loan createLoan(Account account, double principal, int termMonths) {
        principal = roundMoney(principal);
        if (account.status != AccountStatus.ACTIVE
                || !Double.isFinite(principal) || principal <= 0 || principal > 1_000_000_000
                || termMonths < 1 || termMonths > 60
                || !Double.isFinite(account.balance + principal)) {
            return null;
        }

        termMonths = Math.min(termMonths, (int) Math.floor(principal * 100.0));
        String loanId = UUID.randomUUID().toString();
        double paymentAmount = calculateMonthlyPayment(principal, LOAN_APR, termMonths);
        if (!Double.isFinite(paymentAmount) || paymentAmount <= 0) {
            return null;
        }

        Loan loan = new Loan(loanId, account.accountNumber, principal, LOAN_APR,
                termMonths, paymentAmount, principal);
        LocalDate firstDueDate = LocalDate.now().plusMonths(1);
        double remaining = principal;
        for (int i = 1; i <= termMonths; i++) {
            double interest = roundMoney(remaining * LOAN_APR / 12.0);
            double payment = i == termMonths
                    ? roundMoney(remaining + interest)
                    : paymentAmount;
            double principalPayment = roundMoney(payment - interest);
            if (principalPayment <= 0 || principalPayment > remaining) {
                principalPayment = remaining;
                payment = roundMoney(principalPayment + interest);
            }
            loan.payments.add(new LoanPayment(i, firstDueDate.plusMonths(i - 1),
                    payment, principalPayment, interest, false));
            remaining = roundMoney(remaining - principalPayment);
        }
        account.balance += principal;
        account.recordTransaction("Loan disbursement", principal,
                String.format(Locale.ROOT, "Loan %s at %.2f%% APR",
                        loanId, LOAN_APR * 100));
        return loan;
    }

    private static void processDueLoanPayments(Map<String, Account> accounts,
                                               Map<String, Loan> loans) {
        LocalDate today = LocalDate.now();
        for (Loan loan : loans.values()) {
            Account account = accounts.get(loan.accountNumber);
            if (account == null) {
                continue;
            }
            for (LoanPayment payment : loan.payments) {
                if (payment.paid && !loan.payments.isEmpty()) {
                    continue;
                }
                if (payment.dueDate.isAfter(today)) {
                    break;
                }
                if (account.status != AccountStatus.ACTIVE
                        || account.balance < payment.amount) {
                    break;
                }

                account.balance = roundMoney(account.balance - payment.amount);
                account.recordTransaction("Loan repayment", payment.amount,
                        "Loan " + loan.loanId + ", installment " + payment.paymentNumber
                                + " (principal " + String.format(Locale.ROOT, "%.2f",
                                payment.principal) + ", interest "
                                + String.format(Locale.ROOT, "%.2f", payment.interest) + ")");
                loan.outstandingBalance = roundMoney(
                        Math.max(0, loan.outstandingBalance - payment.principal));
                payment.paid = true;
            }
        }
    }

    private static void processDueTransfers(Map<String, Account> accounts,
                                            Map<String, ScheduledTransfer> scheduledTransfers) {
        LocalDate today = LocalDate.now();
        for (ScheduledTransfer transfer : scheduledTransfers.values()) {
            if (!transfer.active || transfer.nextDueDate.isAfter(today)) {
                continue;
            }
            Account sender = accounts.get(transfer.fromAccount);
            Account recipient = accounts.get(transfer.toAccount);
            if (sender == null || recipient == null
                    || !sender.transfer(recipient, transfer.amount)) {
                continue;
            }
            int senderIndex = sender.transactionHistory.size() - 1;
            int recipientIndex = recipient.transactionHistory.size() - 1;
            sender.transactionHistory.set(senderIndex, new Transaction(
                    LocalDateTime.now(), "Scheduled transfer sent", transfer.amount,
                    sender.balance, transfer.description + " to " + recipient.accountNumber));
            recipient.transactionHistory.set(recipientIndex, new Transaction(
                    LocalDateTime.now(), "Scheduled transfer received", transfer.amount,
                    recipient.balance, transfer.description + " from " + sender.accountNumber));

            if (transfer.frequencyMonths == 0) {
                transfer.active = false;
            } else {
                do {
                    transfer.nextDueDate = transfer.nextDueDate.plusMonths(
                            transfer.frequencyMonths);
                } while (!transfer.nextDueDate.isAfter(today));
            }
        }
    }

    private static void printLoanSchedules(User user, Map<String, Loan> loans) {
        boolean foundLoan = false;
        for (Loan loan : loans.values()) {
            if (!user.accountNumbers.contains(loan.accountNumber)) {
                continue;
            }
            foundLoan = true;
            System.out.printf("%nLoan %s | Principal %.2f | APR %.2f%% | Outstanding %.2f%n",
                    loan.loanId, loan.principal, loan.annualRate * 100,
                    loan.outstandingBalance);
            System.out.printf("%-8s %-12s %12s %12s %12s %s%n",
                    "Payment", "Due date", "Amount", "Principal", "Interest", "Status");
            for (LoanPayment payment : loan.payments) {
                System.out.printf("%-8d %-12s %12.2f %12.2f %12.2f %s%n",
                        payment.paymentNumber, payment.dueDate, payment.amount,
                        payment.principal, payment.interest,
                        payment.paid ? "Paid" : "Due");
            }
        }
        if (!foundLoan) {
            System.out.println("No loans found.");
        }
    }

    private static String csvCell(String value) {
        String leadingTrimmed = value.stripLeading();
        if (!leadingTrimmed.isEmpty()
                && "=+-@".indexOf(leadingTrimmed.charAt(0)) >= 0) {
            value = "'" + value;
        }
        String escaped = value.replace("\"", "\"\"");
        return "\"" + escaped + "\"";
    }

    private static void exportMonthlyStatement(Scanner scanner, Account account)
            throws IOException {
        YearMonth statementMonth;
        while (true) {
            String value = readRequiredInput(scanner, "Statement month (YYYY-MM): ", "Month");
            try {
                statementMonth = YearMonth.parse(value);
                break;
            } catch (DateTimeParseException e) {
                System.out.println("Enter a valid month in YYYY-MM format.");
            }
        }

        String defaultName = "statement-" + account.accountNumber + "-"
                + statementMonth + ".csv";
        System.out.print("CSV path [" + defaultName + "]: ");
        String requestedPath = scanner.nextLine().trim();
        Path outputPath = Paths.get(requestedPath.isEmpty() ? defaultName : requestedPath)
                .toAbsolutePath().normalize();

        exportMonthlyStatement(account, statementMonth, outputPath);
    }

    private static void exportMonthlyStatement(Account account, YearMonth statementMonth,
                                               Path outputPath) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(outputPath, StandardCharsets.UTF_8)) {
            writer.write("Account,Month,Date and time,Type,Amount,Balance after,Description");
            writer.newLine();
            for (Transaction transaction : account.transactionHistory) {
                if (YearMonth.from(transaction.timestamp).equals(statementMonth)) {
                    writer.write(csvCell(account.accountNumber));
                    writer.write("," + csvCell(statementMonth.toString()));
                    writer.write("," + csvCell(transaction.timestamp.toString()));
                    writer.write("," + csvCell(transaction.type));
                    writer.write("," + String.format(Locale.ROOT, "%.2f", transaction.amount));
                    writer.write("," + String.format(Locale.ROOT, "%.2f", transaction.balanceAfter));
                    writer.write("," + csvCell(transaction.description));
                    writer.newLine();
                }
            }
        }
        System.out.println("Monthly statement exported to " + outputPath);
    }

    private static void printTransactionHistory(Account account) {
        List<Transaction> history = account.getTransactionHistory();
        if (history.isEmpty()) {
            System.out.println("No transactions yet.");
            return;
        }

        System.out.printf("%-19s %-18s %12s %12s  %s%n",
                "Date and time", "Transaction", "Amount", "Balance", "Details");
        for (int i = history.size() - 1; i >= 0; i--) {
            Transaction transaction = history.get(i);
            System.out.printf("%-19s %-18s %12.2f %12.2f  %s%n",
                    transaction.getTimestamp().format(TRANSACTION_TIME_FORMAT),
                    transaction.getType(),
                    transaction.getAmount(),
                    transaction.getBalanceAfter(),
                    transaction.getDescription());
        }
    }

    private static void printAccounts(Map<String, Account> accounts) {
        System.out.printf("%-18s %-22s %-12s %-10s %12s%n",
                "Account number", "Owner", "Type", "Status", "Balance");
        for (Account account : accounts.values()) {
            System.out.printf("%-18s %-22s %-12s %-10s %12.2f%n",
                    account.getAccountNumber(),
                    account.getOwnerName(),
                    account.getAccountType().getDisplayName(),
                    account.status,
                    account.getBalance());
        }
    }

    private static Map<String, Account> getUserAccounts(
            User user, Map<String, Account> accounts) {
        Map<String, Account> userAccounts = new LinkedHashMap<>();
        for (String accountNumber : user.accountNumbers) {
            Account account = accounts.get(accountNumber);
            if (account != null) {
                userAccounts.put(accountNumber, account);
            }
        }
        return userAccounts;
    }

    private static Map<String, Account> getOpenUserAccounts(
            User user, Map<String, Account> accounts) {
        Map<String, Account> userAccounts = getUserAccounts(user, accounts);
        userAccounts.values().removeIf(account -> account.status == AccountStatus.CLOSED);
        return userAccounts;
    }

    private static String readRequiredInput(Scanner scanner, String prompt, String fieldName) {
        while (true) {
            System.out.print(prompt);
            String value = scanner.nextLine().trim();
            if (!value.isEmpty()) {
                return value;
            }
            System.out.println(fieldName + " cannot be empty.");
        }
    }

    private static double readAmount(Scanner scanner, String prompt, boolean allowZero) {
        while (true) {
            System.out.print(prompt);
            double amount;
            try {
                amount = Double.parseDouble(scanner.nextLine().trim());
            } catch (NumberFormatException e) {
                System.out.println("Please enter a valid number.");
                continue;
            }

            boolean hasAtMostTwoDecimals = Double.isFinite(amount)
                    && BigDecimal.valueOf(amount).stripTrailingZeros().scale() <= 2;
            if (hasAtMostTwoDecimals
                    && (allowZero ? amount >= 0 : amount > 0)) {
                return amount;
            }
            System.out.println(allowZero
                    ? "Enter a finite amount with at most two decimal places that is zero or greater."
                    : "Enter a finite amount with at most two decimal places that is greater than zero.");
        }
    }

    private static AccountType readAccountType(Scanner scanner) {
        while (true) {
            System.out.println("Choose account type: 1. Checking  2. Savings  3. Business");
            String choice = scanner.nextLine().trim();
            switch (choice) {
                case "1":
                    return AccountType.CHECKING;
                case "2":
                    return AccountType.SAVINGS;
                case "3":
                    return AccountType.BUSINESS;
                default:
                    System.out.println("Invalid account type. Choose 1, 2, or 3.");
            }
        }
    }

    private static Account readExistingAccount(Scanner scanner, Map<String, Account> accounts,
                                               String prompt, Account excludedAccount) {
        while (true) {
            String accountNumber = readRequiredInput(scanner, prompt, "Account number");
            Account account = accounts.get(accountNumber);
            if (account == null) {
                System.out.println("Account not found. Enter an existing account number.");
            } else if (account == excludedAccount) {
                System.out.println("Choose a different account.");
            } else {
                return account;
            }
        }
    }

    private static Account createAccount(Scanner scanner, Map<String, Account> accounts) {
        String accountNumber;
        while (true) {
            accountNumber = readRequiredInput(scanner, "Enter new account number: ", "Account number");
            if (!accounts.containsKey(accountNumber)) {
                break;
            }
            System.out.println("Account number is already in use.");
        }

        String ownerName = readRequiredInput(scanner, "Enter owner name: ", "Owner name");
        AccountType accountType = readAccountType(scanner);
        double initialBalance = readAmount(scanner, "Enter opening balance (0 or more): ", true);
        Account account = new Account(accountNumber, ownerName, initialBalance, accountType);
        accounts.put(accountNumber, account);
        return account;
    }

    private static void transferBetweenAccounts(Scanner scanner, User user,
                                                Map<String, User> users,
                                                Map<String, Account> accounts,
                                                Map<String, Loan> loans,
                                                Map<String, ScheduledTransfer> scheduledTransfers,
                                                BankingDatabase database) throws SQLException {
        if (user.role != Role.CUSTOMER) {
            System.out.println("Administrators cannot transfer funds.");
            return;
        }
        Map<String, Account> availableAccounts = new LinkedHashMap<>(accounts);
        availableAccounts.values().removeIf(
                account -> account.status != AccountStatus.ACTIVE);
        if (availableAccounts.size() < 2) {
            System.out.println("Create another account before making a transfer.");
            return;
        }

        Map<String, Account> userAccounts = getOpenUserAccounts(user, accounts);
        userAccounts.values().removeIf(account -> account.status != AccountStatus.ACTIVE);
        printAccounts(userAccounts);
        Account sender = readExistingAccount(
                scanner, userAccounts, "Enter sender account number: ", null);
        Account recipient = readExistingAccount(
                scanner, availableAccounts, "Enter recipient account number: ", sender);
        double amount = readAmount(scanner, "Enter amount to transfer: ", false);

        if (!sender.transfer(recipient, amount)) {
            System.out.println("Transfer failed. Ensure the sender has enough funds and the recipient balance stays in range.");
            return;
        }

        database.save(users, accounts, loans, scheduledTransfers);
        System.out.printf("Transfer successful. Your balance: %.2f%n", sender.getBalance());
    }

    private static void scheduleTransfer(Scanner scanner, Account sender,
                                         Map<String, Account> accounts,
                                         Map<String, Loan> loans,
                                         Map<String, ScheduledTransfer> scheduledTransfers,
                                         Map<String, User> users,
                                         BankingDatabase database) throws SQLException {
        if (sender.status != AccountStatus.ACTIVE) {
            System.out.println("Only active accounts can schedule transfers.");
            return;
        }
        Map<String, Account> recipients = new LinkedHashMap<>(accounts);
        recipients.values().removeIf(account -> account.accountNumber.equals(sender.accountNumber)
                || account.status != AccountStatus.ACTIVE);
        if (recipients.isEmpty()) {
            System.out.println("There are no other accounts to receive a transfer.");
            return;
        }
        printAccounts(recipients);
        Account recipient = readExistingAccount(
                scanner, recipients, "Recipient account number: ", null);
        double amount = readAmount(scanner, "Transfer amount: ", false);
        String description = readRequiredInput(
                scanner, "Payment description: ", "Description");
        LocalDate dueDate;
        while (true) {
            String value = readRequiredInput(scanner, "First payment date (YYYY-MM-DD): ", "Date");
            try {
                dueDate = LocalDate.parse(value);
                if (!dueDate.isBefore(LocalDate.now())) {
                    break;
                }
                System.out.println("Date must be today or later.");
            } catch (DateTimeParseException e) {
                System.out.println("Enter a valid date in YYYY-MM-DD format.");
            }
        }

        int frequencyMonths;
        while (true) {
            System.out.println("Frequency: 1. One time  2. Monthly");
            String choice = scanner.nextLine().trim();
            if (choice.equals("1")) {
                frequencyMonths = 0;
                break;
            }
            if (choice.equals("2")) {
                frequencyMonths = 1;
                break;
            }
            System.out.println("Choose 1 or 2.");
        }

        String transferId = UUID.randomUUID().toString();
        scheduledTransfers.put(transferId, new ScheduledTransfer(
                transferId, sender.accountNumber, recipient.accountNumber,
                amount, description, dueDate, frequencyMonths, true));
        database.save(users, accounts, loans, scheduledTransfers);
        System.out.println("Transfer scheduled. Due transfers are processed when the app starts.");
    }

    private static void manageScheduledTransfers(Scanner scanner, User user,
                                                 Map<String, Account> accounts,
                                                 Map<String, Loan> loans,
                                                 Map<String, ScheduledTransfer> scheduledTransfers,
                                                 Map<String, User> users,
                                                 BankingDatabase database) throws SQLException {
        List<ScheduledTransfer> userTransfers = scheduledTransfers.values().stream()
                .filter(transfer -> user.accountNumbers.contains(transfer.fromAccount))
                .toList();
        if (userTransfers.isEmpty()) {
            System.out.println("No scheduled transfers found.");
            return;
        }

        System.out.printf("%-38s %-18s %-18s %10s %-12s %-10s %s%n",
                "Transfer ID", "From", "To", "Amount", "Next due", "Frequency", "Status");
        for (ScheduledTransfer transfer : userTransfers) {
            System.out.printf("%-38s %-18s %-18s %10.2f %-12s %-10s %s%n",
                    transfer.transferId, transfer.fromAccount, transfer.toAccount,
                    transfer.amount, transfer.nextDueDate,
                    transfer.frequencyMonths == 0 ? "Once" : "Monthly",
                    transfer.active ? "Active" : "Complete");
        }

        String transferId = readRequiredInput(
                scanner, "Transfer ID to cancel (or 0 to return): ", "Transfer ID");
        if (transferId.equals("0")) {
            return;
        }
        ScheduledTransfer selected = scheduledTransfers.get(transferId);
        if (selected == null || !user.accountNumbers.contains(selected.fromAccount)
                || !selected.active) {
            System.out.println("Active scheduled transfer not found.");
            return;
        }
        selected.active = false;
        database.save(users, accounts, loans, scheduledTransfers);
        System.out.println("Scheduled transfer cancelled.");
    }

    private static void applyForLoan(Scanner scanner, Account account,
                                     Map<String, User> users,
                                     Map<String, Account> accounts,
                                     Map<String, Loan> loans,
                                     Map<String, ScheduledTransfer> scheduledTransfers,
                                     BankingDatabase database) throws SQLException {
        if (account.status != AccountStatus.ACTIVE) {
            System.out.println("Loans can only be issued to active accounts.");
            return;
        }

        double principal = readAmount(scanner, "Loan principal (maximum 1000000000): ", false);
        Loan loan = createLoan(account, principal, DEFAULT_LOAN_TERM_MONTHS);
        if (loan == null) {
            System.out.println("Loan could not be created. Check the amount and account balance range.");
            return;
        }
        loans.put(loan.loanId, loan);
        database.save(users, accounts, loans, scheduledTransfers);
        System.out.printf("Loan approved at demo APR %.2f%% for %d months. Monthly payment: %.2f%n",
                LOAN_APR * 100, loan.termMonths, loan.monthlyPayment);
        printLoanSchedulesForLoan(loan);
    }

    private static void printLoanSchedulesForLoan(Loan loan) {
        System.out.printf("%-8s %-12s %12s %12s %12s%n",
                "Payment", "Due date", "Amount", "Principal", "Interest");
        for (LoanPayment payment : loan.payments) {
            System.out.printf("%-8d %-12s %12.2f %12.2f %12.2f%n",
                    payment.paymentNumber, payment.dueDate, payment.amount,
                    payment.principal, payment.interest);
        }
    }

    private static void updateAccountStatus(Scanner scanner, User user, Account account,
                                            Map<String, Account> accounts,
                                            Map<String, Loan> loans,
                                            Map<String, ScheduledTransfer> scheduledTransfers,
                                            Map<String, User> users,
                                            BankingDatabase database) throws SQLException {
        if (account.status == AccountStatus.CLOSED) {
            System.out.println("Closed accounts cannot be changed.");
            return;
        }
        System.out.println("Account status: " + account.status);
        System.out.println("1. " + (account.status == AccountStatus.ACTIVE
                ? "Freeze account" : "Unfreeze account"));
        System.out.println("2. Close account");
        System.out.println("3. Cancel");
        String choice = readRequiredInput(scanner, "Choose an option: ", "Option");
        if (choice.equals("1")) {
            account.status = account.status == AccountStatus.ACTIVE
                    ? AccountStatus.FROZEN : AccountStatus.ACTIVE;
            database.save(users, accounts, loans, scheduledTransfers);
            System.out.println("Account status changed to " + account.status + ".");
            return;
        }
        if (!choice.equals("2")) {
            return;
        }

        boolean hasOutstandingLoan = loans.values().stream()
                .anyMatch(loan -> loan.accountNumber.equals(account.accountNumber)
                        && loan.outstandingBalance > 0);
        boolean hasScheduledPayment = scheduledTransfers.values().stream()
                .anyMatch(transfer -> transfer.active
                        && (transfer.fromAccount.equals(account.accountNumber)
                        || transfer.toAccount.equals(account.accountNumber)));
        if (account.balance != 0 || hasOutstandingLoan || hasScheduledPayment) {
            System.out.println("Close failed: account must have a zero balance, no outstanding loans, "
                    + "and no active scheduled transfers.");
            return;
        }

        account.status = AccountStatus.CLOSED;
        database.save(users, accounts, loans, scheduledTransfers);
        System.out.println("Account closed.");
        boolean hasOtherOpenAccount = user.accountNumbers.stream()
                .map(accounts::get)
                .anyMatch(other -> other != null && other != account
                        && other.status != AccountStatus.CLOSED);
        if (!hasOtherOpenAccount) {
            System.out.println("You have no other open accounts.");
        }
    }

    private static char[] readPassword(Scanner scanner, String prompt) {
        Console console = System.console();
        if (console != null) {
            char[] password = console.readPassword("%s", prompt);
            return password == null ? new char[0] : password;
        }

        System.out.print(prompt + " (input visible): ");
        return scanner.nextLine().toCharArray();
    }

    private static String readNewUsername(Scanner scanner, Map<String, User> users) {
        while (true) {
            String username = readRequiredInput(scanner, "Choose a username: ", "Username");
            if (!username.matches("[A-Za-z0-9._-]{3,32}")) {
                System.out.println("Use 3-32 letters, numbers, periods, underscores, or hyphens.");
                continue;
            }
            if (users.containsKey(username.toLowerCase(Locale.ROOT))) {
                System.out.println("Username is already taken.");
                continue;
            }
            return username;
        }
    }

    private static char[] readNewPassword(Scanner scanner) {
        while (true) {
            char[] password = readPassword(scanner, "Choose a password (8-128 characters):");
            if (password.length < 8 || password.length > 128) {
                Arrays.fill(password, '\0');
                System.out.println("Password must be between 8 and 128 characters.");
                continue;
            }

            char[] confirmation = readPassword(scanner, "Confirm password:");
            if (Arrays.equals(password, confirmation)) {
                Arrays.fill(confirmation, '\0');
                return password;
            }

            Arrays.fill(password, '\0');
            Arrays.fill(confirmation, '\0');
            System.out.println("Passwords do not match. Try again.");
        }
    }

    private static User registerUser(Scanner scanner, Map<String, User> users,
                                    Map<String, Account> accounts) {
        String username = readNewUsername(scanner, users);
        char[] password = readNewPassword(scanner);
        Role role = users.isEmpty() ? Role.ADMIN : Role.CUSTOMER;
        User user;
        try {
            user = new User(username, password, role);
        } finally {
            Arrays.fill(password, '\0');
        }

        if (role == Role.CUSTOMER) {
            System.out.println("Create your first account.");
            Account account = createAccount(scanner, accounts);
            user.addAccount(account);
        } else {
            System.out.println("The first registered user is the administrator.");
        }

        users.put(username.toLowerCase(Locale.ROOT), user);
        return user;
    }

    private static User loginUser(Scanner scanner, Map<String, User> users) {
        String username = readRequiredInput(scanner, "Username: ", "Username");
        User user = users.get(username.toLowerCase(Locale.ROOT));
        if (user != null) {
            long lockoutSeconds = user.getLockoutSecondsRemaining();
            if (lockoutSeconds > 0) {
                System.out.printf("Too many failed attempts. Try again in %d seconds.%n",
                        lockoutSeconds);
                return null;
            }
        }

        char[] password = readPassword(scanner, "Password:");
        boolean authenticated;
        try {
            authenticated = user != null && user.active && user.verifyPassword(password);
        } finally {
            Arrays.fill(password, '\0');
        }

        if (!authenticated) {
            if (user != null && user.recordFailedLogin()) {
                System.out.println("Too many failed attempts. Login locked for 30 seconds.");
            } else {
                System.out.println("Invalid username or password.");
            }
            return null;
        }

        user.recordSuccessfulLogin();
        System.out.println("Login successful.");
        return user;
    }

    private static void printUsers(Map<String, User> users) {
        System.out.printf("%-24s %-12s %s%n", "Username", "Role", "Status");
        for (User user : users.values()) {
            System.out.printf("%-24s %-12s %s%n",
                    user.username, user.role, user.active ? "Active" : "Suspended");
        }
    }

    private static void listUsersAndAccounts(Map<String, User> users,
                                             Map<String, Account> accounts) {
        printUsers(users);
        System.out.println("\nAccounts:");
        if (accounts.isEmpty()) {
            System.out.println("No accounts yet.");
        } else {
            printAccounts(accounts);
        }
    }

    private static User readCustomer(Scanner scanner, Map<String, User> users) {
        while (true) {
            String username = readRequiredInput(scanner, "Customer username: ", "Username");
            User user = users.get(username.toLowerCase(Locale.ROOT));
            if (user == null || user.role != Role.CUSTOMER) {
                System.out.println("Customer not found.");
            } else {
                return user;
            }
        }
    }

    private static void createAccountForCustomer(Scanner scanner, Map<String, User> users,
                                                 Map<String, Account> accounts,
                                                 Map<String, Loan> loans,
                                                 Map<String, ScheduledTransfer> scheduledTransfers,
                                                 BankingDatabase database) throws SQLException {
        printUsers(users);
        User customer = readCustomer(scanner, users);
        if (!customer.active) {
            System.out.println("Reactivate this customer before creating an account.");
            return;
        }
        Account account = createAccount(scanner, accounts);
        customer.addAccount(account);
        database.save(users, accounts, loans, scheduledTransfers);
        System.out.println("Account created.");
    }

    private static void updateCustomerStatus(Scanner scanner, Map<String, User> users,
                                             Map<String, Account> accounts,
                                             Map<String, Loan> loans,
                                             Map<String, ScheduledTransfer> scheduledTransfers,
                                             BankingDatabase database) throws SQLException {
        printUsers(users);
        User customer = readCustomer(scanner, users);
        while (true) {
            System.out.println("1. Suspend customer");
            System.out.println("2. Reactivate customer");
            String choice = readRequiredInput(scanner, "Choose an option: ", "Option");
            if (choice.equals("1")) {
                customer.active = false;
                database.save(users, accounts, loans, scheduledTransfers);
                System.out.println("Customer suspended.");
                return;
            }
            if (choice.equals("2")) {
                customer.active = true;
                customer.recordSuccessfulLogin();
                database.save(users, accounts, loans, scheduledTransfers);
                System.out.println("Customer reactivated.");
                return;
            }
            System.out.println("Invalid option. Choose 1 or 2.");
        }
    }

    private static void runAdminSession(Scanner scanner, User user,
                                        Map<String, User> users,
                                        Map<String, Account> accounts,
                                        Map<String, Loan> loans,
                                        Map<String, ScheduledTransfer> scheduledTransfers,
                                        BankingDatabase database) throws SQLException {
        if (user.role != Role.ADMIN) {
            return;
        }

        System.out.println("Welcome, " + user.username + "! (Administrator)");
        boolean running = true;
        while (running) {
            System.out.println("\n1. List users and accounts");
            System.out.println("2. Create account for a customer");
            System.out.println("3. Suspend or reactivate a customer");
            System.out.println("4. Log out");
            System.out.print("Choose an option: ");
            String choice = scanner.nextLine().trim();

            switch (choice) {
                case "1":
                    listUsersAndAccounts(users, accounts);
                    break;
                case "2":
                    createAccountForCustomer(scanner, users, accounts, loans,
                            scheduledTransfers, database);
                    break;
                case "3":
                    updateCustomerStatus(scanner, users, accounts, loans,
                            scheduledTransfers, database);
                    break;
                case "4":
                    running = false;
                    System.out.println("Logged out.");
                    break;
                default:
                    System.out.println("Invalid option. Choose 1, 2, 3, or 4.");
            }
        }
    }

    private static void runCustomerSession(Scanner scanner, User user,
                                          Map<String, User> users,
                                          Map<String, Account> accounts,
                                          Map<String, Loan> loans,
                                          Map<String, ScheduledTransfer> scheduledTransfers,
                                          BankingDatabase database) throws SQLException {
        if (user.role != Role.CUSTOMER) {
            return;
        }
        Map<String, Account> userAccounts = getOpenUserAccounts(user, accounts);
        if (userAccounts.isEmpty()) {
            System.out.println("No open account is assigned to this customer.");
            return;
        }
        Account activeAccount = userAccounts.values().iterator().next();
        System.out.println("Welcome, " + user.username + "! ("
                + activeAccount.getAccountType().getDisplayName() + " account)");
        boolean running = true;

        while (running) {
            System.out.printf("%nActive account: %s (%s, %s)%n",
                    activeAccount.getAccountNumber(),
                    activeAccount.getAccountType().getDisplayName(),
                    activeAccount.status);
            System.out.println("\n1. View balance");
            System.out.println("2. Deposit");
            System.out.println("3. Withdraw");
            System.out.println("4. View transaction history");
            System.out.println("5. Create account");
            System.out.println("6. Transfer between accounts");
            System.out.println("7. Switch active account");
            System.out.println("8. Apply for a demo loan");
            System.out.println("9. View loan repayment schedules");
            System.out.println("10. Schedule a transfer");
            System.out.println("11. Freeze, unfreeze, or close this account");
            System.out.println("12. Export monthly statement (CSV)");
            System.out.println("13. View or cancel scheduled transfers");
            System.out.println("14. Log out");
            System.out.print("Choose an option: ");

            String choice = scanner.nextLine().trim();
            switch (choice) {
                case "1":
                    System.out.printf("Current balance: %.2f%n", activeAccount.getBalance());
                    break;
                case "2":
                case "3":
                    double amount = readAmount(scanner, "Enter amount: ", false);
                    boolean successful;
                    if (choice.equals("2")) {
                        successful = activeAccount.deposit(amount);
                        if (!successful) {
                            System.out.println(activeAccount.status != AccountStatus.ACTIVE
                                    ? "Deposit failed. The account is not active."
                                    : "Deposit failed. The resulting balance would be out of range.");
                        }
                    } else {
                        successful = activeAccount.withdraw(amount);
                        if (!successful) {
                            System.out.println(activeAccount.status != AccountStatus.ACTIVE
                                    ? "Withdrawal failed. The account is not active."
                                    : "Withdrawal failed. Insufficient funds.");
                        }
                    }
                    if (successful) {
                        database.save(users, accounts, loans, scheduledTransfers);
                        System.out.println(choice.equals("2")
                                ? "Deposit successful."
                                : "Withdrawal successful.");
                        System.out.printf("Current balance: %.2f%n", activeAccount.getBalance());
                    }
                    break;
                case "4":
                    printTransactionHistory(activeAccount);
                    break;
                case "5":
                    Account newAccount = createAccount(scanner, accounts);
                    user.addAccount(newAccount);
                    database.save(users, accounts, loans, scheduledTransfers);
                    System.out.println("Account created.");
                    break;
                case "6":
                    transferBetweenAccounts(scanner, user, users, accounts,
                            loans, scheduledTransfers, database);
                    break;
                case "7":
                    userAccounts = getOpenUserAccounts(user, accounts);
                    printAccounts(userAccounts);
                    Account selectedAccount = readExistingAccount(
                            scanner, userAccounts, "Enter account number to switch to: ", null);
                    if (selectedAccount.status == AccountStatus.CLOSED) {
                        System.out.println("Closed accounts cannot be selected.");
                    } else {
                        activeAccount = selectedAccount;
                        System.out.println("Active account changed.");
                    }
                    break;
                case "8":
                    applyForLoan(scanner, activeAccount, users, accounts,
                            loans, scheduledTransfers, database);
                    break;
                case "9":
                    printLoanSchedules(user, loans);
                    break;
                case "10":
                    scheduleTransfer(scanner, activeAccount, accounts, loans,
                            scheduledTransfers, users, database);
                    break;
                case "11":
                    updateAccountStatus(scanner, user, activeAccount, accounts, loans,
                            scheduledTransfers, users, database);
                    if (activeAccount.status == AccountStatus.CLOSED) {
                        Account nextAccount = getUserAccounts(user, accounts).values().stream()
                                .filter(candidate -> candidate.status != AccountStatus.CLOSED)
                                .findFirst().orElse(null);
                        if (nextAccount == null) {
                            running = false;
                            System.out.println("No open accounts remain. Logging out.");
                        } else {
                            activeAccount = nextAccount;
                        }
                    }
                    break;
                case "12":
                    try {
                        exportMonthlyStatement(scanner, activeAccount);
                    } catch (IOException | InvalidPathException e) {
                        System.out.println("Statement export failed: " + e.getMessage());
                    }
                    break;
                case "13":
                    manageScheduledTransfers(scanner, user, accounts, loans,
                            scheduledTransfers, users, database);
                    break;
                case "14":
                    running = false;
                    System.out.println("Logged out.");
                    break;
                default:
                    System.out.println("Invalid option. Choose 1 through 14.");
            }
        }
    }

    private static void runUserSession(Scanner scanner, User user,
                                       Map<String, User> users,
                                       Map<String, Account> accounts,
                                       Map<String, Loan> loans,
                                       Map<String, ScheduledTransfer> scheduledTransfers,
                                       BankingDatabase database) throws SQLException {
        if (user.role == Role.ADMIN) {
            runAdminSession(scanner, user, users, accounts, loans, scheduledTransfers, database);
        } else {
            runCustomerSession(scanner, user, users, accounts, loans,
                    scheduledTransfers, database);
        }
    }

    private static final class BankingDatabase implements AutoCloseable {
        private final Connection connection;

        private BankingDatabase(String path) throws SQLException {
            connection = DriverManager.getConnection("jdbc:sqlite:" + path);
            try (Statement statement = connection.createStatement()) {
                statement.execute("PRAGMA foreign_keys = ON");
                statement.execute("PRAGMA busy_timeout = 5000");
                statement.execute("PRAGMA journal_mode = WAL");
                statement.execute("PRAGMA synchronous = FULL");
                int schemaVersion;
                try (ResultSet version = statement.executeQuery("PRAGMA user_version")) {
                    schemaVersion = version.next() ? version.getInt(1) : 0;
                }
                if (schemaVersion > DATABASE_SCHEMA_VERSION) {
                    throw new SQLException("Database schema is newer than this application supports.");
                }
                statement.execute("CREATE TABLE IF NOT EXISTS users ("
                        + "username TEXT PRIMARY KEY COLLATE NOCASE,"
                        + "role TEXT NOT NULL CHECK(role IN ('ADMIN', 'CUSTOMER')),"
                        + "password_salt BLOB NOT NULL,"
                        + "password_hash BLOB NOT NULL,"
                        + "active INTEGER NOT NULL CHECK(active IN (0, 1)),"
                        + "failed_login_attempts INTEGER NOT NULL CHECK(failed_login_attempts >= 0),"
                        + "locked_until_epoch_ms INTEGER NOT NULL)");
                statement.execute("CREATE TABLE IF NOT EXISTS accounts ("
                        + "account_number TEXT PRIMARY KEY,"
                        + "owner_name TEXT NOT NULL,"
                        + "account_type TEXT NOT NULL CHECK(account_type IN ('CHECKING', 'SAVINGS', 'BUSINESS')),"
                        + "balance REAL NOT NULL CHECK(balance >= 0),"
                        + "status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'FROZEN', 'CLOSED')),"
                        + "last_interest_month TEXT NOT NULL DEFAULT '1970-01')");
                if (!hasColumn("accounts", "status")) {
                    statement.execute("ALTER TABLE accounts ADD COLUMN status TEXT NOT NULL "
                            + "DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'FROZEN', 'CLOSED'))");
                }
                if (!hasColumn("accounts", "last_interest_month")) {
                    statement.execute("ALTER TABLE accounts ADD COLUMN last_interest_month TEXT "
                            + "NOT NULL DEFAULT '1970-01'");
                    statement.execute("UPDATE accounts SET last_interest_month = '"
                            + YearMonth.now() + "'");
                }
                statement.execute("CREATE TABLE IF NOT EXISTS user_accounts ("
                        + "username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,"
                        + "account_number TEXT NOT NULL UNIQUE REFERENCES accounts(account_number) ON DELETE CASCADE,"
                        + "PRIMARY KEY(username, account_number))");
                statement.execute("CREATE TABLE IF NOT EXISTS transactions ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                        + "account_number TEXT NOT NULL REFERENCES accounts(account_number) ON DELETE CASCADE,"
                        + "occurred_at TEXT NOT NULL,"
                        + "type TEXT NOT NULL,"
                        + "amount REAL NOT NULL CHECK(amount > 0),"
                        + "balance_after REAL NOT NULL CHECK(balance_after >= 0),"
                        + "description TEXT NOT NULL)");
                statement.execute("CREATE TABLE IF NOT EXISTS loans ("
                        + "loan_id TEXT PRIMARY KEY,"
                        + "account_number TEXT NOT NULL REFERENCES accounts(account_number),"
                        + "principal REAL NOT NULL CHECK(principal > 0),"
                        + "annual_rate REAL NOT NULL CHECK(annual_rate >= 0),"
                        + "term_months INTEGER NOT NULL CHECK(term_months > 0),"
                        + "monthly_payment REAL NOT NULL CHECK(monthly_payment > 0),"
                        + "outstanding_balance REAL NOT NULL CHECK(outstanding_balance >= 0))");
                statement.execute("CREATE TABLE IF NOT EXISTS loan_payments ("
                        + "loan_id TEXT NOT NULL REFERENCES loans(loan_id) ON DELETE CASCADE,"
                        + "payment_number INTEGER NOT NULL,"
                        + "due_date TEXT NOT NULL,"
                        + "amount REAL NOT NULL CHECK(amount > 0),"
                        + "principal REAL NOT NULL CHECK(principal > 0),"
                        + "interest REAL NOT NULL CHECK(interest >= 0),"
                        + "paid INTEGER NOT NULL CHECK(paid IN (0, 1)),"
                        + "PRIMARY KEY(loan_id, payment_number))");
                statement.execute("CREATE TABLE IF NOT EXISTS scheduled_transfers ("
                        + "transfer_id TEXT PRIMARY KEY,"
                        + "from_account TEXT NOT NULL REFERENCES accounts(account_number),"
                        + "to_account TEXT NOT NULL REFERENCES accounts(account_number),"
                        + "amount REAL NOT NULL CHECK(amount > 0),"
                        + "description TEXT NOT NULL,"
                        + "next_due_date TEXT NOT NULL,"
                        + "frequency_months INTEGER NOT NULL CHECK(frequency_months >= 0),"
                        + "active INTEGER NOT NULL CHECK(active IN (0, 1)))");
                statement.execute("PRAGMA user_version = " + DATABASE_SCHEMA_VERSION);
            }
        }

        private static final class BankingWindow {
            private final JFrame frame = new JFrame("Banking System");
            private final CardLayout cardLayout = new CardLayout();
            private final JPanel root = new JPanel(cardLayout);
            private final BankingDatabase database;
            private final Map<String, User> users = new LinkedHashMap<>();
            private final Map<String, Account> accounts = new LinkedHashMap<>();
            private final Map<String, Loan> loans = new LinkedHashMap<>();
            private final Map<String, ScheduledTransfer> scheduledTransfers = new LinkedHashMap<>();
            private User currentUser;
            private Account activeAccount;
            private JComboBox<Account> accountPicker;
            private JLabel balanceLabel;
            private JTable transactionTable;
            private JTable loanTable;
            private JTable scheduledTable;
            private BalanceChart balanceChart;
            private SpendingChart spendingChart;

            private BankingWindow() throws SQLException {
                database = new BankingDatabase(DATABASE_PATH);
                database.load(users, accounts, loans, scheduledTransfers);
                accrueMonthlyInterest(accounts);
                processDueLoanPayments(accounts, loans);
                processDueTransfers(accounts, scheduledTransfers);
                database.save(users, accounts, loans, scheduledTransfers);

                frame.setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
                frame.setMinimumSize(new Dimension(980, 680));
                frame.setSize(1180, 780);
                frame.setLocationRelativeTo(null);
                frame.addWindowListener(new WindowAdapter() {
                    @Override
                    public void windowClosing(WindowEvent event) {
                        closeWindow();
                    }
                });
                frame.setContentPane(root);
                root.add(buildLoginPanel(), "login");
                cardLayout.show(root, "login");
            }

            private void show() {
                frame.setVisible(true);
            }

            private void closeWindow() {
                try {
                    database.close();
                    frame.dispose();
                } catch (SQLException e) {
                    JOptionPane.showMessageDialog(frame,
                            "Could not close the local database: " + e.getMessage(),
                            "Database error", JOptionPane.ERROR_MESSAGE);
                }
            }

            private JPanel buildLoginPanel() {
                JPanel page = new JPanel(new GridBagLayout());
                JPanel form = new JPanel(new GridLayout(0, 1, 8, 8));
                form.setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(new Color(220, 226, 232)),
                        BorderFactory.createEmptyBorder(28, 32, 28, 32)));
                form.setPreferredSize(new Dimension(390, 350));

                JLabel title = new JLabel("Welcome to Banking System", SwingConstants.CENTER);
                title.setFont(title.getFont().deriveFont(Font.BOLD, 22f));
                JLabel subtitle = new JLabel("Local demo • Data stored in SQLite", SwingConstants.CENTER);
                JTextField usernameField = new JTextField();
                JPasswordField passwordField = new JPasswordField();
                JButton loginButton = new JButton("Log in");
                JButton registerButton = new JButton("Create an account");
                form.add(title);
                form.add(subtitle);
                form.add(new JLabel("Username"));
                form.add(usernameField);
                form.add(new JLabel("Password"));
                form.add(passwordField);
                form.add(loginButton);
                form.add(registerButton);
                loginButton.addActionListener(event ->
                        authenticate(usernameField.getText(), passwordField.getPassword()));
                passwordField.addActionListener(event ->
                        authenticate(usernameField.getText(), passwordField.getPassword()));
                registerButton.addActionListener(event -> registerFromDialog());
                page.add(form);
                return page;
            }

            private void authenticate(String usernameInput, char[] password) {
                String username = usernameInput.trim();
                User user = users.get(username.toLowerCase(Locale.ROOT));
                try {
                    if (user != null && user.getLockoutSecondsRemaining() > 0) {
                        JOptionPane.showMessageDialog(frame,
                                "Too many failed attempts. Try again in "
                                        + user.getLockoutSecondsRemaining() + " seconds.",
                                "Login locked", JOptionPane.WARNING_MESSAGE);
                        return;
                    }

                    boolean valid = user != null && user.active && user.verifyPassword(password);
                    if (valid) {
                        user.recordSuccessfulLogin();
                        currentUser = user;
                        database.save(users, accounts, loans, scheduledTransfers);
                        showDashboard();
                        return;
                    }
                    boolean locked = user != null && user.recordFailedLogin();
                    database.save(users, accounts, loans, scheduledTransfers);
                    JOptionPane.showMessageDialog(frame,
                            locked ? "Too many failed attempts. Login locked for 30 seconds."
                                    : "Invalid username or password.",
                            "Login failed", JOptionPane.ERROR_MESSAGE);
                } catch (SQLException e) {
                    showDatabaseError(e);
                } finally {
                    Arrays.fill(password, '\0');
                }
            }

            private void registerFromDialog() {
                JTextField usernameField = new JTextField();
                JPasswordField passwordField = new JPasswordField();
                JPasswordField confirmField = new JPasswordField();
                JPanel form = new JPanel(new GridLayout(0, 1, 6, 6));
                form.add(new JLabel("Username (3-32 letters, numbers, . _ -)"));
                form.add(usernameField);
                form.add(new JLabel("Password (8-128 characters)"));
                form.add(passwordField);
                form.add(new JLabel("Confirm password"));
                form.add(confirmField);

                if (JOptionPane.showConfirmDialog(frame, form, "Create an account",
                        JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
                        != JOptionPane.OK_OPTION) {
                    return;
                }

                String username = usernameField.getText().trim();
                char[] password = passwordField.getPassword();
                char[] confirmation = confirmField.getPassword();
                try {
                    String key = username.toLowerCase(Locale.ROOT);
                    if (!username.matches("[A-Za-z0-9._-]{3,32}")) {
                        showError("Use 3-32 letters, numbers, periods, underscores, or hyphens.");
                        return;
                    }
                    if (users.containsKey(key)) {
                        showError("That username is already in use.");
                        return;
                    }
                    if (password.length < 8 || password.length > 128) {
                        showError("Password must be between 8 and 128 characters.");
                        return;
                    }
                    if (!Arrays.equals(password, confirmation)) {
                        showError("Passwords do not match.");
                        return;
                    }

                    Role role = users.isEmpty() ? Role.ADMIN : Role.CUSTOMER;
                    User user = new User(username, password, role);
                    Account firstAccount = role == Role.CUSTOMER
                            ? promptCreateAccount(null) : null;
                    if (role == Role.CUSTOMER && firstAccount == null) {
                        return;
                    }
                    if (firstAccount != null) {
                        accounts.put(firstAccount.accountNumber, firstAccount);
                        user.addAccount(firstAccount);
                    }
                    users.put(key, user);
                    database.save(users, accounts, loans, scheduledTransfers);
                    currentUser = user;
                    showDashboard();
                } catch (SQLException e) {
                    showDatabaseError(e);
                } finally {
                    Arrays.fill(password, '\0');
                    Arrays.fill(confirmation, '\0');
                }
            }

            private Account promptCreateAccount(String defaultOwner) {
                JTextField numberField = new JTextField();
                JTextField ownerField = new JTextField(
                        defaultOwner == null ? "" : defaultOwner);
                JTextField balanceField = new JTextField("0.00");
                JComboBox<AccountType> typeField = new JComboBox<>(AccountType.values());
                JPanel form = new JPanel(new GridLayout(0, 1, 6, 6));
                form.add(new JLabel("Account number"));
                form.add(numberField);
                form.add(new JLabel("Owner name"));
                form.add(ownerField);
                form.add(new JLabel("Account type"));
                form.add(typeField);
                form.add(new JLabel("Opening balance"));
                form.add(balanceField);

                while (JOptionPane.showConfirmDialog(frame, form, "Create account",
                        JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
                        == JOptionPane.OK_OPTION) {
                    String number = numberField.getText().trim();
                    String owner = ownerField.getText().trim();
                    Double openingBalance = parseMoney(balanceField.getText(), true);
                    if (number.isEmpty() || owner.isEmpty()) {
                        showError("Account number and owner name are required.");
                    } else if (accounts.containsKey(number)) {
                        showError("That account number is already in use.");
                    } else if (openingBalance == null) {
                        showError("Enter a non-negative amount with at most two decimal places.");
                    } else {
                        return new Account(number, owner, openingBalance,
                                (AccountType) typeField.getSelectedItem());
                    }
                }
                return null;
            }

            private static Double parseMoney(String text, boolean allowZero) {
                try {
                    double amount = Double.parseDouble(text.trim());
                    boolean cents = Double.isFinite(amount)
                            && BigDecimal.valueOf(amount).stripTrailingZeros().scale() <= 2;
                    if (cents && (allowZero ? amount >= 0 : amount > 0)) {
                        return amount;
                    }
                } catch (NumberFormatException ignored) {
                    return null;
                }
                return null;
            }

            private void showDashboard() {
                root.removeAll();
                root.add(currentUser.role == Role.ADMIN
                        ? buildAdminDashboard() : buildCustomerDashboard(), "dashboard");
                cardLayout.show(root, "dashboard");
                root.revalidate();
                root.repaint();
            }

            private JPanel pageWithHeader(String title) {
                JPanel page = new JPanel(new BorderLayout(12, 12));
                page.setBorder(BorderFactory.createEmptyBorder(16, 18, 18, 18));
                JPanel header = new JPanel(new BorderLayout());
                JLabel heading = new JLabel(title);
                heading.setFont(heading.getFont().deriveFont(Font.BOLD, 21f));
                JButton logout = new JButton("Log out");
                logout.addActionListener(event -> {
                    currentUser = null;
                    activeAccount = null;
                    root.removeAll();
                    root.add(buildLoginPanel(), "login");
                    cardLayout.show(root, "login");
                });
                header.add(heading, BorderLayout.WEST);
                header.add(logout, BorderLayout.EAST);
                page.add(header, BorderLayout.NORTH);
                return page;
            }

            private JPanel buildCustomerDashboard() {
                JPanel page = pageWithHeader("Customer dashboard");
                Map<String, Account> customerAccounts = getOpenUserAccounts(currentUser, accounts);
                if (customerAccounts.isEmpty()) {
                    page.add(new JLabel("No open accounts are linked to this customer.",
                            SwingConstants.CENTER), BorderLayout.CENTER);
                    return page;
                }
                if (activeAccount == null || !customerAccounts.containsKey(activeAccount.accountNumber)) {
                    activeAccount = customerAccounts.values().iterator().next();
                }

                JPanel accountBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 4));
                accountPicker = new JComboBox<>(customerAccounts.values().toArray(new Account[0]));
                accountPicker.setRenderer(accountRenderer());
                accountPicker.setSelectedItem(activeAccount);
                balanceLabel = new JLabel();
                balanceLabel.setFont(balanceLabel.getFont().deriveFont(Font.BOLD, 18f));
                updateAccountHeader();
                accountPicker.addActionListener(event -> {
                    Account selected = (Account) accountPicker.getSelectedItem();
                    if (selected != null) {
                        activeAccount = selected;
                        updateAccountHeader();
                        refreshDataViews();
                    }
                });
                accountBar.add(new JLabel("Account"));
                accountBar.add(accountPicker);
                accountBar.add(balanceLabel);

                JTabbedPane tabs = new JTabbedPane();
                tabs.addTab("Overview", buildOverviewPanel());
                tabs.addTab("Transactions", buildTransactionsPanel());
                tabs.addTab("Insights", buildInsightsPanel());
                tabs.addTab("Loans", buildLoansPanel());
                tabs.addTab("Scheduled transfers", buildScheduledTransfersPanel());
                tabs.addTab("Statements", buildStatementsPanel());
                JPanel content = new JPanel(new BorderLayout(8, 8));
                content.add(accountBar, BorderLayout.NORTH);
                content.add(tabs, BorderLayout.CENTER);
                page.add(content, BorderLayout.CENTER);
                page.setPreferredSize(new Dimension(1100, 720));
                refreshDataViews();
                return page;
            }

            private ListCellRenderer<? super Account> accountRenderer() {
                return new DefaultListCellRenderer() {
                    @Override
                    public java.awt.Component getListCellRendererComponent(
                            javax.swing.JList<?> list, Object value, int index,
                            boolean isSelected, boolean cellHasFocus) {
                        JLabel label = (JLabel) super.getListCellRendererComponent(
                                list, value, index, isSelected, cellHasFocus);
                        if (value instanceof Account) {
                            Account account = (Account) value;
                            label.setText(account.accountNumber + "  •  "
                                    + account.accountType.getDisplayName() + "  •  "
                                    + account.status);
                        }
                        return label;
                    }
                };
            }

            private void updateAccountHeader() {
                if (activeAccount != null && balanceLabel != null) {
                    balanceLabel.setText(String.format(Locale.ROOT,
                            "Balance  %.2f   •   %s", activeAccount.balance, activeAccount.status));
                }
            }

            private JPanel buildOverviewPanel() {
                JPanel panel = new JPanel(new BorderLayout(12, 12));
                panel.setBorder(BorderFactory.createEmptyBorder(18, 8, 8, 8));
                JPanel balanceCard = new JPanel(new BorderLayout());
                balanceCard.setBackground(new Color(239, 246, 255));
                balanceCard.setBorder(BorderFactory.createEmptyBorder(18, 20, 18, 20));
                JLabel title = new JLabel("Available balance");
                JLabel value = new JLabel(String.format(Locale.ROOT, "%.2f", activeAccount.balance));
                value.setFont(value.getFont().deriveFont(Font.BOLD, 30f));
                balanceCard.add(title, BorderLayout.NORTH);
                balanceCard.add(value, BorderLayout.CENTER);

                JPanel actions = new JPanel(new GridLayout(0, 3, 10, 10));
                actions.add(button("Deposit", this::deposit));
                actions.add(button("Withdraw", this::withdraw));
                actions.add(button("Transfer", this::transfer));
                actions.add(button("Open another account", this::createCustomerAccount));
                actions.add(button("Freeze / close account", this::manageActiveAccount));
                actions.add(button("Apply for loan", this::applyForLoan));
                panel.add(balanceCard, BorderLayout.NORTH);
                panel.add(actions, BorderLayout.CENTER);
                return panel;
            }

            private JPanel buildTransactionsPanel() {
                transactionTable = createTable(new String[]{
                        "Date and time", "Type", "Amount", "Balance after", "Details"
                });
                JPanel panel = new JPanel(new BorderLayout(8, 8));
                panel.add(new JScrollPane(transactionTable), BorderLayout.CENTER);
                return panel;
            }

            private JPanel buildInsightsPanel() {
                JTabbedPane charts = new JTabbedPane();
                balanceChart = new BalanceChart();
                spendingChart = new SpendingChart();
                charts.addTab("Balance over time", balanceChart);
                charts.addTab("Spending by month", spendingChart);
                return wrap(charts);
            }

            private JPanel buildLoansPanel() {
                loanTable = createTable(new String[]{
                        "Loan", "Installment", "Due date", "Payment", "Principal",
                        "Interest", "Status"
                });
                JPanel panel = new JPanel(new BorderLayout(8, 8));
                panel.add(new JScrollPane(loanTable), BorderLayout.CENTER);
                panel.add(button("Apply for a demo loan", this::applyForLoan), BorderLayout.SOUTH);
                return panel;
            }

            private JPanel buildScheduledTransfersPanel() {
                scheduledTable = createTable(new String[]{
                        "Transfer ID", "From", "To", "Amount", "Next due", "Frequency", "Status"
                });
                JPanel panel = new JPanel(new BorderLayout(8, 8));
                panel.add(new JScrollPane(scheduledTable), BorderLayout.CENTER);
                JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
                actions.add(button("Schedule transfer", this::scheduleTransfer));
                actions.add(button("Cancel selected", this::cancelScheduledTransfer));
                panel.add(actions, BorderLayout.SOUTH);
                return panel;
            }

            private JPanel buildStatementsPanel() {
                JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 18));
                JTextField monthField = new JTextField(YearMonth.now().toString(), 10);
                JButton export = new JButton("Export monthly CSV");
                export.addActionListener(event -> runSafely(() -> {
                    YearMonth month;
                    try {
                        month = YearMonth.parse(monthField.getText().trim());
                    } catch (DateTimeParseException e) {
                        showError("Enter a month in YYYY-MM format.");
                        return;
                    }
                    JFileChooser chooser = new JFileChooser();
                    chooser.setSelectedFile(new java.io.File(
                            "statement-" + activeAccount.accountNumber + "-" + month + ".csv"));
                    if (chooser.showSaveDialog(frame) == JFileChooser.APPROVE_OPTION) {
                        exportMonthlyStatement(activeAccount, month,
                                chooser.getSelectedFile().toPath());
                        showInfo("Statement saved to " + chooser.getSelectedFile().getAbsolutePath());
                    }
                }));
                panel.add(new JLabel("Statement month (YYYY-MM)"));
                panel.add(monthField);
                panel.add(export);
                return panel;
            }

            private JPanel wrap(java.awt.Component component) {
                JPanel panel = new JPanel(new BorderLayout());
                panel.add(component, BorderLayout.CENTER);
                return panel;
            }

            private JButton button(String text, Runnable action) {
                JButton button = new JButton(text);
                button.addActionListener(event -> runSafely(action::run));
                return button;
            }

            private JTable createTable(String[] columns) {
                DefaultTableModel model = new DefaultTableModel(columns, 0) {
                    @Override
                    public boolean isCellEditable(int row, int column) {
                        return false;
                    }
                };
                JTable table = new JTable(model);
                table.setFillsViewportHeight(true);
                table.setRowHeight(24);
                return table;
            }

            private JPanel buildAdminDashboard() {
                JPanel page = pageWithHeader("Administrator dashboard");
                JTable userTable = createTable(new String[]{"Username", "Role", "Status"});
                JTable accountTable = createTable(new String[]{
                        "Account", "Owner", "Type", "Status", "Balance"
                });
                JPanel lists = new JPanel(new GridLayout(2, 1, 8, 8));
                lists.add(new JScrollPane(userTable));
                lists.add(new JScrollPane(accountTable));
                JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
                actions.add(button("Create customer account", this::adminCreateAccount));
                actions.add(button("Suspend / reactivate customer", this::adminToggleCustomer));
                refreshAdminTables(userTable, accountTable);
                page.add(lists, BorderLayout.CENTER);
                page.add(actions, BorderLayout.SOUTH);
                return page;
            }

            private void refreshAdminTables(JTable userTable, JTable accountTable) {
                DefaultTableModel usersModel = (DefaultTableModel) userTable.getModel();
                usersModel.setRowCount(0);
                for (User user : users.values()) {
                    usersModel.addRow(new Object[]{
                            user.username, user.role, user.active ? "Active" : "Suspended"
                    });
                }
                DefaultTableModel accountsModel = (DefaultTableModel) accountTable.getModel();
                accountsModel.setRowCount(0);
                for (Account account : accounts.values()) {
                    accountsModel.addRow(new Object[]{
                            account.accountNumber, account.ownerName,
                            account.accountType.getDisplayName(), account.status,
                            String.format(Locale.ROOT, "%.2f", account.balance)
                    });
                }
            }

            private void refreshDataViews() {
                if (activeAccount == null) {
                    return;
                }
                if (transactionTable != null) {
                    DefaultTableModel model = (DefaultTableModel) transactionTable.getModel();
                    model.setRowCount(0);
                    List<Transaction> history = new ArrayList<>(activeAccount.transactionHistory);
                    history.sort(Comparator.comparing(transaction -> transaction.timestamp));
                    for (Transaction transaction : history) {
                        model.addRow(new Object[]{
                                transaction.timestamp.format(TRANSACTION_TIME_FORMAT),
                                transaction.type,
                                String.format(Locale.ROOT, "%.2f", transaction.amount),
                                String.format(Locale.ROOT, "%.2f", transaction.balanceAfter),
                                transaction.description
                        });
                    }
                }
                if (loanTable != null) {
                    DefaultTableModel model = (DefaultTableModel) loanTable.getModel();
                    model.setRowCount(0);
                    for (Loan loan : loans.values()) {
                        if (!currentUser.accountNumbers.contains(loan.accountNumber)) {
                            continue;
                        }
                        for (LoanPayment payment : loan.payments) {
                            model.addRow(new Object[]{
                                    loan.loanId.substring(0, 8),
                                    payment.paymentNumber,
                                    payment.dueDate,
                                    String.format(Locale.ROOT, "%.2f", payment.amount),
                                    String.format(Locale.ROOT, "%.2f", payment.principal),
                                    String.format(Locale.ROOT, "%.2f", payment.interest),
                                    payment.paid ? "Paid" : "Due"
                            });
                        }
                    }
                }
                if (scheduledTable != null) {
                    DefaultTableModel model = (DefaultTableModel) scheduledTable.getModel();
                    model.setRowCount(0);
                    for (ScheduledTransfer transfer : scheduledTransfers.values()) {
                        if (currentUser.accountNumbers.contains(transfer.fromAccount)) {
                            model.addRow(new Object[]{
                                    transfer.transferId, transfer.fromAccount, transfer.toAccount,
                                    String.format(Locale.ROOT, "%.2f", transfer.amount),
                                    transfer.nextDueDate,
                                    transfer.frequencyMonths == 0 ? "One time" : "Monthly",
                                    transfer.active ? "Active" : "Complete"
                            });
                        }
                    }
                }
                if (balanceChart != null) {
                    balanceChart.setAccount(activeAccount);
                }
                if (spendingChart != null) {
                    spendingChart.setAccount(activeAccount);
                }
                updateAccountHeader();
            }

            private void refreshDashboard() {
                showDashboard();
            }

            private void deposit() {
                Double amount = promptAmount("Deposit amount", false);
                if (amount == null) {
                    return;
                }
                if (!activeAccount.deposit(amount)) {
                    showError(activeAccount.status != AccountStatus.ACTIVE
                            ? "This account is not active."
                            : "Deposit could not be completed.");
                    return;
                }
                persistAndRefresh("Deposit completed.");
            }

            private void withdraw() {
                Double amount = promptAmount("Withdrawal amount", false);
                if (amount == null) {
                    return;
                }
                if (!activeAccount.withdraw(amount)) {
                    showError(activeAccount.status != AccountStatus.ACTIVE
                            ? "This account is not active."
                            : "Insufficient funds.");
                    return;
                }
                persistAndRefresh("Withdrawal completed.");
            }

            private Double promptAmount(String title, boolean allowZero) {
                String value = JOptionPane.showInputDialog(frame, title + ":", "Amount",
                        JOptionPane.PLAIN_MESSAGE);
                if (value == null) {
                    return null;
                }
                Double amount = parseMoney(value, allowZero);
                if (amount == null) {
                    showError("Enter a valid amount with at most two decimal places.");
                }
                return amount;
            }

            private void transfer() {
                List<Account> recipients = accounts.values().stream()
                        .filter(account -> account != activeAccount
                                && account.status == AccountStatus.ACTIVE)
                        .toList();
                if (activeAccount.status != AccountStatus.ACTIVE) {
                    showError("Only active accounts can send transfers.");
                    return;
                }
                if (recipients.isEmpty()) {
                    showError("No other active account is available as a recipient.");
                    return;
                }
                JComboBox<Account> recipientPicker = new JComboBox<>(
                        recipients.toArray(new Account[0]));
                recipientPicker.setRenderer(accountRenderer());
                JTextField amountField = new JTextField();
                JPanel form = new JPanel(new GridLayout(0, 1, 6, 6));
                form.add(new JLabel("Recipient account"));
                form.add(recipientPicker);
                form.add(new JLabel("Amount"));
                form.add(amountField);
                if (JOptionPane.showConfirmDialog(frame, form, "Transfer funds",
                        JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
                    return;
                }
                Double amount = parseMoney(amountField.getText(), false);
                if (amount == null) {
                    showError("Enter a positive amount with at most two decimal places.");
                    return;
                }
                Account recipient = (Account) recipientPicker.getSelectedItem();
                if (recipient == null || !activeAccount.transfer(recipient, amount)) {
                    showError("Transfer failed. Check account status and available balance.");
                    return;
                }
                persistAndRefresh("Transfer completed.");
            }

            private void createCustomerAccount() {
                Account account = promptCreateAccount(currentUser.username);
                if (account == null) {
                    return;
                }
                accounts.put(account.accountNumber, account);
                currentUser.addAccount(account);
                persistAndRefresh("Account created.");
            }

            private void applyForLoan() {
                if (activeAccount.status != AccountStatus.ACTIVE) {
                    showError("Loans can only be issued to active accounts.");
                    return;
                }
                Double amount = promptAmount("Demo loan principal", false);
                if (amount == null) {
                    return;
                }
                Loan loan = createLoan(activeAccount, amount, DEFAULT_LOAN_TERM_MONTHS);
                if (loan == null) {
                    showError("Loan could not be created. Check the amount and account balance range.");
                    return;
                }
                loans.put(loan.loanId, loan);
                persistAndRefresh(String.format(Locale.ROOT,
                        "Demo loan approved at %.2f%% APR. Monthly payment: %.2f",
                        loan.annualRate * 100, loan.monthlyPayment));
            }

            private void manageActiveAccount() {
                if (activeAccount.status == AccountStatus.CLOSED) {
                    showError("Closed accounts cannot be changed.");
                    return;
                }
                Object[] choices = activeAccount.status == AccountStatus.ACTIVE
                        ? new Object[]{"Freeze account", "Close account", "Cancel"}
                        : new Object[]{"Unfreeze account", "Close account", "Cancel"};
                int choice = JOptionPane.showOptionDialog(frame,
                        "Current status: " + activeAccount.status,
                        "Account controls", JOptionPane.DEFAULT_OPTION,
                        JOptionPane.QUESTION_MESSAGE, null, choices, choices[0]);
                if (choice == 0) {
                    activeAccount.status = activeAccount.status == AccountStatus.ACTIVE
                            ? AccountStatus.FROZEN : AccountStatus.ACTIVE;
                    persistAndRefresh("Account status changed to " + activeAccount.status + ".");
                    return;
                }
                if (choice != 1) {
                    return;
                }
                boolean outstandingLoan = loans.values().stream()
                        .anyMatch(loan -> loan.accountNumber.equals(activeAccount.accountNumber)
                                && loan.outstandingBalance > 0);
                boolean scheduled = scheduledTransfers.values().stream()
                        .anyMatch(transfer -> transfer.active
                                && (transfer.fromAccount.equals(activeAccount.accountNumber)
                                || transfer.toAccount.equals(activeAccount.accountNumber)));
                if (activeAccount.balance != 0 || outstandingLoan || scheduled) {
                    showError("To close, the account needs a zero balance, no outstanding loans, "
                            + "and no active scheduled transfers.");
                    return;
                }
                activeAccount.status = AccountStatus.CLOSED;
                persistAndRefresh("Account closed.");
            }

            private void scheduleTransfer() {
                if (activeAccount.status != AccountStatus.ACTIVE) {
                    showError("Only active accounts can schedule transfers.");
                    return;
                }
                List<Account> recipients = accounts.values().stream()
                        .filter(account -> account != activeAccount
                                && account.status == AccountStatus.ACTIVE)
                        .toList();
                if (recipients.isEmpty()) {
                    showError("No other active account is available as a recipient.");
                    return;
                }
                JComboBox<Account> recipientPicker = new JComboBox<>(
                        recipients.toArray(new Account[0]));
                recipientPicker.setRenderer(accountRenderer());
                JTextField amountField = new JTextField();
                JTextField descriptionField = new JTextField();
                JTextField dueDateField = new JTextField(LocalDate.now().toString());
                JComboBox<String> frequencyPicker = new JComboBox<>(
                        new String[]{"One time", "Monthly"});
                JPanel form = new JPanel(new GridLayout(0, 1, 6, 6));
                form.add(new JLabel("Recipient account"));
                form.add(recipientPicker);
                form.add(new JLabel("Amount"));
                form.add(amountField);
                form.add(new JLabel("Description"));
                form.add(descriptionField);
                form.add(new JLabel("First due date (YYYY-MM-DD)"));
                form.add(dueDateField);
                form.add(new JLabel("Frequency"));
                form.add(frequencyPicker);
                if (JOptionPane.showConfirmDialog(frame, form, "Schedule transfer",
                        JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
                    return;
                }
                Double amount = parseMoney(amountField.getText(), false);
                LocalDate dueDate;
                try {
                    dueDate = LocalDate.parse(dueDateField.getText().trim());
                } catch (DateTimeParseException e) {
                    showError("Enter a valid due date in YYYY-MM-DD format.");
                    return;
                }
                String description = descriptionField.getText().trim();
                if (amount == null || description.isEmpty() || dueDate.isBefore(LocalDate.now())) {
                    showError("Enter a positive amount, description, and a date today or later.");
                    return;
                }
                Account recipient = (Account) recipientPicker.getSelectedItem();
                if (recipient == null) {
                    return;
                }
                int frequency = frequencyPicker.getSelectedIndex() == 0 ? 0 : 1;
                String id = UUID.randomUUID().toString();
                scheduledTransfers.put(id, new ScheduledTransfer(
                        id, activeAccount.accountNumber, recipient.accountNumber,
                        amount, description, dueDate, frequency, true));
                persistAndRefresh("Transfer scheduled. Due transfers run when the app starts.");
            }

            private void cancelScheduledTransfer() {
                int selectedRow = scheduledTable.getSelectedRow();
                if (selectedRow < 0) {
                    showError("Select an active scheduled transfer first.");
                    return;
                }
                String id = String.valueOf(scheduledTable.getValueAt(selectedRow, 0));
                ScheduledTransfer transfer = scheduledTransfers.get(id);
                if (transfer == null || !transfer.active
                        || !currentUser.accountNumbers.contains(transfer.fromAccount)) {
                    showError("That transfer is no longer active.");
                    return;
                }
                transfer.active = false;
                persistAndRefresh("Scheduled transfer cancelled.");
            }

            private void adminCreateAccount() {
                List<User> customers = users.values().stream()
                        .filter(user -> user.role == Role.CUSTOMER && user.active)
                        .toList();
                if (customers.isEmpty()) {
                    showError("There are no active customers.");
                    return;
                }
                JComboBox<User> customerPicker = new JComboBox<>(
                        customers.toArray(new User[0]));
                customerPicker.setRenderer((list, value, index, selected, focused) -> {
                    JLabel label = new JLabel(value == null ? "" : value.username);
                    if (selected) {
                        label.setOpaque(true);
                        label.setBackground(list.getSelectionBackground());
                        label.setForeground(list.getSelectionForeground());
                    }
                    return label;
                });
                if (JOptionPane.showConfirmDialog(frame, customerPicker,
                        "Choose customer", JOptionPane.OK_CANCEL_OPTION)
                        != JOptionPane.OK_OPTION) {
                    return;
                }
                User customer = (User) customerPicker.getSelectedItem();
                Account account = promptCreateAccount(customer == null ? null : customer.username);
                if (customer == null || account == null) {
                    return;
                }
                accounts.put(account.accountNumber, account);
                customer.addAccount(account);
                persistAndRefresh("Account created for " + customer.username + ".");
            }

            private void adminToggleCustomer() {
                List<User> customers = users.values().stream()
                        .filter(user -> user.role == Role.CUSTOMER)
                        .toList();
                if (customers.isEmpty()) {
                    showError("There are no customers to manage.");
                    return;
                }
                JComboBox<User> customerPicker = new JComboBox<>(
                        customers.toArray(new User[0]));
                customerPicker.setRenderer((list, value, index, selected, focused) -> {
                    JLabel label = new JLabel(value == null ? "" : value.username
                            + (value.active ? " (Active)" : " (Suspended)"));
                    if (selected) {
                        label.setOpaque(true);
                        label.setBackground(list.getSelectionBackground());
                        label.setForeground(list.getSelectionForeground());
                    }
                    return label;
                });
                if (JOptionPane.showConfirmDialog(frame, customerPicker,
                        "Manage customer", JOptionPane.OK_CANCEL_OPTION)
                        != JOptionPane.OK_OPTION) {
                    return;
                }
                User customer = (User) customerPicker.getSelectedItem();
                if (customer == null) {
                    return;
                }
                customer.active = !customer.active;
                if (customer.active) {
                    customer.recordSuccessfulLogin();
                }
                persistAndRefresh(customer.active ? "Customer reactivated." : "Customer suspended.");
            }

            private void persistAndRefresh(String message) {
                try {
                    database.save(users, accounts, loans, scheduledTransfers);
                    showDashboard();
                    showInfo(message);
                } catch (SQLException e) {
                    showDatabaseError(e);
                }
            }

            private void runSafely(SqlAction action) {
                try {
                    action.run();
                } catch (SQLException e) {
                    showDatabaseError(e);
                } catch (IOException | InvalidPathException e) {
                    showError("Operation failed: " + e.getMessage());
                }
            }

            private void showDatabaseError(SQLException error) {
                JOptionPane.showMessageDialog(frame,
                        "Could not save banking data: " + error.getMessage(),
                        "Database error", JOptionPane.ERROR_MESSAGE);
            }

            private void showError(String message) {
                JOptionPane.showMessageDialog(frame, message,
                        "Unable to complete", JOptionPane.ERROR_MESSAGE);
            }

            private void showInfo(String message) {
                JOptionPane.showMessageDialog(frame, message,
                        "Banking System", JOptionPane.INFORMATION_MESSAGE);
            }

            @FunctionalInterface
            private interface SqlAction {
                void run() throws SQLException, IOException;
            }

            private abstract static class ChartPanel extends JPanel {
                private static final long serialVersionUID = 1L;
                private static final Color GRID_COLOR = new Color(225, 231, 238);
                protected transient Account account;
                private final String title;

                private ChartPanel(String title) {
                    this.title = title;
                    setBackground(Color.WHITE);
                    setPreferredSize(new Dimension(760, 420));
                    setBorder(BorderFactory.createEmptyBorder(18, 18, 18, 18));
                }

                protected void setAccount(Account account) {
                    this.account = account;
                    repaint();
                }

                protected void drawGrid(Graphics2D graphics, int left, int top,
                                        int width, int height) {
                    graphics.setColor(GRID_COLOR);
                    for (int line = 0; line <= 4; line++) {
                        int y = top + height * line / 4;
                        graphics.drawLine(left, y, left + width, y);
                    }
                    graphics.setColor(new Color(80, 91, 104));
                    graphics.setFont(getFont().deriveFont(Font.BOLD, 15f));
                    graphics.drawString(title, 24, 28);
                    graphics.setFont(getFont().deriveFont(11f));
                }

                protected void drawEmpty(Graphics2D graphics, int width, int height) {
                    graphics.setColor(new Color(105, 117, 130));
                    graphics.drawString("No transactions to chart yet.",
                            Math.max(30, width / 2 - 90), Math.max(70, height / 2));
                }
            }

            private static final class BalanceChart extends ChartPanel {
                private static final long serialVersionUID = 1L;

                private BalanceChart() {
                    super("Account balance after each transaction");
                }

                @Override
                protected void paintComponent(Graphics graphics) {
                    super.paintComponent(graphics);
                    Graphics2D canvas = (Graphics2D) graphics.create();
                    canvas.setRenderingHint(RenderingHints.KEY_ANTIALIASING,
                            RenderingHints.VALUE_ANTIALIAS_ON);
                    int left = 72;
                    int top = 52;
                    int right = getWidth() - 28;
                    int bottom = getHeight() - 48;
                    int chartWidth = Math.max(1, right - left);
                    int chartHeight = Math.max(1, bottom - top);
                    drawGrid(canvas, left, top, chartWidth, chartHeight);
                    if (account == null || account.transactionHistory.isEmpty()) {
                        drawEmpty(canvas, getWidth(), getHeight());
                        canvas.dispose();
                        return;
                    }

                    List<Transaction> history = new ArrayList<>(account.transactionHistory);
                    history.sort(Comparator.comparing(transaction -> transaction.timestamp));
                    List<Double> values = new ArrayList<>();
                    Transaction first = history.get(0);
                    values.add(Math.max(0, first.balanceAfter - transactionDelta(first)));
                    for (Transaction transaction : history) {
                        values.add(transaction.balanceAfter);
                    }
                    double maximum = values.stream().mapToDouble(Double::doubleValue)
                            .max().orElse(1);
                    double minimum = values.stream().mapToDouble(Double::doubleValue)
                            .min().orElse(0);
                    double range = Math.max(1.0, maximum - minimum);
                    maximum += range * 0.1;
                    minimum = Math.max(0, minimum - range * 0.1);
                    range = Math.max(1.0, maximum - minimum);

                    canvas.setColor(new Color(99, 112, 127));
                    for (int line = 0; line <= 4; line++) {
                        double value = maximum - (maximum - minimum) * line / 4.0;
                        int y = top + chartHeight * line / 4;
                        canvas.drawString(String.format(Locale.ROOT, "%.0f", value), 20, y + 4);
                    }
                    canvas.setColor(new Color(30, 111, 190));
                    canvas.setStroke(new BasicStroke(2.5f));
                    int previousX = left;
                    int previousY = bottom - (int) ((values.get(0) - minimum) / range * chartHeight);
                    for (int i = 1; i < values.size(); i++) {
                        int x = left + chartWidth * i / Math.max(1, values.size() - 1);
                        int y = bottom - (int) ((values.get(i) - minimum) / range * chartHeight);
                        canvas.drawLine(previousX, previousY, x, y);
                        canvas.fillOval(x - 4, y - 4, 8, 8);
                        previousX = x;
                        previousY = y;
                    }
                    canvas.setColor(new Color(90, 101, 114));
                    canvas.drawString("Earlier", left, getHeight() - 16);
                    canvas.drawString("Latest", right - 35, getHeight() - 16);
                    canvas.dispose();
                }
            }

            private static final class SpendingChart extends ChartPanel {
                private static final long serialVersionUID = 1L;

                private SpendingChart() {
                    super("Outgoing transactions by month");
                }

                @Override
                protected void paintComponent(Graphics graphics) {
                    super.paintComponent(graphics);
                    Graphics2D canvas = (Graphics2D) graphics.create();
                    canvas.setRenderingHint(RenderingHints.KEY_ANTIALIASING,
                            RenderingHints.VALUE_ANTIALIAS_ON);
                    int left = 72;
                    int top = 52;
                    int right = getWidth() - 28;
                    int bottom = getHeight() - 52;
                    int chartWidth = Math.max(1, right - left);
                    int chartHeight = Math.max(1, bottom - top);
                    drawGrid(canvas, left, top, chartWidth, chartHeight);
                    if (account == null) {
                        drawEmpty(canvas, getWidth(), getHeight());
                        canvas.dispose();
                        return;
                    }

                    YearMonth firstMonth = YearMonth.now().minusMonths(5);
                    Map<YearMonth, Double> totals = new TreeMap<>();
                    for (int i = 0; i < 6; i++) {
                        totals.put(firstMonth.plusMonths(i), 0.0);
                    }
                    for (Transaction transaction : account.transactionHistory) {
                        YearMonth month = YearMonth.from(transaction.timestamp);
                        if (totals.containsKey(month) && isDebit(transaction.type)) {
                            totals.put(month, totals.get(month) + transaction.amount);
                        }
                    }
                    double maximum = totals.values().stream().mapToDouble(Double::doubleValue)
                            .max().orElse(0);
                    if (maximum == 0) {
                        drawEmpty(canvas, getWidth(), getHeight());
                        canvas.dispose();
                        return;
                    }

                    canvas.setColor(new Color(90, 101, 114));
                    double scaleMaximum = maximum * 1.15;
                    for (int line = 0; line <= 4; line++) {
                        double value = scaleMaximum * (4 - line) / 4.0;
                        int y = top + chartHeight * line / 4;
                        canvas.drawString(String.format(Locale.ROOT, "%.0f", value), 20, y + 4);
                    }
                    int slotWidth = chartWidth / totals.size();
                    int barWidth = Math.max(12, slotWidth / 2);
                    int index = 0;
                    for (Map.Entry<YearMonth, Double> entry : totals.entrySet()) {
                        int barHeight = (int) (entry.getValue() / scaleMaximum * chartHeight);
                        int x = left + index * slotWidth + (slotWidth - barWidth) / 2;
                        int y = bottom - barHeight;
                        canvas.setColor(new Color(39, 157, 125));
                        canvas.fillRoundRect(x, y, barWidth, barHeight, 8, 8);
                        canvas.setColor(new Color(73, 84, 98));
                        String label = entry.getKey().getMonth().name().substring(0, 3);
                        canvas.drawString(label, x, getHeight() - 18);
                        index++;
                    }
                    canvas.dispose();
                }
            }

            private static boolean isDebit(String transactionType) {
                return transactionType.equals("Withdrawal")
                        || transactionType.equals("Transfer sent")
                        || transactionType.equals("Scheduled transfer sent")
                        || transactionType.equals("Loan repayment");
            }

            private static double transactionDelta(Transaction transaction) {
                return isDebit(transaction.type) ? -transaction.amount : transaction.amount;
            }

        }

        private boolean hasColumn(String table, String column) throws SQLException {
            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery("PRAGMA table_info(" + table + ")")) {
                while (rows.next()) {
                    if (column.equalsIgnoreCase(rows.getString("name"))) {
                        return true;
                    }
                }
                return false;
            }
        }

        private void load(Map<String, User> users, Map<String, Account> accounts,
                          Map<String, Loan> loans,
                          Map<String, ScheduledTransfer> scheduledTransfers)
                throws SQLException {
            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery(
                         "SELECT username, role, password_salt, password_hash, active, "
                                 + "failed_login_attempts, locked_until_epoch_ms FROM users ORDER BY rowid")) {
                while (rows.next()) {
                    String username = rows.getString("username");
                    byte[] salt = rows.getBytes("password_salt");
                    byte[] hash = rows.getBytes("password_hash");
                    if (salt == null || salt.length != PASSWORD_SALT_LENGTH
                            || hash == null || hash.length != PASSWORD_KEY_LENGTH / 8) {
                        throw new SQLException("Invalid password data for user " + username + ".");
                    }

                    Role role;
                    try {
                        role = Role.valueOf(rows.getString("role"));
                    } catch (IllegalArgumentException e) {
                        throw new SQLException("Invalid role stored for user " + username + ".", e);
                    }
                    User user = new User(username, salt, hash, role,
                            rows.getInt("active") != 0,
                            rows.getInt("failed_login_attempts"),
                            rows.getLong("locked_until_epoch_ms"));
                    users.put(username.toLowerCase(Locale.ROOT), user);
                }
            }

            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery(
                         "SELECT account_number, owner_name, account_type, balance, status, "
                                 + "last_interest_month FROM accounts ORDER BY rowid")) {
                while (rows.next()) {
                    AccountType accountType;
                    try {
                        accountType = AccountType.valueOf(rows.getString("account_type"));
                    } catch (IllegalArgumentException e) {
                        throw new SQLException("Invalid account type in the database.", e);
                    }
                    AccountStatus accountStatus;
                    YearMonth lastInterestMonth;
                    try {
                        accountStatus = AccountStatus.valueOf(rows.getString("status"));
                        lastInterestMonth = YearMonth.parse(rows.getString("last_interest_month"));
                    } catch (RuntimeException e) {
                        throw new SQLException("Invalid account status or interest period in the database.", e);
                    }
                    Account account = new Account(
                            rows.getString("account_number"),
                            rows.getString("owner_name"),
                            rows.getDouble("balance"),
                            accountType);
                    account.status = accountStatus;
                    account.lastInterestMonth = lastInterestMonth;
                    accounts.put(account.getAccountNumber(), account);
                }
            }

            int linkedAccountCount = 0;
            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery(
                         "SELECT username, account_number FROM user_accounts ORDER BY rowid")) {
                while (rows.next()) {
                    User user = users.get(rows.getString("username").toLowerCase(Locale.ROOT));
                    Account account = accounts.get(rows.getString("account_number"));
                    if (user == null || account == null) {
                        throw new SQLException("An account ownership record is invalid.");
                    }
                    user.addAccount(account);
                    linkedAccountCount++;
                }
            }
            if (linkedAccountCount != accounts.size()) {
                throw new SQLException("Every account must belong to exactly one user.");
            }

            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery(
                         "SELECT account_number, occurred_at, type, amount, balance_after, description "
                                 + "FROM transactions ORDER BY id")) {
                while (rows.next()) {
                    Account account = accounts.get(rows.getString("account_number"));
                    if (account == null) {
                        throw new SQLException("A transaction references a missing account.");
                    }
                    LocalDateTime timestamp;
                    try {
                        timestamp = LocalDateTime.parse(rows.getString("occurred_at"));
                    } catch (DateTimeParseException e) {
                        throw new SQLException("A transaction has an invalid timestamp.", e);
                    }
                    account.transactionHistory.add(new Transaction(
                            timestamp,
                            rows.getString("type"),
                            rows.getDouble("amount"),
                            rows.getDouble("balance_after"),
                            rows.getString("description")));
                }
            }

            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery(
                         "SELECT loan_id, account_number, principal, annual_rate, term_months, "
                                 + "monthly_payment, outstanding_balance FROM loans ORDER BY rowid")) {
                while (rows.next()) {
                    String loanId = rows.getString("loan_id");
                    Loan loan = new Loan(loanId, rows.getString("account_number"),
                            rows.getDouble("principal"), rows.getDouble("annual_rate"),
                            rows.getInt("term_months"), rows.getDouble("monthly_payment"),
                            rows.getDouble("outstanding_balance"));
                    if (!accounts.containsKey(loan.accountNumber)) {
                        throw new SQLException("A loan references a missing account.");
                    }
                    loans.put(loanId, loan);
                }
            }

            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery(
                         "SELECT loan_id, payment_number, due_date, amount, principal, interest, paid "
                                 + "FROM loan_payments ORDER BY loan_id, payment_number")) {
                while (rows.next()) {
                    Loan loan = loans.get(rows.getString("loan_id"));
                    if (loan == null) {
                        throw new SQLException("A loan payment references a missing loan.");
                    }
                    LocalDate dueDate;
                    try {
                        dueDate = LocalDate.parse(rows.getString("due_date"));
                    } catch (DateTimeParseException e) {
                        throw new SQLException("A loan payment has an invalid due date.", e);
                    }
                    loan.payments.add(new LoanPayment(
                            rows.getInt("payment_number"), dueDate,
                            rows.getDouble("amount"), rows.getDouble("principal"),
                            rows.getDouble("interest"), rows.getInt("paid") != 0));
                }
            }

            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery(
                         "SELECT transfer_id, from_account, to_account, amount, description, "
                                 + "next_due_date, frequency_months, active "
                                 + "FROM scheduled_transfers ORDER BY rowid")) {
                while (rows.next()) {
                    LocalDate dueDate;
                    try {
                        dueDate = LocalDate.parse(rows.getString("next_due_date"));
                    } catch (DateTimeParseException e) {
                        throw new SQLException("A scheduled transfer has an invalid due date.", e);
                    }
                    ScheduledTransfer transfer = new ScheduledTransfer(
                            rows.getString("transfer_id"), rows.getString("from_account"),
                            rows.getString("to_account"), rows.getDouble("amount"),
                            rows.getString("description"), dueDate,
                            rows.getInt("frequency_months"), rows.getInt("active") != 0);
                    if (!accounts.containsKey(transfer.fromAccount)
                            || !accounts.containsKey(transfer.toAccount)) {
                        throw new SQLException("A scheduled transfer references a missing account.");
                    }
                    scheduledTransfers.put(transfer.transferId, transfer);
                }
            }
        }

        private void save(Map<String, User> users, Map<String, Account> accounts,
                          Map<String, Loan> loans,
                          Map<String, ScheduledTransfer> scheduledTransfers)
                throws SQLException {
            boolean previousAutoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try {
                try (Statement statement = connection.createStatement()) {
                    statement.executeUpdate("DELETE FROM transactions");
                    statement.executeUpdate("DELETE FROM loan_payments");
                    statement.executeUpdate("DELETE FROM loans");
                    statement.executeUpdate("DELETE FROM scheduled_transfers");
                    statement.executeUpdate("DELETE FROM user_accounts");
                    statement.executeUpdate("DELETE FROM accounts");
                    statement.executeUpdate("DELETE FROM users");
                }

                try (PreparedStatement statement = connection.prepareStatement(
                        "INSERT INTO users (username, role, password_salt, password_hash, active, "
                                + "failed_login_attempts, locked_until_epoch_ms) VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                    for (User user : users.values()) {
                        statement.setString(1, user.username);
                        statement.setString(2, user.role.name());
                        statement.setBytes(3, user.passwordSalt);
                        statement.setBytes(4, user.passwordHash);
                        statement.setInt(5, user.active ? 1 : 0);
                        statement.setInt(6, user.failedLoginAttempts);
                        statement.setLong(7, user.lockedUntilEpochMillis);
                        statement.executeUpdate();
                    }
                }

                try (PreparedStatement statement = connection.prepareStatement(
                        "INSERT INTO accounts (account_number, owner_name, account_type, balance, "
                                + "status, last_interest_month) VALUES (?, ?, ?, ?, ?, ?)")) {
                    for (Account account : accounts.values()) {
                        statement.setString(1, account.accountNumber);
                        statement.setString(2, account.ownerName);
                        statement.setString(3, account.accountType.name());
                        statement.setDouble(4, account.balance);
                        statement.setString(5, account.status.name());
                        statement.setString(6, account.lastInterestMonth.toString());
                        statement.executeUpdate();
                    }
                }

                int linkedAccountCount = 0;
                try (PreparedStatement statement = connection.prepareStatement(
                        "INSERT INTO user_accounts (username, account_number) VALUES (?, ?)")) {
                    for (User user : users.values()) {
                        for (String accountNumber : user.accountNumbers) {
                            if (!accounts.containsKey(accountNumber)) {
                                throw new SQLException("A user references a missing account.");
                            }
                            statement.setString(1, user.username);
                            statement.setString(2, accountNumber);
                            statement.executeUpdate();
                            linkedAccountCount++;
                        }
                    }
                }
                if (linkedAccountCount != accounts.size()) {
                    throw new SQLException("Every account must belong to exactly one user.");
                }

                try (PreparedStatement statement = connection.prepareStatement(
                        "INSERT INTO loans (loan_id, account_number, principal, annual_rate, "
                                + "term_months, monthly_payment, outstanding_balance) "
                                + "VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                    for (Loan loan : loans.values()) {
                        statement.setString(1, loan.loanId);
                        statement.setString(2, loan.accountNumber);
                        statement.setDouble(3, loan.principal);
                        statement.setDouble(4, loan.annualRate);
                        statement.setInt(5, loan.termMonths);
                        statement.setDouble(6, loan.monthlyPayment);
                        statement.setDouble(7, loan.outstandingBalance);
                        statement.executeUpdate();
                    }
                }

                try (PreparedStatement statement = connection.prepareStatement(
                        "INSERT INTO loan_payments (loan_id, payment_number, due_date, amount, "
                                + "principal, interest, paid) VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                    for (Loan loan : loans.values()) {
                        for (LoanPayment payment : loan.payments) {
                            statement.setString(1, loan.loanId);
                            statement.setInt(2, payment.paymentNumber);
                            statement.setString(3, payment.dueDate.toString());
                            statement.setDouble(4, payment.amount);
                            statement.setDouble(5, payment.principal);
                            statement.setDouble(6, payment.interest);
                            statement.setInt(7, payment.paid ? 1 : 0);
                            statement.executeUpdate();
                        }
                    }
                }

                try (PreparedStatement statement = connection.prepareStatement(
                        "INSERT INTO scheduled_transfers (transfer_id, from_account, to_account, "
                                + "amount, description, next_due_date, frequency_months, active) "
                                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)")) {
                    for (ScheduledTransfer transfer : scheduledTransfers.values()) {
                        statement.setString(1, transfer.transferId);
                        statement.setString(2, transfer.fromAccount);
                        statement.setString(3, transfer.toAccount);
                        statement.setDouble(4, transfer.amount);
                        statement.setString(5, transfer.description);
                        statement.setString(6, transfer.nextDueDate.toString());
                        statement.setInt(7, transfer.frequencyMonths);
                        statement.setInt(8, transfer.active ? 1 : 0);
                        statement.executeUpdate();
                    }
                }

                try (PreparedStatement statement = connection.prepareStatement(
                        "INSERT INTO transactions (account_number, occurred_at, type, amount, "
                                + "balance_after, description) VALUES (?, ?, ?, ?, ?, ?)")) {
                    for (Account account : accounts.values()) {
                        for (Transaction transaction : account.transactionHistory) {
                            statement.setString(1, account.accountNumber);
                            statement.setString(2, transaction.timestamp.toString());
                            statement.setString(3, transaction.type);
                            statement.setDouble(4, transaction.amount);
                            statement.setDouble(5, transaction.balanceAfter);
                            statement.setString(6, transaction.description);
                            statement.executeUpdate();
                        }
                    }
                }
                connection.commit();
            } catch (SQLException | RuntimeException e) {
                try {
                    connection.rollback();
                } catch (SQLException rollbackError) {
                    e.addSuppressed(rollbackError);
                }
                throw e;
            } finally {
                connection.setAutoCommit(previousAutoCommit);
            }
        }

        @Override
        public void close() throws SQLException {
            connection.close();
        }
    }

    public static void main(String[] args) {
        if (Arrays.asList(args).contains("--console")) {
            runConsole();
            return;
        }
        if (java.awt.GraphicsEnvironment.isHeadless()) {
            System.err.println("A graphical environment is required. Run with --console to use the terminal interface.");
            return;
        }
        SwingUtilities.invokeLater(() -> {
            try {
                new BankingDatabase.BankingWindow().show();
            } catch (SQLException e) {
                JOptionPane.showMessageDialog(null,
                        "Banking data could not be loaded: " + e.getMessage(),
                        "Database error", JOptionPane.ERROR_MESSAGE);
            }
        });
    }

    private static void runConsole() {
        try (BankingDatabase database = new BankingDatabase(DATABASE_PATH);
             Scanner scanner = new Scanner(System.in)) {
            Map<String, User> users = new LinkedHashMap<>();
            Map<String, Account> accounts = new LinkedHashMap<>();
            Map<String, Loan> loans = new LinkedHashMap<>();
            Map<String, ScheduledTransfer> scheduledTransfers = new LinkedHashMap<>();
            database.load(users, accounts, loans, scheduledTransfers);
            accrueMonthlyInterest(accounts);
            processDueLoanPayments(accounts, loans);
            processDueTransfers(accounts, scheduledTransfers);
            database.save(users, accounts, loans, scheduledTransfers);

            System.out.println("Persistent SQLite database: " + DATABASE_PATH);
            if (System.console() == null) {
                System.out.println("Password input may be visible in this console.");
            }
            System.out.println("The first registered user becomes Admin; later registrations are Customers.");

            boolean running = true;
            while (running) {
                System.out.println("\n1. Log in");
                System.out.println("2. Register");
                System.out.println("3. Exit");
                System.out.print("Choose an option: ");
                String choice = scanner.nextLine().trim();

                if (choice.equals("1")) {
                    User user = loginUser(scanner, users);
                    database.save(users, accounts, loans, scheduledTransfers);
                    if (user != null) {
                        runUserSession(scanner, user, users, accounts,
                                loans, scheduledTransfers, database);
                    }
                } else if (choice.equals("2")) {
                    User user = registerUser(scanner, users, accounts);
                    database.save(users, accounts, loans, scheduledTransfers);
                    System.out.println("Registration complete. You are now logged in.");
                    runUserSession(scanner, user, users, accounts,
                            loans, scheduledTransfers, database);
                } else if (choice.equals("3")) {
                    running = false;
                    System.out.println("Goodbye!");
                } else {
                    System.out.println("Invalid option. Choose 1, 2, or 3.");
                }
            }
        } catch (SQLException e) {
            System.err.println("Banking data could not be loaded or saved: " + e.getMessage());
        }
    }

    @Override
    public String toString() {
        return "Account{" +
                "accountNumber='" + accountNumber + '\'' +
                ", ownerName='" + ownerName + '\'' +
                ", accountType=" + accountType.getDisplayName() +
                ", balance=" + balance +
                '}';
    }
}
