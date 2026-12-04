import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class AccountTest {
    @Test
    void constructorTrimsNamesAndDefaultsToSavings() {
        Account account = new Account("  12345  ", "  Ada Lovelace  ", 25.0);

        assertEquals("12345", account.getAccountNumber());
        assertEquals("Ada Lovelace", account.getOwnerName());
        assertEquals(Account.AccountType.SAVINGS, account.getAccountType());
        assertEquals(25.0, account.getBalance());
    }

    @Test
    void constructorRejectsInvalidAccountData() {
        assertThrows(IllegalArgumentException.class,
                () -> new Account(" ", "Owner", 10.0));
        assertThrows(IllegalArgumentException.class,
                () -> new Account("123", "\t", 10.0));
        assertThrows(IllegalArgumentException.class,
                () -> new Account("123", "Owner", -0.01));
        assertThrows(IllegalArgumentException.class,
                () -> new Account("123", "Owner", Double.NaN));
        assertThrows(IllegalArgumentException.class,
                () -> new Account("123", "Owner", Double.POSITIVE_INFINITY));
        assertThrows(NullPointerException.class,
                () -> new Account("123", "Owner", 10.0, null));
    }

    @Test
    void depositUpdatesBalanceAndRecordsTransaction() {
        Account account = new Account("123", "Owner", 10.0);

        assertTrue(account.deposit(2.5));

        assertEquals(12.5, account.getBalance());
        assertEquals(1, account.getTransactionHistory().size());
        Account.Transaction transaction = account.getTransactionHistory().get(0);
        assertEquals("Deposit", transaction.getType());
        assertEquals(2.5, transaction.getAmount());
        assertEquals(12.5, transaction.getBalanceAfter());
        assertEquals("Cash deposit", transaction.getDescription());
    }

    @Test
    void depositRejectsInvalidAmountsAndOverflowWithoutMutation() {
        Account account = new Account("123", "Owner", Double.MAX_VALUE);
        double initialBalance = account.getBalance();

        assertFalse(account.deposit(0.0));
        assertFalse(account.deposit(-1.0));
        assertFalse(account.deposit(Double.NaN));
        assertFalse(account.deposit(Double.POSITIVE_INFINITY));
        assertFalse(account.deposit(Double.MAX_VALUE));

        assertEquals(initialBalance, account.getBalance());
        assertTrue(account.getTransactionHistory().isEmpty());
    }

    @Test
    void withdrawUpdatesBalanceAndRecordsTransaction() {
        Account account = new Account("123", "Owner", 10.0);

        assertTrue(account.withdraw(4.0));

        assertEquals(6.0, account.getBalance());
        assertEquals(1, account.getTransactionHistory().size());
        Account.Transaction transaction = account.getTransactionHistory().get(0);
        assertEquals("Withdrawal", transaction.getType());
        assertEquals(4.0, transaction.getAmount());
        assertEquals(6.0, transaction.getBalanceAfter());
    }

    @Test
    void withdrawRejectsInvalidAmountsAndInsufficientFundsWithoutMutation() {
        Account account = new Account("123", "Owner", 10.0);

        assertFalse(account.withdraw(0.0));
        assertFalse(account.withdraw(-1.0));
        assertFalse(account.withdraw(Double.NaN));
        assertFalse(account.withdraw(Double.POSITIVE_INFINITY));
        assertFalse(account.withdraw(10.01));

        assertEquals(10.0, account.getBalance());
        assertTrue(account.getTransactionHistory().isEmpty());
    }

    @Test
    void transferMovesFundsAndRecordsBothSides() {
        Account sender = new Account("sender", "Sender", 20.0);
        Account recipient = new Account("recipient", "Recipient", 5.0,
                Account.AccountType.CHECKING);

        assertTrue(sender.transfer(recipient, 7.0));

        assertEquals(13.0, sender.getBalance());
        assertEquals(12.0, recipient.getBalance());
        Account.Transaction sent = sender.getTransactionHistory().get(0);
        Account.Transaction received = recipient.getTransactionHistory().get(0);
        assertEquals("Transfer sent", sent.getType());
        assertEquals(7.0, sent.getAmount());
        assertEquals(13.0, sent.getBalanceAfter());
        assertEquals("To account recipient", sent.getDescription());
        assertEquals("Transfer received", received.getType());
        assertEquals(7.0, received.getAmount());
        assertEquals(12.0, received.getBalanceAfter());
        assertEquals("From account sender", received.getDescription());
    }

    @Test
    void transferRejectsInvalidRequestsWithoutMutation() {
        Account sender = new Account("sender", "Sender", 10.0);
        Account recipient = new Account("recipient", "Recipient", 2.0);

        assertFalse(sender.transfer(null, 1.0));
        assertFalse(sender.transfer(sender, 1.0));
        assertFalse(sender.transfer(recipient, 0.0));
        assertFalse(sender.transfer(recipient, -1.0));
        assertFalse(sender.transfer(recipient, Double.NaN));
        assertFalse(sender.transfer(recipient, Double.POSITIVE_INFINITY));
        assertFalse(sender.transfer(recipient, 10.01));

        Account overflowingRecipient =
                new Account("large", "Large", Double.MAX_VALUE / 2.0);
        assertFalse(sender.transfer(overflowingRecipient, Double.MAX_VALUE));

        assertEquals(10.0, sender.getBalance());
        assertEquals(2.0, recipient.getBalance());
        assertEquals(Double.MAX_VALUE / 2.0, overflowingRecipient.getBalance());
        assertTrue(sender.getTransactionHistory().isEmpty());
        assertTrue(recipient.getTransactionHistory().isEmpty());
        assertTrue(overflowingRecipient.getTransactionHistory().isEmpty());
    }

    @Test
    void transferToUsesTheSameTransferBehavior() {
        Account sender = new Account("sender", "Sender", 8.0);
        Account recipient = new Account("recipient", "Recipient", 1.0);

        assertTrue(sender.transferTo(recipient, 3.0));

        assertEquals(5.0, sender.getBalance());
        assertEquals(4.0, recipient.getBalance());
    }

    @Test
    void transactionHistoryIsAnImmutableSnapshot() {
        Account account = new Account("123", "Owner", 10.0);
        assertTrue(account.deposit(1.0));
        List<Account.Transaction> snapshot = account.getTransactionHistory();

        assertThrows(UnsupportedOperationException.class, snapshot::clear);
        assertTrue(account.deposit(1.0));

        assertEquals(1, snapshot.size());
        assertEquals(2, account.getTransactionHistory().size());
    }
}
