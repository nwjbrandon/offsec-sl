package com.example.inputval;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

/**
 * Exercise 2 tests for {@link OrderService} (array index + integer overflow).
 *
 * <p>{@code quotesValidOrder} already passes. The remaining tests FAIL against
 * the shipped (vulnerable) code: an out-of-range index throws the wrong
 * exception type, and a huge quantity silently overflows instead of being
 * rejected. Add range checks and overflow-safe arithmetic to
 * {@link OrderService#quote} so every rejection throws
 * {@link InvalidInputException}.</p>
 */
class OrderServiceTest {

    private final OrderService orders = new OrderService();

    @Test
    void quotesValidOrder() {
        // item 0 costs 999 cents; 3 units -> 2997.
        assertEquals(2997L, orders.quote(0, 3));
    }

    @Test
    void rejectsOutOfRangeIndex() {
        // CWE-129: index 99 is outside the catalog. The vulnerable code throws
        // ArrayIndexOutOfBoundsException; the fix must reject it cleanly.
        assertThrows(InvalidInputException.class, () -> orders.quote(99, 1));
        assertThrows(InvalidInputException.class, () -> orders.quote(-1, 1));
    }

    @Test
    void rejectsOverflowingQuantity() {
        // CWE-190: price * Integer.MAX_VALUE overflows int and wraps silently on
        // the vulnerable code. The fix bounds quantity and/or uses multiplyExact.
        assertThrows(InvalidInputException.class, () -> orders.quote(0, Integer.MAX_VALUE));
    }

    @Test
    void rejectsNonPositiveQuantity() {
        assertThrows(InvalidInputException.class, () -> orders.quote(0, 0));
        assertThrows(InvalidInputException.class, () -> orders.quote(0, -5));
    }
}
