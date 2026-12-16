package com.example.inputval;

/**
 * Prices an order from a fixed product catalog. Backs the
 * {@code GET /quote?item=...&qty=...} endpoint.
 *
 * <p><b>SECURITY NOTE (SJD-100 Module 03 lab, Exercise 2).</b> This class
 * contains TWO DELIBERATE validation flaws:</p>
 * <ol>
 *   <li>{@code item} indexes the price array with no range check
 *       (CWE-129, Improper Validation of Array Index) &rarr; out-of-bounds.</li>
 *   <li>{@code qty} is unbounded and multiplied in {@code int} arithmetic, which
 *       wraps silently on overflow (CWE-190, Integer Overflow) &rarr; a negative
 *       or tiny total. A negative {@code qty} also yields a negative total.</li>
 * </ol>
 * <p>Do not copy this pattern into real code.</p>
 */
public class OrderService {

    /** Catalog: price in cents for items 0, 1, 2. */
    private final int[] priceCents = { 999, 1499, 4999 };

    // Hint for your fix: an upper bound on quantity keeps the product in range.
    // private static final int MAX_QTY = 1_000;

    /**
     * Quote the total price in cents for {@code qty} units of item {@code item}.
     *
     * @param item the catalog index, from the request (UNTRUSTED)
     * @param qty  the quantity, from the request (UNTRUSTED)
     * @return total price in cents
     */
    public long quote(int item, int qty) {
        // TODO(lab, Exercise 2): two bugs here.
        //   1. 'item' indexes priceCents[] with no range check (CWE-129).
        //      Reject item < 0 || item >= priceCents.length  (note: >=, not >).
        //   2. priceCents[item] * qty is int*int and wraps silently (CWE-190).
        //      Bound qty to [1, MAX_QTY], then compute with
        //      Math.multiplyExact((long) priceCents[item], qty) so overflow
        //      throws instead of wrapping.
        //   Throw InvalidInputException on any rejected value.
        return (long) (priceCents[item] * qty);
    }
}
