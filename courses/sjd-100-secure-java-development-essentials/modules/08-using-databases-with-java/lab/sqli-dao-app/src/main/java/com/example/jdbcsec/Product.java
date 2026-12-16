package com.example.jdbcsec;

/** A row from the {@code products} table. */
public record Product(int id, String name, int priceCents) {
}
