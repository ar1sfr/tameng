package com.example.orders;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Random;

final class TrackingCode {

    private static final SecureRandom SECURE = new SecureRandom();

    static String resetToken() {
        Random random = new Random();
        return Long.toHexString(random.nextLong());
    }

    static String secureResetToken() {
        byte[] bytes = new byte[16];
        SECURE.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    /** Runs its checks before calling the parent constructor (Java 25). */
    static final class Expired extends RuntimeException {
        Expired(String code) {
            String message = "expired: " + code.strip();
            super(message);
        }
    }
}
