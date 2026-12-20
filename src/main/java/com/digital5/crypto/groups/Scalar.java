package com.digital5.crypto.groups;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Canonical scalars modulo the Ristretto255 prime group order q.
 */
public final class Scalar {

    public static final int LENGTH = 32;

    public static final BigInteger ORDER = new BigInteger(
            "7237005577332262213973186563042994240857116359379907606001950938285454250989");

    public static final Scalar ZERO = new Scalar(BigInteger.ZERO);
    public static final Scalar ONE = new Scalar(BigInteger.ONE);

    private static final SecureRandom RNG = new SecureRandom();

    private final BigInteger value;

    private Scalar(BigInteger value) {
        this.value = value.mod(ORDER);
    }

    public static Scalar ofLong(long v) {
        return new Scalar(BigInteger.valueOf(v));
    }

    /** Parses a strictly canonical 32-byte little-endian scalar (< q). */
    public static Scalar fromBytesStrict(byte[] bytes) {
        if (bytes == null || bytes.length != LENGTH) {
            throw new IllegalArgumentException("Scalar must be 32 bytes");
        }
        BigInteger v = leToBigInt(bytes);
        if (v.compareTo(ORDER) >= 0) {
            throw new IllegalArgumentException("Non-canonical scalar");
        }
        return new Scalar(v);
    }

    /** Wide 64-byte little-endian reduction modulo q. */
    public static Scalar fromUniform64(byte[] bytes64) {
        if (bytes64 == null || bytes64.length != 64) {
            throw new IllegalArgumentException("Uniform scalar input must be 64 bytes");
        }
        return new Scalar(leToBigInt(bytes64));
    }

    /** Uniformly random non-zero scalar in [1, q - 1]. */
    public static Scalar randomNonZero() {
        byte[] wide = new byte[64];
        while (true) {
            RNG.nextBytes(wide);
            Scalar s = fromUniform64(wide);
            if (!s.isZero()) {
                Arrays.fill(wide, (byte) 0);
                return s;
            }
        }
    }

    public Scalar add(Scalar other) {
        return new Scalar(this.value.add(other.value));
    }

    public Scalar subtract(Scalar other) {
        return new Scalar(this.value.subtract(other.value));
    }

    public Scalar multiply(Scalar other) {
        return new Scalar(this.value.multiply(other.value));
    }

    public Scalar negate() {
        return new Scalar(this.value.negate());
    }

    public boolean isZero() {
        return this.value.signum() == 0;
    }

    public byte[] toBytes() {
        byte[] out = new byte[LENGTH];
        byte[] be = this.value.toByteArray();
        int start = (be.length > 1 && be[0] == 0) ? 1 : 0;
        int len = Math.min(be.length - start, LENGTH);
        for (int i = 0; i < len; i++) {
            out[i] = be[be.length - 1 - i];
        }
        return out;
    }

    private static BigInteger leToBigInt(byte[] le) {
        byte[] be = new byte[le.length + 1];
        for (int i = 0; i < le.length; i++) {
            be[le.length - i] = le[i];
        }
        return new BigInteger(be);
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Scalar other && this.value.equals(other.value);
    }

    @Override
    public int hashCode() {
        return value.hashCode();
    }
}
