package com.digital5.crypto.groups;

import org.bouncycastle.math.ec.rfc7748.X25519Field;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * Constant-time Ristretto255 (RFC 9496) prime-order group built directly on
 * BouncyCastle's constant-time {@link X25519Field} arithmetic over F_{2^255 - 19}.
 */
public final class Ristretto255 {

    public static final int ENCODED_LENGTH = 32;

    private static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger P_MINUS_5_DIV_8 = P.subtract(BigInteger.valueOf(5)).shiftRight(3);

    // RFC 9496 constants over F_p
    private static final int[] FE_ONE = fromBigInt(BigInteger.ONE);
    private static final int[] FE_NEG_ONE = fromBigInt(P.subtract(BigInteger.ONE));
    private static final int[] FE_D;
    private static final int[] FE_2D;
    private static final int[] FE_SQRT_M1;
    private static final int[] FE_INVSQRT_A_MINUS_D;
    private static final int[] FE_ONE_MINUS_D_SQ;
    private static final int[] FE_D_MINUS_ONE_SQ;
    private static final int[] FE_SQRT_AD_MINUS_ONE;

    public static final Ristretto255 IDENTITY;
    public static final Ristretto255 BASE;

    static {
        BigInteger d = BigInteger.valueOf(-121665).mod(P)
                .multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P);
        BigInteger twoD = d.shiftLeft(1).mod(P);
        BigInteger sqrtM1 = BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
        // RFC 9496 §4.1 exact canonical constants
        BigInteger oneMinusDSq = BigInteger.ONE.subtract(d.multiply(d)).mod(P);
        BigInteger dMinusOneSq = d.subtract(BigInteger.ONE).mod(P).pow(2).mod(P);
        BigInteger sqrtAdMinusOne = new BigInteger(
                "25063068953384623474111414158702152701244531502492656460079210482610430750235");
        BigInteger invSqrtAMinusD = new BigInteger(
                "54469307008909316920995813868745141605393597292927456921205312896311721017578");

        FE_D = fromBigInt(d);
        FE_2D = fromBigInt(twoD);
        FE_SQRT_M1 = fromBigInt(sqrtM1);
        FE_ONE_MINUS_D_SQ = fromBigInt(oneMinusDSq);
        FE_D_MINUS_ONE_SQ = fromBigInt(dMinusOneSq);
        FE_INVSQRT_A_MINUS_D = fromBigInt(invSqrtAMinusD);
        FE_SQRT_AD_MINUS_ONE = fromBigInt(sqrtAdMinusOne);

        IDENTITY = new Ristretto255(
                X25519Field.create(),
                copyOf(FE_ONE),
                copyOf(FE_ONE),
                X25519Field.create()
        );

        // Standard Ed25519 / Ristretto255 basepoint (y = 4/5 mod p, x positive/even)
        BigInteger by = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P);
        BigInteger by2 = by.multiply(by).mod(P);
        BigInteger bx2 = by2.subtract(BigInteger.ONE).mod(P)
                .multiply(d.multiply(by2).add(BigInteger.ONE).mod(P).modInverse(P)).mod(P);
        BigInteger bx = modSqrt(bx2, sqrtM1);
        if (bx.testBit(0)) {
            bx = P.subtract(bx);
        }
        BigInteger bt = bx.multiply(by).mod(P);
        BASE = new Ristretto255(fromBigInt(bx), fromBigInt(by), copyOf(FE_ONE), fromBigInt(bt));
    }

    private final int[] x;
    private final int[] y;
    private final int[] z;
    private final int[] t;

    private Ristretto255(int[] x, int[] y, int[] z, int[] t) {
        this.x = x;
        this.y = y;
        this.z = z;
        this.t = t;
    }

    // -----------------------------------------------------------------------
    // RFC 9496 §4.3.1 Decode / §4.3.2 Encode / §4.3.4 FromUniformBytes
    // -----------------------------------------------------------------------

    /** Decodes a canonical 32-byte RFC 9496 Ristretto255 encoding. Throws IllegalArgumentException if invalid. */
    public static Ristretto255 decode(byte[] bytes) {
        if (bytes == null || bytes.length != ENCODED_LENGTH) {
            throw new IllegalArgumentException("Ristretto255 encoding must be 32 bytes");
        }
        // Reject non-canonical s >= p (includes MSB bit 255 set)
        if (!isCanonicalFieldBytes(bytes)) {
            throw new IllegalArgumentException("Non-canonical Ristretto255 encoding");
        }
        int[] s = X25519Field.create();
        X25519Field.decode255(bytes, 0, s, 0);
        X25519Field.normalize(s);
        if (isNegative(s) != 0) {
            throw new IllegalArgumentException("Ristretto255 s must be non-negative");
        }

        int[] ss = X25519Field.create();
        X25519Field.sqr(s, ss);

        int[] u1 = X25519Field.create();
        X25519Field.sub(FE_ONE, ss, u1);
        X25519Field.carry(u1);

        int[] u2 = X25519Field.create();
        X25519Field.add(FE_ONE, ss, u2);
        X25519Field.carry(u2);

        int[] u2Sqr = X25519Field.create();
        X25519Field.sqr(u2, u2Sqr);

        int[] u1Sqr = X25519Field.create();
        X25519Field.sqr(u1, u1Sqr);

        int[] v = X25519Field.create();
        X25519Field.mul(FE_D, u1Sqr, v);
        X25519Field.negate(v, v);
        X25519Field.sub(v, u2Sqr, v);
        X25519Field.carry(v);

        int[] vu2Sqr = X25519Field.create();
        X25519Field.mul(v, u2Sqr, vu2Sqr);

        int[] invsqrt = X25519Field.create();
        int wasSquare = sqrtRatioM1(FE_ONE, vu2Sqr, invsqrt);

        int[] denX = X25519Field.create();
        X25519Field.mul(invsqrt, u2, denX);

        int[] denY = X25519Field.create();
        X25519Field.mul(invsqrt, denX, denY);
        X25519Field.mul(denY, v, denY);

        int[] px = X25519Field.create();
        X25519Field.add(s, s, px);
        X25519Field.mul(px, denX, px);
        ctAbs(px);

        int[] py = X25519Field.create();
        X25519Field.mul(u1, denY, py);

        int[] pt = X25519Field.create();
        X25519Field.mul(px, py, pt);

        X25519Field.normalize(py);
        int invalid = (wasSquare ^ -1) | isNegative(pt) | X25519Field.isZero(py);
        if (invalid != 0) {
            throw new IllegalArgumentException("Invalid Ristretto255 point");
        }
        return new Ristretto255(px, py, copyOf(FE_ONE), pt);
    }

    /** Encodes this point to its unique canonical 32-byte RFC 9496 representation. */
    public byte[] encode() {
        int[] zPlusY = X25519Field.create();
        int[] zMinusY = X25519Field.create();
        X25519Field.apm(z, y, zPlusY, zMinusY);

        int[] u1 = X25519Field.create();
        X25519Field.mul(zPlusY, zMinusY, u1);

        int[] u2 = X25519Field.create();
        X25519Field.mul(x, y, u2);

        int[] u2Sqr = X25519Field.create();
        X25519Field.sqr(u2, u2Sqr);

        int[] u1u2Sqr = X25519Field.create();
        X25519Field.mul(u1, u2Sqr, u1u2Sqr);

        int[] invsqrt = X25519Field.create();
        sqrtRatioM1(FE_ONE, u1u2Sqr, invsqrt);

        int[] den1 = X25519Field.create();
        X25519Field.mul(invsqrt, u1, den1);

        int[] den2 = X25519Field.create();
        X25519Field.mul(invsqrt, u2, den2);

        int[] zInv = X25519Field.create();
        X25519Field.mul(den1, den2, zInv);
        X25519Field.mul(zInv, t, zInv);

        int[] ix0 = X25519Field.create();
        int[] iy0 = X25519Field.create();
        X25519Field.mul(x, FE_SQRT_M1, ix0);
        X25519Field.mul(y, FE_SQRT_M1, iy0);

        int[] enchantedDenom = X25519Field.create();
        X25519Field.mul(den1, FE_INVSQRT_A_MINUS_D, enchantedDenom);

        int[] tzInv = X25519Field.create();
        X25519Field.mul(t, zInv, tzInv);
        int rotate = isNegative(tzInv); // 0 or -1

        int[] px = copyOf(x);
        int[] py = copyOf(y);
        int[] denInv = copyOf(den2);
        X25519Field.cmov(rotate, iy0, 0, px, 0);
        X25519Field.cmov(rotate, ix0, 0, py, 0);
        X25519Field.cmov(rotate, enchantedDenom, 0, denInv, 0);

        int[] xzInv = X25519Field.create();
        X25519Field.mul(px, zInv, xzInv);
        int negY = isNegative(xzInv) & 1;
        X25519Field.cnegate(negY, py);

        int[] zMinusPy = X25519Field.create();
        X25519Field.sub(z, py, zMinusPy);

        int[] s = X25519Field.create();
        X25519Field.mul(denInv, zMinusPy, s);
        ctAbs(s);
        X25519Field.normalize(s);

        byte[] out = new byte[ENCODED_LENGTH];
        X25519Field.encode(s, out, 0);
        return out;
    }

    /** RFC 9496 §4.3.4 one-way map from 64 uniform bytes to a Ristretto255 element. */
    public static Ristretto255 fromUniformBytes(byte[] bytes64) {
        if (bytes64 == null || bytes64.length != 64) {
            throw new IllegalArgumentException("fromUniformBytes requires exactly 64 bytes");
        }
        Ristretto255 p1 = elligatorMap(bytes64, 0);
        Ristretto255 p2 = elligatorMap(bytes64, 32);
        return p1.add(p2);
    }

    private static Ristretto255 elligatorMap(byte[] bytes, int off) {
        int[] r0 = X25519Field.create();
        X25519Field.decode255(bytes, off, r0, 0);

        int[] r0Sqr = X25519Field.create();
        X25519Field.sqr(r0, r0Sqr);

        int[] r = X25519Field.create();
        X25519Field.mul(FE_SQRT_M1, r0Sqr, r);

        int[] rPlusOne = copyOf(r);
        X25519Field.addOne(rPlusOne);
        int[] u = X25519Field.create();
        X25519Field.mul(rPlusOne, FE_ONE_MINUS_D_SQ, u);

        int[] c = copyOf(FE_NEG_ONE);

        int[] rMulD = X25519Field.create();
        X25519Field.mul(r, FE_D, rMulD);
        int[] cMinusRD = X25519Field.create();
        X25519Field.sub(c, rMulD, cMinusRD);
        int[] rPlusD = X25519Field.create();
        X25519Field.add(r, FE_D, rPlusD);
        int[] v = X25519Field.create();
        X25519Field.mul(cMinusRD, rPlusD, v);

        int[] s = X25519Field.create();
        int wasSquare = sqrtRatioM1(u, v, s); // 0 or -1

        int[] sPrime = X25519Field.create();
        X25519Field.mul(s, r0, sPrime);
        ctAbs(sPrime);
        X25519Field.negate(sPrime, sPrime);

        int notSquare = wasSquare ^ -1;
        X25519Field.cmov(notSquare, sPrime, 0, s, 0);
        X25519Field.cmov(notSquare, r, 0, c, 0);

        int[] rMinusOne = copyOf(r);
        X25519Field.subOne(rMinusOne);
        int[] n = X25519Field.create();
        X25519Field.mul(c, rMinusOne, n);
        X25519Field.mul(n, FE_D_MINUS_ONE_SQ, n);
        X25519Field.sub(n, v, n);

        int[] w0 = X25519Field.create();
        X25519Field.mul(s, v, w0);
        X25519Field.add(w0, w0, w0);

        int[] w1 = X25519Field.create();
        X25519Field.mul(n, FE_SQRT_AD_MINUS_ONE, w1);

        int[] sSqr = X25519Field.create();
        X25519Field.sqr(s, sSqr);
        int[] w2 = X25519Field.create();
        int[] w3 = X25519Field.create();
        X25519Field.apm(FE_ONE, sSqr, w3, w2);

        int[] px = X25519Field.create();
        int[] py = X25519Field.create();
        int[] pz = X25519Field.create();
        int[] pt = X25519Field.create();
        X25519Field.mul(w0, w3, px);
        X25519Field.mul(w2, w1, py);
        X25519Field.mul(w1, w3, pz);
        X25519Field.mul(w0, w2, pt);
        return new Ristretto255(px, py, pz, pt);
    }

    // -----------------------------------------------------------------------
    // Group Arithmetic (Unified Complete Twisted Edwards + Constant-Time Mul)
    // -----------------------------------------------------------------------

    public Ristretto255 add(Ristretto255 other) {
        int[] y1MinusX1 = X25519Field.create();
        int[] y1PlusX1 = X25519Field.create();
        X25519Field.apm(this.y, this.x, y1PlusX1, y1MinusX1);

        int[] y2MinusX2 = X25519Field.create();
        int[] y2PlusX2 = X25519Field.create();
        X25519Field.apm(other.y, other.x, y2PlusX2, y2MinusX2);

        int[] a = X25519Field.create();
        int[] b = X25519Field.create();
        X25519Field.mul(y1MinusX1, y2MinusX2, a);
        X25519Field.mul(y1PlusX1, y2PlusX2, b);

        int[] c = X25519Field.create();
        X25519Field.mul(this.t, other.t, c);
        X25519Field.mul(c, FE_2D, c);

        int[] d = X25519Field.create();
        X25519Field.mul(this.z, other.z, d);
        X25519Field.add(d, d, d);

        int[] e = X25519Field.create();
        int[] h = X25519Field.create();
        X25519Field.apm(b, a, h, e);

        int[] f = X25519Field.create();
        int[] g = X25519Field.create();
        X25519Field.apm(d, c, g, f);

        int[] rx = X25519Field.create();
        int[] ry = X25519Field.create();
        int[] rz = X25519Field.create();
        int[] rt = X25519Field.create();
        X25519Field.mul(e, f, rx);
        X25519Field.mul(g, h, ry);
        X25519Field.mul(f, g, rz);
        X25519Field.mul(e, h, rt);
        return new Ristretto255(rx, ry, rz, rt);
    }

    public Ristretto255 negate() {
        int[] nx = X25519Field.create();
        int[] nt = X25519Field.create();
        X25519Field.negate(this.x, nx);
        X25519Field.negate(this.t, nt);
        return new Ristretto255(nx, copyOf(this.y), copyOf(this.z), nt);
    }

    public Ristretto255 subtract(Ristretto255 other) {
        return this.add(other.negate());
    }

    /**
     * Constant-time scalar multiplication using a 256-step Montgomery-style
     * binary ladder with branchless {@link X25519Field#cswap} on every bit.
     */
    public Ristretto255 multiply(Scalar scalar) {
        byte[] k = scalar.toBytes();
        int[] r0x = X25519Field.create(), r0y = copyOf(FE_ONE), r0z = copyOf(FE_ONE), r0t = X25519Field.create();
        int[] r1x = copyOf(this.x), r1y = copyOf(this.y), r1z = copyOf(this.z), r1t = copyOf(this.t);

        for (int i = 255; i >= 0; i--) {
            int bit = (k[i >>> 3] >>> (i & 7)) & 1;
            cswapPoint(bit, r0x, r0y, r0z, r0t, r1x, r1y, r1z, r1t);
            Ristretto255 p0 = new Ristretto255(r0x, r0y, r0z, r0t);
            Ristretto255 p1 = new Ristretto255(r1x, r1y, r1z, r1t);
            Ristretto255 sum = p0.add(p1);
            Ristretto255 dbl = p0.add(p0);
            r0x = dbl.x; r0y = dbl.y; r0z = dbl.z; r0t = dbl.t;
            r1x = sum.x; r1y = sum.y; r1z = sum.z; r1t = sum.t;
            cswapPoint(bit, r0x, r0y, r0z, r0t, r1x, r1y, r1z, r1t);
        }
        return new Ristretto255(r0x, r0y, r0z, r0t);
    }

    /** Constant-time RFC 9496 §4.3.3 equivalence check. */
    public boolean equalsPoint(Ristretto255 other) {
        int[] lhs1 = X25519Field.create(), rhs1 = X25519Field.create();
        int[] lhs2 = X25519Field.create(), rhs2 = X25519Field.create();
        X25519Field.mul(this.x, other.y, lhs1);
        X25519Field.mul(this.y, other.x, rhs1);
        X25519Field.mul(this.y, other.y, lhs2);
        X25519Field.mul(this.x, other.x, rhs2);
        X25519Field.normalize(lhs1);
        X25519Field.normalize(rhs1);
        X25519Field.normalize(lhs2);
        X25519Field.normalize(rhs2);
        return (X25519Field.areEqual(lhs1, rhs1) | X25519Field.areEqual(lhs2, rhs2)) != 0;
    }

    public boolean isIdentity() {
        return equalsPoint(IDENTITY);
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Ristretto255 other && equalsPoint(other);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(encode());
    }

    // -----------------------------------------------------------------------
    // Internal Constant-Time Field Helpers
    // -----------------------------------------------------------------------

    private static void cswapPoint(
            int bit,
            int[] ax, int[] ay, int[] az, int[] at,
            int[] bx, int[] by, int[] bz, int[] bt
    ) {
        X25519Field.cswap(bit, ax, bx);
        X25519Field.cswap(bit, ay, by);
        X25519Field.cswap(bit, az, bz);
        X25519Field.cswap(bit, at, bt);
    }

    /** Returns -1 if canonical field element is odd (LSB == 1), 0 otherwise. */
    private static int isNegative(int[] fe) {
        int[] tmp = copyOf(fe);
        X25519Field.normalize(tmp);
        byte[] enc = new byte[32];
        X25519Field.encode(tmp, enc, 0);
        return -(enc[0] & 1);
    }

    private static void ctAbs(int[] fe) {
        int neg = isNegative(fe) & 1;
        X25519Field.cnegate(neg, fe);
    }

    /**
     * Constant-time RFC 9496 §4.2 SQRT_RATIO_M1(u, v).
     * Writes r into `out` and returns -1 if u/v is square, 0 otherwise.
     */
    private static int sqrtRatioM1(int[] u, int[] v, int[] out) {
        int[] v2 = X25519Field.create();
        int[] v3 = X25519Field.create();
        int[] uv3 = X25519Field.create();
        int[] v4 = X25519Field.create();
        int[] uv7 = X25519Field.create();

        X25519Field.sqr(v, v2);
        X25519Field.mul(v2, v, v3);
        X25519Field.mul(u, v3, uv3);
        X25519Field.sqr(v2, v4);
        X25519Field.mul(uv3, v4, uv7);

        int[] pow = X25519Field.create();
        powPm5d8(uv7, pow);

        int[] r = X25519Field.create();
        X25519Field.mul(uv3, pow, r);

        int[] check = X25519Field.create();
        X25519Field.sqr(r, check);
        X25519Field.mul(check, v, check);
        X25519Field.normalize(check);

        int[] uNorm = copyOf(u);
        X25519Field.normalize(uNorm);

        int[] negU = X25519Field.create();
        X25519Field.negate(uNorm, negU);
        X25519Field.normalize(negU);

        int[] negUSqrtM1 = X25519Field.create();
        X25519Field.mul(negU, FE_SQRT_M1, negUSqrtM1);
        X25519Field.normalize(negUSqrtM1);

        int correctSign = X25519Field.areEqual(check, uNorm);
        int flippedSign = X25519Field.areEqual(check, negU);
        int flippedSignI = X25519Field.areEqual(check, negUSqrtM1);

        int[] rPrime = X25519Field.create();
        X25519Field.mul(FE_SQRT_M1, r, rPrime);
        X25519Field.cmov(flippedSign | flippedSignI, rPrime, 0, r, 0);
        ctAbs(r);
        X25519Field.copy(r, 0, out, 0);
        return correctSign | flippedSign;
    }

    /** Computes x^((p-5)/8) mod p using a fixed addition chain (constant-time). */
    private static void powPm5d8(int[] x, int[] out) {
        // (p - 5) / 8 = 2^252 - 3
        int[] x2 = X25519Field.create();
        int[] x3 = X25519Field.create();
        int[] t0 = X25519Field.create();
        int[] t1 = X25519Field.create();
        int[] t2 = X25519Field.create();

        X25519Field.sqr(x, x2);
        X25519Field.mul(x2, x, x3);

        // x^(2^5 - 1)
        X25519Field.sqr(x3, 2, t0);
        X25519Field.mul(t0, x3, t0); // 2^4 - 1
        X25519Field.sqr(t0, t1);
        X25519Field.mul(t1, x, t1);  // 2^5 - 1

        // x^(2^10 - 1)
        X25519Field.sqr(t1, 5, t0);
        X25519Field.mul(t0, t1, t0);

        // x^(2^20 - 1)
        X25519Field.sqr(t0, 10, t1);
        X25519Field.mul(t1, t0, t1);

        // x^(2^40 - 1)
        X25519Field.sqr(t1, 20, t2);
        X25519Field.mul(t2, t1, t2);

        // x^(2^50 - 1)
        X25519Field.sqr(t2, 10, t2);
        X25519Field.mul(t2, t0, t2);

        // x^(2^100 - 1)
        X25519Field.sqr(t2, 50, t1);
        X25519Field.mul(t1, t2, t1);

        // x^(2^200 - 1)
        X25519Field.sqr(t1, 100, t0);
        X25519Field.mul(t0, t1, t0);

        // x^(2^250 - 1)
        X25519Field.sqr(t0, 50, t0);
        X25519Field.mul(t0, t2, t0);

        // x^(2^252 - 3) = (x^(2^250 - 1))^4 * x = x^(2^252 - 4 + 1)
        X25519Field.sqr(t0, 2, t0);
        X25519Field.mul(t0, x, out);
    }

    /** Checks unsigned 32-byte little-endian value is strictly < p = 2^255 - 19. */
    private static boolean isCanonicalFieldBytes(byte[] bytes) {
        if ((bytes[31] & 0x80) != 0) {
            return false;
        }
        // Only values with bytes[31] == 0x7F and bytes[1..30] == 0xFF can be >= p
        int allHigh = ((bytes[31] & 0xFF) == 0x7F) ? 1 : 0;
        for (int i = 1; i < 31; i++) {
            allHigh &= ((bytes[i] & 0xFF) == 0xFF) ? 1 : 0;
        }
        if (allHigh == 1 && (bytes[0] & 0xFF) >= 0xED) {
            return false;
        }
        return true;
    }

    private static int[] copyOf(int[] src) {
        int[] dst = X25519Field.create();
        X25519Field.copy(src, 0, dst, 0);
        return dst;
    }

    private static int[] fromBigInt(BigInteger value) {
        BigInteger v = value.mod(P);
        byte[] le = new byte[32];
        byte[] be = v.toByteArray();
        int start = (be.length > 1 && be[0] == 0) ? 1 : 0;
        int len = Math.min(be.length - start, 32);
        for (int i = 0; i < len; i++) {
            le[i] = be[be.length - 1 - i];
        }
        int[] fe = X25519Field.create();
        X25519Field.decode255(le, 0, fe, 0);
        return fe;
    }

    private static BigInteger modSqrt(BigInteger a, BigInteger sqrtM1) {
        BigInteger r = a.modPow(P_MINUS_5_DIV_8.add(BigInteger.ONE), P);
        if (!r.multiply(r).mod(P).equals(a.mod(P))) {
            r = r.multiply(sqrtM1).mod(P);
        }
        if (!r.multiply(r).mod(P).equals(a.mod(P))) {
            throw new IllegalStateException("Expected quadratic residue");
        }
        return r;
    }
}
