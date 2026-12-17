package com.digital5.crypto.xeddsa;

import com.digital5.crypto.exception.SignatureVerificationException;
import org.springframework.stereotype.Component;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;

/**
 * XEdDSA signature verifier for X25519 public keys.
 * <p>
 * Implements verification per the Signal XEdDSA specification:
 * <a href="https://signal.org/docs/specifications/xeddsa/xeddsa.pdf">...</a>
 * <p>
 * XEdDSA verify is equivalent to standard Ed25519 verify (RFC 8032 §5.1.7)
 * with the public key derived from the X25519 Montgomery u-coordinate via
 * the birational map: y = (u - 1) / (u + 1) mod p. The actual Ed25519
 * verification is delegated to the JDK's built-in Ed25519 implementation
 * ({@link KeyFactory}/{@link Signature}, available since Java 15).
 */
@Component
public class XEdDsaVerifier {

    /** Field prime p = 2^255 - 19 */
    private static final BigInteger FIELD_PRIME = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    /** Curve order q = 2^252 + 27742317777372353535851937790883648493 */
    private static final BigInteger CURVE_ORDER = new BigInteger(
            "7237005577332262213973186563042994240857116359379907606001950938285454250989");

    private static final int KEY_LENGTH = 32;
    private static final int SIGNATURE_LENGTH = 64;

    /**
     * Small-order / degenerate X25519 u-coordinates (canonical values with u &lt; p),
     * 32-byte little-endian. From libsodium's X25519 small-order blocklist
     * (x25519_ref10.c has_small_order); its non-canonical entries (u &gt;= p) are
     * already covered by the {@code u >= p} rejection.
     */
    private static final byte[][] SMALL_ORDER_BLOCKLIST = {
            hexToBytes("0000000000000000000000000000000000000000000000000000000000000000"), // u = 0 (order 4)
            hexToBytes("0100000000000000000000000000000000000000000000000000000000000000"), // u = 1 (order 1)
            hexToBytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"), // order 8
            hexToBytes("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"), // order 8
            hexToBytes("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // u = p - 1 (order 2)
    };

    private static byte[] hexToBytes(String hex) {
        byte[] data = new byte[hex.length() / 2];
        for (int i = 0; i < hex.length(); i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

    /**
     * Verifies an XEdDSA signature against an X25519 public key.
     * <p>
     * Implements verification per the Signal XEdDSA specification:
     * <a href="https://signal.org/docs/specifications/xeddsa/xeddsa.pdf">XEdDSA</a>
     * <p>
     * Verification equation: [s]B = R + [h]A, checked by the JDK Ed25519 provider.
     *
     * @param x25519PublicKey 32-byte X25519 public key (Montgomery u-coordinate, little-endian)
     * @param message         the signed message (arbitrary length)
     * @param signature       64-byte XEdDSA signature (R || s, each 32 bytes little-endian)
     * @return true if the signature is valid
     * @throws SignatureVerificationException if inputs have invalid length or encoding
     */
    public boolean verify(byte[] x25519PublicKey, byte[] message, byte[] signature) throws SignatureVerificationException {
        validateInputs(x25519PublicKey, message, signature);

        // Reject u-coordinate >= p (non-canonical encoding)
        BigInteger uCoordinate = littleEndianToBigInteger(x25519PublicKey);
        if (uCoordinate.compareTo(FIELD_PRIME) >= 0) {
            return false;
        }

        // Reject small-order / degenerate X25519 points (allows trivial forgery;
        // u = p - 1 also makes the Montgomery-to-Edwards conversion undefined)
        for (byte[] blocked : SMALL_ORDER_BLOCKLIST) {
            if (MessageDigest.isEqual(x25519PublicKey, blocked)) {
                return false;
            }
        }

        // Reject scalar s >= q (prevents signature malleability)
        byte[] sBytes = Arrays.copyOfRange(signature, 32, 64);
        BigInteger scalar = littleEndianToBigInteger(sBytes);
        if (scalar.compareTo(CURVE_ORDER) >= 0) {
            return false;
        }

        try {
            // Convert Montgomery u-coordinate to Edwards y-coordinate
            byte[] edwardsKey = convertMontgomeryToEdwards(x25519PublicKey);

            // Sign bit is already 0, as XEdDSA mandates
            BigInteger y = littleEndianToBigInteger(edwardsKey);
            EdECPublicKeySpec spec = new EdECPublicKeySpec(
                    NamedParameterSpec.ED25519, new EdECPoint(false, y));
            PublicKey publicKey = KeyFactory.getInstance("Ed25519").generatePublic(spec);

            // Signature instances are not thread-safe; create one per call
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(publicKey);
            verifier.update(message);
            return verifier.verify(signature);

        } catch (ArithmeticException e) {
            // Denominator zero in Montgomery-to-Edwards conversion (u = p-1)
            return false;
        } catch (IllegalArgumentException | InvalidKeySpecException | InvalidKeyException
                 | SignatureException e) {
            // Invalid point encoding / malformed signature → signature invalid, never a 500
            return false;
        } catch (NoSuchAlgorithmException e) {
            throw new SignatureVerificationException("Ed25519 not available" + e);
        }
    }

    private void validateInputs(byte[] x25519PublicKey, byte[] message, byte[] signature) throws SignatureVerificationException {
        if (x25519PublicKey == null || x25519PublicKey.length != KEY_LENGTH) {
            throw new SignatureVerificationException(
                    "X25519 public key must be exactly 32 bytes, got " +
                            (x25519PublicKey == null ? "null" : x25519PublicKey.length));
        }
        if (signature == null || signature.length != SIGNATURE_LENGTH) {
            throw new SignatureVerificationException(
                    "Signature must be exactly 64 bytes, got " +
                            (signature == null ? "null" : signature.length));
        }
        if (message == null) {
            throw new SignatureVerificationException("Message must not be null");
        }
    }

    /**
     * Converts an X25519 public key (Montgomery u-coordinate) to an Ed25519 public key encoding.
     * <p>
     * Birational map per RFC 7748 §4.1: y = (u - 1) / (u + 1) mod p
     * Output encoding: y-coordinate little-endian with sign bit = 0 (bit 255).
     *
     * @param x25519PublicKey 32-byte Montgomery u-coordinate (little-endian)
     * @return 32-byte Ed25519 public key encoding
     * @throws ArithmeticException if the denominator (u + 1) is zero mod p
     */
    byte[] convertMontgomeryToEdwards(byte[] x25519PublicKey) {
        BigInteger uCoordinate = littleEndianToBigInteger(x25519PublicKey);

        // Reduce u mod p to handle edge cases where u >= p after interpretation
        uCoordinate = uCoordinate.mod(FIELD_PRIME);

        // y = (u - 1) / (u + 1) mod p
        // Division in modular arithmetic: multiply by modular inverse
        BigInteger numerator = uCoordinate.subtract(BigInteger.ONE).mod(FIELD_PRIME);
        BigInteger denominator = uCoordinate.add(BigInteger.ONE).mod(FIELD_PRIME);

        // When u = p-1, denominator is zero and modInverse is undefined
        if (denominator.equals(BigInteger.ZERO)) {
            throw new ArithmeticException("Denominator is zero: u = p-1 maps to undefined point");
        }

        BigInteger denominatorInverse = denominator.modInverse(FIELD_PRIME);
        BigInteger yCoordinate = numerator.multiply(denominatorInverse).mod(FIELD_PRIME);

        // Encode y as 32-byte little-endian with sign bit = 0
        byte[] encoded = bigIntegerToLittleEndian(yCoordinate, KEY_LENGTH);
        encoded[31] &= 0x7F; // Ensure sign bit is cleared

        return encoded;
    }

    /**
     * Interprets a little-endian byte array as an unsigned {@link BigInteger}.
     *
     * @param bytes the little-endian encoded value
     * @return the unsigned BigInteger representation
     */
    private static BigInteger littleEndianToBigInteger(byte[] bytes) {
        // Reverse to big-endian for BigInteger constructor
        byte[] reversed = new byte[bytes.length + 1]; // +1 to ensure unsigned (leading zero)
        for (int i = 0; i < bytes.length; i++) {
            reversed[bytes.length - i] = bytes[i];
        }
        // reversed[0] = 0 ensures positive interpretation
        return new BigInteger(reversed);
    }

    /**
     * Converts a non-negative {@link BigInteger} to a little-endian byte array of the specified length.
     *
     * @param value  the non-negative value to encode
     * @param length the desired output byte array length
     * @return the little-endian encoded byte array
     */
    private static byte[] bigIntegerToLittleEndian(BigInteger value, int length) {
        byte[] result = new byte[length];
        byte[] bigEndian = value.toByteArray(); // signed big-endian representation

        // Copy bytes in reverse, skipping the leading sign byte if present
        int sourceStart = (bigEndian[0] == 0 && bigEndian.length > 1) ? 1 : 0;
        int sourceLength = bigEndian.length - sourceStart;
        int copyLength = Math.min(sourceLength, length);

        for (int i = 0; i < copyLength; i++) {
            result[i] = bigEndian[bigEndian.length - 1 - i];
        }
        return result;
    }
}
