package com.digital5.crypto.groups;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

/**
 * Shared Private Group System crypto primitives (generators, hashing,
 * EncodeToG, request-context construction, and generalized Fiat-Shamir Schnorr
 * proof engine), matching SignalProtocolReactLib/src/groups byte-for-byte.
 */
public final class GroupCrypto {

    private static final String GEN_LABEL = "D5_PG_GEN_V1";
    private static final String ENCODE_PAD_LABEL = "D5_ENCODE_TO_G_V1";
    private static final String SCHNORR_DOMAIN = "D5_SCHNORR_V1";
    public static final String HASH_UID_G_LABEL = "D5_PG_UID_G_V1";
    public static final String HASH_UID_S_LABEL = "D5_PG_UID_S_V1";

    private GroupCrypto() {}

    // -----------------------------------------------------------------------
    // Hashing & Encoding
    // -----------------------------------------------------------------------

    public static byte[] sha512(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            for (byte[] p : parts) {
                md.update(p);
            }
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 unavailable", e);
        }
    }

    public static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) {
                md.update(p);
            }
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static Ristretto255 hashToGroup(String label, byte[]... parts) {
        byte[][] all = new byte[parts.length + 2][];
        all[0] = label.getBytes(StandardCharsets.UTF_8);
        all[1] = new byte[]{0};
        System.arraycopy(parts, 0, all, 2, parts.length);
        return Ristretto255.fromUniformBytes(sha512(all));
    }

    public static Scalar hashToScalar(String label, byte[]... parts) {
        byte[][] all = new byte[parts.length + 2][];
        all[0] = label.getBytes(StandardCharsets.UTF_8);
        all[1] = new byte[]{0};
        System.arraycopy(parts, 0, all, 2, parts.length);
        return Scalar.fromUniform64(sha512(all));
    }

    public static byte[] uuidToBytes(String uuidStr) {
        UUID uuid = UUID.fromString(uuidStr);
        ByteBuffer buf = ByteBuffer.allocate(16);
        buf.putLong(uuid.getMostSignificantBits());
        buf.putLong(uuid.getLeastSignificantBits());
        return buf.array();
    }

    /** Deterministic canonical counter-padded encoding of 16 bytes into Ristretto255. */
    public static Ristretto255 encodeToGroup(byte[] bytes16) {
        if (bytes16 == null || bytes16.length != 16) {
            throw new IllegalArgumentException("encodeToGroup requires 16 bytes");
        }
        byte[] label = ENCODE_PAD_LABEL.getBytes(StandardCharsets.UTF_8);
        byte[] sep = new byte[]{0};
        byte[] ctrBytes = new byte[2];
        byte[] candidate = new byte[32];

        for (int ctr = 0; ctr <= 0xFFFF; ctr++) {
            ctrBytes[0] = (byte) (ctr & 0xFF);
            ctrBytes[1] = (byte) ((ctr >>> 8) & 0xFF);
            byte[] tag = sha512(label, sep, ctrBytes, bytes16);
            candidate[0] = ctrBytes[0];
            candidate[1] = ctrBytes[1];
            System.arraycopy(bytes16, 0, candidate, 2, 16);
            System.arraycopy(tag, 0, candidate, 18, 13);
            candidate[31] = 0x00;
            try {
                Ristretto255 p = Ristretto255.decode(candidate);
                if (!p.isIdentity()) {
                    return p;
                }
            } catch (IllegalArgumentException ignored) {
                // Try next counter
            }
        }
        throw new IllegalStateException("encodeToGroup exhausted counter space");
    }

    public static byte[] u32be(int v) {
        return new byte[]{
                (byte) (v >>> 24),
                (byte) (v >>> 16),
                (byte) (v >>> 8),
                (byte) v
        };
    }

    public static byte[] u64be(long v) {
        return ByteBuffer.allocate(8).putLong(v).array();
    }

    public static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            out.writeBytes(p);
        }
        return out.toByteArray();
    }

    /** Canonical request-context bytes bound into π_A / π_P transcripts. */
    public static byte[] buildRequestContext(String action, String groupId, long expectedRevision, byte[] payloadBytes) {
        byte[] actionBytes = action.getBytes(StandardCharsets.UTF_8);
        byte[] gidBytes = groupId.getBytes(StandardCharsets.UTF_8);
        byte[] body = payloadBytes == null ? new byte[0] : payloadBytes;
        return concat(
                u32be(actionBytes.length),
                actionBytes,
                u32be(gidBytes.length),
                gidBytes,
                u64be(expectedRevision),
                u32be(body.length),
                body
        );
    }

    // -----------------------------------------------------------------------
    // Deterministic Generators
    // -----------------------------------------------------------------------

    public static final class Generators {
        public static final Ristretto255 G = Ristretto255.BASE;
        public static final Ristretto255 G_W = gen("Gw");
        public static final Ristretto255 G_W_PRIME = gen("Gw_prime");
        public static final Ristretto255 G_X0 = gen("Gx0");
        public static final Ristretto255 G_X1 = gen("Gx1");
        public static final Ristretto255 G_V = gen("GV");
        public static final Ristretto255[] G_Y = new Ristretto255[]{
                G,
                gen("Gy1"), gen("Gy2"), gen("Gy3"), gen("Gy4"), gen("Gy5"), gen("Gy6"), gen("Gy7")
        };
        public static final Ristretto255[] G_M = new Ristretto255[]{
                G,
                gen("Gm1"), gen("Gm2"), gen("Gm3"), gen("Gm4"), gen("Gm5"), gen("Gm6"), gen("Gm7")
        };
        public static final Ristretto255 G_A = gen("Ga");
        public static final Ristretto255 G_A0 = gen("Ga0");
        public static final Ristretto255 G_A1 = gen("Ga1");
        public static final Ristretto255 G_BA = gen("Gba");
        public static final Ristretto255 G_BB = gen("Gbb");
        public static final Ristretto255 G_B0 = gen("Gb0");
        public static final Ristretto255 G_B1 = gen("Gb1");
        public static final Ristretto255 H1 = gen("H1");
        public static final Ristretto255 H2 = gen("H2");
        public static final Ristretto255 H3 = gen("H3");

        private static Ristretto255 gen(String name) {
            return hashToGroup(GEN_LABEL, name.getBytes(StandardCharsets.UTF_8));
        }

        private Generators() {}
    }

    // -----------------------------------------------------------------------
    // Generalized Fiat-Shamir Schnorr Proofs
    // -----------------------------------------------------------------------

    public record SchnorrTerm(int witnessIndex, Ristretto255 base) {}

    public record SchnorrEquation(Ristretto255 lhs, List<SchnorrTerm> terms) {}

    public record SchnorrStatement(
            String label,
            int witnessCount,
            List<SchnorrEquation> equations,
            List<Ristretto255> extraPublicPoints,
            byte[] context
    ) {}

    private static Scalar computeChallenge(SchnorrStatement stmt, List<Ristretto255> announcements) {
        byte[] labelBytes = stmt.label().getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        buf.writeBytes(u32be(labelBytes.length));
        buf.writeBytes(labelBytes);
        buf.writeBytes(u32be(stmt.context().length));
        buf.writeBytes(stmt.context());
        buf.writeBytes(u32be(stmt.extraPublicPoints().size()));
        for (Ristretto255 p : stmt.extraPublicPoints()) {
            buf.writeBytes(p.encode());
        }
        buf.writeBytes(u32be(stmt.equations().size()));
        for (SchnorrEquation eq : stmt.equations()) {
            buf.writeBytes(eq.lhs().encode());
        }
        for (Ristretto255 a : announcements) {
            buf.writeBytes(a.encode());
        }
        return hashToScalar(SCHNORR_DOMAIN, buf.toByteArray());
    }

    public static byte[] proveSchnorr(SchnorrStatement stmt, Scalar[] witnesses) {
        if (witnesses.length != stmt.witnessCount()) {
            throw new IllegalArgumentException("Witness count mismatch");
        }
        Scalar[] k = new Scalar[stmt.witnessCount()];
        for (int i = 0; i < k.length; i++) {
            k[i] = Scalar.randomNonZero();
        }
        List<Ristretto255> announcements = stmt.equations().stream().map(eq -> {
            Ristretto255 acc = Ristretto255.IDENTITY;
            for (SchnorrTerm term : eq.terms()) {
                acc = acc.add(term.base().multiply(k[term.witnessIndex()]));
            }
            return acc;
        }).toList();

        Scalar challenge = computeChallenge(stmt, announcements);
        byte[] out = new byte[Scalar.LENGTH * (1 + stmt.witnessCount())];
        System.arraycopy(challenge.toBytes(), 0, out, 0, Scalar.LENGTH);
        for (int i = 0; i < stmt.witnessCount(); i++) {
            Scalar r = k[i].add(challenge.multiply(witnesses[i]));
            System.arraycopy(r.toBytes(), 0, out, Scalar.LENGTH * (1 + i), Scalar.LENGTH);
        }
        return out;
    }

    public static boolean verifySchnorr(SchnorrStatement stmt, byte[] proof) {
        int expectedLen = Scalar.LENGTH * (1 + stmt.witnessCount());
        if (proof == null || proof.length != expectedLen) {
            return false;
        }
        Scalar challenge;
        Scalar[] responses = new Scalar[stmt.witnessCount()];
        try {
            challenge = Scalar.fromBytesStrict(Arrays.copyOfRange(proof, 0, Scalar.LENGTH));
            for (int i = 0; i < stmt.witnessCount(); i++) {
                int off = Scalar.LENGTH * (1 + i);
                responses[i] = Scalar.fromBytesStrict(Arrays.copyOfRange(proof, off, off + Scalar.LENGTH));
            }
        } catch (IllegalArgumentException e) {
            return false;
        }

        Scalar negChallenge = challenge.negate();
        List<Ristretto255> announcements = stmt.equations().stream().map(eq -> {
            Ristretto255 acc = Ristretto255.IDENTITY;
            for (SchnorrTerm term : eq.terms()) {
                acc = acc.add(term.base().multiply(responses[term.witnessIndex()]));
            }
            return acc.add(eq.lhs().multiply(negChallenge));
        }).toList();

        Scalar expected = computeChallenge(stmt, announcements);
        return MessageDigest.isEqual(challenge.toBytes(), expected.toBytes());
    }
}
