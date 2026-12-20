package com.digital5.crypto.groups;

import com.digital5.crypto.groups.GroupCrypto.Generators;
import com.digital5.crypto.groups.GroupCrypto.SchnorrEquation;
import com.digital5.crypto.groups.GroupCrypto.SchnorrStatement;
import com.digital5.crypto.groups.GroupCrypto.SchnorrTerm;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Server-side KVAC issuer and presentation verifier for Signal Private Groups
 * (4-attribute AuthCredential and 7-attribute 32-byte split ProfileKeyCredential).
 */
public final class KvacCrypto {

    private static final String LABEL_PI_I = "D5_PG_AUTH_ISSUE_V1";
    private static final String LABEL_PI_B = "D5_PG_PK_REQ_V1";
    private static final String LABEL_PI_BI = "D5_PG_PK_ISSUE_V1";
    private static final String LABEL_PI_A = "D5_PG_AUTH_PRES_V1";
    private static final String LABEL_PI_P = "D5_PG_PK_PRES_V1";

    private KvacCrypto() {}

    public record IssuerSecretKey(Scalar w, Scalar wPrime, Scalar x0, Scalar x1, Scalar[] y) {}

    public record IssuerPublicParams(Ristretto255 cw, Ristretto255 i) {}

    public record ServerSecretParams(IssuerSecretKey auth, IssuerSecretKey profileKey) {
        public static ServerSecretParams fromSeed(String seed) {
            byte[] seedBytes = seed.getBytes(StandardCharsets.UTF_8);
            IssuerSecretKey auth = deriveKey(seedBytes, "auth", 4);
            IssuerSecretKey pk = deriveKey(seedBytes, "profileKey", 7);
            return new ServerSecretParams(auth, pk);
        }

        private static IssuerSecretKey deriveKey(byte[] seed, String scope, int count) {
            Scalar w = GroupCrypto.hashToScalar("D5_ISSUER_" + scope + "_w", seed);
            Scalar wp = GroupCrypto.hashToScalar("D5_ISSUER_" + scope + "_wp", seed);
            Scalar x0 = GroupCrypto.hashToScalar("D5_ISSUER_" + scope + "_x0", seed);
            Scalar x1 = GroupCrypto.hashToScalar("D5_ISSUER_" + scope + "_x1", seed);
            Scalar[] y = new Scalar[count];
            for (int i = 0; i < count; i++) {
                y[i] = GroupCrypto.hashToScalar("D5_ISSUER_" + scope + "_y" + (i + 1), seed);
            }
            return new IssuerSecretKey(w, wp, x0, x1, y);
        }
    }

    public record ServerPublicParams(IssuerPublicParams auth, IssuerPublicParams profileKey) {}

    public record AuthCredentialResponseData(long redemptionDay, byte[] t, byte[] u, byte[] v, byte[] proof) {}

    public record ProfileKeyCommitmentData(Ristretto255 j1, Ristretto255 j2, Ristretto255 j3, Ristretto255 j4) {
        public static ProfileKeyCommitmentData decode(byte[] bytes128) {
            if (bytes128 == null || bytes128.length != 128) {
                throw new IllegalArgumentException("ProfileKeyCommitment must be 128 bytes");
            }
            return new ProfileKeyCommitmentData(
                    Ristretto255.decode(slice(bytes128, 0, 32)),
                    Ristretto255.decode(slice(bytes128, 32, 64)),
                    Ristretto255.decode(slice(bytes128, 64, 96)),
                    Ristretto255.decode(slice(bytes128, 96, 128))
            );
        }
    }

    public record ProfileKeyRequestData(
            Ristretto255 publicKeyY,
            Ristretto255 d1, Ristretto255 d2,
            Ristretto255 e1, Ristretto255 e2,
            Ristretto255 f1, Ristretto255 f2,
            Ristretto255 k1, Ristretto255 k2,
            byte[] proof
    ) {}

    public record ProfileKeyResponseData(byte[] s1, byte[] s2, byte[] t, byte[] u, byte[] proof) {}

    public record AuthPresentationData(
            long redemptionDay,
            Ristretto255 ea1, Ristretto255 ea2,
            Ristretto255 cx0, Ristretto255 cx1,
            Ristretto255 cy1, Ristretto255 cy2, Ristretto255 cy3, Ristretto255 cy4,
            Ristretto255 cv, Ristretto255 cy2Prime,
            byte[] proof
    ) {}

    public record ProfileKeyPresentationData(
            Ristretto255 ea1, Ristretto255 ea2,
            Ristretto255 eb1, Ristretto255 eb2, Ristretto255 eb3,
            Ristretto255 cx0, Ristretto255 cx1,
            Ristretto255 cy1, Ristretto255 cy2, Ristretto255 cy3, Ristretto255 cy4,
            Ristretto255 cy5, Ristretto255 cy6, Ristretto255 cy7,
            Ristretto255 cv, Ristretto255 cy2Prime, Ristretto255 cy6Prime,
            byte[] proof
    ) {}

    // -----------------------------------------------------------------------
    // Public Parameters
    // -----------------------------------------------------------------------

    public static IssuerPublicParams deriveIssuerPublicParams(IssuerSecretKey sk) {
        Ristretto255 cw = Generators.G_W.multiply(sk.w()).add(Generators.G_W_PRIME.multiply(sk.wPrime()));
        Ristretto255 denom = Generators.G_X0.multiply(sk.x0()).add(Generators.G_X1.multiply(sk.x1()));
        for (int i = 0; i < sk.y().length; i++) {
            denom = denom.add(Generators.G_Y[i + 1].multiply(sk.y()[i]));
        }
        return new IssuerPublicParams(cw, Generators.G_V.subtract(denom));
    }

    public static ServerPublicParams deriveServerPublicParams(ServerSecretParams secret) {
        return new ServerPublicParams(
                deriveIssuerPublicParams(secret.auth()),
                deriveIssuerPublicParams(secret.profileKey())
        );
    }

    // -----------------------------------------------------------------------
    // AuthCredential Issuance (π_I)
    // -----------------------------------------------------------------------

    public static AuthCredentialResponseData issueAuthCredential(
            ServerSecretParams secret, String uid, long redemptionDay
    ) {
        IssuerSecretKey sk = secret.auth();
        IssuerPublicParams ip = deriveIssuerPublicParams(sk);
        byte[] uidBytes = GroupCrypto.uuidToBytes(uid);
        Ristretto255 m1 = GroupCrypto.encodeToGroup(uidBytes);
        Ristretto255 m2 = GroupCrypto.hashToGroup(GroupCrypto.HASH_UID_G_LABEL, uidBytes);
        Scalar m3Scalar = GroupCrypto.hashToScalar(GroupCrypto.HASH_UID_S_LABEL, uidBytes);
        Ristretto255 m3 = Generators.G_M[3].multiply(m3Scalar);
        Ristretto255 m4 = Generators.G_M[4].multiply(Scalar.ofLong(redemptionDay));

        Scalar t = Scalar.randomNonZero();
        byte[] tBytes = t.toBytes();
        Ristretto255 u = Generators.G.multiply(Scalar.randomNonZero());
        Ristretto255 tU = u.multiply(t);

        Ristretto255 v = Generators.G_W.multiply(sk.w())
                .add(u.multiply(sk.x0().add(sk.x1().multiply(t))))
                .add(m1.multiply(sk.y()[0]))
                .add(m2.multiply(sk.y()[1]))
                .add(m3.multiply(sk.y()[2]))
                .add(m4.multiply(sk.y()[3]));

        SchnorrStatement stmt = buildAuthIssueStatement(ip, tBytes, u, tU, v, m1, m2, m3, m4);
        byte[] proof = GroupCrypto.proveSchnorr(stmt, new Scalar[]{
                sk.w(), sk.wPrime(), sk.x0(), sk.x1(), sk.y()[0], sk.y()[1], sk.y()[2], sk.y()[3]
        });
        return new AuthCredentialResponseData(redemptionDay, tBytes, u.encode(), v.encode(), proof);
    }

    public static boolean verifyAuthCredentialResponse(
            ServerPublicParams pub, String uid, AuthCredentialResponseData resp
    ) {
        try {
            Scalar t = Scalar.fromBytesStrict(resp.t());
            Ristretto255 u = Ristretto255.decode(resp.u());
            Ristretto255 v = Ristretto255.decode(resp.v());
            if (u.isIdentity()) return false;
            byte[] uidBytes = GroupCrypto.uuidToBytes(uid);
            Ristretto255 m1 = GroupCrypto.encodeToGroup(uidBytes);
            Ristretto255 m2 = GroupCrypto.hashToGroup(GroupCrypto.HASH_UID_G_LABEL, uidBytes);
            Ristretto255 m3 = Generators.G_M[3].multiply(GroupCrypto.hashToScalar(GroupCrypto.HASH_UID_S_LABEL, uidBytes));
            Ristretto255 m4 = Generators.G_M[4].multiply(Scalar.ofLong(resp.redemptionDay()));
            SchnorrStatement stmt = buildAuthIssueStatement(pub.auth(), resp.t(), u, u.multiply(t), v, m1, m2, m3, m4);
            return GroupCrypto.verifySchnorr(stmt, resp.proof());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static SchnorrStatement buildAuthIssueStatement(
            IssuerPublicParams ip, byte[] tBytes, Ristretto255 u, Ristretto255 tU, Ristretto255 v,
            Ristretto255 m1, Ristretto255 m2, Ristretto255 m3, Ristretto255 m4
    ) {
        return new SchnorrStatement(
                LABEL_PI_I,
                8,
                List.of(
                        new SchnorrEquation(ip.cw(), List.of(
                                new SchnorrTerm(0, Generators.G_W),
                                new SchnorrTerm(1, Generators.G_W_PRIME)
                        )),
                        new SchnorrEquation(Generators.G_V.subtract(ip.i()), List.of(
                                new SchnorrTerm(2, Generators.G_X0),
                                new SchnorrTerm(3, Generators.G_X1),
                                new SchnorrTerm(4, Generators.G_Y[1]),
                                new SchnorrTerm(5, Generators.G_Y[2]),
                                new SchnorrTerm(6, Generators.G_Y[3]),
                                new SchnorrTerm(7, Generators.G_Y[4])
                        )),
                        new SchnorrEquation(v, List.of(
                                new SchnorrTerm(0, Generators.G_W),
                                new SchnorrTerm(2, u),
                                new SchnorrTerm(3, tU),
                                new SchnorrTerm(4, m1),
                                new SchnorrTerm(5, m2),
                                new SchnorrTerm(6, m3),
                                new SchnorrTerm(7, m4)
                        ))
                ),
                List.of(ip.cw(), ip.i(), u, tU, m1, m2, m3, m4, v),
                tBytes
        );
    }

    // -----------------------------------------------------------------------
    // ProfileKeyCredential Blind Issuance (π_B verify + π_BI issue)
    // -----------------------------------------------------------------------

    public static boolean verifyProfileKeyRequest(ProfileKeyCommitmentData c, ProfileKeyRequestData req) {
        SchnorrStatement stmt = new SchnorrStatement(
                LABEL_PI_B,
                6,
                List.of(
                        new SchnorrEquation(req.publicKeyY(), List.of(new SchnorrTerm(0, Generators.G))),
                        new SchnorrEquation(req.d1(), List.of(new SchnorrTerm(1, Generators.G))),
                        new SchnorrEquation(req.e1(), List.of(new SchnorrTerm(2, Generators.G))),
                        new SchnorrEquation(req.f1(), List.of(new SchnorrTerm(3, Generators.G))),
                        new SchnorrEquation(req.k1(), List.of(new SchnorrTerm(4, Generators.G))),
                        new SchnorrEquation(c.j1(), List.of(new SchnorrTerm(5, Generators.G))),
                        new SchnorrEquation(req.d2().subtract(c.j2()), List.of(
                                new SchnorrTerm(1, req.publicKeyY()),
                                new SchnorrTerm(5, Generators.H1.negate())
                        )),
                        new SchnorrEquation(req.e2().subtract(c.j3()), List.of(
                                new SchnorrTerm(2, req.publicKeyY()),
                                new SchnorrTerm(5, Generators.H2.negate())
                        )),
                        new SchnorrEquation(req.f2().subtract(c.j4()), List.of(
                                new SchnorrTerm(3, req.publicKeyY()),
                                new SchnorrTerm(5, Generators.H3.negate())
                        )),
                        new SchnorrEquation(req.k2(), List.of(
                                new SchnorrTerm(4, req.publicKeyY()),
                                new SchnorrTerm(5, Generators.G_M[7])
                        ))
                ),
                List.of(
                        req.publicKeyY(), req.d1(), req.d2(), req.e1(), req.e2(),
                        req.f1(), req.f2(), req.k1(), req.k2(),
                        c.j1(), c.j2(), c.j3(), c.j4()
                ),
                new byte[0]
        );
        return GroupCrypto.verifySchnorr(stmt, req.proof());
    }

    public static ProfileKeyResponseData issueProfileKeyCredential(
            ServerSecretParams secret, String uid, ProfileKeyCommitmentData commitment, ProfileKeyRequestData req
    ) {
        if (!verifyProfileKeyRequest(commitment, req)) {
            throw new IllegalArgumentException("Invalid ProfileKeyCredentialRequest proof");
        }
        IssuerSecretKey sk = secret.profileKey();
        IssuerPublicParams ip = deriveIssuerPublicParams(sk);

        byte[] uidBytes = GroupCrypto.uuidToBytes(uid);
        Ristretto255 n1 = GroupCrypto.encodeToGroup(uidBytes);
        Ristretto255 n2 = GroupCrypto.hashToGroup(GroupCrypto.HASH_UID_G_LABEL, uidBytes);
        Ristretto255 n3 = Generators.G_M[3].multiply(GroupCrypto.hashToScalar(GroupCrypto.HASH_UID_S_LABEL, uidBytes));

        Scalar t = Scalar.randomNonZero();
        byte[] tBytes = t.toBytes();
        Ristretto255 u = Generators.G.multiply(Scalar.randomNonZero());
        Ristretto255 tU = u.multiply(t);
        Scalar rPrime = Scalar.randomNonZero();

        Ristretto255 s1 = req.d1().multiply(sk.y()[3])
                .add(req.e1().multiply(sk.y()[4]))
                .add(req.f1().multiply(sk.y()[5]))
                .add(req.k1().multiply(sk.y()[6]))
                .add(Generators.G.multiply(rPrime));

        Ristretto255 s2 = req.d2().multiply(sk.y()[3])
                .add(req.e2().multiply(sk.y()[4]))
                .add(req.f2().multiply(sk.y()[5]))
                .add(req.k2().multiply(sk.y()[6]))
                .add(req.publicKeyY().multiply(rPrime))
                .add(Generators.G_W.multiply(sk.w()))
                .add(u.multiply(sk.x0().add(sk.x1().multiply(t))))
                .add(n1.multiply(sk.y()[0]))
                .add(n2.multiply(sk.y()[1]))
                .add(n3.multiply(sk.y()[2]));

        SchnorrStatement stmt = buildProfileKeyBlindIssueStatement(ip, req, tBytes, u, tU, n1, n2, n3, s1, s2);
        byte[] proof = GroupCrypto.proveSchnorr(stmt, new Scalar[]{
                sk.w(), sk.wPrime(), sk.x0(), sk.x1(),
                sk.y()[0], sk.y()[1], sk.y()[2], sk.y()[3], sk.y()[4], sk.y()[5], sk.y()[6],
                rPrime
        });
        return new ProfileKeyResponseData(s1.encode(), s2.encode(), tBytes, u.encode(), proof);
    }

    public static boolean verifyProfileKeyResponse(
            ServerPublicParams pub, String uid, ProfileKeyRequestData req, ProfileKeyResponseData resp
    ) {
        try {
            Scalar t = Scalar.fromBytesStrict(resp.t());
            Ristretto255 u = Ristretto255.decode(resp.u());
            Ristretto255 s1 = Ristretto255.decode(resp.s1());
            Ristretto255 s2 = Ristretto255.decode(resp.s2());
            if (u.isIdentity()) return false;
            byte[] uidBytes = GroupCrypto.uuidToBytes(uid);
            Ristretto255 n1 = GroupCrypto.encodeToGroup(uidBytes);
            Ristretto255 n2 = GroupCrypto.hashToGroup(GroupCrypto.HASH_UID_G_LABEL, uidBytes);
            Ristretto255 n3 = Generators.G_M[3].multiply(GroupCrypto.hashToScalar(GroupCrypto.HASH_UID_S_LABEL, uidBytes));
            SchnorrStatement stmt = buildProfileKeyBlindIssueStatement(
                    pub.profileKey(), req, resp.t(), u, u.multiply(t), n1, n2, n3, s1, s2
            );
            return GroupCrypto.verifySchnorr(stmt, resp.proof());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static SchnorrStatement buildProfileKeyBlindIssueStatement(
            IssuerPublicParams ip, ProfileKeyRequestData req, byte[] tBytes,
            Ristretto255 u, Ristretto255 tU, Ristretto255 n1, Ristretto255 n2, Ristretto255 n3,
            Ristretto255 s1, Ristretto255 s2
    ) {
        List<SchnorrTerm> iTerms = new ArrayList<>();
        iTerms.add(new SchnorrTerm(2, Generators.G_X0));
        iTerms.add(new SchnorrTerm(3, Generators.G_X1));
        for (int i = 0; i < 7; i++) {
            iTerms.add(new SchnorrTerm(4 + i, Generators.G_Y[i + 1]));
        }
        return new SchnorrStatement(
                LABEL_PI_BI,
                12,
                List.of(
                        new SchnorrEquation(ip.cw(), List.of(
                                new SchnorrTerm(0, Generators.G_W),
                                new SchnorrTerm(1, Generators.G_W_PRIME)
                        )),
                        new SchnorrEquation(Generators.G_V.subtract(ip.i()), iTerms),
                        new SchnorrEquation(s1, List.of(
                                new SchnorrTerm(7, req.d1()),
                                new SchnorrTerm(8, req.e1()),
                                new SchnorrTerm(9, req.f1()),
                                new SchnorrTerm(10, req.k1()),
                                new SchnorrTerm(11, Generators.G)
                        )),
                        new SchnorrEquation(s2, List.of(
                                new SchnorrTerm(7, req.d2()),
                                new SchnorrTerm(8, req.e2()),
                                new SchnorrTerm(9, req.f2()),
                                new SchnorrTerm(10, req.k2()),
                                new SchnorrTerm(11, req.publicKeyY()),
                                new SchnorrTerm(0, Generators.G_W),
                                new SchnorrTerm(2, u),
                                new SchnorrTerm(3, tU),
                                new SchnorrTerm(4, n1),
                                new SchnorrTerm(5, n2),
                                new SchnorrTerm(6, n3)
                        ))
                ),
                List.of(
                        ip.cw(), ip.i(), req.publicKeyY(),
                        req.d1(), req.d2(), req.e1(), req.e2(), req.f1(), req.f2(), req.k1(), req.k2(),
                        u, tU, n1, n2, n3, s1, s2
                ),
                tBytes
        );
    }

    // -----------------------------------------------------------------------
    // AuthCredentialPresentation Verification (π_A)
    // -----------------------------------------------------------------------

    public static boolean verifyAuthPresentation(
            ServerSecretParams secret, Ristretto255 groupPublicParams, AuthPresentationData p, byte[] requestContext
    ) {
        if (p.ea1().isIdentity()) {
            return false;
        }
        IssuerSecretKey sk = secret.auth();
        IssuerPublicParams ip = deriveIssuerPublicParams(sk);

        Ristretto255 m4 = Generators.G_M[4].multiply(Scalar.ofLong(p.redemptionDay()));
        Ristretto255 denom = Generators.G_W.multiply(sk.w())
                .add(p.cx0().multiply(sk.x0()))
                .add(p.cx1().multiply(sk.x1()))
                .add(p.cy1().multiply(sk.y()[0]))
                .add(p.cy2().multiply(sk.y()[1]))
                .add(p.cy3().multiply(sk.y()[2]))
                .add(p.cy4().add(m4).multiply(sk.y()[3]));
        Ristretto255 zPoint = p.cv().subtract(denom);

        SchnorrStatement stmt = new SchnorrStatement(
                LABEL_PI_A,
                12,
                List.of(
                        new SchnorrEquation(zPoint, List.of(new SchnorrTerm(0, ip.i()))),
                        new SchnorrEquation(p.cx1(), List.of(
                                new SchnorrTerm(11, p.cx0()),
                                new SchnorrTerm(8, Generators.G_X0),
                                new SchnorrTerm(0, Generators.G_X1)
                        )),
                        new SchnorrEquation(groupPublicParams, List.of(
                                new SchnorrTerm(1, Generators.G_A),
                                new SchnorrTerm(2, Generators.G_A0),
                                new SchnorrTerm(3, Generators.G_A1),
                                new SchnorrTerm(4, Generators.G_BA),
                                new SchnorrTerm(5, Generators.G_BB),
                                new SchnorrTerm(6, Generators.G_B0),
                                new SchnorrTerm(7, Generators.G_B1)
                        )),
                        new SchnorrEquation(p.cy1().subtract(p.ea2()), List.of(
                                new SchnorrTerm(0, Generators.G_Y[1]),
                                new SchnorrTerm(1, p.ea1().negate())
                        )),
                        new SchnorrEquation(p.cy2Prime(), List.of(new SchnorrTerm(3, p.cy2()))),
                        new SchnorrEquation(p.ea1(), List.of(
                                new SchnorrTerm(2, p.cy2()),
                                new SchnorrTerm(10, p.cy2Prime()),
                                new SchnorrTerm(9, Generators.G_Y[2])
                        )),
                        new SchnorrEquation(p.cy3(), List.of(
                                new SchnorrTerm(0, Generators.G_Y[3]),
                                new SchnorrTerm(10, Generators.G_M[3])
                        )),
                        new SchnorrEquation(p.cy4(), List.of(new SchnorrTerm(0, Generators.G_Y[4])))
                ),
                List.of(
                        ip.i(), groupPublicParams, p.ea1(), p.ea2(),
                        p.cx0(), p.cx1(), p.cy1(), p.cy2(), p.cy3(), p.cy4(),
                        p.cv(), p.cy2Prime(), zPoint
                ),
                GroupCrypto.concat(GroupCrypto.u64be(p.redemptionDay()), requestContext)
        );
        return GroupCrypto.verifySchnorr(stmt, p.proof());
    }

    // -----------------------------------------------------------------------
    // ProfileKeyCredentialPresentation Verification (π_P)
    // -----------------------------------------------------------------------

    public static boolean verifyProfileKeyPresentation(
            ServerSecretParams secret, Ristretto255 groupPublicParams, ProfileKeyPresentationData p, byte[] requestContext
    ) {
        if (p.ea1().isIdentity() || p.eb1().isIdentity()) {
            return false;
        }
        IssuerSecretKey sk = secret.profileKey();
        IssuerPublicParams ip = deriveIssuerPublicParams(sk);

        Ristretto255 denom = Generators.G_W.multiply(sk.w())
                .add(p.cx0().multiply(sk.x0()))
                .add(p.cx1().multiply(sk.x1()))
                .add(p.cy1().multiply(sk.y()[0]))
                .add(p.cy2().multiply(sk.y()[1]))
                .add(p.cy3().multiply(sk.y()[2]))
                .add(p.cy4().multiply(sk.y()[3]))
                .add(p.cy5().multiply(sk.y()[4]))
                .add(p.cy6().multiply(sk.y()[5]))
                .add(p.cy7().multiply(sk.y()[6]));
        Ristretto255 zPoint = p.cv().subtract(denom);

        SchnorrStatement stmt = new SchnorrStatement(
                LABEL_PI_P,
                14,
                List.of(
                        new SchnorrEquation(zPoint, List.of(new SchnorrTerm(0, ip.i()))),
                        new SchnorrEquation(p.cx1(), List.of(
                                new SchnorrTerm(13, p.cx0()),
                                new SchnorrTerm(8, Generators.G_X0),
                                new SchnorrTerm(0, Generators.G_X1)
                        )),
                        new SchnorrEquation(groupPublicParams, List.of(
                                new SchnorrTerm(1, Generators.G_A),
                                new SchnorrTerm(2, Generators.G_A0),
                                new SchnorrTerm(3, Generators.G_A1),
                                new SchnorrTerm(4, Generators.G_BA),
                                new SchnorrTerm(5, Generators.G_BB),
                                new SchnorrTerm(6, Generators.G_B0),
                                new SchnorrTerm(7, Generators.G_B1)
                        )),
                        new SchnorrEquation(p.cy1().subtract(p.ea2()), List.of(
                                new SchnorrTerm(0, Generators.G_Y[1]),
                                new SchnorrTerm(1, p.ea1().negate())
                        )),
                        new SchnorrEquation(p.cy2Prime(), List.of(new SchnorrTerm(3, p.cy2()))),
                        new SchnorrEquation(p.ea1(), List.of(
                                new SchnorrTerm(2, p.cy2()),
                                new SchnorrTerm(11, p.cy2Prime()),
                                new SchnorrTerm(9, Generators.G_Y[2])
                        )),
                        new SchnorrEquation(p.cy3(), List.of(
                                new SchnorrTerm(0, Generators.G_Y[3]),
                                new SchnorrTerm(11, Generators.G_M[3])
                        )),
                        new SchnorrEquation(p.cy4().subtract(p.eb2()), List.of(
                                new SchnorrTerm(0, Generators.G_Y[4]),
                                new SchnorrTerm(4, p.eb1().negate())
                        )),
                        new SchnorrEquation(p.cy5().subtract(p.eb3()), List.of(
                                new SchnorrTerm(0, Generators.G_Y[5]),
                                new SchnorrTerm(5, p.eb1().negate())
                        )),
                        new SchnorrEquation(p.cy6Prime(), List.of(new SchnorrTerm(7, p.cy6()))),
                        new SchnorrEquation(p.eb1(), List.of(
                                new SchnorrTerm(6, p.cy6()),
                                new SchnorrTerm(12, p.cy6Prime()),
                                new SchnorrTerm(10, Generators.G_Y[6])
                        )),
                        new SchnorrEquation(p.cy7(), List.of(
                                new SchnorrTerm(0, Generators.G_Y[7]),
                                new SchnorrTerm(12, Generators.G_M[7])
                        ))
                ),
                List.of(
                        ip.i(), groupPublicParams,
                        p.ea1(), p.ea2(), p.eb1(), p.eb2(), p.eb3(),
                        p.cx0(), p.cx1(),
                        p.cy1(), p.cy2(), p.cy3(), p.cy4(), p.cy5(), p.cy6(), p.cy7(),
                        p.cv(), p.cy2Prime(), p.cy6Prime(), zPoint
                ),
                requestContext
        );
        return GroupCrypto.verifySchnorr(stmt, p.proof());
    }

    private static byte[] slice(byte[] src, int from, int to) {
        byte[] out = new byte[to - from];
        System.arraycopy(src, from, out, 0, out.length);
        return out;
    }
}
