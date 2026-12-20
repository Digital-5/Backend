package com.digital5.crypto.groups;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.InputStream;
import java.util.Arrays;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class GroupCryptoVectorsTest {

    private static byte[] b64(JsonNode node, String field) {
        return Base64.getDecoder().decode(node.get(field).asString());
    }

    private static Ristretto255 pt(JsonNode node, String field) {
        return Ristretto255.decode(b64(node, field));
    }

    private static KvacCrypto.IssuerSecretKey parseIssuerKey(JsonNode node) {
        JsonNode yNode = node.get("y");
        Scalar[] y = new Scalar[yNode.size()];
        for (int i = 0; i < y.length; i++) {
            y[i] = Scalar.fromBytesStrict(Base64.getDecoder().decode(yNode.get(i).asString()));
        }
        return new KvacCrypto.IssuerSecretKey(
                Scalar.fromBytesStrict(b64(node, "w")),
                Scalar.fromBytesStrict(b64(node, "wPrime")),
                Scalar.fromBytesStrict(b64(node, "x0")),
                Scalar.fromBytesStrict(b64(node, "x1")),
                y
        );
    }

    @Test
    void tsVectorsMatchJavaByteForByte() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode root;
        try (InputStream in = getClass().getResourceAsStream("/group-vectors.json")) {
            assertThat(in).isNotNull();
            root = mapper.readTree(in);
        }

        // 1. Generators match RFC 9496 / @noble/curves byte-for-byte
        JsonNode gens = root.get("generators");
        assertThat(GroupCrypto.Generators.G.encode()).isEqualTo(b64(gens, "G"));
        assertThat(GroupCrypto.Generators.G_W.encode()).isEqualTo(b64(gens, "Gw"));
        assertThat(GroupCrypto.Generators.G_W_PRIME.encode()).isEqualTo(b64(gens, "GwPrime"));
        assertThat(GroupCrypto.Generators.G_X0.encode()).isEqualTo(b64(gens, "Gx0"));
        assertThat(GroupCrypto.Generators.G_X1.encode()).isEqualTo(b64(gens, "Gx1"));
        assertThat(GroupCrypto.Generators.G_V.encode()).isEqualTo(b64(gens, "GV"));
        assertThat(GroupCrypto.Generators.G_Y[1].encode()).isEqualTo(b64(gens, "Gy1"));
        assertThat(GroupCrypto.Generators.G_Y[7].encode()).isEqualTo(b64(gens, "Gy7"));
        assertThat(GroupCrypto.Generators.G_M[3].encode()).isEqualTo(b64(gens, "Gm3"));
        assertThat(GroupCrypto.Generators.G_M[7].encode()).isEqualTo(b64(gens, "Gm7"));
        assertThat(GroupCrypto.Generators.G_A.encode()).isEqualTo(b64(gens, "Ga"));
        assertThat(GroupCrypto.Generators.G_BA.encode()).isEqualTo(b64(gens, "Gba"));
        assertThat(GroupCrypto.Generators.G_BB.encode()).isEqualTo(b64(gens, "Gbb"));
        assertThat(GroupCrypto.Generators.H1.encode()).isEqualTo(b64(gens, "H1"));
        assertThat(GroupCrypto.Generators.H2.encode()).isEqualTo(b64(gens, "H2"));
        assertThat(GroupCrypto.Generators.H3.encode()).isEqualTo(b64(gens, "H3"));

        // 2. EncodeToG(UID) matches TS byte-for-byte
        String aliceUid = root.get("aliceUid").asString();
        String bobUid = root.get("bobUid").asString();
        long day = root.get("day").asLong();
        assertThat(GroupCrypto.encodeToGroup(GroupCrypto.uuidToBytes(aliceUid)).encode())
                .isEqualTo(b64(root, "aliceUidEncoded"));

        // 3. ServerPublicParams matches TS byte-for-byte
        KvacCrypto.ServerSecretParams secret = new KvacCrypto.ServerSecretParams(
                parseIssuerKey(root.get("serverSecret").get("auth")),
                parseIssuerKey(root.get("serverSecret").get("profileKey"))
        );
        KvacCrypto.ServerPublicParams pub = KvacCrypto.deriveServerPublicParams(secret);
        assertThat(pub.auth().cw().encode()).isEqualTo(b64(root.get("serverPublic").get("auth"), "cw"));
        assertThat(pub.auth().i().encode()).isEqualTo(b64(root.get("serverPublic").get("auth"), "i"));
        assertThat(pub.profileKey().cw().encode()).isEqualTo(b64(root.get("serverPublic").get("profileKey"), "cw"));
        assertThat(pub.profileKey().i().encode()).isEqualTo(b64(root.get("serverPublic").get("profileKey"), "i"));

        // 4. TS-issued AuthCredentialResponse verifies in Java, and Java-issued verifies in Java
        JsonNode authRespNode = root.get("authResponse");
        var tsAuthResp = new KvacCrypto.AuthCredentialResponseData(
                authRespNode.get("redemptionDay").asLong(),
                b64(authRespNode, "t"), b64(authRespNode, "u"),
                b64(authRespNode, "v"), b64(authRespNode, "proof")
        );
        assertThat(KvacCrypto.verifyAuthCredentialResponse(pub, aliceUid, tsAuthResp)).isTrue();
        var javaAuthResp = KvacCrypto.issueAuthCredential(secret, aliceUid, day);
        assertThat(KvacCrypto.verifyAuthCredentialResponse(pub, aliceUid, javaAuthResp)).isTrue();

        // 5. TS ProfileKeyCredentialRequest verifies in Java, and Java blind issuance succeeds & verifies
        var commitment = KvacCrypto.ProfileKeyCommitmentData.decode(b64(root, "commitment"));
        JsonNode reqNode = root.get("profileKeyRequest");
        var req = new KvacCrypto.ProfileKeyRequestData(
                pt(reqNode, "publicKeyY"),
                pt(reqNode, "d1"), pt(reqNode, "d2"),
                pt(reqNode, "e1"), pt(reqNode, "e2"),
                pt(reqNode, "f1"), pt(reqNode, "f2"),
                pt(reqNode, "k1"), pt(reqNode, "k2"),
                b64(reqNode, "proof")
        );
        assertThat(KvacCrypto.verifyProfileKeyRequest(commitment, req)).isTrue();
        var javaPkResp = KvacCrypto.issueProfileKeyCredential(secret, bobUid, commitment, req);
        assertThat(KvacCrypto.verifyProfileKeyResponse(pub, bobUid, req, javaPkResp)).isTrue();

        // 6. TS AuthCredentialPresentation (π_A) verifies in Java and rejects tampered context
        Ristretto255 groupPub = Ristretto255.decode(b64(root, "groupPublic"));
        JsonNode apNode = root.get("authPresentation");
        byte[] uidCt = b64(apNode, "uidCiphertext");
        var authPres = new KvacCrypto.AuthPresentationData(
                apNode.get("redemptionDay").asLong(),
                Ristretto255.decode(Arrays.copyOfRange(uidCt, 0, 32)),
                Ristretto255.decode(Arrays.copyOfRange(uidCt, 32, 64)),
                pt(apNode, "cx0"), pt(apNode, "cx1"),
                pt(apNode, "cy1"), pt(apNode, "cy2"), pt(apNode, "cy3"), pt(apNode, "cy4"),
                pt(apNode, "cv"), pt(apNode, "cy2Prime"),
                b64(apNode, "proof")
        );
        byte[] authCtx = b64(root, "authPresentationContext");
        assertThat(KvacCrypto.verifyAuthPresentation(secret, groupPub, authPres, authCtx)).isTrue();
        byte[] wrongCtx = GroupCrypto.buildRequestContext("DELETE_MEMBER", root.get("groupId").asString(), 0, null);
        assertThat(KvacCrypto.verifyAuthPresentation(secret, groupPub, authPres, wrongCtx)).isFalse();

        // 7. TS ProfileKeyCredentialPresentation (π_P) verifies in Java and rejects tampered context
        JsonNode ppNode = root.get("profileKeyPresentation");
        byte[] ppUidCt = b64(ppNode, "uidCiphertext");
        byte[] ppPkCt = b64(ppNode, "profileKeyCiphertext");
        var pkPres = new KvacCrypto.ProfileKeyPresentationData(
                Ristretto255.decode(Arrays.copyOfRange(ppUidCt, 0, 32)),
                Ristretto255.decode(Arrays.copyOfRange(ppUidCt, 32, 64)),
                Ristretto255.decode(Arrays.copyOfRange(ppPkCt, 0, 32)),
                Ristretto255.decode(Arrays.copyOfRange(ppPkCt, 32, 64)),
                Ristretto255.decode(Arrays.copyOfRange(ppPkCt, 64, 96)),
                pt(ppNode, "cx0"), pt(ppNode, "cx1"),
                pt(ppNode, "cy1"), pt(ppNode, "cy2"), pt(ppNode, "cy3"), pt(ppNode, "cy4"),
                pt(ppNode, "cy5"), pt(ppNode, "cy6"), pt(ppNode, "cy7"),
                pt(ppNode, "cv"), pt(ppNode, "cy2Prime"), pt(ppNode, "cy6Prime"),
                b64(ppNode, "proof")
        );
        byte[] pkCtx = b64(root, "profileKeyPresentationContext");
        assertThat(KvacCrypto.verifyProfileKeyPresentation(secret, groupPub, pkPres, pkCtx)).isTrue();
        byte[] wrongPkCtx = GroupCrypto.buildRequestContext("ADD_MEMBER", root.get("groupId").asString(), 2, null);
        assertThat(KvacCrypto.verifyProfileKeyPresentation(secret, groupPub, pkPres, wrongPkCtx)).isFalse();
    }
}
