import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.bouncycastle.crypto.params.HSSPublicKeyParameters;
import org.bouncycastle.crypto.params.LMOtsParameters;
import org.bouncycastle.crypto.params.LMSPublicKeyParameters;
import org.bouncycastle.crypto.params.LMSigParameters;
import org.bouncycastle.crypto.signers.LMSSigner;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.jcajce.interfaces.LMSKey;
import org.bouncycastle.jcajce.interfaces.XMSSKey;
import org.bouncycastle.jcajce.interfaces.XMSSMTKey;
import org.bouncycastle.jcajce.spec.LMSHSSKeyGenParameterSpec;
import org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec;
import org.bouncycastle.jcajce.spec.XMSSMTParameterSpec;
import org.bouncycastle.jcajce.spec.XMSSParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

// Run on a full JDK with the operator's bcprov-jdk18on JAR on the class path.
class StatefulCases {
    private static final byte[] MESSAGE = "PQTandem stateful test".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] OTHER = "PQTandem stateful TEST".getBytes(StandardCharsets.US_ASCII);

    record Test(String family, String algorithm, String parameters, AlgorithmParameterSpec spec) {
        boolean matches(PublicKey key) {
            return switch (family) {
                case "LMS" -> key instanceof LMSKey lms && lms.getLevels() == 1;
                case "HSS" -> key instanceof LMSKey lms && lms.getLevels() == 2;
                case "XMSS" -> key instanceof XMSSKey xmss && xmss.getHeight() == 10;
                case "XMSS^MT" -> key instanceof XMSSMTKey mt && mt.getHeight() == 20 && mt.getLayers() == 4;
                default -> false;
            };
        }
    }

    record Result(String status, String stage, String detail) {
        int code() {
            return switch (status) { case "pass" -> 0; case "incompatible" -> 1; default -> 2; };
        }
    }

    static boolean verify(Signature verifier, PublicKey key, byte[] signature, byte[] message)
            throws GeneralSecurityException {
        verifier.initVerify(key);
        verifier.update(message);
        return verifier.verify(signature);
    }

    // RFC 8554 section 6.1 represents a one-level HSS signature as u32(0) || LMS_sig.
    // Verify the bare LMS signature too, so this row measures the underlying algorithm.
    static boolean checkBareLms(PublicKey key, byte[] signature) throws IOException {
        var decoded = PublicKeyFactory.createKey(key.getEncoded());
        LMSPublicKeyParameters lmsKey = decoded instanceof HSSPublicKeyParameters hss
                ? hss.getLMSPublicKey() : (LMSPublicKeyParameters) decoded;
        int bareLength = 4 + lmsKey.getOtsParameters().getSigLen() + 4
                + lmsKey.getSigParameters().getH() * lmsKey.getSigParameters().getM();
        byte[] bare = signature;
        if (signature.length == bareLength + 4 && ByteBuffer.wrap(signature).getInt() == 0) {
            bare = Arrays.copyOfRange(signature, 4, signature.length);
        } else if (signature.length != bareLength) {
            return false;
        }
        LMSSigner verifier = new LMSSigner();
        verifier.init(false, lmsKey);
        return verifier.verifySignature(MESSAGE, bare) && !verifier.verifySignature(OTHER, bare);
    }

    static Result run(Test test, Provider provider) {
        String stage = "setup";
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(test.algorithm(), provider);
            Signature signer = Signature.getInstance(test.algorithm(), provider);
            Signature verifier = Signature.getInstance(test.algorithm(), provider);
            stage = "keygen";
            generator.initialize(test.spec());
            KeyPair pair = generator.generateKeyPair();
            if (!test.matches(pair.getPublic())) {
                return new Result("error", "key_parameters", "Unexpected key tree or layer count");
            }

            // This fresh stateful key signs exactly one application message and is then discarded.
            stage = "sign";
            signer.initSign(pair.getPrivate());
            signer.update(MESSAGE);
            byte[] signature = signer.sign();
            stage = "verify";
            if (!verify(verifier, pair.getPublic(), signature, MESSAGE)) {
                return new Result("incompatible", stage, "Valid signature was rejected");
            }
            stage = "changed_message";
            if (verify(verifier, pair.getPublic(), signature, OTHER)) {
                return new Result("incompatible", stage, "Changed message was accepted");
            }
            if (test.family().equals("LMS")) {
                stage = "bare_lms";
                if (!checkBareLms(pair.getPublic(), signature)) {
                    return new Result("incompatible", stage, "Bare LMS verification control failed");
                }
            }
            if (test.family().equals("HSS")
                    && (signature.length < 4 || ByteBuffer.wrap(signature).getInt() != 1)) {
                return new Result("incompatible", "hss_chain", "Expected one signed subordinate public key");
            }
            return new Result("pass", "complete", null);
        } catch (GeneralSecurityException | IOException | RuntimeException | LinkageError ex) {
            return new Result("error", stage, ex.getClass().getSimpleName());
        }
    }

    // SHA-256 of the JAR this provider class was loaded from. A version string alone
    // does not tell two builds of one release apart. Null when the class did not come from a file.
    static String providerJarSha256(Provider provider) {
        try {
            Path jar = Path.of(provider.getClass().getProtectionDomain().getCodeSource().getLocation().toURI());
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream in = Files.newInputStream(jar)) {
                byte[] block = new byte[65536];
                for (int read = in.read(block); read >= 0; read = in.read(block)) digest.update(block, 0, read);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (Exception | LinkageError unavailable) {
            return null;
        }
    }

    static String json(String value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch == '"' || ch == '\\') out.append('\\').append(ch);
            else if (ch < 32 || ch > 126) out.append(String.format("\\u%04x", (int) ch));
            else out.append(ch);
        }
        return out.append('"').toString();
    }

    public static void main(String[] args) {
        if (args.length != 0) {
            System.err.println("StatefulCases takes no arguments.");
            System.exit(2);
        }
        Provider provider = new BouncyCastleProvider();
        var lms = new LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4);
        String lmsParams = "LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W4";
        var tests = List.of(
                new Test("LMS", "LMS", lmsParams, lms),
                new Test("HSS", "LMS", "L=2, both levels " + lmsParams, new LMSHSSKeyGenParameterSpec(lms, lms)),
                new Test("XMSS", "XMSS", "XMSS-SHA2_10_256", XMSSParameterSpec.SHA2_10_256),
                new Test("XMSS^MT", "XMSSMT", "XMSSMT-SHA2_20/4_256", XMSSMTParameterSpec.XMSSMT_SHA2_20d4_256));
        List<String> rows = new ArrayList<>();
        int exit = 0;
        String provenance = "\"provider\":" + json(provider.getName())
                + ",\"provider_version\":" + json(provider.getVersionStr());
        for (Test test : tests) {
            Result r = run(test, provider);
            rows.add("{\"family\":" + json(test.family()) + ",\"algorithm\":" + json(test.algorithm())
                    + ",\"parameters\":" + json(test.parameters()) + "," + provenance
                    + ",\"status\":" + json(r.status()) + ",\"stage\":" + json(r.stage())
                    + ",\"detail\":" + json(r.detail()) + "}");
            exit = Math.max(exit, r.code());
        }
        String status = switch (exit) { case 0 -> "pass"; case 1 -> "incompatible"; default -> "error"; };
        System.out.println("{\"schema_version\":1,\"operation\":\"stateful-signatures\","
                + "\"java_version\":" + json(System.getProperty("java.runtime.version")) + "," + provenance
                + ",\"provider_jar_sha256\":" + json(providerJarSha256(provider))
                + ",\"status\":" + json(status) + ",\"cases\":[" + String.join(",", rows) + "]}");
        System.exit(exit);
    }
}
