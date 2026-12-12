import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.EnumSet;

// Executed in source-file mode by each JDK under test, using its own SUN provider.
class PqcCase {
    private static final String ALGORITHM = "ML-DSA-65";
    private static final byte[] MESSAGE =
            "PQTandem interoperability test v2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] LEGACY_MESSAGE =
            "post-quantum-lib interoperability test v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CHALLENGE =
            "PQTandem imported key test v2".getBytes(StandardCharsets.US_ASCII);

    private final Provider provider = Security.getProvider("SUN");
    private String stage = "setup";
    // Encoding found in the private-key file this run wrote or read, if it handled one.
    private String observedEncoding;

    public static void main(String[] args) {
        PqcCase test = new PqcCase();
        if (args.length != 2) {
            test.report("error", "Expected an operation and a fixture directory.");
            return;
        }
        if (test.provider == null) {
            test.report("error", "SUN provider unavailable.");
            return;
        }

        boolean consuming = switch (args[0]) {
            case "consume", "verify-public", "verify-public-v1" -> true;
            default -> false;
        };
        try {
            Path directory = Path.of(args[1]);
            switch (args[0]) {
                case "produce" -> test.produce(directory, true);
                case "export-public" -> test.produce(directory, false);
                case "consume" -> test.consume(directory, true, MESSAGE);
                case "verify-public" -> test.consume(directory, false, MESSAGE);
                case "verify-public-v1" -> test.consume(directory, false, LEGACY_MESSAGE);
                default -> {
                    test.report("error", "Unknown adapter operation.");
                    return;
                }
            }
            test.stage = "complete";
            test.report("pass", null);
        } catch (NoSuchAlgorithmException e) {
            test.report("error", "SUN does not provide the required " + ALGORITHM + " operation.");
        } catch (InvalidKeySpecException | InvalidKeyException | SignatureException e) {
            test.report(consuming ? "incompatible" : "error", e.getClass().getSimpleName());
        } catch (IOException | RuntimeException e) {
            test.report("error", e.getClass().getSimpleName());
        }
    }

    private void produce(Path directory, boolean includePrivate)
            throws NoSuchAlgorithmException, InvalidKeyException, SignatureException, IOException {
        stage = "generate";
        KeyPair pair = KeyPairGenerator.getInstance(ALGORITHM, provider).generateKeyPair();
        stage = "sign";
        Signature signer = Signature.getInstance(ALGORITHM, provider);
        signer.initSign(pair.getPrivate());
        signer.update(MESSAGE);
        byte[] signature = signer.sign();

        stage = "export";
        if (!"X.509".equals(pair.getPublic().getFormat())) {
            throw new ProviderException("SubjectPublicKeyInfo unavailable.");
        }
        if (includePrivate) {
            byte[] encoded = pair.getPrivate().getEncoded();
            if (encoded == null || !"PKCS#8".equals(pair.getPrivate().getFormat())) {
                throw new ProviderException("PKCS#8 unavailable.");
            }
            try {
                observedEncoding = encodingOf(encoded);
                writePrivate(directory.resolve("private.pk8"), encoded);
            } finally {
                Arrays.fill(encoded, (byte) 0);
            }
        }
        Files.write(directory.resolve("public.spki"), pair.getPublic().getEncoded(), StandardOpenOption.CREATE_NEW);
        Files.write(directory.resolve("signature.bin"), signature, StandardOpenOption.CREATE_NEW);
    }

    private static void writePrivate(Path path, byte[] encoded) throws IOException {
        FileAttribute<?>[] attributes = path.getFileSystem().supportedFileAttributeViews().contains("posix")
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
        try (OutputStream out = Channels.newOutputStream(Files.newByteChannel(path,
                EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), attributes))) {
            out.write(encoded);
        }
    }

    private void consume(Path directory, boolean checkPrivate, byte[] message) throws NoSuchAlgorithmException, InvalidKeySpecException,
            InvalidKeyException, SignatureException, IOException {
        stage = "setup";
        KeyFactory factory = KeyFactory.getInstance(ALGORITHM, provider);
        Signature signature = Signature.getInstance(ALGORITHM, provider);
        stage = "import_public";
        PublicKey publicKey = factory.generatePublic(
                new X509EncodedKeySpec(Files.readAllBytes(directory.resolve("public.spki"))));
        stage = "verify_signature";
        verify(signature, publicKey, message, Files.readAllBytes(directory.resolve("signature.bin")));
        if (!checkPrivate) return;

        stage = "import_private";
        byte[] encoded = Files.readAllBytes(directory.resolve("private.pk8"));
        PrivateKey privateKey;
        try {
            // Recorded before the import so a refused key still shows what was offered.
            observedEncoding = encodingOf(encoded);
            privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
        // A successful import alone does not establish that the key is usable or matches the producer.
        stage = "sign_verify";
        signature.initSign(privateKey);
        signature.update(CHALLENGE);
        byte[] response = signature.sign();
        verify(signature, publicKey, CHALLENGE, response);
    }

    private static void verify(Signature verifier, PublicKey publicKey, byte[] message, byte[] signed)
            throws InvalidKeyException, SignatureException {
        verifier.initVerify(publicKey);
        verifier.update(message);
        if (!verifier.verify(signed)) {
            throw new SignatureException("Verification failed.");
        }
    }

    private void report(String status, String detail) {
        String version = System.getProperty("java.runtime.version", System.getProperty("java.version"));
        System.out.println("{\"status\":" + json(status) + ",\"stage\":" + json(stage)
                + ",\"java_version\":" + json(version)
                + ",\"provider\":" + json(provider == null ? null : provider.getName())
                + ",\"pkcs8_encoding_setting\":" + json(pkcs8EncodingSetting())
                + ",\"pkcs8_encoding_observed\":" + json(observedEncoding)
                + ",\"detail\":" + json(detail) + "}");
    }

    // PKCS#8 is SEQUENCE { version INTEGER, algorithm SEQUENCE, privateKey OCTET STRING }.
    // The first tag inside privateKey selects the RFC 9881 choice: [0] seed, OCTET STRING
    // expandedKey or SEQUENCE both. A runtime that ignores the requested setting still
    // shows here what it wrote.
    private static String encodingOf(byte[] pkcs8) {
        try {
            int[] at = {0};
            if (pkcs8[at[0]++] != 0x30) return "unrecognized";
            derLength(pkcs8, at);
            for (int tag : new int[]{0x02, 0x30}) {
                if (pkcs8[at[0]++] != tag) return "unrecognized";
                int skipped = derLength(pkcs8, at);
                at[0] += skipped;
            }
            if (pkcs8[at[0]++] != 0x04 || derLength(pkcs8, at) < 1) return "unrecognized";
            return switch (pkcs8[at[0]] & 0xff) {
                case 0x80 -> "seed";
                case 0x04 -> "expandedKey";
                case 0x30 -> "both";
                default -> "unrecognized";
            };
        } catch (RuntimeException malformed) {
            return "unrecognized";
        }
    }

    // Reads a DER length and leaves the cursor on the first content octet.
    private static int derLength(byte[] der, int[] at) {
        int first = der[at[0]++] & 0xff;
        if (first < 0x80) return first;
        int octets = first & 0x7f;
        if (octets == 0 || octets > 3) throw new IllegalArgumentException("Unsupported DER length");
        int length = 0;
        for (int i = 0; i < octets; i++) length = (length << 8) | (der[at[0]++] & 0xff);
        return length;
    }

    private static String pkcs8EncodingSetting() {
        String property = "jdk.mldsa.pkcs8.encoding";
        String setting = System.getProperty(property);
        if (setting == null) setting = Security.getProperty(property);
        if (setting == null || setting.isBlank()) return null;
        if ("seed".equalsIgnoreCase(setting)) return "seed";
        if ("expandedKey".equalsIgnoreCase(setting)) return "expandedKey";
        if ("both".equalsIgnoreCase(setting)) return "both";
        return "unrecognized";
    }

    private static String json(String text) {
        if (text == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch == '"' || ch == '\\') {
                out.append('\\').append(ch);
            } else if (ch < 0x20 || ch > 0x7e) {
                out.append(String.format("\\u%04x", (int) ch));
            } else {
                out.append(ch);
            }
        }
        return out.append('"').toString();
    }
}
