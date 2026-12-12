import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.params.HSSPublicKeyParameters;
import org.bouncycastle.crypto.params.LMOtsParameters;
import org.bouncycastle.crypto.params.LMSPublicKeyParameters;
import org.bouncycastle.crypto.params.LMSigParameters;
import org.bouncycastle.crypto.signers.HSSSigner;
import org.bouncycastle.crypto.signers.lms.LMSContext;
import org.bouncycastle.crypto.signers.lms.LMSEngine;
import org.bouncycastle.crypto.signers.lms.LMSSignature;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

// Standalone public test-fixture generator for two-level SHA-256 M32 W8 HSS.
// Each invocation makes fresh keys. No signing state is restored or exported.
class GenerateHssVectors {
    static final int M = 32;
    static final LMOtsParameters OTS = LMOtsParameters.sha256_n32_w8;
    static final SecureRandom RANDOM = new SecureRandom();
    static final HexFormat HEX = HexFormat.of().withUpperCase();

    static byte[] node(byte[] heap, int index) {
        return Arrays.copyOfRange(heap, index * M, (index + 1) * M);
    }

    static byte[] fullTree(LMSigParameters params, byte[] id, byte[] seed) {
        int leaves = 1 << params.getH();
        byte[] heap = new byte[2 * leaves * M];
        Digest digest = LMSEngine.createDigest(params);
        for (int q = 0; q < leaves; q++) {
            int r = leaves + q;
            byte[] value = LMSEngine.computeLeaf(digest, OTS, id, r, q, seed);
            System.arraycopy(value, 0, heap, r * M, M);
        }
        for (int r = leaves - 1; r >= 1; r--) {
            byte[] value = LMSEngine.computeNode(digest, id, r, node(heap, 2 * r), node(heap, 2 * r + 1));
            System.arraycopy(value, 0, heap, r * M, M);
        }
        return heap;
    }

    record Accelerator(String python, Path helper) {
        byte[] build(int height, byte[] id, byte[] seed) throws Exception {
            Path temp = Files.createTempDirectory("pqtandem-fixture-");
            Path key = temp.resolve("ephemeral.bin"), nodes = temp.resolve("public.nodes");
            byte[] input = ByteBuffer.allocate(id.length + seed.length).put(id).put(seed).array();
            try {
                Files.write(key, input, StandardOpenOption.CREATE_NEW);
                Process worker = new ProcessBuilder(python, helper.toString(), Integer.toString(height),
                        key.toString(), nodes.toString()).inheritIO().start();
                try {
                    if (worker.waitFor() != 0) throw new IllegalStateException("Tree precomputation failed");
                } finally {
                    if (worker.isAlive()) worker.destroyForcibly().waitFor();
                }
                if (Files.size(nodes) != 2L * (1 << height) * M) {
                    throw new IllegalStateException("Incomplete Merkle tree");
                }
                return Files.readAllBytes(nodes);
            } finally {
                Arrays.fill(input, (byte) 0);
                Files.deleteIfExists(key);
                Files.deleteIfExists(nodes);
                Files.delete(temp);
            }
        }
    }

    static class Tree implements AutoCloseable {
        final byte[] id = new byte[16], seed = new byte[M];
        final LMSigParameters params;
        final LMSPublicKeyParameters publicKey;
        final byte[][][] paths;
        int nextLeaf;

        Tree(LMSigParameters params, int uses, Accelerator accelerator) throws Exception {
            this.params = params;
            RANDOM.nextBytes(id);
            RANDOM.nextBytes(seed);
            int height = params.getH();
            int leaves = 1 << height;
            byte[] heap = accelerator == null ? fullTree(params, id, seed) : accelerator.build(height, id, seed);
            byte[] root = node(heap, 1);
            if (accelerator != null && height <= 10 && !Arrays.equals(heap, fullTree(params, id, seed))) {
                throw new IllegalStateException("Accelerated tree disagrees with Bouncy Castle");
            }
            publicKey = new LMSPublicKeyParameters(params, OTS, root, id);
            paths = new byte[uses][height][];
            Digest digest = LMSEngine.createDigest(params);
            for (int q = 0; q < uses; q++) {
                int r = leaves + q;
                byte[] value = LMSEngine.computeLeaf(digest, OTS, id, r, q, seed);
                for (int i = 0; i < height; i++) {
                    byte[] sibling = node(heap, r ^ 1);
                    paths[q][i] = sibling;
                    value = (r & 1) == 0
                            ? LMSEngine.computeNode(digest, id, r / 2, value, sibling)
                            : LMSEngine.computeNode(digest, id, r / 2, sibling, value);
                    r /= 2;
                }
                if (!Arrays.equals(value, root)) throw new IllegalStateException("Authentication path mismatch");
            }
        }

        LMSContext nextContext() {
            if (nextLeaf >= paths.length) throw new IllegalStateException("Allocated signing leaves exhausted");
            int q = nextLeaf++;
            return LMSEngine.generateSignContext(params, OTS, id, q, seed, paths[q]);
        }

        public void close() {
            Arrays.fill(seed, (byte) 0);
            nextLeaf = paths.length;
        }
    }

    static String fixture(String name, Tree parent, Tree child) throws Exception {
        byte[] childKey = child.publicKey.getEncoded();
        LMSContext upper = parent.nextContext();
        upper.update(childKey, 0, childKey.length);
        LMSSignature certificate = LMSEngine.generateSign(upper);
        LMSContext lower = LMSEngine.withSignedPublicKeys(child.nextContext(),
                new LMSSignature[] {certificate}, new LMSPublicKeyParameters[] {child.publicKey});
        byte[] message = ("PQTandem public verification fixture: " + name).getBytes(StandardCharsets.US_ASCII);
        lower.update(message, 0, message.length);
        byte[] signature = LMSEngine.generateHSSSignature(2, lower);
        var key = new HSSPublicKeyParameters(2, parent.publicKey);
        var verifier = new HSSSigner();
        verifier.init(false, key);
        if (!verifier.verifySignature(message, signature)) throw new IllegalStateException("Invalid signature for " + name);
        return "# " + name + "\n# Public fixture generated by GenerateHssVectors, Bouncy Castle "
                + new BouncyCastleProvider().getVersionStr() + ".\n"
                + "pk = " + HEX.formatHex(key.getEncoded()) + "\nmsg = " + HEX.formatHex(message)
                + "\nsm = " + HEX.formatHex(signature) + "\n";
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1 && args.length != 3) {
            throw new IllegalArgumentException("Supply NEW_OUTPUT_DIRECTORY [PYTHON_EXECUTABLE CUDA_HELPER_PATH]");
        }
        Path directory = Path.of(args[0]).toAbsolutePath();
        if (Files.exists(directory)) throw new IllegalArgumentException("Output directory already exists");
        Accelerator accelerator = args.length == 3 ? new Accelerator(args[1], Path.of(args[2]).toAbsolutePath()) : null;
        var levels = new LMSigParameters[] {LMSigParameters.lms_sha256_n32_h5, LMSigParameters.lms_sha256_n32_h10,
                LMSigParameters.lms_sha256_n32_h15, LMSigParameters.lms_sha256_n32_h20};
        Map<String, String> outputs = new LinkedHashMap<>();
        for (int i = 2; i < levels.length; i++) {
            try (Tree parent = new Tree(levels[i], i + 1, accelerator)) {
                for (int j = 0; j <= i; j++) {
                    String name = "LMS_SHA256_H" + levels[i].getH() + "_W8_H" + levels[j].getH() + "_W8";
                    try (Tree child = new Tree(levels[j], 1, accelerator)) {
                        outputs.put(name + ".rsp", fixture(name, parent, child));
                        System.out.println(name + " signed and verified");
                    }
                }
            }
        }
        Files.createDirectories(directory.getParent());
        Path stage = Files.createTempDirectory(directory.getParent(), ".pqtandem-public-");
        try {
            for (var entry : outputs.entrySet()) {
                Files.writeString(stage.resolve(entry.getKey()), entry.getValue(), StandardCharsets.US_ASCII,
                        StandardOpenOption.CREATE_NEW);
            }
            Files.move(stage, directory);
        } finally {
            if (Files.exists(stage)) {
                for (String name : outputs.keySet()) Files.deleteIfExists(stage.resolve(name));
                Files.delete(stage);
            }
        }
    }
}
