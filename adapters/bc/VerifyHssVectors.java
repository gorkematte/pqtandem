import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import org.bouncycastle.crypto.params.HSSPublicKeyParameters;
import org.bouncycastle.crypto.params.LMSPublicKeyParameters;
import org.bouncycastle.crypto.signers.HSSSigner;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

// java --class-path <bcprov.jar> VerifyHssVectors.java <vector-root> [profile ...]
class VerifyHssVectors {
    static final Pattern PROFILE = Pattern.compile("LMS_SHA256_H(5|10|15|20|25)_W8_H(5|10|15|20|25)_W8");
    static final HexFormat HEX = HexFormat.of();

    static void require(boolean condition, String message) {
        if (!condition) throw new IllegalArgumentException(message);
    }

    static void parameters(LMSPublicKeyParameters key, int height) {
        require(key.getSigParameters().getType() == 4 + height / 5
                && key.getOtsParameters().getType() == 4, "unexpected LMS or LM-OTS parameters");
    }

    static int signatureLength(LMSPublicKeyParameters key) {
        return 4 + key.getOtsParameters().getSigLen() + 4 + 32 * key.getSigParameters().getH();
    }

    static boolean verifies(HSSPublicKeyParameters key, byte[] message, byte[] signature) {
        HSSSigner signer = new HSSSigner();
        signer.init(false, key);
        return signer.verifySignature(message, signature);
    }

    record Result(String profile, String sha256, String status, String stage) {
        String json() {
            // Profile is validated against the allowlist before reading its file.
            return "{\"profile\":\"" + profile + "\",\"vector_file_sha256\":"
                    + (sha256 == null ? "null" : "\"" + sha256 + "\"")
                    + ",\"status\":\"" + status + "\",\"stage\":\"" + stage + "\"}";
        }
    }

    static Result run(Path directory, String name) {
        var profile = PROFILE.matcher(name);
        require(profile.matches(), "unexpected profile name");
        String hash = null;
        String stage = "read_vector";
        try {
            Path path = directory.resolve("lms").resolve(name + ".rsp");
            require(Files.size(path) <= 2 * 1024 * 1024, "oversized vector");
            byte[] bytes = Files.readAllBytes(path);
            hash = HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
            var fields = new HashMap<String, byte[]>();
            for (String line : new String(bytes, StandardCharsets.US_ASCII).split("\\R")) {
                if (line.isBlank() || line.startsWith("#")) continue;
                String[] pair = line.split(" = ", 2);
                require(pair.length == 2, "invalid vector line");
                if (Set.of("pk", "msg", "sm").contains(pair[0])) {
                    require(fields.putIfAbsent(pair[0], HEX.parseHex(pair[1])) == null, "duplicate field");
                }
            }
            require(fields.size() == 3, "missing public field");
            byte[] pk = fields.get("pk"), message = fields.get("msg"), signature = fields.get("sm");
            stage = "profile_parameters";
            HSSPublicKeyParameters key = HSSPublicKeyParameters.getInstance(pk);
            require(pk.length == 60 && key.getL() == 2 && ByteBuffer.wrap(signature).getInt() == 1,
                    "expected a two-level HSS key and one signed child key");
            LMSPublicKeyParameters top = key.getLMSPublicKey();
            parameters(top, Integer.parseInt(profile.group(1)));
            int childOffset = 4 + signatureLength(top);
            require(signature.length >= childOffset + 56, "missing subordinate public key");
            var child = LMSPublicKeyParameters.getInstance(Arrays.copyOfRange(signature, childOffset, childOffset + 56));
            parameters(child, Integer.parseInt(profile.group(2)));
            require(signature.length == childOffset + 56 + signatureLength(child), "unexpected HSS signature size");
            stage = "verify_vector";
            if (!verifies(key, message, signature)) return new Result(name, hash, "incompatible", stage);
            stage = "reject_changed_message";
            byte[] changed = Arrays.copyOf(message, message.length + 1);
            if (verifies(key, changed, signature)) return new Result(name, hash, "incompatible", stage);
            stage = "reject_changed_parent_signature";
            byte[] badLink = signature.clone();
            badLink[12] ^= 1;  // First byte of C in the upper LM-OTS signature, after Nspk, q and its type.
            if (verifies(key, message, badLink)) return new Result(name, hash, "incompatible", stage);
            return new Result(name, hash, "pass", "complete");
        } catch (Exception ex) {
            return new Result(name, hash, "error", stage);
        }
    }

    public static void main(String[] args) {
        if (args.length == 0) {
            System.err.println("Supply a vector root directory and optionally profile names.");
            System.exit(2);
        }
        List<String> profiles = new ArrayList<>();
        if (args.length == 1) {
            for (int top : List.of(15, 20)) {
                for (int bottom = 5; bottom <= top; bottom += 5) {
                    profiles.add("LMS_SHA256_H" + top + "_W8_H" + bottom + "_W8");
                }
            }
        } else {
            profiles.addAll(Arrays.asList(args).subList(1, args.length));
        }
        var rows = new ArrayList<String>();
        int exit = 0;
        for (String profile : profiles) {
            if (!PROFILE.matcher(profile).matches()) {
                System.err.println("Expected a two-level LMS_SHA256 W8 profile.");
                System.exit(2);
            }
            Result r = run(Path.of(args[0]), profile);
            rows.add(r.json());
            exit = Math.max(exit, r.status().equals("pass") ? 0 : r.status().equals("incompatible") ? 1 : 2);
        }
        var provider = new BouncyCastleProvider();
        System.out.println("{\"schema_version\":1,\"operation\":\"verify-hss-vectors\","
                + "\"provider\":\"" + provider.getName() + "\",\"provider_version\":\"" + provider.getVersionStr()
                + "\",\"java_version\":\"" + Runtime.version()
                + "\",\"checks\":[\"verify_vector\",\"reject_changed_message\",\"reject_changed_parent_signature\"],"
                + "\"status\":\"" + (exit == 0 ? "pass" : exit == 1 ? "incompatible" : "error")
                + "\",\"results\":[" + String.join(",", rows) + "]}");
        System.exit(exit);
    }
}
