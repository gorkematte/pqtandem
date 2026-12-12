import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.bouncycastle.crypto.params.HSSPublicKeyParameters;
import org.bouncycastle.crypto.params.LMSPublicKeyParameters;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.jcajce.spec.LMSHSSKeyGenParameterSpec;
import org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

// java --class-path <bcprov.jar> ExportLmsVectors.java <new-output-directory>
// Each execution uses fresh random stateful keys and emits public verification inputs.
class ExportLmsVectors {
    record Level(int height, int width) {
        LMSKeyGenParameterSpec spec() {
            return LMSKeyGenParameterSpec.fromNames("lms-sha256-n32-h" + height, "sha256-n32-w" + width);
        }
        String suffix() {
            return "_H" + height + "_W" + width;
        }
    }

    static void export(Path directory, Provider provider, List<Level> levels) throws Exception {
        StringBuilder label = new StringBuilder("LMS_SHA256");
        for (Level level : levels) label.append(level.suffix());
        String name = label.toString();
        LMSKeyGenParameterSpec[] parameters = levels.stream().map(Level::spec).toArray(LMSKeyGenParameterSpec[]::new);
        AlgorithmParameterSpec spec = parameters.length == 1 ? parameters[0] : new LMSHSSKeyGenParameterSpec(parameters);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("LMS", provider);
        generator.initialize(spec);
        KeyPair pair = generator.generateKeyPair();

        byte[] message = ("PQTandem public verification fixture: " + name).getBytes(StandardCharsets.US_ASCII);
        Signature signer = Signature.getInstance("LMS", provider);
        signer.initSign(pair.getPrivate());
        signer.update(message);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance("LMS", provider);
        verifier.initVerify(pair.getPublic());
        verifier.update(message);
        if (!verifier.verify(signature)) throw new IllegalStateException("Valid signature rejected for " + name);
        byte[] changed = Arrays.copyOf(message, message.length + 1);
        verifier.initVerify(pair.getPublic());
        verifier.update(changed);
        if (verifier.verify(signature)) throw new IllegalStateException("Changed message accepted for " + name);

        var parsed = PublicKeyFactory.createKey(pair.getPublic().getEncoded());
        HSSPublicKeyParameters key = parsed instanceof HSSPublicKeyParameters hss
                ? hss : new HSSPublicKeyParameters(1, (LMSPublicKeyParameters) parsed);
        if (key.getL() != levels.size()) throw new IllegalStateException("Unexpected HSS level count");
        if (levels.size() == 1) {
            // Some providers return a bare LMS signature for a single-level key.
            // RFC 8554 section 6.2 frames that signature as u32(0) || LMS_sig.
            LMSPublicKeyParameters root = key.getLMSPublicKey();
            int bareSize = 4 + root.getOtsParameters().getSigLen() + 4
                    + root.getSigParameters().getH() * root.getSigParameters().getM();
            if (signature.length == bareSize) {
                signature = ByteBuffer.allocate(4 + bareSize).putInt(0).put(signature).array();
            }
        }
        if (ByteBuffer.wrap(signature).getInt() != levels.size() - 1) {
            throw new IllegalStateException("Unexpected HSS signature framing");
        }

        HexFormat hex = HexFormat.of().withUpperCase();
        String output = "# " + name + "\n# Public verification fixture generated with PQTandem ExportLmsVectors"
                + ", provider " + provider.getName() + " " + provider.getVersionStr() + ".\n"
                + "pk = " + hex.formatHex(key.getEncoded()) + "\n"
                + "msg = " + hex.formatHex(message) + "\n"
                + "sm = " + hex.formatHex(signature) + "\n";
        Files.writeString(directory.resolve(name + ".rsp"), output, StandardCharsets.US_ASCII, StandardOpenOption.CREATE_NEW);
        System.out.println(name + " generated and verified");
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Supply a new output directory");
        Path directory = Path.of(args[0]).toAbsolutePath();
        Files.createDirectories(directory.getParent());
        Files.createDirectory(directory);
        Provider provider = new BouncyCastleProvider();
        export(directory, provider, List.of(new Level(5, 1)));
        export(directory, provider, List.of(new Level(10, 8), new Level(5, 8)));
        for (int width : List.of(2, 4, 8)) {
            export(directory, provider, List.of(new Level(10, width), new Level(10, width)));
        }
    }
}
