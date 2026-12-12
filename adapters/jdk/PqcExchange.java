import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.DecapsulateException;
import javax.crypto.KEM;

// Receives only synthetic data in a private, per-direction workspace.
class PqcExchange {
    private static Provider provider(String algorithm) throws Exception {
        Provider p = KeyPairGenerator.getInstance(algorithm).getProvider();
        KeyFactory.getInstance(algorithm, p);
        if (algorithm.startsWith("ML-KEM-")) {
            KEM.getInstance(algorithm, p);
        } else {
            Signature.getInstance(algorithm, p);
        }
        return p;
    }

    private static byte[] read(String name) throws Exception {
        Path path = Path.of(name);
        long size = Files.size(path);
        if (size == 0 || size > 65536) throw new IllegalArgumentException("Invalid test artifact size");
        return Files.readAllBytes(path);
    }

    public static void main(String[] args) throws Exception {
        if (args[0].equals("inventory")) {
            System.out.println(Runtime.version());
            for (int i = 1; i < args.length; i++) {
                try {
                    System.out.println(args[i] + "\t" + provider(args[i]).getName());
                } catch (NoSuchAlgorithmException unsupported) {
                    // A successfully completed inventory explicitly omits unavailable profiles.
                }
            }
            return;
        }
        exchange(args);
    }

    // The provider refused a public key, signature or ciphertext made by the peer.
    // The launcher reads this line and exit code. Any other failure, including one
    // with this side's own private key, ends the process with an uncaught exception.
    private static IllegalStateException refuse(Exception cause) {
        System.err.println("PQTandem refused: " + cause.getClass().getSimpleName());
        System.exit(3);
        return new IllegalStateException(cause);
    }

    private static void exchange(String[] args) throws Exception {
        String algorithm = args[1];
        Provider p = provider(algorithm);
        KeyFactory factory = KeyFactory.getInstance(algorithm, p);
        switch (args[0]) {
            case "generate": {
                KeyPair keys = KeyPairGenerator.getInstance(algorithm, p).generateKeyPair();
                Files.write(Path.of("private.pk8"), keys.getPrivate().getEncoded());
                Files.write(Path.of("public.der"), keys.getPublic().getEncoded());
                break;
            }
            case "sign": {
                Signature signature = Signature.getInstance(algorithm, p);
                signature.initSign(factory.generatePrivate(new PKCS8EncodedKeySpec(read("private.pk8"))));
                signature.update(read("message.bin"));
                Files.write(Path.of("signature.bin"), signature.sign());
                break;
            }
            case "verify": {
                Signature signature = Signature.getInstance(algorithm, p);
                byte[] message = read(args[2]);
                boolean valid;
                try {
                    signature.initVerify(factory.generatePublic(new X509EncodedKeySpec(read("public.der"))));
                    signature.update(message);
                    valid = signature.verify(read("signature.bin"));
                } catch (InvalidKeySpecException | InvalidKeyException | SignatureException refused) {
                    throw refuse(refused);
                }
                System.out.println(valid ? "valid" : "invalid");
                break;
            }
            case "encapsulate": {
                KEM.Encapsulated encapsulated;
                try {
                    var key = factory.generatePublic(new X509EncodedKeySpec(read("public.der")));
                    encapsulated = KEM.getInstance(algorithm, p).newEncapsulator(key).encapsulate();
                } catch (InvalidKeySpecException | InvalidKeyException refused) {
                    throw refuse(refused);
                }
                Files.write(Path.of("ciphertext.bin"), encapsulated.encapsulation());
                Files.write(Path.of("sender.secret"), encapsulated.key().getEncoded());
                break;
            }
            case "decapsulate": {
                // The private key is this side's own. Only the ciphertext came from the peer.
                var key = factory.generatePrivate(new PKCS8EncodedKeySpec(read("private.pk8")));
                var decapsulator = KEM.getInstance(algorithm, p).newDecapsulator(key);
                byte[] secret;
                try {
                    secret = decapsulator.decapsulate(read("ciphertext.bin")).getEncoded();
                } catch (DecapsulateException refused) {
                    throw refuse(refused);
                }
                Files.write(Path.of("recipient.secret"), secret);
                break;
            }
            default: throw new IllegalArgumentException("Unknown operation");
        }
    }
}
