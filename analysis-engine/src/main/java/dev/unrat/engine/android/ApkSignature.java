package dev.unrat.engine.android;

import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.archive.Le;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;

/** Checks the signature that covers a whole APK (schemes 2 and 3), and names the signer. */
public final class ApkSignature {
    private ApkSignature() {}

    /**
     * {@code state} is "valid" when the content matches what was signed, "broken" when it does not,
     * "unchecked" when it was signed in a way that is not verified here, or "missing".
     */
    public record Result(String state, List<Integer> schemes, String signer, String fingerprint, boolean debug, String detail) {}

    private static final int V2 = 0x7109871a;
    private static final int V3 = 0xf05368c0;
    private static final int V31 = 0x1b93ad61;
    private static final int CHUNK = 1 << 20;

    /** {@code old} is the content of the signature file inside META-INF, for packages signed the first way. */
    public static Result check(ByteSource apk, byte[] old) throws IOException {
        try {
            Result r = modern(apk);
            if (r != null) return r;
        } catch (GeneralSecurityException | IndexOutOfBoundsException ex) {
            return new Result("broken", List.of(), null, null, false, "The signature could not be read");
        }
        if (old == null) return new Result("missing", List.of(), null, null, false, "The package is not signed, so Android would refuse to install it");
        X509Certificate c = first(old);
        if (c == null) return new Result("unchecked", List.of(1), null, null, false, "The signer's certificate could not be read");
        return new Result("unchecked", List.of(1), subject(c), fingerprint(c), isDebug(c),
                "Signed with the first scheme only, which leaves room for changes. The content was not checked against it");
    }

    private static Result modern(ByteSource apk) throws IOException, GeneralSecurityException {
        long size = apk.size();
        int tail = (int) Math.min(size, 65_557);
        byte[] end = apk.read(size - tail, tail);
        int at = -1;
        for (int i = tail - 22; i >= 0 && at < 0; i--) if (Le.i32(end, i) == 0x06054b50) at = i;
        if (at < 0) return null;
        long eocd = size - tail + at;
        long directory = Le.i32(end, at + 16) & 0xFFFFFFFFL;
        if (directory < 32 || directory > eocd) return null;
        byte[] footer = apk.read(directory - 24, 24);
        if (!new String(footer, 8, 16, java.nio.charset.StandardCharsets.US_ASCII).equals("APK Sig Block 42")) return null;
        long length = Le.i64(footer, 0) + 8;
        if (length < 32 || length > directory || length > (64L << 20)) return null;
        long start = directory - length;
        byte[] block = apk.read(start, (int) length);
        List<Integer> schemes = new ArrayList<>();
        byte[] best = null;
        int p = 8;
        while (p + 12 <= block.length - 24) {
            long n = Le.i64(block, p);
            if (n < 4 || n > block.length - 24 - p - 8) break;
            int id = Le.i32(block, p + 8);
            if (id == V2 || id == V3 || id == V31) {
                int scheme = id == V2 ? 2 : 3;
                if (!schemes.contains(scheme)) schemes.add(scheme);
                if (best == null || id == V3) best = Arrays.copyOfRange(block, p + 12, p + 8 + (int) n);
            }
            p += 8 + (int) n;
        }
        if (best == null) return null;
        schemes.sort(null);

        // signers > signer > signed data (digests, certificates), signatures, public key
        byte[] signer = part(part(best, 0), 0);
        byte[] signed = part(signer, 0);
        int next = 4 + signed.length;
        // Scheme 3 repeats the supported Android versions here.
        if (schemes.contains(3)) next += 8;
        byte[] signatures = part(signer, next);
        byte[] key = part(signer, next + 4 + signatures.length);
        byte[] digests = part(signed, 0);
        byte[] certificates = part(signed, 4 + digests.length);
        X509Certificate cert = (X509Certificate) factory().generateCertificate(new ByteArrayInputStream(part(certificates, 0)));
        String name = subject(cert);
        String print = fingerprint(cert);
        boolean debug = isDebug(cert);
        if (!Arrays.equals(cert.getPublicKey().getEncoded(), key)) {
            return new Result("broken", schemes, name, print, debug, "The signature was made with another key than the certificate names");
        }
        Boolean ok = verify(cert.getPublicKey(), signed, signatures);
        if (ok == null) return new Result("unchecked", schemes, name, print, debug, "The kind of signature is not supported, so the content was not checked against it");
        if (!ok) return new Result("broken", schemes, name, print, debug, "The signature does not belong to this package");
        byte[] expected = null;
        String algorithm = "";
        for (int i = 0; i + 8 <= digests.length; ) {
            byte[] entry = part(digests, i);
            String hash = hash(Le.i32(entry, 0));
            if (!hash.isEmpty() && (expected == null || hash.equals("SHA-512"))) {
                expected = part(entry, 4);
                algorithm = hash;
            }
            i += 4 + entry.length;
        }
        if (expected == null) return new Result("unchecked", schemes, name, print, debug, "The kind of checksum is not supported, so the content was not checked against it");
        byte[] last = Arrays.copyOfRange(end, at, tail);
        // The signature covers the end record as it was before the signature block moved the directory.
        for (int i = 0; i < 4; i++) last[16 + i] = (byte) (start >> 8 * i);
        byte[] actual = content(algorithm, List.of(ByteSource.slice(apk, 0, start), ByteSource.slice(apk, directory, eocd - directory), ByteSource.of(last)));
        return MessageDigest.isEqual(actual, expected)
                ? new Result("valid", schemes, name, print, debug, "The content has not changed since it was signed. This does not say who the signer is or whether to trust them")
                : new Result("broken", schemes, name, print, debug, "The content was changed after it was signed");
    }

    private static byte[] content(String algorithm, List<ByteSource> parts) throws IOException, GeneralSecurityException {
        long chunks = 0;
        for (ByteSource s : parts) chunks += (s.size() + CHUNK - 1) / CHUNK;
        MessageDigest all = MessageDigest.getInstance(algorithm);
        all.update(prefix(0x5a, chunks));
        MessageDigest one = MessageDigest.getInstance(algorithm);
        for (ByteSource s : parts) {
            for (long at = 0; at < s.size(); at += CHUNK) {
                int n = (int) Math.min(CHUNK, s.size() - at);
                one.update(prefix(0xa5, n));
                all.update(one.digest(s.read(at, n)));
            }
        }
        return all.digest();
    }

    private static byte[] prefix(int mark, long n) {
        return new byte[] {(byte) mark, (byte) n, (byte) (n >> 8), (byte) (n >> 16), (byte) (n >> 24)};
    }

    /** Null when no signature is of a kind this runtime can check. */
    private static Boolean verify(PublicKey key, byte[] signed, byte[] signatures) throws GeneralSecurityException {
        for (int i = 0; i + 8 <= signatures.length; ) {
            byte[] entry = part(signatures, i);
            i += 4 + entry.length;
            int kind = Le.i32(entry, 0);
            String name = switch (kind) {
                case 0x0101, 0x0102 -> "RSASSA-PSS";
                case 0x0103 -> "SHA256withRSA";
                case 0x0104 -> "SHA512withRSA";
                case 0x0201 -> "SHA256withECDSA";
                case 0x0202 -> "SHA512withECDSA";
                case 0x0301 -> "SHA256withDSA";
                default -> null;
            };
            if (name == null) continue;
            try {
                Signature s = Signature.getInstance(name);
                if (kind == 0x0101) s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                if (kind == 0x0102) s.setParameter(new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1));
                s.initVerify(key);
                s.update(signed);
                return s.verify(part(entry, 4));
            } catch (java.security.NoSuchAlgorithmException | java.security.InvalidKeyException ex) {
                // Try the next one.
            }
        }
        return null;
    }

    private static String hash(int kind) {
        return switch (kind) {
            case 0x0101, 0x0103, 0x0201, 0x0301 -> "SHA-256";
            case 0x0102, 0x0104, 0x0202 -> "SHA-512";
            default -> "";
        };
    }

    /** The length-prefixed value at {@code at}. */
    private static byte[] part(byte[] b, int at) {
        int n = Le.i32(b, at);
        if (n < 0 || n > b.length - at - 4) throw new IndexOutOfBoundsException();
        return Arrays.copyOfRange(b, at + 4, at + 4 + n);
    }

    private static CertificateFactory factory() throws GeneralSecurityException {
        return CertificateFactory.getInstance("X.509");
    }

    private static X509Certificate first(byte[] pkcs7) {
        try {
            Collection<? extends Certificate> all = factory().generateCertificates(new ByteArrayInputStream(pkcs7));
            return all.isEmpty() ? null : (X509Certificate) all.iterator().next();
        } catch (GeneralSecurityException ex) {
            return null;
        }
    }

    private static String subject(X509Certificate c) {
        return dev.unrat.engine.archive.ArchiveReader.printable(c.getSubjectX500Principal().getName());
    }

    private static boolean isDebug(X509Certificate c) {
        return c.getSubjectX500Principal().getName().contains("CN=Android Debug");
    }

    private static String fingerprint(X509Certificate c) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(c.getEncoded()));
        } catch (GeneralSecurityException ex) {
            return null;
        }
    }
}
