package dev.unrat.engine.binary;

import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.Le;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.stream.Collectors;

/** Checks whether a Windows program still is what was signed. Whether Windows trusts the signer is not checked. */
public final class Authenticode {
    private Authenticode() {}

    /** {@code state} is "valid", "broken", "unchecked" or "missing". */
    public record Result(String state, String signer, String issuer, String until, String fingerprint, boolean selfMade, String detail) {}

    private static final Map<String, String> HASHES = Map.of("1.3.14.3.2.26", "SHA-1", "2.16.840.1.101.3.4.2.1", "SHA-256",
            "2.16.840.1.101.3.4.2.2", "SHA-384", "2.16.840.1.101.3.4.2.3", "SHA-512", "1.2.840.113549.2.5", "MD5");

    public static Result check(PeFile pe) {
        if (pe.certificate == null) return new Result("missing", null, null, null, null, false, "Nothing shows who made this file. Many small programs are not signed");
        try {
            return read(pe);
        } catch (IOException | GeneralSecurityException | RuntimeException ex) {
            return new Result("unchecked", null, null, null, null, false, "The signature could not be read");
        }
    }

    private static Result read(PeFile pe) throws IOException, GeneralSecurityException {
        byte[] table = pe.source.read(pe.certificate.offset(), (int) Math.min(pe.certificate.size(), 16 << 20));
        byte[] pkcs7 = Arrays.copyOfRange(table, 8, (int) Math.min(table.length, Le.u32(table, 0)));
        Der data = Der.of(pkcs7).child(1).child(0);
        Der content = data.child(2);
        Der signer = data.children().getLast().child(0);
        byte[] serial = signer.child(1).child(1).content();
        byte[] issuer = signer.child(1).child(0).whole();
        X509Certificate cert = null;
        for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(pkcs7))) {
            X509Certificate x = (X509Certificate) c;
            if (Arrays.equals(x.getSerialNumber().toByteArray(), serial) && Arrays.equals(x.getIssuerX500Principal().getEncoded(), issuer)) cert = x;
        }
        if (cert == null) return new Result("unchecked", null, null, null, null, false, "The signer's certificate is missing");
        String name = name(cert.getSubjectX500Principal().getName());
        boolean self = cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal());
        String until = cert.getNotAfter().toInstant().toString().substring(0, 10);
        String print = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        String by = name(cert.getIssuerX500Principal().getName());

        // What was signed: the checksum of the program, wrapped in a structure that has a checksum of its own.
        Der claim = content.child(1).child(0);
        Der digest = claim.child(1);
        String algorithm = HASHES.get(digest.child(0).child(0).oid());
        String outer = HASHES.get(signer.child(2).child(0).oid());
        Der attributes = signer.tagged(0xA0);
        if (algorithm == null || outer == null || attributes == null) {
            return new Result("unchecked", name, by, until, print, self, "This kind of signature is not supported, so the content was not checked against it");
        }
        if (!Arrays.equals(hash(pe, algorithm), digest.child(1).content())) {
            return new Result("broken", name, by, until, print, self, "The file was changed after it was signed, or carries the signature of another file");
        }
        byte[] inner = MessageDigest.getInstance(outer).digest(claim.content());
        boolean matches = attributes.children().stream().anyMatch(a -> a.child(0).oid().equals("1.2.840.113549.1.9.4") && Arrays.equals(a.child(1).child(0).content(), inner));
        byte[] signed = attributes.whole();
        signed[0] = 0x31;
        java.util.List<Der> parts = signer.children();
        int at = 0;
        while (parts.get(at).tag != 0xA0) at++;
        String key = cert.getPublicKey().getAlgorithm();
        if (!key.equals("RSA") && !key.equals("EC")) return new Result("unchecked", name, by, until, print, self, "This kind of key is not supported, so the signature was not checked");
        Signature s = Signature.getInstance(outer.replace("-", "") + "with" + (key.equals("EC") ? "ECDSA" : "RSA"));
        s.initVerify(cert.getPublicKey());
        s.update(signed);
        boolean ok = matches && s.verify(parts.get(at + 2).content());
        if (!ok) return new Result("broken", name, by, until, print, self, "The signature does not belong to the certificate it names");
        return new Result("valid", name, by, until, print, self, self
                ? "The file has not changed since it was signed, but the signer made the certificate themself, so the name proves nothing"
                : "The file has not changed since it was signed. The names are the certificate's own claim. Windows checks whether it is genuine, UNRAT does not");
    }

    /** The checksum of everything except the fields that signing itself fills in. */
    private static byte[] hash(PeFile pe, String algorithm) throws IOException, GeneralSecurityException {
        MessageDigest d = MessageDigest.getInstance(algorithm);
        long end = pe.certificate.offset();
        update(d, pe, 0, pe.checksumAt);
        update(d, pe, pe.checksumAt + 4, pe.certificateEntryAt);
        update(d, pe, pe.certificateEntryAt + 8, end);
        long after = end + pe.certificate.size();
        update(d, pe, after, pe.size);
        long hashed = pe.size - pe.certificate.size();
        if (hashed % 8 != 0) d.update(new byte[(int) (8 - hashed % 8)]);
        return d.digest();
    }

    private static void update(MessageDigest d, PeFile pe, long from, long to) throws IOException {
        for (long at = from; at < to; at += 1 << 20) d.update(pe.source.read(at, (int) Math.min(1 << 20, to - at)));
    }

    /** The common name and organisation out of a full certificate name. */
    private static String name(String full) {
        String shown = Arrays.stream(full.split("(?<!\\\\),")).filter(p -> p.startsWith("CN=") || p.startsWith("O=") || p.startsWith("C="))
                .map(p -> p.substring(p.indexOf('=') + 1).replace("\\", "")).distinct().collect(Collectors.joining(", "));
        return ArchiveReader.printable(shown.isEmpty() ? full : shown);
    }
}
