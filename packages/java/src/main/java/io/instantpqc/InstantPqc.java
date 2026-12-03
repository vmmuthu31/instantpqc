package io.instantpqc;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Instant PQC for Java / Maven applications.
 * Provides NIST FIPS 203 (ML-KEM-768) &amp; FIPS 204 (ML-DSA-65) migration utilities.
 */
public final class InstantPqc {
    public static final String DEFAULT_KEM = "ML-KEM-768";
    public static final String DEFAULT_SIGNATURE = "ML-DSA-65";
    public static final String DEFAULT_HASH = "SHA3-256";

    private static final Pattern CLASSICAL_JCA = Pattern.compile(
        "(KeyPairGenerator|Signature)\\.getInstance\\s*\\(\\s*\"[^\"]*(RSA|EC|DSA|DiffieHellman)[^\"]*\"\\s*\\)"
    );

    private InstantPqc() {}

    public static List<String> scanSource(String source) {
        List<String> findings = new ArrayList<>();
        String[] lines = source.split("\\R");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (line.contains("[Instant-PQC]")) continue;
            if (CLASSICAL_JCA.matcher(line).find()) {
                findings.add("Line " + (i + 1) + ": " + line.trim());
            }
        }
        return findings;
    }

    public static void main(String[] args) {
        System.out.println("Instant PQC v1.0.0 (Java) — Standards: " + DEFAULT_KEM + ", " + DEFAULT_SIGNATURE + ", " + DEFAULT_HASH);
    }
}
