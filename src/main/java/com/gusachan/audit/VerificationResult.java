package com.gusachan.audit;

/**
 * Resultado da verificação de integridade de um log.
 *
 * <p>Ou é {@link #ok()} (cadeia íntegra), ou aponta o primeiro
 * {@link #failedSeq()} onde a verificação falhou, com um {@link #reason()}
 * legível.
 */
public final class VerificationResult {

    private final boolean ok;
    private final long failedSeq;
    private final String reason;

    private VerificationResult(boolean ok, long failedSeq, String reason) {
        this.ok = ok;
        this.failedSeq = failedSeq;
        this.reason = reason;
    }

    public static VerificationResult valid() {
        return new VerificationResult(true, -1L, "VALID");
    }

    public static VerificationResult tampered(long seq, String reason) {
        return new VerificationResult(false, seq, reason);
    }

    public boolean ok() {
        return ok;
    }

    /** Sequência do primeiro registro comprometido, ou {@code -1} se íntegro. */
    public long failedSeq() {
        return failedSeq;
    }

    public String reason() {
        return reason;
    }

    @Override
    public String toString() {
        return ok
                ? "VALID"
                : "TAMPERED at seq=" + failedSeq + ": " + reason;
    }
}
