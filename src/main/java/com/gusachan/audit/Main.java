package com.gusachan.audit;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;

/**
 * CLI do tamper-evident-log.
 *
 * <pre>
 *   append &lt;logfile&gt; &lt;data&gt;   anexa um registro
 *   verify &lt;logfile&gt;          verifica a integridade (exit != 0 se adulterado)
 *   dump   &lt;logfile&gt;          imprime os registros
 * </pre>
 *
 * A chave secreta (base64) vem de {@code --key <base64>} ou da variável de
 * ambiente {@code AUDITLOG_KEY}.
 */
public final class Main {

    private static final String KEY_ENV = "AUDITLOG_KEY";

    private Main() {
    }

    public static void main(String[] args) {
        try {
            System.exit(run(args));
        } catch (IOException e) {
            System.err.println("erro de I/O: " + e.getMessage());
            System.exit(2);
        } catch (IllegalArgumentException | IllegalStateException e) {
            System.err.println("erro: " + e.getMessage());
            System.exit(2);
        }
    }

    static int run(String[] args) throws IOException {
        if (args.length == 0) {
            printUsage();
            return 2;
        }

        // Extrai um eventual "--key <base64>" de qualquer posição.
        String keyFlag = null;
        java.util.List<String> positional = new java.util.ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            if ("--key".equals(args[i])) {
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException("--key requer um valor base64");
                }
                keyFlag = args[++i];
            } else {
                positional.add(args[i]);
            }
        }

        String command = positional.get(0);
        return switch (command) {
            case "append" -> cmdAppend(positional, keyFlag);
            case "verify" -> cmdVerify(positional, keyFlag);
            case "dump"   -> cmdDump(positional);
            case "help", "--help", "-h" -> {
                printUsage();
                yield 0;
            }
            default -> {
                System.err.println("comando desconhecido: " + command);
                printUsage();
                yield 2;
            }
        };
    }

    private static int cmdAppend(List<String> positional, String keyFlag) throws IOException {
        if (positional.size() < 3) {
            System.err.println("uso: append <logfile> <data>");
            return 2;
        }
        Path file = Path.of(positional.get(1));
        String data = positional.get(2);
        TamperEvidentLog log = TamperEvidentLog.open(file, resolveKey(keyFlag));
        Record r = log.append(data);
        System.out.println("gravado seq=" + r.seq() + " entryHash=" + r.entryHashHex());
        return 0;
    }

    private static int cmdVerify(List<String> positional, String keyFlag) throws IOException {
        if (positional.size() < 2) {
            System.err.println("uso: verify <logfile>");
            return 2;
        }
        Path file = Path.of(positional.get(1));
        TamperEvidentLog log = TamperEvidentLog.open(file, resolveKey(keyFlag));
        VerificationResult result = log.verify();
        if (result.ok()) {
            System.out.println("VALID");
            return 0;
        }
        System.out.println("TAMPERED seq=" + result.failedSeq() + ": " + result.reason());
        return 1;
    }

    private static int cmdDump(List<String> positional) throws IOException {
        if (positional.size() < 2) {
            System.err.println("uso: dump <logfile>");
            return 2;
        }
        Path file = Path.of(positional.get(1));
        // dump não valida HMAC; a chave não é necessária para só ler.
        TamperEvidentLog log = TamperEvidentLog.open(file, new byte[]{0});
        List<Record> records = log.readAll();
        if (records.isEmpty()) {
            System.out.println("(log vazio)");
            return 0;
        }
        for (Record r : records) {
            System.out.printf("seq=%d ts=%d data=%s%n  prevHash=%s%n  entryHash=%s%n  hmac=%s%n",
                    r.seq(), r.timestampEpochMillis(), r.data(),
                    r.prevHashHex(), r.entryHashHex(), r.hmacHex());
        }
        return 0;
    }

    /**
     * Resolve a chave secreta: flag {@code --key} tem precedência sobre a
     * variável de ambiente {@code AUDITLOG_KEY}. Ambas em base64.
     */
    private static byte[] resolveKey(String keyFlag) {
        String base64 = keyFlag != null ? keyFlag : System.getenv(KEY_ENV);
        if (base64 == null || base64.isBlank()) {
            throw new IllegalArgumentException(
                    "chave ausente: informe --key <base64> ou a variável " + KEY_ENV);
        }
        try {
            return Base64.getDecoder().decode(base64.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("chave não é base64 válido", e);
        }
    }

    private static void printUsage() {
        System.err.println("""
                tamper-evident-log — log de auditoria à prova de adulteração

                uso:
                  append <logfile> <data>    anexa um registro
                  verify <logfile>           verifica a integridade (exit 1 se adulterado)
                  dump   <logfile>           imprime os registros

                chave (base64) via --key <base64> ou variável AUDITLOG_KEY
                """);
    }
}
