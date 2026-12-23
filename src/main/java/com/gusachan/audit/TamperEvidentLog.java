package com.gusachan.audit;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Log de auditoria append-only à prova de adulteração (tamper-evident).
 *
 * <p>Cada registro é encadeado ao anterior por hash (estilo blockchain) e
 * assinado com um HMAC-SHA256 sob uma chave secreta que só o gravador conhece.
 * Isso torta qualquer edição, inserção, remoção ou reordenação de registros
 * detectável por {@link #verify()}.
 *
 * <h2>Modelo de ameaça</h2>
 * <p>O atacante tem acesso de leitura e <em>escrita</em> ao arquivo de log,
 * mas <em>não</em> conhece a chave secreta. A cadeia de hashes detecta
 * qualquer mudança na ordem/conteúdo; o HMAC impede que o atacante
 * recompute hashes válidos para forjar registros, já que não pode produzir
 * um HMAC correto sem a chave. (Isto não impede a adulteração — impede que
 * ela passe despercebida.)
 *
 * <h2>Armazenamento</h2>
 * <p>JSON Lines: um objeto JSON por linha, na ordem de gravação.
 *
 * <p>A classe é thread-safe para {@code append} via lock interno; leituras
 * ({@code readAll}, {@code verify}) releem o arquivo do disco.
 */
public final class TamperEvidentLog {

    private static final HexFormat HEX = HexFormat.of();

    private final Path file;
    private final byte[] secretKey;
    private final Object lock = new Object();

    private TamperEvidentLog(Path file, byte[] secretKey) {
        this.file = file;
        this.secretKey = secretKey;
    }

    /**
     * Abre (criando se necessário) um log no caminho dado, usando {@code secretKey}
     * para os HMACs. A chave é copiada defensivamente.
     *
     * @throws IOException se o arquivo não puder ser criado
     * @throws IllegalArgumentException se a chave for vazia
     */
    public static TamperEvidentLog open(Path file, byte[] secretKey) throws IOException {
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(secretKey, "secretKey");
        if (secretKey.length == 0) {
            throw new IllegalArgumentException("secretKey não pode ser vazia");
        }
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        if (!Files.exists(file)) {
            Files.createFile(file);
        }
        return new TamperEvidentLog(file, secretKey.clone());
    }

    /**
     * Anexa um novo registro com a carga {@code data} e devolve o registro
     * gravado. O {@code prevHash} é o {@code entryHash} do último registro
     * (ou a gênese, se o log estiver vazio).
     */
    public Record append(String data) throws IOException {
        Objects.requireNonNull(data, "data");
        synchronized (lock) {
            List<Record> existing = readAll();
            long seq = existing.size();
            byte[] prevHash = existing.isEmpty()
                    ? Crypto.GENESIS_PREV_HASH
                    : existing.get(existing.size() - 1).entryHash();

            long ts = System.currentTimeMillis();
            byte[] entryHash = Crypto.entryHash(prevHash, seq, ts, data);
            byte[] hmac = Crypto.hmac(secretKey, entryHash);

            Record record = new Record(seq, ts, data, prevHash, entryHash, hmac);
            appendLine(serialize(record));
            return record;
        }
    }

    /**
     * Lê e faz o parse de todos os registros, em ordem de arquivo.
     *
     * @throws IOException em erro de I/O
     * @throws CorruptLogException se alguma linha não puder ser parseada
     */
    public List<Record> readAll() throws IOException {
        List<Record> records = new ArrayList<>();
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank()) {
                continue;
            }
            try {
                records.add(deserialize(line));
            } catch (Json.JsonException | IllegalArgumentException e) {
                throw new CorruptLogException(
                        "Linha " + (i + 1) + " ilegível: " + e.getMessage(), e);
            }
        }
        return records;
    }

    /**
     * Verifica a integridade de ponta a ponta. Devolve {@link VerificationResult#valid()}
     * se tudo bate, ou aponta o primeiro {@code seq} comprometido e o motivo.
     *
     * <p>Em cada posição {@code k} são checados, nesta ordem:
     * <ol>
     *   <li>{@code seq == k} (detecta remoção/inserção/reordenação);</li>
     *   <li>{@code prevHash} liga ao {@code entryHash} do registro anterior;</li>
     *   <li>o {@code entryHash} recalculado bate com o gravado (detecta edição de campo);</li>
     *   <li>o {@code hmac} recalculado bate com o gravado (detecta registro forjado).</li>
     * </ol>
     */
    public VerificationResult verify() throws IOException {
        List<Record> records;
        try {
            records = readAll();
        } catch (CorruptLogException e) {
            return VerificationResult.tampered(-1L, "log corrompido: " + e.getMessage());
        }

        byte[] expectedPrev = Crypto.GENESIS_PREV_HASH;
        for (int k = 0; k < records.size(); k++) {
            Record r = records.get(k);

            if (r.seq() != k) {
                return VerificationResult.tampered(k,
                        "seq esperado " + k + " mas encontrado " + r.seq()
                                + " (remoção, inserção ou reordenação)");
            }

            if (!Crypto.constantTimeEquals(r.prevHash(), expectedPrev)) {
                return VerificationResult.tampered(k,
                        "prevHash não liga ao entryHash do registro anterior"
                                + " (cadeia quebrada): esperado " + HEX.formatHex(expectedPrev)
                                + ", encontrado " + r.prevHashHex());
            }

            byte[] recomputed = Crypto.entryHash(r.prevHash(), r.seq(),
                    r.timestampEpochMillis(), r.data());
            if (!Crypto.constantTimeEquals(recomputed, r.entryHash())) {
                return VerificationResult.tampered(k,
                        "entryHash não corresponde ao conteúdo (campo adulterado)");
            }

            byte[] expectedHmac = Crypto.hmac(secretKey, r.entryHash());
            if (!Crypto.constantTimeEquals(expectedHmac, r.hmac())) {
                return VerificationResult.tampered(k,
                        "HMAC inválido (registro forjado ou chave incorreta)");
            }

            expectedPrev = r.entryHash();
        }
        return VerificationResult.valid();
    }

    public Path file() {
        return file;
    }

    // --------------------------------------------------------------- internos

    private static String serialize(Record r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("seq", r.seq());
        m.put("ts", r.timestampEpochMillis());
        m.put("data", r.data());
        m.put("prevHash", r.prevHashHex());
        m.put("entryHash", r.entryHashHex());
        m.put("hmac", r.hmacHex());
        return Json.writeObject(m);
    }

    private static Record deserialize(String line) {
        Map<String, Object> m = Json.parseObject(line);
        long seq = requireLong(m, "seq");
        long ts = requireLong(m, "ts");
        String data = requireString(m, "data");
        byte[] prevHash = HEX.parseHex(requireString(m, "prevHash"));
        byte[] entryHash = HEX.parseHex(requireString(m, "entryHash"));
        byte[] hmac = HEX.parseHex(requireString(m, "hmac"));
        return new Record(seq, ts, data, prevHash, entryHash, hmac);
    }

    private static long requireLong(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (!(v instanceof Long l)) {
            throw new IllegalArgumentException("campo numérico ausente/invalido: " + key);
        }
        return l;
    }

    private static String requireString(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (!(v instanceof String s)) {
            throw new IllegalArgumentException("campo string ausente/invalido: " + key);
        }
        return s;
    }

    private void appendLine(String line) throws IOException {
        try (BufferedWriter w = Files.newBufferedWriter(file, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            w.write(line);
            w.write('\n');
        }
    }

    /** Lançada quando o arquivo de log contém uma linha que não é parseável. */
    public static final class CorruptLogException extends IOException {
        CorruptLogException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
