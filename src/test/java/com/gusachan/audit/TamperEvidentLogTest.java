package com.gusachan.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TamperEvidentLogTest {

    private static final byte[] KEY = "chave-secreta-de-teste-0123456789".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path tmp;

    private Path logFile() {
        return tmp.resolve("audit.log");
    }

    @Test
    void appendThenVerifyIsValid() throws IOException {
        TamperEvidentLog log = TamperEvidentLog.open(logFile(), KEY);
        for (int i = 0; i < 20; i++) {
            log.append("evento-" + i);
        }
        assertEquals(20, log.readAll().size());
        assertTrue(log.verify().ok(), "log intacto deve verificar como VALID");
    }

    @Test
    void emptyLogIsValid() throws IOException {
        TamperEvidentLog log = TamperEvidentLog.open(logFile(), KEY);
        assertTrue(log.verify().ok());
    }

    @Test
    void entryHashChainLinksCorrectly() throws IOException {
        TamperEvidentLog log = TamperEvidentLog.open(logFile(), KEY);
        log.append("a");
        log.append("b");
        log.append("c");

        List<Record> records = log.readAll();
        // gênese
        assertArrayEquals(new byte[32], records.get(0).prevHash(),
                "primeiro prevHash deve ser a gênese (32 zeros)");
        // cada prevHash[k] == entryHash[k-1]
        for (int k = 1; k < records.size(); k++) {
            assertArrayEquals(records.get(k - 1).entryHash(), records.get(k).prevHash(),
                    "prevHash do registro " + k + " deve ser o entryHash do anterior");
        }
    }

    @Test
    void editingDataIsDetectedAtThatSeq() throws IOException {
        TamperEvidentLog log = TamperEvidentLog.open(logFile(), KEY);
        log.append("saldo=100");
        log.append("saldo=200");
        log.append("saldo=300");

        // Altera o campo data da linha de seq=1 (apenas o valor), sem recomputar hashes.
        List<String> lines = Files.readAllLines(logFile());
        lines.set(1, lines.get(1).replace("saldo=200", "saldo=999"));
        Files.write(logFile(), lines);

        VerificationResult result = log.verify();
        assertFalse(result.ok());
        assertEquals(1L, result.failedSeq());
    }

    @Test
    void deletingMiddleRecordIsDetected() throws IOException {
        TamperEvidentLog log = TamperEvidentLog.open(logFile(), KEY);
        log.append("r0");
        log.append("r1");
        log.append("r2");
        log.append("r3");

        List<String> lines = new ArrayList<>(Files.readAllLines(logFile()));
        lines.remove(2); // remove o registro de seq=2
        Files.write(logFile(), lines);

        VerificationResult result = log.verify();
        assertFalse(result.ok());
        // Na posição 2 agora está o antigo seq=3 -> seq esperado 2, encontrado 3.
        assertEquals(2L, result.failedSeq());
    }

    @Test
    void reorderingTwoRecordsIsDetected() throws IOException {
        TamperEvidentLog log = TamperEvidentLog.open(logFile(), KEY);
        log.append("primeiro");
        log.append("segundo");
        log.append("terceiro");

        List<String> lines = new ArrayList<>(Files.readAllLines(logFile()));
        String tmp0 = lines.get(0);
        lines.set(0, lines.get(1));
        lines.set(1, tmp0);
        Files.write(logFile(), lines);

        VerificationResult result = log.verify();
        assertFalse(result.ok());
        assertEquals(0L, result.failedSeq());
    }

    @Test
    void forgedRecordWithWrongHmacIsDetected() throws IOException {
        TamperEvidentLog log = TamperEvidentLog.open(logFile(), KEY);
        log.append("real-0");
        log.append("real-1");

        // Um atacante SEM a chave monta um registro novo (seq=2) com cadeia
        // correta e entryHash correto, mas não consegue gerar um HMAC válido.
        List<Record> records = log.readAll();
        byte[] prevHash = records.get(records.size() - 1).entryHash();
        long seq = records.size();
        long ts = System.currentTimeMillis();
        String data = "forjado";
        byte[] entryHash = Crypto.entryHash(prevHash, seq, ts, data);
        byte[] bogusHmac = new byte[32]; // sem a chave: HMAC inventado

        Record forged = new Record(seq, ts, data, prevHash, entryHash, bogusHmac);

        java.util.LinkedHashMap<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("seq", forged.seq());
        m.put("ts", forged.timestampEpochMillis());
        m.put("data", forged.data());
        m.put("prevHash", forged.prevHashHex());
        m.put("entryHash", forged.entryHashHex());
        m.put("hmac", forged.hmacHex());
        Files.writeString(logFile(), Json.writeObject(m) + "\n",
                java.nio.file.StandardOpenOption.APPEND);

        VerificationResult result = log.verify();
        assertFalse(result.ok());
        assertEquals(2L, result.failedSeq());
        assertTrue(result.reason().contains("HMAC"),
                "o motivo deve apontar o HMAC inválido, foi: " + result.reason());
    }

    @Test
    void wrongKeyMakesVerificationFail() throws IOException {
        TamperEvidentLog log = TamperEvidentLog.open(logFile(), KEY);
        log.append("x");
        log.append("y");

        byte[] otherKey = "chave-totalmente-diferente-99999".getBytes(StandardCharsets.UTF_8);
        TamperEvidentLog withWrongKey = TamperEvidentLog.open(logFile(), otherKey);
        VerificationResult result = withWrongKey.verify();
        assertFalse(result.ok(), "chave errada não deve validar os HMACs");
        assertEquals(0L, result.failedSeq());
    }

    @Test
    void dataWithSpecialCharactersRoundTrips() throws IOException {
        TamperEvidentLog log = TamperEvidentLog.open(logFile(), KEY);
        String tricky = "aspas \" barra \\ nova\nlinha tab\t fim; emoji 🔐 acentos ãçõ";
        log.append(tricky);

        List<Record> records = log.readAll();
        assertEquals(tricky, records.get(0).data(), "data deve sobreviver ao round-trip JSON");
        assertTrue(log.verify().ok());
    }
}
