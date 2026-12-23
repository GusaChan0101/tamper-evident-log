package com.gusachan.audit;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Primitivas criptográficas e a serialização canônica usada para o hash de
 * cada registro.
 *
 * <p>A serialização do "preimage" (o que entra no SHA-256) é fixa e
 * documentada, para que o cálculo seja inequívoco e reproduzível:
 *
 * <pre>
 *   preimage = prevHash(32 bytes) || seq(8 bytes BE)
 *              || timestampEpochMillis(8 bytes BE)
 *              || dataLen(8 bytes BE) || data(UTF-8)
 * </pre>
 *
 * Os campos de tamanho fixo não precisam de prefixo; {@code data}, que é
 * variável, é sempre precedido do seu comprimento em bytes (big-endian), de
 * forma que nenhuma combinação de campos possa colidir com outra.
 */
final class Crypto {

    /** Tamanho em bytes de um digest SHA-256 / HMAC-SHA256. */
    static final int HASH_LEN = 32;

    /** prevHash do primeiro registro (gênese): 32 bytes zero. */
    static final byte[] GENESIS_PREV_HASH = new byte[HASH_LEN];

    private static final String SHA_256 = "SHA-256";
    private static final String HMAC_SHA_256 = "HmacSHA256";

    private Crypto() {
    }

    /**
     * Monta o preimage canônico e devolve o SHA-256 dele.
     */
    static byte[] entryHash(byte[] prevHash, long seq, long timestampEpochMillis, String data) {
        if (prevHash.length != HASH_LEN) {
            throw new IllegalArgumentException("prevHash deve ter " + HASH_LEN + " bytes");
        }
        byte[] dataBytes = data.getBytes(StandardCharsets.UTF_8);

        ByteArrayOutputStream preimage = new ByteArrayOutputStream(
                HASH_LEN + 8 + 8 + 8 + dataBytes.length);
        preimage.writeBytes(prevHash);
        preimage.writeBytes(longToBytes(seq));
        preimage.writeBytes(longToBytes(timestampEpochMillis));
        preimage.writeBytes(longToBytes(dataBytes.length));
        preimage.writeBytes(dataBytes);

        return sha256(preimage.toByteArray());
    }

    /** HMAC-SHA256(secretKey, entryHash). */
    static byte[] hmac(byte[] secretKey, byte[] entryHash) {
        try {
            Mac mac = Mac.getInstance(HMAC_SHA_256);
            mac.init(new SecretKeySpec(secretKey, HMAC_SHA_256));
            return mac.doFinal(entryHash);
        } catch (Exception e) {
            throw new IllegalStateException("Falha ao calcular HMAC-SHA256", e);
        }
    }

    static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance(SHA_256).digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponível nesta JVM", e);
        }
    }

    /**
     * Comparação em tempo constante (resistente a timing attacks) — usada na
     * verificação de hashes e HMACs.
     */
    static boolean constantTimeEquals(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    private static byte[] longToBytes(long value) {
        return ByteBuffer.allocate(8).putLong(value).array();
    }
}
