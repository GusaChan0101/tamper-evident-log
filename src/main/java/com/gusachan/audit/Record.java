package com.gusachan.audit;

import java.util.HexFormat;

/**
 * Um registro imutável do log de auditoria.
 *
 * <p>Campos:
 * <ul>
 *   <li>{@code seq} — número de sequência, 0-based, contíguo.</li>
 *   <li>{@code timestampEpochMillis} — instante da gravação (epoch em ms).</li>
 *   <li>{@code data} — a carga útil (texto livre).</li>
 *   <li>{@code prevHash} — entryHash do registro anterior (gênese = 32 zeros).</li>
 *   <li>{@code entryHash} — SHA-256 do preimage canônico (ver {@link Crypto}).</li>
 *   <li>{@code hmac} — HMAC-SHA256(secretKey, entryHash).</li>
 * </ul>
 *
 * Os três campos binários são guardados como {@code byte[]} e expostos também
 * em hexadecimal para serialização/depuração.
 */
public final class Record {

    private static final HexFormat HEX = HexFormat.of();

    private final long seq;
    private final long timestampEpochMillis;
    private final String data;
    private final byte[] prevHash;
    private final byte[] entryHash;
    private final byte[] hmac;

    public Record(long seq, long timestampEpochMillis, String data,
                  byte[] prevHash, byte[] entryHash, byte[] hmac) {
        this.seq = seq;
        this.timestampEpochMillis = timestampEpochMillis;
        this.data = data;
        this.prevHash = prevHash.clone();
        this.entryHash = entryHash.clone();
        this.hmac = hmac.clone();
    }

    public long seq() {
        return seq;
    }

    public long timestampEpochMillis() {
        return timestampEpochMillis;
    }

    public String data() {
        return data;
    }

    public byte[] prevHash() {
        return prevHash.clone();
    }

    public byte[] entryHash() {
        return entryHash.clone();
    }

    public byte[] hmac() {
        return hmac.clone();
    }

    public String prevHashHex() {
        return HEX.formatHex(prevHash);
    }

    public String entryHashHex() {
        return HEX.formatHex(entryHash);
    }

    public String hmacHex() {
        return HEX.formatHex(hmac);
    }

    @Override
    public String toString() {
        return "Record{seq=" + seq
                + ", ts=" + timestampEpochMillis
                + ", data=\"" + data + "\""
                + ", prevHash=" + prevHashHex()
                + ", entryHash=" + entryHashHex()
                + ", hmac=" + hmacHex()
                + "}";
    }
}
