package com.gusachan.audit;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Serializador/parser JSON minimalista para os objetos planos (flat) usados
 * pelo log — apenas pares chave/valor em que o valor é string ou número.
 *
 * <p>Evita uma dependência externa para manter a árvore de dependências limpa.
 * Não é um parser JSON de propósito geral: suporta exatamente o que estes
 * registros produzem (strings com escapes padrão e inteiros), e rejeita o que
 * não reconhece em vez de aceitar silenciosamente.
 */
final class Json {

    private Json() {
    }

    // ----------------------------------------------------------------- writer

    static String writeObject(Map<String, Object> fields) {
        StringBuilder sb = new StringBuilder();
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, Object> e : fields.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            writeString(sb, e.getKey());
            sb.append(':');
            Object v = e.getValue();
            if (v instanceof Number) {
                sb.append(v);
            } else {
                writeString(sb, String.valueOf(v));
            }
        }
        sb.append('}');
        return sb.toString();
    }

    private static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"'  -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    // ----------------------------------------------------------------- parser

    /** Lança {@link JsonException} se a linha não for um objeto plano válido. */
    static Map<String, Object> parseObject(String json) {
        return new Parser(json).parseObject();
    }

    static final class JsonException extends RuntimeException {
        JsonException(String message) {
            super(message);
        }
    }

    private static final class Parser {
        private final String s;
        private int pos;

        Parser(String s) {
            this.s = s;
        }

        Map<String, Object> parseObject() {
            Map<String, Object> result = new LinkedHashMap<>();
            skipWs();
            expect('{');
            skipWs();
            if (peek() == '}') {
                pos++;
                skipWs();
                requireEnd();
                return result;
            }
            while (true) {
                skipWs();
                String key = parseString();
                skipWs();
                expect(':');
                skipWs();
                Object value = parseValue();
                result.put(key, value);
                skipWs();
                char c = next();
                if (c == ',') {
                    continue;
                }
                if (c == '}') {
                    break;
                }
                throw new JsonException("Esperava ',' ou '}' na posição " + (pos - 1));
            }
            skipWs();
            requireEnd();
            return result;
        }

        private Object parseValue() {
            char c = peek();
            if (c == '"') {
                return parseString();
            }
            if (c == '-' || (c >= '0' && c <= '9')) {
                return parseLong();
            }
            throw new JsonException("Valor inesperado na posição " + pos);
        }

        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (pos >= s.length()) {
                    throw new JsonException("String não terminada");
                }
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    char esc = next();
                    switch (esc) {
                        case '"'  -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/'  -> sb.append('/');
                        case 'b'  -> sb.append('\b');
                        case 'f'  -> sb.append('\f');
                        case 'n'  -> sb.append('\n');
                        case 'r'  -> sb.append('\r');
                        case 't'  -> sb.append('\t');
                        case 'u'  -> {
                            if (pos + 4 > s.length()) {
                                throw new JsonException("Escape \\u incompleto");
                            }
                            sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                            pos += 4;
                        }
                        default -> throw new JsonException("Escape inválido: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
        }

        private Long parseLong() {
            int start = pos;
            if (peek() == '-') {
                pos++;
            }
            while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                pos++;
            }
            if (pos == start || (pos == start + 1 && s.charAt(start) == '-')) {
                throw new JsonException("Número inválido na posição " + start);
            }
            return Long.parseLong(s.substring(start, pos));
        }

        private void skipWs() {
            while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) {
                pos++;
            }
        }

        private void requireEnd() {
            if (pos != s.length()) {
                throw new JsonException("Conteúdo extra após o objeto na posição " + pos);
            }
        }

        private char peek() {
            if (pos >= s.length()) {
                throw new JsonException("Fim inesperado da entrada");
            }
            return s.charAt(pos);
        }

        private char next() {
            if (pos >= s.length()) {
                throw new JsonException("Fim inesperado da entrada");
            }
            return s.charAt(pos++);
        }

        private void expect(char c) {
            char actual = next();
            if (actual != c) {
                throw new JsonException("Esperava '" + c + "' mas achou '" + actual
                        + "' na posição " + (pos - 1));
            }
        }
    }
}
