# tamper-evident-log

An append-only audit log for Java where **any** modification, insertion,
deletion or reordering of records is cryptographically detectable.

[![CI](https://github.com/GusaChan0101/tamper-evident-log/actions/workflows/ci.yml/badge.svg)](https://github.com/GusaChan0101/tamper-evident-log/actions/workflows/ci.yml)

---

## English

### What it is

`tamper-evident-log` is a tiny, dependency-free library + CLI that stores audit
events in a hash-chained, HMAC-signed append-only file (JSON Lines). It does not
*prevent* tampering — it makes tampering **impossible to hide**. A single
`verify()` call tells you whether the log is intact, and if not, the exact
record where the chain breaks and why.

### Threat model

The attacker has **read and write access to the log file** but does **not** know
the writer's secret key.

- The **hash chain** makes any change of content or ordering detectable: each
  record embeds the hash of the previous one, so editing, deleting, inserting or
  reordering a record breaks the link at that point.
- The **HMAC** stops the attacker from "repairing" the chain. They could
  recompute `entryHash` values after an edit, but without the secret key they
  cannot produce a valid `HMAC-SHA256(key, entryHash)`. Any forged or edited
  record therefore fails HMAC verification.

Out of scope: this is *evidence*, not *prevention*. An attacker can still delete
the whole file or truncate the tail; what they cannot do is alter history and
have it still verify. Keep the key off the audited machine (or in an HSM/secret
manager) for the model to hold.

### Design — record, chain & HMAC

Each record carries six fields:

| field                  | meaning                                            |
|------------------------|----------------------------------------------------|
| `seq`                  | 0-based, contiguous sequence number                |
| `ts`                   | timestamp, epoch milliseconds                      |
| `data`                 | the payload (free text)                            |
| `prevHash`             | `entryHash` of the previous record (hex)           |
| `entryHash`            | SHA-256 over the canonical preimage below (hex)    |
| `hmac`                 | `HMAC-SHA256(secretKey, entryHash)` (hex)          |

**Canonical preimage** (fixed, unambiguous serialization — the variable-length
field is always length-prefixed):

```
entryHash = SHA-256(
    prevHash            (32 bytes)
 || seq                 (8 bytes, big-endian)
 || timestampEpochMillis(8 bytes, big-endian)
 || len(data)           (8 bytes, big-endian)
 || data                (UTF-8 bytes)
)
```

The first record's `prevHash` is the **genesis** constant: 32 zero bytes.

```
   genesis (32×0x00)
        │
        ▼
   ┌──────────┐      ┌──────────┐      ┌──────────┐
   │ seq 0    │      │ seq 1    │      │ seq 2    │
   │ prevHash─┼──┐   │ prevHash─┼──┐   │ prevHash │
   │ entryHash│  └──▶│ entryHash│  └──▶│ entryHash│
   │ hmac     │      │ hmac     │      │ hmac     │
   └──────────┘      └──────────┘      └──────────┘
        │  each entryHash is the next record's prevHash
        │  each hmac = HMAC-SHA256(key, entryHash)
```

### How verification detects each attack

`verify()` walks the records in order and, at each position `k`, checks (in this
order) — returning the first failure:

| attack                          | caught by                                         |
|---------------------------------|---------------------------------------------------|
| **edit a field** (e.g. `data`)  | recomputed `entryHash` ≠ stored `entryHash`       |
| **delete a middle record**      | `seq` at position `k` ≠ `k` / `prevHash` mismatch |
| **insert a record**             | `seq` discontinuity / broken chain link           |
| **reorder two records**         | `seq` at position `k` ≠ `k`                        |
| **forge/append a record**       | `HMAC` invalid (attacker lacks the key)           |
| **verify with the wrong key**   | every `HMAC` fails from `seq 0`                    |

All hash/HMAC comparisons use a constant-time equality
(`MessageDigest.isEqual`).

### Build

Java 17+. Uses the Maven Wrapper, so no local Maven install is needed:

```bash
./mvnw -B verify          # compile, run tests, build the shaded jar
```

The runnable jar lands at `target/tamper-evident-log.jar`.

### CLI usage

The secret key is base64, read from `--key <base64>` or the `AUDITLOG_KEY`
environment variable.

```bash
# generate a key (32 random bytes, base64)
export AUDITLOG_KEY=$(head -c 32 /dev/urandom | base64)

# append events
java -jar target/tamper-evident-log.jar append audit.log "user=alice login ok"
java -jar target/tamper-evident-log.jar append audit.log "user=alice transfer 100"

# verify integrity (exit code 0 = VALID, 1 = tampered)
java -jar target/tamper-evident-log.jar verify audit.log
# -> VALID

# inspect records (dump does not need the key)
java -jar target/tamper-evident-log.jar dump audit.log
```

If someone edits `audit.log` by hand, `verify` reports the compromised record:

```
TAMPERED seq=1: entryHash não corresponde ao conteúdo (campo adulterado)
```

### Library API

```java
byte[] key = /* 32 random bytes, kept secret */;
Path file = Path.of("audit.log");

TamperEvidentLog log = TamperEvidentLog.open(file, key);
log.append("user=alice transfer 100");

List<Record> records = log.readAll();

VerificationResult result = log.verify();
if (!result.ok()) {
    System.out.println("tampered at seq " + result.failedSeq() + ": " + result.reason());
}
```

### License

MIT © 2026 GusaChan0101 — see [LICENSE](LICENSE).

---

## Português

### O que é

`tamper-evident-log` é uma biblioteca + CLI enxuta e sem dependências que grava
eventos de auditoria num arquivo append-only (JSON Lines) encadeado por hash e
assinado com HMAC. Ele não *impede* a adulteração — ele torna a adulteração
**impossível de esconder**. Uma chamada a `verify()` diz se o log está íntegro
e, se não estiver, aponta o registro exato onde a cadeia quebra e o motivo.

### Modelo de ameaça

O atacante tem **acesso de leitura e escrita ao arquivo**, mas **não** conhece a
chave secreta do gravador.

- A **cadeia de hashes** torna detectável qualquer mudança de conteúdo ou ordem:
  cada registro embute o hash do anterior, então editar, apagar, inserir ou
  reordenar um registro quebra o elo naquele ponto.
- O **HMAC** impede que o atacante "conserte" a cadeia. Ele até consegue
  recalcular os `entryHash` depois de uma edição, mas sem a chave secreta não
  consegue produzir um `HMAC-SHA256(chave, entryHash)` válido. Qualquer registro
  forjado ou editado falha na verificação do HMAC.

Fora de escopo: isto é *evidência*, não *prevenção*. O atacante ainda pode apagar
o arquivo inteiro ou cortar o final; o que ele não consegue é alterar o histórico
e ainda assim passar na verificação. Guarde a chave fora da máquina auditada (ou
num HSM/gerenciador de segredos) para o modelo valer.

### Design — registro, cadeia e HMAC

Cada registro tem seis campos:

| campo       | significado                                           |
|-------------|-------------------------------------------------------|
| `seq`       | número de sequência, 0-based e contíguo               |
| `ts`        | timestamp em epoch (milissegundos)                    |
| `data`      | a carga útil (texto livre)                            |
| `prevHash`  | `entryHash` do registro anterior (hex)                |
| `entryHash` | SHA-256 do preimage canônico abaixo (hex)             |
| `hmac`      | `HMAC-SHA256(chaveSecreta, entryHash)` (hex)          |

**Preimage canônico** (serialização fixa e inequívoca — o campo de tamanho
variável sempre vem precedido do seu comprimento):

```
entryHash = SHA-256(
    prevHash            (32 bytes)
 || seq                 (8 bytes, big-endian)
 || timestampEpochMillis(8 bytes, big-endian)
 || len(data)           (8 bytes, big-endian)
 || data                (bytes UTF-8)
)
```

O `prevHash` do primeiro registro é a constante de **gênese**: 32 bytes zero.

### Como a verificação detecta cada ataque

`verify()` percorre os registros em ordem e, em cada posição `k`, checa (nesta
ordem) — devolvendo a primeira falha:

| ataque                              | detectado por                                     |
|-------------------------------------|---------------------------------------------------|
| **editar um campo** (ex.: `data`)   | `entryHash` recalculado ≠ `entryHash` gravado     |
| **apagar um registro do meio**      | `seq` na posição `k` ≠ `k` / `prevHash` não liga  |
| **inserir um registro**             | descontinuidade de `seq` / elo da cadeia quebrado |
| **reordenar dois registros**        | `seq` na posição `k` ≠ `k`                         |
| **forjar/anexar um registro**       | `HMAC` inválido (o atacante não tem a chave)       |
| **verificar com a chave errada**    | todo `HMAC` falha já no `seq 0`                    |

Todas as comparações de hash/HMAC usam igualdade em tempo constante
(`MessageDigest.isEqual`).

### Build

Java 17+. Usa o Maven Wrapper, então não precisa de Maven instalado:

```bash
./mvnw -B verify          # compila, roda os testes e gera o jar executável
```

O jar executável fica em `target/tamper-evident-log.jar`.

### Uso da CLI

A chave secreta é base64, lida de `--key <base64>` ou da variável de ambiente
`AUDITLOG_KEY`.

```bash
# gera uma chave (32 bytes aleatórios, base64)
export AUDITLOG_KEY=$(head -c 32 /dev/urandom | base64)

# anexa eventos
java -jar target/tamper-evident-log.jar append audit.log "user=alice login ok"

# verifica a integridade (exit 0 = VALID, 1 = adulterado)
java -jar target/tamper-evident-log.jar verify audit.log

# inspeciona os registros (dump não precisa da chave)
java -jar target/tamper-evident-log.jar dump audit.log
```

### Licença

MIT © 2026 GusaChan0101 — veja [LICENSE](LICENSE).
