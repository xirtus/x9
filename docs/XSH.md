# xsh: the X9 secure shell

xsh is a remote shell protocol for X9. It is **not** SSH and does not try to be wire
compatible with it. SSH stays what outside clients use to reach a system; xsh is the
better thing for systems to move to. The protocol core is the `xsh` crate
(`crates/xsh`): no I/O, `no_std`, so one implementation serves Linux, macOS, Windows
and SexOS.

## Why a new protocol

| | SSH-2 | xsh |
|---|---|---|
| Key agreement | negotiated; classical-only still common | always ML-KEM-1024 **and** X25519 |
| Identity | one signature (Ed25519, RSA, ECDSA) | Ed25519 **and** ML-DSA-87, both must verify |
| Algorithm choice | negotiated lists (downgrade surface, Terrapin) | one fixed suite per protocol version |
| Bulk cipher | several | AES-256-GCM only |
| Who is talking | host key sent in the clear | both identities sealed |
| Network change | session dies with the TCP connection | records are named by session, not address |
| Terminal state | escape codes guessed out of the byte stream | typed marks (prompt, run, done, folder) |
| Reaching a third system | agent forwarding (the far host can use every key) | hand over one attenuated, expiring capability |

The suite follows CNSA 2.0 levels: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384. The
classical halves (X25519, Ed25519) are kept on purpose: the lattice schemes are young,
and a hybrid stays safe unless both halves fail.

There is no negotiation. The suite string
`xsh/1 mlkem1024+x25519 ed25519+mldsa87 aes256gcm hkdf-sha384` is hashed into every
handshake. A future suite is a new protocol version with a new first byte sequence, and
two sides that disagree simply do not connect; nothing can be talked down.

## Identities

An identity is an Ed25519 key and an ML-DSA-87 key grown from one 64-byte seed. The
public half is 2,624 bytes (32 + 2,592). Its **fingerprint** is SHA-384 of those bytes,
written `xsh-sha384:` followed by 96 hex digits. Files pin fingerprints: a client's
known servers, a server's allowed clients.

A signature is both signatures, 4,691 bytes (64 + 4,627), over the same message with
the context `xsh1`. ML-DSA signing is hedged with fresh randomness.

## Handshake

Four messages. Braces mean sealed with AES-256-GCM under a key from both key agreements.

```text
client                                                         server
1  01 "xsh1" | X25519 key (32) | ML-KEM-1024 key (1568)   -->
<--  2  02 | X25519 key (32) | ML-KEM ciphertext (1568) | { identity | signature }
3  03 | { identity | signature }                          -->
<--  4  04 | { verdict (1) | session id (16) }
```

* `said` is a running SHA-384 over the suite string and every message so far, each
  with a 4-byte length in front.
* Shared secret: HKDF-SHA-384 extract over `K_mlkem || K_x25519`, salted with
  SHA-384 of the suite string. X25519 results that are not contributory are refused,
  and the ML-KEM key must pass the FIPS 203 check.
* Every key is HKDF expand with `"xsh1 " | purpose | said`, where the purposes are
  `server hello`, `client auth`, `server finish`, `client to server` and
  `server to client`. Each handshake key seals exactly one message.
* The server signs `"xsh1 server" | said` after the clear part of message 2. The
  client signs `"xsh1 client" | said` after all of message 2, so its signature covers
  the server's identity and cannot be replayed to another server.
* A client that pins a server checks the fingerprint before it sends message 3, so a
  stranger learns nothing about it.
* The server looks the client's fingerprint up and answers with a verdict: 0 welcome,
  1 unknown key, 2 busy.

A handshake is about 16 KB in all. On a stream transport each message is sent with a
4-byte length in front.

## Over datagrams (UDP)

Every datagram starts with one byte: 0 for a piece of a handshake message, 1 for a
record (`xsh::datagram`).

* **Pieces.** `0 | message (1) | index (1) | count (1) | up to 1,200 bytes`. A message
  has at most 16 pieces. Whoever is waiting for an answer sends its message again.
* **No flooding by proxy.** Message 2 is far larger than message 1, so a server could
  be used to flood a forged address. The client therefore sends padding datagrams
  with message 1, and the server answers only once it has received 3,200 bytes from
  that address, a third of its answer.
* **Dependable delivery.** Inside each record: `kind (1) | next number expected from
  you (8)`, then for data `number (8) | frames`. Payloads are sent again, with waits
  doubling from 250 ms to 8 s, until acknowledged, and handed up once, in order.
* **Roaming.** The server sends to the address the newest valid record came from. A
  client on a new network keeps sending and the session follows; when idle it pings
  every 15 seconds so the server always knows where it is.

## Records

```text
session id (16) | epoch (4) | number (8) | AES-256-GCM(payload) | tag (16)
```

The 28-byte header is authenticated. The nonce is the direction's IV with the record
number folded in, and each direction has its own key, so a nonce never repeats. The
receiver keeps the newest number and a 64-record window, takes each record once and
refuses the rest.

**Roaming.** Nothing ties a record to an address or to the record before it. A server
finds the session by the id in the header; only a record that opens *and* is the newest
so far moves the session's return path, so a replayed old packet cannot pull a session
away. A client that wakes on another network just sends its next record.

**Rekeying.** A sender steps its key with a one-way HKDF step every 2^32 records, or
whenever it likes, and raises the epoch. The receiver follows only when a record
actually opens under the next key.

## Frames

A record's payload is a run of frames: `type (1) | stream (4) | length (4) | body`.
The client numbers the streams it opens with odd numbers, the server with even ones.
Unknown frame types are skipped.

| Type | Frame | Body |
|---|---|---|
| 1 | Open | kind (1), cols (2), rows (2), argument |
| 2 | Accept | |
| 3 | Refuse | reason |
| 4 | Data | lane (1: 0 in/out, 1 errors), bytes |
| 5 | Credit | bytes the sender may now be sent (4) |
| 6 | Resize | cols (2), rows (2) |
| 7 | Signal | name, such as `INT` |
| 8 | End | |
| 9 | Exit | status (4, signed) |
| 10 | Mark | mark (1), text |
| 11 | Delegate | capability token |
| 12, 13 | Ping, Pong | number (8) |
| 14 | Bye | reason |

Stream kinds: 1 terminal, 2 command, 3 RPC to a named service, 4 an X9 (SXP) session
under the session's capabilities. Marks: 1 prompt, 2 run (the command), 3 done (its
status), 4 folder, 5 title.

**Delegate** carries a grant for a stream.

## Grants

A grant (`xsh::grant`) is signed permission that can be handed on, narrower each time.
It replaces agent forwarding and shared accounts: to let someone or something in,
hand over a grant for exactly what is needed, for as long as it is needed. Nothing is
edited on the server and nothing has to be taken back.

A grant is a chain of up to 8 links:

```text
issuer identity (2624) | subject fingerprint (48) | ops (2) | ends (8) | path length (2) | path | signature (4691)
```

* The first link is signed by a **root**: a key the server lists as trusted to issue
  grants. Each later link is signed by the key the link before it names.
* A link may only narrow the one before it: no added ops, a path inside the earlier
  path, an end no later. Handing on needs the `g` op.
* Each signature (Ed25519 and ML-DSA-87) covers `"xsh1 grant"`, the SHA-384 of the
  whole link before it, and the link's own fields, so links cannot be cut out and
  reused.
* The last link must name the key that proved itself in the handshake, so a copied
  grant is useless to anyone else.
* Ops use X9's bits and letters: `r` read, `w` write, `c` create, `d` delete,
  `s` stream, `x` run programs, `g` hand on. Ends are Unix seconds; 0 is no end.

A client presents a grant with a Delegate frame naming the stream it is about to
open. Over UDP a grant is larger than a datagram, so the dependable layer sends such
payloads in parts (`kind` 2 means more follows).

## Files (X9 streams)

A stream of kind 4 carries X9: the client sends SXP request frames and the server
answers each with one SXP response frame, in order. On the stream every SXP frame has
its length in front (4 bytes, big endian), since stream data arrives in pieces. So
files use the same operations as any X9 node (`Walk`, `Read`, `Stat`, `List`,
`Create`, `Unlink`, `Rename`, `StageOpen`, `StageChunk`, `CommitPath`), inside the
xsh session's encryption, and need no second connection, key or port.

`xshd --share FOLDER` serves one folder, at the X9 path `/share`:

* A key in the authorized file may read and change everything in it.
* Any other key gets what the grant it presents for the stream says, and no more: its
  file ops (`r`, `w`, `c`, `d`), only at or under its path, only until it ends. The
  end is checked at every operation, so a grant that runs out stops working in the
  middle of a session. A grant for `/` covers the share; one for a path outside
  `/share`, or with no file ops, opens nothing.
* The stream's rights are fixed when it opens. The server answers file operations
  only: `Attach` and `CapGrant`, which would swap or mint rights, close the stream.
* Uploads are staged: bytes go to a hidden folder, and the file appears under its
  name in one step, only when it is whole and its BLAKE3 matches what the client
  announced. An upload that was cut off continues from the bytes the server kept.
  Readers see the old file or the new one, never a part.
* Paths cannot leave the folder: no `..`, and symlinks are never followed out.
* A request is at most 512 KiB and a response 1 MiB; a client that sends without
  waiting for answers is cut off.

Limits today: `xsh get` fetches files up to 4 GiB (the X9 `Read` offset is 32 bits);
a folder must be readable (`r`) to put files into it; one file per command.

## The tools

`crates/xsh-tools` builds `xsh` (client) and `xshd` (server) for Linux, macOS and
Windows. `xshd` listens on TCP and UDP, port 9022 by default.

```text
server$ xshd keygen                 # prints the server's fingerprint
client$ xsh keygen                  # prints your fingerprint
server$ echo "xsh-sha384:... alice's laptop" >> ~/.xsh/authorized
server$ xshd
client$ xsh server.example          # a shell
client$ xsh server.example uname -a # one command, with its output and exit status
client$ xsh -u server.example       # over UDP: survives a change of network and sleep
```

Letting someone in for a day without touching the server, once your own fingerprint
is in the server's `~/.xsh/roots`:

```text
you$    xsh grant --to xsh-sha384:... --hours 24 --out guest.grant
guest$  xsh -g guest.grant server.example
```

`--ops xg` lets the guest hand part of it on with `xsh grant --from guest.grant`.

Files, when the server runs `xshd --share /srv/files` (paths are inside that folder):

```text
client$ xsh put report.pdf server.example:inbox/
client$ xsh ls server.example:inbox
client$ xsh get server.example:inbox/report.pdf
client$ xsh mv server.example:inbox/report.pdf archive/report.pdf
client$ xsh mkdir server.example:archive/2027
client$ xsh rm server.example:inbox/old.txt
```

A guest who may only read one folder, for a week:

```text
you$    xsh grant --to xsh-sha384:... --ops r --path /share/photos --hours 168 --out photos.grant
guest$  xsh -g photos.grant get server.example:photos/cat.jpg
```

The first visit shows the server's fingerprint and asks before anything about the
client is sent; after a yes it is kept in `~/.xsh/known_servers`, and a server that
later shows another identity is refused. Scripts pass the fingerprint with `-k`.
Keys live in `~/.xsh` (or `XSH_HOME`). A client gets a shell as the user `xshd` runs
as. In a shell, Enter then `~` then `.` leaves at once.

## Status

Done: the protocol core with tests (handshake, tamper checks, records, replay, rekey,
frames, pieces, dependable delivery over a network that loses, repeats and shuffles);
`xsh` and `xshd` over TCP and UDP with terminals, commands, window resizing, exit
status, key pinning and grants, tested end to end on Linux, including a UDP session through
a network that loses one datagram in six and changes the client's address half-way;
files over X9 streams (`ls`, `get`, `put`, `mkdir`, `rm`, `mv`) over TCP and UDP, with
staged uploads that resume, held to the key's standing or its grant.

Not yet: the tools have not been run on macOS or Windows; no congestion control over
UDP beyond a fixed window of 256 payloads; files larger than 4 GiB on `get`, whole
folders in one command, and other X9 services (blobs, live streams) on a stream; no way yet to revoke a grant before it
ends; shell marks from a shell that sends them; per-stream credit; an independent security review before
anyone relies on it.
