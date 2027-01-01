# Design

This is how the account works: the keys, signing in, adding a machine, what is stored and how, the relay, notifications, messages from a phone, the API Chord speaks, the tables, and who can do what with which part of it. Every part of this repository and the account client in Chord is built to it.

The account covers five things: preferences that follow a person between their machines, sessions that can be resumed on another machine, opening one of the account's machines from another through a relay, telling a phone that a session waits for the person, and holding a message from a phone until its computer collects it. A phone joins the account as a device, through a desktop, as [A phone](#a-phone) describes; the phone app itself is not designed here. Paid plans are not designed here. Where they will need room, the room is named and nothing more.

## Contents

- [Parts](#parts)
- [Identifiers and encodings](#identifiers-and-encodings)
- [Keys](#keys)
- [Signing in](#signing-in)
- [The first machine and the next](#the-first-machine-and-the-next)
- [Records](#records)
- [Transcripts](#transcripts)
- [Assets](#assets)
- [Exporting your data](#exporting-your-data)
- [The relay](#the-relay)
- [Notifications](#notifications)
- [Messages](#messages)
- [The API](#the-api)
- [Storage](#storage)
- [Deployment](#deployment)
- [Threats](#threats)
- [Open questions](#open-questions)

## Parts

The account is one web origin, written here as `<domain>`. CloudFront routes it by path:

| Path | Goes to |
|---|---|
| `/connect/*`, `/.well-known/*`, `/auth/*` | the issuer |
| `/v1/*` | the sync API |
| anything else | the static pages |

- **The issuer** is an OpenID Connect provider written in .NET on OpenIddict, run as one Lambda function behind an API Gateway HTTP API. People sign in to it with GitHub. It issues the tokens Chord sends to the API, and it creates the account the first time a GitHub account signs in.
- **The sync API** is written in Rust and run as a Lambda function behind a second HTTP API. API Gateway validates the access token before the function runs, on every route but the phone's side of a phone pairing, the device ticket route (see [A phone](#a-phone)), and the deposit and take-back of a message (see [Messages](#messages)), which take no token. The function stores records in DynamoDB and hands out presigned S3 URLs for transcripts and images, which Chord uploads and downloads directly.
- **The static pages** are what the browser shows during sign-in, the page a phone's camera opens from the QR code of [A phone](#a-phone), and the terms and privacy pages. They are plain HTML in S3 with no script that talks to the API.
- **The relay** is AWS IoT Core, at `relay.<domain>`, which CloudFront does not front. A device connects to it over MQTT with its relay ticket or access token, which an authorizer function checks, and sends frames that only the device it addresses can open. See [The relay](#the-relay).
- **The notification sender** is a Lambda function behind a queue. It sends the event id through Firebase Cloud Messaging or through Apple Push Notification service with a fixed alert. See [Notifications](#notifications).

Everything runs in eu-north-1, apart from the certificate and the web ACL, which CloudFront needs in us-east-1.

The server never holds a key that opens what it stores. Chord encrypts everything before it is sent. The cryptography lives in Chord's core, not in this repository. This document specifies it exactly, so that the server's side can check what it can check (signatures over public keys) and so that anyone can audit what Chord does.

## Identifiers and encodings

- **Binary in JSON** is base64url without padding (RFC 4648 section 5).
- **Ids** are 16 random bytes from the operating system's generator, written as 22 characters of base64url. This holds for account ids, device ids, pairing ids, asset ids, session ids, event ids and message ids.
- **Times** are whole seconds since the Unix epoch, as unsigned integers, where nothing else is said.
- **Kinds** match `^[a-z][a-z0-9-]{0,31}$`.
- **Record ids** match `^[A-Za-z0-9_-]{1,43}$`. A named thing's record id is drawn from its kind and its name, not chosen at random: the first 16 bytes of HKDF-SHA256 with the account's epoch 1 key as input key material, the account id as salt, and as info `chord record id v1` followed by `lp(kind)` and `lp(name)`, written as 32 lowercase hex characters. The name is taken as the settings compare it: an agent's title, a team's name and a workflow's name trimmed and with ASCII letters lowercased, a harness manifest's id as it is, a theme's name as it is, the style sheet as `user`. So the same name has the same record on every machine, two machines that make it write one record, and a rename is a deletion of the old id and the creation of the new. A client that does not hold the epoch 1 key draws no ids and syncs no named records. Rotation keeps the epoch 1 key and so every id drawn from it; a reset, which makes a new epoch 1, changes them all, with the records gone. The accepted cost: a device that once held epoch 1, removed or not, keeps that key for good, so given the ids it can test a guessed name for presence and link a name deleted and made again later. Random ids would leak neither, but would not give one record per name across machines. A kind with one record per account (a singleton) uses the id `main`. The ids of `session`, `note` and `work` records are drawn from the epoch 1 key in the same way: a session's and its note's with the session's token as the name, and a checkout's with the machine's device id, a newline and the checkout's folder. A `project` record's id is drawn from another key, described in [Projects and sessions](#projects-and-sessions).
- **Length-prefixed** byte strings, written `lp(x)` below, are a 4-byte big-endian length followed by the bytes. An id in a byte string is its 16 bytes; a kind, a record id or a label is its ASCII text. Integers in byte strings are big-endian.

## Keys

### The account key

The account key (AK) is the one secret a person keeps. It is 16 bytes from the operating system's generator.

It is shown as `CHORD-` followed by 28 Crockford base32 characters in seven groups of four, for example `CHORD-7K2M-Q9XD-4HTB-W1NE-R8CF-3VJY-P6GA`. The 28 characters encode 140 bits: the 128 bits of the key followed by a 12-bit checksum. The checksum is the first 12 bits of SHA-256 over the ASCII bytes `chord account key v1` followed by the key: the whole first byte of the hash and then the high four bits of the second. Bits are taken most significant first throughout, so the first character holds the top five bits of the key's first byte, and each character is the next five bits of the 140.

Reading a key back forgives what people do when they copy one: case is ignored, hyphens and spaces are dropped, `I` and `L` read as `1`, `O` reads as `0`, and a leading `CHORD` is stripped. A key whose checksum does not match is refused before anything else is tried.

The key has 128 bits of entropy, so no password stretching is applied to it.

Chord keeps the key in the operating system's keychain, together with the account signing public key it last trusted and the highest epoch it has seen. All three are kept under the account's id, so they are only ever compared with that account. It deletes them only when the user signs this machine out; see [Signing out](#signing-out). Showing the key asks the operating system for the user's password or Touch ID first, and the key is hidden again after a minute.

### What is derived from it

Three keys are derived with HKDF-SHA256 (RFC 5869), with the account key as input keying material and the 16 bytes of the account id as salt:

| Info | Length | Key |
|---|---|---|
| `chord account v1 kek` | 32 | the key-encryption key (KEK) |
| `chord account v1 signing` | 32 | the Ed25519 seed of the account signing key (ASK) |
| `chord account v1 signing ml-dsa-65` | 32 | the ML-DSA-65 seed ξ of the ASK, expanded with ML-DSA.KeyGen_internal of FIPS 204 |

The ASK is a hybrid key: an Ed25519 key and an ML-DSA-65 key, which sign together as described in [Signatures](#signatures). The server holds its public half, called the account signing public key (ASPK): the 32-byte Ed25519 public key and the 1,952-byte ML-DSA-65 public key. It never holds the account key, the KEK or the ASK.

A machine that is given an account key checks it by deriving both halves of the ASK and comparing both public keys with the ASPK the server returns. A wrong key is found this way without trying to decrypt anything.

### Epoch keys and the keyring

Data is not encrypted under the account key itself. It is encrypted under an epoch key (EK): 32 random bytes, numbered from 1. A new account key brings a new epoch. Records written before it stay readable, because the keyring keeps the older epoch keys.

The keyring is stored on the server and contains:

- `latest`, the number of the newest epoch.
- `wrapped`, the newest epoch key encrypted under a wrap key derived from the KEK.
- `older`, one entry per earlier epoch: its number, and its key encrypted under a wrap key derived from the newest epoch key.

Neither the KEK nor an epoch key is used as a cipher key itself. Both wrap keys are 32 bytes from HKDF-SHA256 with the account id as salt:

| Slot | Input keying material | Info | Associated data |
|---|---|---|---|
| `wrapped` | the KEK | `chord account v1 keyring` | `lp("chord keyring v1") || lp(account id) || latest (u32)` |
| an entry of `older` | the newest epoch key | `chord account v1 keyring older` | `lp("chord keyring v1 older") || lp(account id) || the entry's epoch (u32)` |

Each encrypted key uses the envelope described next, and the envelope's version byte comes before the associated data given here, as it does for all content. Chord refuses a keyring whose `latest` is lower than the highest epoch it has seen for the account.

### The envelope

Everything Chord encrypts is an envelope:

```
0x01 || epoch (u32) || nonce (24 bytes) || ciphertext and tag
```

The cipher is XChaCha20-Poly1305 with a random 24-byte nonce and a 16-byte tag. The epoch says which epoch key the content key is derived from. For wrapped keys in the keyring the epoch field is the epoch of the key inside.

Content keys are derived from the epoch key with HKDF-SHA256, salt the account id:

| Content | Info |
|---|---|
| a record of kind `k`, or its tombstone | `chord record v1 ` followed by `k` |
| a device label | `chord device label v1` |
| a transcript segment | `chord transcript v1` |
| an asset | `chord asset v1` |
| a notification | `chord notification v1` |
| a message | `chord message v1` |
| a part of a message | `chord message part v1` |
| the reason a message was refused | `chord message refused v1` |

The associated data binds the envelope to where it is stored, so the server cannot move one into another place. It is the envelope's version byte, `0x01`, followed by:

| Content | Associated data |
|---|---|
| record | `lp("chord record v1") || lp(account id) || lp(kind) || lp(id) || version (u64) || epoch (u32) || schema (u32)` |
| tombstone | `lp("chord tombstone v1") || lp(account id) || lp(kind) || lp(id) || version (u64) || epoch (u32) || schema (u32)` |
| device label | `lp("chord device label v1") || lp(account id) || lp(device id) || epoch (u32)` |
| transcript segment | `lp("chord transcript v1") || lp(account id) || lp(session id) || seq (u32) || epoch (u32) || base (u8, 1 or 0)` |
| asset | `lp("chord asset v1") || lp(account id) || lp(asset id) || epoch (u32)` |
| notification | `lp("chord notification v1") || lp(account id) || lp(event id) || lp(host's device id) || epoch (u32)` |
| message | `lp("chord message v1") || lp(account id) || lp(message id) || lp(phone's device id) || lp(computer's device id) || epoch (u32)` |
| part of a message | `lp("chord message part v1") || lp(account id) || lp(message id) || lp(phone's device id) || lp(computer's device id) || number of the part (u32) || epoch (u32)` |
| reason of a refusal | `lp("chord message refused v1") || lp(account id) || lp(message id) || lp(computer's device id) || epoch (u32)` |

A record's version is the one the server will give it. The server sets a written record's version to the version it replaces plus one, and the writer names the version it replaces, so the writer knows the new version before it encrypts.

Record, tombstone and message plaintexts are UTF-8 JSON padded before encryption, so that sizes say less: a byte `0x80` is appended and then zero bytes up to the Padmé length of the result (Nikitin et al., 2019). Write `bits(n)` for the number of binary digits of a whole number `n`, with `bits(0)` being 0. For a length `L` of 2 or more, with `E = bits(L) - 1` and `S = bits(E)`, the Padmé length is `L` rounded up to a multiple of 2 to the power of `E - S`. A length below 2 is its own Padmé length, as is every length up to 8; 9 becomes 10 and 1,000 becomes 1,024. Reading strips trailing zeros and the `0x80`. Records are not compressed. A part of a message holds bytes of an image and no JSON, and is padded in the same way.

A device label is padded to a fixed size instead: the name in UTF-8, cut at a character boundary to at most 63 bytes, a byte `0x80`, and zero bytes up to 64. A notification and the reason of a refusal are padded to fixed sizes in the same way, as [The sealed event](#the-sealed-event) and [Requests about a message](#requests-about-a-message) describe. Transcript segments are compressed with zstd at level 3 before encryption and are not padded. Assets are not padded.

### Devices

Each machine signed in to the account is a device. It has two keys of its own, generated on the machine and kept in its keychain:

- the device signing key (DSK), which proves which device is speaking: in the relay's handshake and presence, and in a removal. Like the ASK it is a hybrid key: an Ed25519 key from 32 random bytes and an ML-DSA-65 key from a 32-byte random seed ξ. The keychain holds the two 32-byte seeds.
- the device exchange key (DXK), an X-Wing key pair (draft-connolly-cfrg-xwing-kem-11), which a new account key is sealed to and which the relay's handshake encapsulates to. Its secret is a 32-byte X-Wing decapsulation seed from the operating system's generator, from which X-Wing expands an ML-KEM-768 key and an X25519 key. Its public half is 1,216 bytes: the ML-KEM-768 encapsulation key (1,184) followed by the X25519 public key (32).

A device is trusted only through a certificate signed by the account signing key. The certificate holds the account id, the device id, both public keys and the time it was made. The bytes signed are:

```
lp("chord device v2") || lp(account id) || lp(device id) || DSK Ed25519 public (32) || DSK ML-DSA-65 public (1,952) || DXK public (1,216) || created (u64)
```

The keys are written raw, without a length prefix, since each has a fixed length.

The API verifies both signatures against the ASPK when a device registers and refuses a certificate that does not verify. The API's check keeps honest mistakes out; it is not what a machine relies on. A machine verifies a certificate itself, against the ASPK it trusts, before it uses a key from it for anything, and it trusts no key that comes without a certificate that verifies. The relay's handshake does the same.

A device's record on the server carries, in clear, its platform (`macos`, `linux`, `windows`, `android`, `ios`; a Chord reads one it does not know as unknown), the Chord version it last reported, whether it collects [messages](#messages), when it registered and when it was last seen. Its name, such as "Mac mini", is a label encrypted as above, because a machine's name is personal.

Any device of the account can rename any other, itself included, so that two machines with the same name can be told apart from either one, and a machine without a screen can be given a name. The renaming device seals the new name as the label of the device it names, under the newest epoch it holds, and sends it with `PATCH /v1/devices/<id>`, or `/me` for itself. The API looks the id up in the caller's account alone and answers `404 not_found` for one that is not registered there, whether it was removed, belongs to another account or never existed. It cannot read a name, so it checks only the label's size, the same for every device; the Chord that seals a name refuses an empty one and one that does not fit. A device reports its own Chord version and whether it collects messages, and nobody else's, so a request that names either for another device is answered `400 bad_request`. What a device may do follows its certificate, never its name, so a rename gives no device any access. A stolen machine can give the others misleading names until it is removed; a rename changes neither the platform, the Chord version and the times the list shows for a device, nor the time in its certificate.

A label that is written is a change in the feed, of type `device` with `removed` false, and moves the devices version, so the other devices read the device list again and show the new name. A Chord version written alone is neither, since no device acts on it. A change of whether a computer collects messages is a change in the feed as well, since phones act on it, and does not move the devices version, since it changes no name or key. A computer that begins to collect counts with the labels towards their limit. One that stops does not, so that it can always say so, and it can stop only after it began. The API cannot tell a rename from a label sealed again under a new epoch, so both count. The labels an account writes are limited to 120 an hour (see [Limits](#limits)), and a device that registers again under the id it has writes its label and counts as well. A device id that is new to the account does not count: each takes a sign-in, a pairing or a reset of its own. The limit bounds how often one device can have all the others read the list and move the devices version, and leaves room for 20 devices to write their labels again after each of the five rotations an hour allows. It does not keep a hostile device from getting a new account key refused, since one label written between the list being read and the request being sent is enough. Removing that device first does: a removal does not depend on the devices version, and the device's tokens stop working at once.

A machine that signs in again registers its new device id and deletes the one before. A registration that a removal overtakes, because another machine removed the machine while it was out, ends with the removal winning: the machine drops its tokens and device keys as in [When a machine finds itself removed](#when-a-machine-finds-itself-removed), and keeps the device id the registration got, to delete at the next sign-in or registration, since the registration may have gone through. A sign-out waits for a registration that is out and then removes the device it made, so a registration never outlives the sign-out.

The account counts the changes to its devices: the devices version starts at 0 and goes up by one each time a device registers, each time devices are removed, each time a label is written, and each time the keys are rotated. The device list carries it. A label counts because a new account key is made from a list the user confirms by name.

### Signatures

A certificate, a rotation statement, its optional device proof, a removal statement, a device ticket request, a message, its take-back and a signed relay frame each carry two signatures over the same signed bytes, one by each half of the signing key:

- Ed25519 as in RFC 8032. Verification uses `verify_strict`, which refuses small-order keys and non-canonical signatures.
- ML-DSA-65 as in FIPS 204: ML-DSA.Sign, the pure variant and not the pre-hash one, with an empty context string. Signing is hedged, with the 32-byte `rnd` from the operating system's generator. Verification is ML-DSA.Verify with the empty context, which refuses a signature whose encoding is malformed.

A verifier requires both. It checks that every key and signature has its exact length, then checks both signatures, and refuses when either fails. There is no form of a certificate, a statement or a signed frame that carries one half. The context string is empty because the signed bytes begin with a length-prefixed label of their own, which already tells every kind of message apart. The halves are not bound to each other, because no verifier accepts one half alone.

### A new account key

A person makes a new account key when the old one may be known to someone else, or after removing a stolen machine. The machine that makes it:

1. reads the device list and notes its devices version;
2. verifies the certificate of every device in the list against the ASPK it trusts, with the current ASK's public half. A device whose certificate does not verify gets no key and no new certificate: it is left out, which removes it;
3. reads the removal log past what it holds, stops when a removal is withheld from it, and leaves out every device whose id it has removed itself, and every device with a signed removal it holds, verified or not (see [Signed removals](#signed-removals)), whatever the list says. It checks this again when the user has confirmed, and before it sends again a request that got no answer. A request that certifies or seals the key to a device a removal has named since is not sent again: the machine reads the account's keys, keeps the new key when the account had already taken it, and otherwise drops it and goes on with the machines the user has confirmed now. A machine that finds itself named makes no key and says that it was removed and has to sign in again. Each machine keeps, under the account's id, the ids of the devices it removed: with "Remove", with "Not me", and by leaving them out of an earlier rotation;
4. shows the user the machines that will keep the key, each by its decrypted label and the time in its certificate, which the server cannot change, and below them the machines left out and why, with a note where the machine cannot verify the removal. The user can take a machine out of the list. Nothing is generated or sent until the user confirms;
5. generates a new account key, derives the new KEK and ASK, and generates a new epoch key numbered one higher;
6. builds a new keyring: the new epoch key under the wrap key from the new KEK, and every older epoch key, the previous newest one included, under the wrap key from the new epoch key;
7. signs a rotation statement with both halves of the old ASK, over `lp("chord rotate v2") || lp(account id) || from epoch (u32) || to epoch (u32) || new ASPK Ed25519 (32) || new ASPK ML-DSA-65 (1,952) || created (u64)`;
8. signs a new certificate with the new ASK for every device that stays, itself included;
9. seals the new account key to every other device that stays with HPKE (RFC 9180, base mode, X-Wing, HKDF-SHA256, ChaCha20-Poly1305: KEM id `0x647a` as draft-ietf-hpke-pq gives it, KDF id `0x0001`, AEAD id `0x0003`) to the DXK in the certificate it verified, with info `lp("chord rekey v2") || lp(account id) || lp(device id) || to epoch (u32)` and no associated data. The sealed key is the 1,120-byte encapsulated key `enc` and 32 bytes of ciphertext, the 16-byte account key and its tag;
10. sends all of it in one request, with the devices version it read.

The rotating machine can also put a `device_proof` on the statement. It holds the rotating device's `device_id` and a hybrid `signature` by its DSK. Both halves sign the same bytes, with the raw 16-byte id and the entire byte string from step 7, without either signature:

```
lp("chord rotate device v1") || lp(device id) || lp(rotation statement signing bytes)
```

The account signature covers step 7 alone. For a statement with a proof the API requires the caller's device id and verifies both halves against the DSK registered before the rotation. The caller must stay, with its DSK and DXK unchanged. A bad proof fails with `400 bad_request`. The API keeps the proof with the statement in the same transaction and returns it unchanged on rotation and on every read that includes that epoch. A statement sent without a proof stays without one.

A machine that requires device proofs checks each link itself before accepting a new key. It needs a valid proof from a device it already trusts locally and has no removal for. Neither a device list supplied with the new key nor the API's checks establish that trust. Without such a proof the machine needs setup again. Someone with the old account key and control of the service can otherwise give an offline machine a different chain signed by that account key.

The API checks the statement's signatures against the current ASPK, checks every new certificate against the new ASPK, and then replaces the ASPK, the keyring and the certificates in one transaction, which is conditioned on the devices version. When a device registered, was renamed or was removed after the list was read, the request fails with `409 devices_changed`. The machine throws away the account key and the epoch key it generated and starts again from step 1, the confirmation included, so a device the rotating machine never saw cannot be dropped or kept by accident. Devices left out of the request are removed, which is how a machine is removed and the key replaced in one step.

Step 2 is what stops the server from adding a device of its own to the list and being handed the new key. The server cannot sign a certificate, so a device it invents fails the check.

Two kinds of device pass step 2 and should still get no key. A removed machine's certificate goes on verifying, since removal is a mark on the server, and a server can go on listing it. And someone who holds the old account key and the GitHub account can register a device of their own, with a certificate that verifies, before the user makes the new key. Steps 3 and 4 are for these. A removed machine is shut out when the rotating machine made the removal itself, when it holds the removal signed by the machine that made it, or when the user sees it in the list and takes it out. A device someone else registered is shut out when the user sees it in the list. A removal made on a third machine is caught by its signature unless the server withholds it from the rotating machine, as [Signed removals](#signed-removals) describes.

The server keeps every rotation statement, one per epoch after the first. `GET /v1/account/keys?after_epoch=<n>` returns the statements for every epoch above `n`, in order.

Every other device learns of the new epoch from the change feed. It fetches the keys with the epoch it holds, and verifies the statements in order: each must be signed by the ASPK the one before it established, starting from the ASPK the device trusts, and each must start at the epoch the one before ended at. It opens its sealed key with its DXK, checks that the key derives the ASPK the last statement names, replaces its stored account key, and encrypts its own label again under the new epoch with `PATCH /v1/devices/me`, reading the name from the device list, since another device may have changed it. A machine that was off through several rotations holds a sealed key only from the last one it was kept in; if a later rotation left it out, it has been removed. It refuses a new ASPK without a chain of statements that verifies, and tells the user. Until a machine has written its label again, others show the label it last had, which the keyring still opens.

The old account key stops working: it derives an ASK the API no longer accepts, and it unwraps no keyring the server still holds.

After the request succeeds, the rotating machine rewrites every record under the new epoch in the background, as ordinary writes. Transcript segments and assets stay on their old epoch; the keyring still opens them.

A machine that has taken up the new epoch can still receive a record written under an older one, from a machine that has not read the feed yet. It opens the record with the keyring, merges it as usual and writes its own changes under the newest epoch. When records from one device still arrive under an older epoch an hour after the rotation, that machine was not told of the new key or could not open its sealed key, and Chord says which machine it is.

### Signed removals

A removal is a mark on the server, and a server can hide it: it can go on listing a removed device whose certificate still verifies. So the machine that removes a device also signs a removal statement, which every other machine can verify as it verifies a certificate, and which a machine acts on whatever the device list says. A machine refuses to seal a new account key to a device with a signed removal it holds, and refuses relay sessions from it.

The statements of an account form one log, numbered from 1, each bound to the one before it. The bytes signed are:

```
lp("chord remove v1") || lp(account id) || seq (u32) || previous (32) || lp(removed device id) || lp(removing device id) || created (u64)
```

`previous` is the SHA-256 of the signed bytes of statement `seq - 1`, and 32 zero bytes for the first. The log's head is its last `seq` and the SHA-256 of that statement's signed bytes, or 0 and 32 zero bytes while the log is empty. The removing device signs with both halves of its DSK, as [Signatures](#signatures) describes. A machine verifies a statement by verifying the removing device's certificate against the ASPK it trusts or one before it in the chain of rotation statements it verified, then both signatures with that certificate's DSK, then `previous` against the statement before it, and it checks that no earlier statement in the log removed the removing device. The API keeps the removing device's certificate with the statement, so a statement stays verifiable after that device is gone. A statement that fails any of this is ignored, and so is every later one, since the chain breaks there.

A machine can meet a statement it has no key to verify: one whose removing device's certificate verifies against no ASPK the machine knows. A device that joins after a new account key trusts the ASPK the account has then, and the rotation statements do not carry the first one, so it cannot verify the removals signed before it. Of such a statement a machine checks only that its `seq` and `previous` continue the log. It moves its head past the statement, refuses the device the statement names as it does any removed device, and marks that removal as unverified. An unverified removal only takes away: it never counts as the earlier removal that makes a later statement by the device it names fail, so a verified statement by that device still stands, and the head that device says it holds still counts.

A machine takes such a statement only while its log holds no verified one. A rotation certifies every device again, so in an honest log the statements under older keys come before every statement the machine can verify. One that comes after a verified statement is forged, has had its certificate spoiled by the server, or stands under a newer account key. The machine stops before it, as before any statement that fails, and reads it again later: the log goes on once the server gives the true statement, or once the machine has followed the newer key. A log also takes no unverified statement once it holds 10,000 statements, so a server that makes them up without end cannot grow it without end. The certificate is not part of a statement's signed bytes, so a genuine statement whose certificate was spoiled, taken as unverified, has the same hash and leaves the same head.

The server can forge an unverified removal for a machine that holds no verified one. With it the server denies the device it names access, and leaves the machine with a log that forks from the one other machines hold. They see its head as a withheld removal, and it sees theirs so, and the fork stays when the server is honest again. While it lasts the machines open and accept no relay session and make no new account key. Signing out and in again on the machine that took the forged statement ends it: the machine gets a new device id, drops the log it kept and reads the account's from the start, and the head its former device said no longer counts once that device is removed. A server can cause the same denial by withholding what it stores or relays, so the forgery gains it nothing more.

A machine signs a statement, where it may sign one, for each device it removes: with "Remove", with "Not me" on a pairing, for its former device when it registers again after a new sign-in, for its own device when it signs out, and for every device in the list it read, its own included, when it signs the account out everywhere. A rotation that leaves a device out needs no statement, since the device is left without a certificate under the new ASPK, and a reset needs none, since it replaces the ASPK. A removal request names the head the machine signed after, and the API takes it only when that is still the account's head; otherwise it answers `409 devices_changed`, and the machine reads the log again and signs again.

The head a machine signs after is that of the log it holds, read on to its end, and it signs only when the device list gives the same head. A server that shows a machine an earlier head, or another log than the one it holds, would otherwise get from it a second statement that verifies at the same `seq`, and with it fork the log of every device that takes that statement. A machine signs nothing while the two heads differ, while a removal is withheld from it as described below, or when a removal in its log names the machine itself, since other machines refuse the statements of a removed device. It reads the device list and the log again before it settles on that, at most three times in all, since another machine's removal can come between the two reads. What a device being removed says it holds does not count as a withheld removal, and in a sign-out everywhere that is every device in the list.

A machine signs one statement for each `seq`. It keeps a statement, under the account's id, before it sends it, and while the head has not moved it sends the same statement again instead of signing another. When it is to remove another device meanwhile, it first asks again for the removal it signed, and signs the next one after that is taken; when that fails, the next one goes without a statement. A sign-out everywhere sends the statements kept for that head and continues them, and goes without statements when they cannot be continued, as when a device registered after the machine signed its own removal, which comes last. Statements kept and not known to be taken are settled each time the log is read: those the log holds were taken, and the others are dropped once the log went on without them.

A statement the API took is part of the log the machine holds from then on, whatever the server lists later. The machine adds it to its log itself where it continues that log, so the head it says in its `here` includes it and the other devices see when the server leaves it out. Where it does not continue the log, because an earlier statement is missing or the log went another way, the machine waits for it as for any withheld removal. A machine that signs in again gets a new device id and drops the statements its former device kept, with the log, since it reads the log from the start. A removal that the server had dropped by then is held only by the devices that took it, and the machine goes on refusing the device by the id it remembers. Confirming that the account was reset drops them too, since a reset empties the log.

A removal that is not signed is asked for without a statement, and Chord says so where the machine was removed and suggests a new account key, so a machine whose log forked can still remove a device. The device is removed at the server all the same, and other machines learn of it from the device list alone, so a server that later lists the device again is not caught by the log. The machine that asked for the removal remembers the device id and goes on refusing the device. A machine that signs itself out, and whose statement the API refuses, asks once more without one. A Chord that does not sign removals sends every removal this way. The API that keeps the log is deployed before any Chord signs a removal.

A server can still withhold a statement: list the log only up to an earlier head. Each device therefore says, in its signed `here` on the relay (see [Presence](#presence)), the head of the log it holds. A machine that hears a head it does not hold, one beyond its own or one whose hash is not that of its own statement at that `seq`, reads the log, and when the server's log does not reach that head with the same hash, Chord says that the server is withholding a removal, and the machine opens and accepts no relay session and makes no new account key until the log it reads reaches that head. It keeps the heads it waits for with the statements it holds, so that they outlast a restart and are seen by whichever part of Chord makes the key. A head counts only from a device whose certificate verifies and which no verified removal in the log the machine holds names. Withholding a removal therefore takes hiding it from every machine, and keeping the machine that made it off the relay.

The API takes a statement only when its `seq` and `previous` continue the account's log, its removing device is the caller's `did`, its removed device is the one the request removes, and both signatures verify with the DSK in the caller's `DEVICE` item. It also takes a statement of a device that is no longer registered, because it was removed without one or never finished registering, so that the removal a machine asks for again is taken when the device went first, as when a pairing declined with "Not me" expired before the decline arrived. Such a statement is held to the same checks; the device is marked removed again, and the devices version and count stay as they are. A removal of such a device without a statement is answered `404 not_found`. A sign-out everywhere that carries statements carries one for each registered device, each continuing the one before it; when the devices it names are not the ones registered, a device registered or was removed since the list was read, and the API answers `409 devices_changed`. A statement that does not continue the log's head is answered `409 devices_changed`, and one that fails any other check `400 bad_request`. Either way nothing is removed. The API cannot tell a device that went first from an id nobody ever used, since the mark of a removal lasts 31 days and a pairing's item a day after it ends, while a kept statement can be sent long after. So a registered device can add a statement for any id, and the log is never trimmed. A device that joins after a new account key takes no unverified statement past the 10,000th, so statements for made-up ids could keep it from reaching the head. The API therefore takes at most 2 statements an hour for devices that are not registered, counted in the write that takes them, and answers `429 rate_limited` past that, after which the machine sends its next removal without a statement as for any other failure. This slows how fast a device of the account can grow the log, to more than 200 days for 10,000 statements; it does not cap the log's length. `GET /v1/devices/removals?after=<seq>` returns the statements after `seq` in order, each with its removing device's certificate, up to `limit` (default 100, at most 100), with `next` the `after` of the next page, absent on the last. A machine keeps the statements it has taken, under the account's id, with which removals are unverified, and reads only past the last of them. A reset empties the log with everything else.

### Libraries

Chord implements the above with these crates, at these versions or later ones in the same series, except where a version is exact:

| Crate | Version | Used for | Notes |
|---|---|---|---|
| `hkdf`, `sha2` | 0.13, 0.11 | every derivation | |
| `chacha20poly1305` | 0.11 | the envelope and the pairing seals, as `XChaCha20Poly1305`; relay frames, as `ChaCha20Poly1305` | audited by NCC Group in 2020 |
| `ed25519-dalek` | 3.0 | the Ed25519 half of the ASK and the DSK | every verification uses `verify_strict` |
| `ml-dsa` | 0.1.2 exactly | the ML-DSA-65 half of the ASK and the DSK | with the `zeroize` feature; see below |
| `hpke` | 0.15.2 exactly | sealing a new account key | base mode, with the suite named above; with `default-features = false` and the features `x25519`, `mlkem`, `chacha`, `hkdfsha2` and `alloc`, the last for single-shot `seal` and `open` |
| `x-wing` | 0.1.1 exactly | the DXK, the pairing's and the phone pairing's X-Wing keys, and the relay handshake's; also what `hpke` uses for X-Wing | see below |
| `ml-kem` | 0.3.4 exactly | ML-KEM-768 inside X-Wing | see below |
| `spake2` | 0.4.0 exactly | pairing | see below |
| `zstd` | | transcript segments and relay frames | |
| `getrandom` | | every random value | |

`ml-dsa`, `x-wing` and `ml-kem` have not been independently audited, and say so. They are accepted because each is used only beside a classical part that is audited or long reviewed: ML-DSA-65 signs beside Ed25519 and a verifier requires both, and X-Wing combines ML-KEM-768 with X25519 so that its secret holds while either does. A flaw in one of them loses the protection against a quantum computer and nothing more. That holds only if the combination is right, which the known-answer tests below check. They are pinned to exact versions so that an update is a decision.

`spake2` has not been audited and says so. It is accepted because what it protects is narrow: one pairing, with one guess per pairing, bounded by the pairing's lifetime and the limits on starting one, and a flaw in it exposes nothing already stored. It is pinned to an exact version so that an update is a decision. The crate does not refuse every degenerate message, so Chord checks the other side's message itself before using it and ends the pairing when it does not decode to a point, or decodes to the identity or another point of small order.

The API uses `ed25519-dalek`, with `verify_strict`, and `ml-dsa` to verify certificates, rotation statements, rotation device proofs, removal statements, device ticket requests, and messages with their take-backs as [Signatures](#signatures) describes, and nothing else from this list.

The envelope of a notification has a fixed vector, published as a data file with the wire crate, with the keys, the nonce, the associated data, the plaintext before and after padding and the 4,096 bytes of the envelope in hex. Chord's cryptography is tested against it.

The Chord implementation is published with test vectors: the account key's text form and checksum, every derivation (KEK, both halves of the ASK, both wrap keys, each content key), the Padmé length, the label padding and the notification padding, an envelope of each kind with its associated data, a keyring with an older epoch, a certificate, a rotation statement, a sealed account key, a pairing exchange from code to opened seal, a phone pairing from code and commitment through the digits to the opened answer, a transcript head, a removal log of two statements, and a relay handshake from `open` to the two directions' keys with a sealed `data` frame of each compression. Every randomized step in them, ML-DSA's `rnd` and each X-Wing encapsulation, takes its randomness from the vector. Certificates and statements with one half corrupted, or with a half taken from another valid certificate, are among them and must be refused. Chord also runs known-answer tests against outside sources: the NIST ACVP vectors for ML-DSA-65 key generation, signing and verification, the test vectors of draft-connolly-cfrg-xwing-kem-11 for X-Wing, and those of draft-ietf-hpke-pq for HPKE with X-Wing. The API runs the ACVP vectors for ML-DSA-65 key generation and verification, with and without a context, and tests its verification with certificates, rotation statements and removal statements made from fixed seeds, whose keys and signatures OpenSSL and Python's `cryptography` reproduce.

## Signing in

### The client

Chord has three public clients, none with a secret: `chord-desktop`, the app; `chord-remote`, the command that runs on a machine without a browser, which signs in as [A machine without a browser](#a-machine-without-a-browser) describes; and `chord-phone`, the phone app, which gets its tokens as [A phone's tokens](#a-phones-tokens) describes. `chord-desktop` uses the authorization code flow with:

- PKCE with S256, required.
- Pushed authorization requests (RFC 9126), required. The `request_uri` lives 10 minutes and works once, which is the sign-in link's lifetime. OpenIddict's request token lives an hour unless told otherwise, so the issuer sets its lifetime to ten minutes. OpenIddict marks the request token redeemed when the authorization endpoint signs the user in, and a test redeems one `request_uri` twice and expects the second to fail.
- A loopback redirect, `http://127.0.0.1:<port>/callback`, with any port, as RFC 8252 section 7.3 asks. The client is registered with the client type public and the application type native, and with the redirect `http://127.0.0.1/callback`, without a port. For a native application OpenIddict ignores the port when it compares a loopback redirect. It does not treat `localhost` as `127.0.0.1`, so Chord always uses the address. It ignores the port only when the port is not the scheme's default, so Chord never listens on port 80.
- The scopes `openid`, `offline_access`, `profile` and `chord.sync`. There is no email scope. Chord sends no `resource`, which RFC 8707 asks to be an absolute URI; the issuer gives every access token the audience `chord-account-api` itself.

Chord opens the system browser at the authorize endpoint with the `request_uri`, listens on the loopback, and on the callback answers the browser with a redirect to `/signed-in`, or to `/cancelled` when the response is an error, or to `/unchanged` when the error answers a sign-in that names its account (see [A sign-in for one account](#a-sign-in-for-one-account)). It then redeems the code. Chord keeps its listener up for a short while after it stops waiting; a callback that arrives then is answered with a redirect to `/not-waiting`. A callback after Chord has quit shows the browser's own connection error.

### The browser's path

1. The authorize endpoint finds no sign-in cookie for this request, keeps the path to return to in a cookie of its own, together with whether the pushed request names the account it is for (see [A sign-in for one account](#a-sign-in-for-one-account)), and redirects to the static `/sign-in` page. The path is the authorize endpoint with the `client_id` and the `request_uri`, which identify a pushed request. That cookie is `__Host-chord-return`: Secure, HttpOnly, SameSite=Lax, ten minutes, protected with ASP.NET Data Protection.
2. The page, which has no script, shows links to `/terms` and `/privacy` and one button, "Accept and continue with GitHub". The button posts a form to `/auth/github` that holds only the terms version, in the field `terms_version`. Pressing it is accepting the terms.
3. The issuer refuses the post with 403 unless its `Origin` is the issuer's own origin, or, from a browser that sends no `Origin`, its `Sec-Fetch-Site` is `same-origin`; there is no antiforgery token. It reads the return path from `__Host-chord-return`; a post that arrives without the cookie is sent to `/expired`. A `terms_version` that is missing or not the current one sends the browser back to `/sign-in`, with the cookie kept. Otherwise the issuer clears the cookie and checks that the path is its own authorize endpoint, or its verification endpoint (see [A machine without a browser](#a-machine-without-a-browser)). It keeps the path, a nonce and whether the request names its account in the state of a GitHub authorization request, protected with Data Protection, puts the nonce and the PKCE verifier in `__Host-chord-github`, and redirects to GitHub.
4. GitHub returns to `/auth/github/callback`. The issuer sends the browser to `/expired` unless the state's nonce is the one in `__Host-chord-github`, which it clears, so a callback opened in another browser goes nowhere. It exchanges the code, reads the user's numeric id, login and avatar URL from `GET /user`, and revokes the GitHub token straight away. The login and avatar URL are put in the sign-in cookie and from there into the ID token, and are never stored.
5. If no account is linked to the GitHub id, the issuer creates one, unless the request names its account (see [A sign-in for one account](#a-sign-in-for-one-account)). When there is an account, it records the terms version and time on the account, in a write that succeeds only while the account exists (see [The account table](#the-account-table)), sets the sign-in cookie, and returns to the authorize endpoint.
6. The authorize endpoint issues a code to Chord's loopback. The sign-in cookie names the request it was set for, answers only that one and is cleared when it is read, so every authorization request goes through GitHub, and `auth_time` is always the moment GitHub answered. That is what makes `max_age` hold, `max_age=0` included. A request with `prompt=none` is answered with `login_required`.

When the user declines at GitHub, GitHub returns to `/auth/github/callback` with `access_denied`. The issuer sets a sign-in cookie that says so, and the authorization request is answered with the error `access_denied` to Chord's loopback, Chord sends the browser to `/cancelled`, and nothing is created or changed. "Not now" on the sign-in page posts an empty form to `/auth/cancel`, which reads, clears and checks the return path as step 3 does and answers the same way without visiting GitHub.

A link that has expired or has been used, or any other authorization request that cannot be answered at Chord's loopback, lands on the static `/expired` page. GitHub sign-in uses a GitHub App with no permissions, through its user authorization flow with state and PKCE.

The sign-in cookie is `__Host-chord-signin`, and it and `__Host-chord-github` are made like `__Host-chord-return`: Secure, HttpOnly, SameSite=Lax, ten minutes, protected with ASP.NET Data Protection. The Data Protection key ring is kept in DynamoDB in a table only the issuer can read, and the secret of each key in it is wrapped with a KMS key through a custom XML encryptor.

### A sign-in for one account

A pushed request can carry `only_account`, the id of the account the sign-in is for. Chord sends it with the fresh sign-in that comes before deleting the account. Such a sign-in never creates an account. When the GitHub user who signs in has none, the issuer creates and records nothing, sets a sign-in cookie that says so, and the authorization request is answered with the error `no_account` to Chord's loopback, which sends the browser to `/unchanged`. No code is issued, so no tokens and no device id are. When the GitHub user has an account, the sign-in goes on as any other, whichever account that is: the issuer does not compare it with the one named, and Chord refuses a sign-in to another account itself. The issuer does nothing else with the value.

Every error that answers a sign-in that names its account sends the browser to `/unchanged`, `access_denied` included, when the user declines at GitHub or on "Not now". The page says that nothing was changed and that this machine is still signed in and syncs as before. `/cancelled` says that Chord works as before on this machine only, which holds only for a sign-in that was not for an account the machine is in.

### A machine without a browser

`chord-remote` runs on a machine that other machines open, often a server with no browser and no screen. It signs in with the OAuth 2.0 device authorization grant (RFC 8628): it prints a link and a short code, the person opens the link in a browser on any machine and signs in with GitHub there, and `chord-remote` collects its tokens. Until it has signed in and registered its device, `chord-remote` has no remote access of any kind. It opens nothing and nothing opens it, and the relay's authorizer refuses a device that has not registered.

**The client.** `chord-remote` is registered with the client type public, the application type native, and no redirect. It may use the device authorization endpoint, the token endpoint and the revocation endpoint, the device code grant, the refresh token grant to go on from a sign-in made with a device code, and the scopes `openid`, `offline_access`, `profile` and `chord.sync`. It may not use the authorize endpoint or pushed authorization requests, so it has no authorization code flow, and `chord-desktop` is not given the device code grant. The issuer registers all three clients when it starts. A test asks for a device code as `chord-desktop`, and pushes an authorization request as `chord-remote`, and expects both to be refused.

**Asking for a code.** The machine posts to the device authorization endpoint, `/connect/device`, its client id, the four scopes, and two parameters of the issuer's own: `platform`, one of `macos`, `linux` and `windows`, and `chord_version`, at most 64 bytes, as a device registration carries them. A request without them, or with a platform the issuer does not know, is refused with `invalid_request`. The answer is:

| Field | Value |
|---|---|
| `device_code` | an opaque value the machine polls with and shows nobody |
| `user_code` | the code the person types, as described below |
| `verification_uri` | `https://<domain>/machine` |
| `expires_in` | 600 |
| `interval` | 5 |

There is no `verification_uri_complete`. A link that carries its code lets a person approve without typing anything, which is what someone who sends a person a link wants. The machine prints the link and the code, says that the code works for ten minutes, and says to enter it only on a page the person opened themselves.

**The code.** A user code is eight characters drawn with the operating system's generator from the twenty consonants `BCDFGHJKLMNPQRSTVWXZ`, about 34.6 bits, and shown as two groups of four, `BCDF-GHJK`. With no vowels it spells no words, and with no digits no character in it is mistaken for another. Reading a code back ignores case and drops every character not in the set, hyphens and spaces included, and what is left must be eight characters. The device code and the user code are entries in the OpenIddict table that live ten minutes and are protected with Data Protection, as refresh tokens are. They hold the platform and the Chord version until they expire, and nothing else about the machine. The user code works once: it is redeemed when the person answers. When the person approves, OpenIddict writes the approved device code over the device code's entry. That code carries the claims of the ID token, the login and the avatar among them, protected with Data Protection, and lives ten minutes from the approval. The issuer records the approval in a `DEVICECODE` item of the account table that names the entry and when its ten minutes end, before the entry takes the login, and deletes the entry and the item when the poll that redeems the code has its tokens or is refused them. A scheduled task deletes every recorded entry whose ten minutes have passed, every five minutes, so the login is in the table, encrypted, for the seconds between the approval and the next poll, and, when no poll comes, for at most fifteen minutes. A device code presented again after that is not found and is answered `invalid_grant`.

**Polling.** The machine posts the grant type `urn:ietf:params:oauth:grant-type:device_code`, the device code and its client id to the token endpoint, every `interval` seconds from the answer on. Until the person answers, the issuer answers `authorization_pending`. A poll that comes less than four seconds after the one before it for the same device code is answered `slow_down`, and the machine then adds five seconds to its interval for the rest of the sign-in, as RFC 8628 asks; it does the same when the web ACL answers 429. The issuer keeps the time of a device code's last poll in a `POLL` item of the account table (see [The account table](#the-account-table)), written on every poll on the condition that the item is absent or the time it holds is at least four seconds old, with an expiry ten minutes after the poll. The check runs before OpenIddict validates the device code, since a code that is still waiting is answered `authorization_pending` by OpenIddict and never reaches the token endpoint's own logic; so a device code the issuer does not know is counted too. A declined code is answered `access_denied`, and one whose ten minutes have passed `expired_token`, and the machine says which and stops. The poll that redeems an approved code is checked as a refresh is (see [Checking a token](#checking-a-token)), so a code approved just before a sign-out everywhere, a removal or a deletion of the account gets no tokens. At its interval a machine makes 60 polls in five minutes, below the web ACL's 100.

**The page.** `/machine` is a static page without script, like `/sign-in`. It says that it signs a machine in to a Chord account, and holds a field for the code and a button. Above the field it says: "Enter a code only if you ran `chord-remote sign-in` yourself, a moment ago, on a machine you use. If someone sent you this code or this link, close this page. Entering it would let their machine into your account." The form posts the code to the verification endpoint, `/connect/verify`.

The verification endpoint checks the post's `Origin` as step 3 of [The browser's path](#the-browsers-path) does, and reads the code. A code it does not know, or one that has expired or been used, sends the browser to the static `/machine-unknown`, which says so and holds the form again. A code it knows starts the browser's path at its first step, with the verification endpoint and the code, `/connect/verify?user_code=<code>`, as the path to return to in place of the authorize endpoint: `/sign-in`, GitHub, and back. Only a post from `/machine` starts a sign-in. A request that carries a code in its query is answered only when the sign-in cookie names that code, and any other is sent to `/machine` without its code, so a link that carries a code starts nothing and shows nothing. Two things differ from a sign-in in `chord-desktop`. A sign-in that answers a code never creates an account: a GitHub user without one is sent to `/machine-no-account`, which says to set the account up in Chord on a computer first, and the code is declined. And the sign-in cookie is cleared not when the verification endpoint reads it to show the confirmation, but when the person answers.

Back from GitHub, the verification endpoint shows the confirmation, the one page the issuer writes itself, since it shows what only the issuer knows. It shows:

- the account, as the Chord account of the GitHub user who has just signed in, by their login;
- the machine, as `chord-remote` with its version, on its platform, which asked for this code so many minutes ago, from the code's entry;
- the code, and a line saying to check that the machine shows the same one;
- the warning of `/machine` again;
- two buttons, "Sign in the machine" and "Not mine".

It shows no name for the machine. A name would be the machine's to choose, so it would prove nothing, and the server would hold it. The platform and the version are what the machine said, and the page says so. It shows no image, the avatar included. The issuer writes the page from a fixed template with every value in it HTML-encoded, since Razor views do not run under Native AOT. The page is sent with a content security policy that allows no script and no frame ancestors, styles from the account's origin alone and forms to the account's origin alone, and with `Cache-Control: no-store` and `Referrer-Policy: same-origin`. The page's address holds the code, and that policy sends it to no other site. `no-referrer` would do so too, but a browser then sends the form with the origin `null`, which is refused as not the issuer's own.

Both buttons post to the verification endpoint, which checks the `Origin` again, reads and clears the sign-in cookie, and checks that the cookie names this code. "Sign in the machine" mints a device id as the authorize endpoint does, approves the code with the account, the device id, `auth_time`, and the login and avatar for the ID token, and sends the browser to `/machine-signed-in`, which says to go back to the machine. "Not mine" declines the code and sends the browser to `/machine-declined`, which says that nothing was signed in and that whoever sent the code may be trying to get into the account. Declining at GitHub and "Not now" on `/sign-in` decline the code too, and send the browser to `/machine-declined`. A code that ran out while the person was at GitHub lands on `/expired`.

**What comes out.** The poll after an approval gets what a sign-in in `chord-desktop` gets, as [Tokens](#tokens) describes: an access token of 15 minutes, with `client_id` `chord-remote`, the scopes asked for and the device id in `did`; an ID token with the login and avatar; and a refresh token that lives 30 days and rotates on every use. A machine that stays connected to the relay refreshes every few minutes and so stays signed in; one that is off for more than 30 days signs in again. A refresh is checked as [Checking a token](#checking-a-token) describes, with one check more for this client: it is refused with `invalid_grant` when the sign-in is more than an hour old and the device has not registered. A machine signed in by its owner registers within minutes. Tokens that someone got a person to approve end within the hour, since registering needs the account key.

**The account key.** The tokens carry nothing of the account key, which the issuer never holds. After signing in, `chord-remote` prints the GitHub login it signed in as, from the ID token, and asks the person to confirm it before it goes on. When they do not, it signs out as `chord-remote sign-out` does and stops. This catches a person who approved with another GitHub account than they meant, and a code someone else approved first, before the machine starts a pairing in an account that is not theirs. It then reads the account's keys. When there are some, it gets the account key as [The next machine](#the-next-machine) describes: it starts a pairing and prints the six-digit code with a line saying to type it in Chord on a machine that is signed in, or, when asked to, it reads the key from a prompt that does not echo it, never from an argument, which would stay in the shell's history. When the account has no keys, it says to set the account up in Chord on a computer, and makes no keys itself, since the key it would show once would stay in a terminal's scrollback and logs. With the key it registers its device as any machine does. On a machine without a keychain, such as a Linux server without a Secret Service, it keeps the account key, its device keys and its tokens in a file under the user's own Chord directory, readable by that user alone, as an ssh private key is kept.

`chord-remote sign-out` signs the machine out as [Signing out](#signing-out) describes for this machine. `chord-remote` neither resets nor deletes the account, nor makes its keys, and the API refuses all three for a token issued to it with `403 client_not_allowed`.

**Guessing a code.** The web ACL lets each address make 10 requests in five minutes to `/connect/device` and `/connect/verify` together, enough for two sign-ins, since one takes four, so an address gets at most 20 guesses in a code's ten minutes. With a thousand codes waiting at once, each guess finds one with a chance of about one in 25 million. The limit is per address, and someone with many addresses, as one IPv6 prefix gives, is not held by it; for them the bound is the alarm below and how little a guess gives. A guess that finds one gives the guesser little: approving it signs someone else's machine in to the guesser's own account, where its owner is shown the guesser's login and asked to confirm it, and where it cannot join without the pairing code shown on that machine. The issuer logs each code it does not know, without the code or the address, and an alarm fires when there are more than 1,000 in an hour.

**What the issuer needs.** OpenIddict 7 implements the grant: `AllowDeviceAuthorizationFlow`, the device authorization and end-user verification endpoints, `SetUserCodeCharset`, `SetUserCodeLength` and `SetUserCodeDisplayFormat` for the code above in place of its default of twelve digits, and `SetDeviceCodeLifetime` and `SetUserCodeLifetime`, which are set to ten minutes, their default. The verification endpoint is a passthrough, as the authorize endpoint is, and the DynamoDB store looks up both codes by their reference ids. The issuer adds handlers of its own for what OpenIddict does not do: it sends `interval`, which OpenIddict leaves out; it removes `verification_uri_complete` and points `verification_uri` at `/machine` in place of the endpoint; it takes `platform` and `chord_version` and puts them on the codes' entries; it reads a typed code back as described above, since OpenIddict compares the characters of a code with its charset exactly and drops the ones it does not hold, lowercase letters included; it answers `slow_down`, which OpenIddict never does; it refuses a poll from a client without the device code grant with `unauthorized_client` before the code is read, since OpenIddict reads the code before it checks the client's grant types; it answers a verification request with a code in its query as described above; and it deletes an approved device code's entry once it is redeemed or its time has passed, the second from a function of its own that runs the issuer's binary every five minutes and serves no request. The handler that answers `invalid_grant` in place of `authorization_pending` (see [Tokens](#tokens)) applies to the refresh token grant alone, since for a device code `authorization_pending` is the answer the machine waits on. These handlers are built into the same Native AOT binary, whose publish treats trim and AOT warnings as errors. A test polls one approved device code twice at once and expects one token response and one refusal.

### A phone's tokens

A phone loses answers often, can lie unused for a month and has no sign-in to fall back on, so it holds no refresh token. It gets each access token by proving its device key, through the client `chord-phone`.

**The client.** `chord-phone` is registered with the client type public, the application type native, and no redirect. It may use the token endpoint with the grant `urn:chord:params:oauth:grant-type:device-ticket` and the scope `chord.sync`, and nothing else: no authorize endpoint, pushed authorization request, device authorization, refresh token grant, `openid` or `offline_access`. No other client is given the ticket grant. A test asks for each of these as `chord-phone`, and for a ticket as `chord-desktop`, and expects every one to be refused.

**Getting a token.** When a phone has no access token, or one with less than ten minutes left, it:

1. posts to `POST /v1/device-tickets` its account id, its device id and its clock's time, signed with both halves of its DSK over `lp("chord device token v1") || lp(account id) || lp(device id) || time (u64)`. The request carries no token.
2. The API reads the account, the device's `DEVICE` item and the mark a removed device leaves. A device whose account is deleted, that has no `DEVICE` item, has the mark, or is not a phone, whose platform is not `android` or `ios`, is answered `401 device_revoked`, the same for all four, since a deleted account's `DEVICE` items stay until the sweep removes them, the mark is kept for 31 days only and a desktop's device keys must not get tokens without its sign-in. It verifies both signatures with the DSK in the item, as [Signatures](#signatures) describes, and answers `401 unauthorized` when either fails. When they verify but the time is more than two minutes from its own clock, it answers `400 clock_skew` with its own time in `time`, and the phone signs again once with its clock corrected by the difference.
3. The API takes each device's times in order, so a request seen once cannot be sent again: it refuses with `409 time_reused` a time not later than the last one it took from the device. The phone keeps the last time the API took, or that it sent and never had an answer to, and signs with the later of its clock, corrected as above, and that time plus one. A time answered `clock_skew` was not taken and is not kept, so a phone whose clock is ahead can go back to the API's time. When `clock_skew` names the API's time and the last time the phone kept is more than two minutes past it, the API cannot have taken that time, so the phone lowers it to the API's time plus two minutes before it signs again. The API then draws a ticket, 32 random bytes, and in one transaction keeps it for 60 seconds in a `TICKET` item under its SHA-256 and sets the device's `ticket_time` to the request's time, on the condition that `ticket_time` is absent or earlier. It answers with the ticket and when it expires.
4. The phone posts the ticket to the token endpoint as `ticket`, with the grant above and its client id. The issuer deletes the `TICKET` item, on the condition that it is there, and reads what it held. It refuses with `invalid_grant` a ticket it does not find or whose 60 seconds have passed, and makes the checks it makes at a refresh (see [Checking a token](#checking-a-token)) for the ticket's account and device. Otherwise it issues an access token for 15 minutes with `sub` the account, `did` the device, `client_id` `chord-phone`, the scope `chord.sync`, and `auth_time` the time the ticket was drawn. There is no refresh token and no ID token.

The phone obtains its relay password as [any device does](#the-connection). The API verifies the signature and the issuer does not, since the API already verifies hybrid signatures and .NET has no Ed25519.

### The account and the GitHub link

An account id is 16 random bytes and is the `sub` of every token. The GitHub account is linked by a keyed hash of its numeric id: HMAC-SHA256 with a 32-byte key held in Secrets Manager, over the ASCII bytes `github:` followed by the id in decimal, written in base64url. The issuer finds the account by the hash. The key cannot be replaced without every account losing its link, so it is created once and kept.

No email, login, name, avatar or IP address is written to a table or a log, apart from the login and avatar an approved device code carries, encrypted, until the machine redeems it or for at most fifteen minutes; see [A machine without a browser](#a-machine-without-a-browser).

### Tokens

- **Access tokens** are JWTs signed with RS256, live 15 minutes and are not encrypted, because API Gateway's JWT authorizer must read them and accepts only RSA signatures. They carry `iss`, `sub` (the account id), `aud` (`chord-account-api`), `scope`, `client_id`, `iat`, `exp`, `jti`, `auth_time`, and `did`, the device id, with `nbf` and OpenIddict's own `oi_` claims besides. Their `typ` is `at+jwt`.
- **ID tokens** carry `sub`, `auth_time`, `preferred_username` (the GitHub login) and `picture` (the avatar URL), for Chord to show who is signed in. The login and avatar are those of the sign-in, and refreshes carry them unchanged until the next sign-in.
- **Refresh tokens** live 30 days and rotate on every use. A token that has been used still works for 60 seconds, and each presentation in that time is answered with a fresh pair. Both are set in the issuer's options: OpenIddict's own defaults are 14 days and a leeway of 30 seconds, so the lifetime is set to 30 days and the reuse leeway to 60 seconds. Presenting a used refresh token later than that is refused with `invalid_grant`, for as long as the token would have lived, and also revokes every token issued under the same authorization, which signs that machine out. The store keeps used and revoked tokens until they expire so that it can tell. The authorization itself is not revoked, so nothing reads its status as a sign of reuse. Refresh tokens and authorization codes are protected with Data Protection. A code carries the claims of the ID token, so it is not a reference token and its payload is not written to the OpenIddict table; its entry there only keeps it single use.

A machine that loses the response to a refresh and retries within the 60 seconds gets a fresh pair and stays signed in. One that retries later is signed out, since the token it still holds has been used. Chord takes that as an ordinary sign-in: the account key stays in the keychain, so signing in again needs no pairing.

The signing key is an RSA_2048 key in KMS used with RSASSA_PKCS1_V1_5_SHA_256. Its private half never leaves KMS. The issuer is given signing credentials whose key is the public half, read with `GetPublicKey` when the issuer starts (a read that fails three times fails the start, and Lambda starts another instance), and whose crypto provider factory returns a signature provider that calls KMS `Sign`; the same public half is published in the JWKS. Every token signed is one call to KMS, so the KMS request quota for `Sign` bounds how fast the issuer can issue, and the issuer's rate limits are set below it. [Token signing](token-signing.md) compares this with the post-quantum options.

The device id is minted by the issuer at authorize, or for `chord-remote` when the person approves its code, and carried through every refresh. A phone's is drawn by the desktop that adds it, which the API refuses when it is in use or marked removed, and its tokens carry the device of the ticket they were issued for. A device never chooses its own device id, so a token cannot claim to be a device it is not. A machine that signs in again gets a new device id; if it still holds the account key it registers the new id itself and removes the old one.

One sign-in keeps the device id: the fresh sign-in that comes before deleting the account. There the pushed request carries `device_token`, the access token the machine holds, as a hint. The issuer verifies that token as its own: the signature, the issuer, the audience and the expiry. It then makes the checks it makes at a refresh, described below, for the token's account and device. After GitHub has answered, it puts the hint's `did` into the new tokens when the hint's `sub` is the account that signed in. A hint that fails any of this is ignored and the sign-in gets a fresh device id. Like every parameter of a pushed request, the hint is held in the OpenIddict table, encrypted with Data Protection, for up to ten minutes. The hint is a token and not a bare device id because a removed machine knows the ids of the machines that remain, and must not be able to sign in as one of them.

### Checking a token

API Gateway checks the signature, issuer, audience, expiry and the `chord.sync` scope. The API function then reads the account and the device on every request and refuses:

- an account that no longer exists, with `401 unauthorized`;
- a token whose `auth_time` is before the account's `signed_out_at`, with `401 signed_out`;
- a device that has been removed, with `401 device_revoked`;
- a device that has not registered, on any endpoint that needs one, with `403 device_required`.

The issuer makes three of these checks when a refresh token is redeemed, and when a device ticket is. It reads the account and the mark a removed device leaves, and refuses with `invalid_grant` when the account no longer exists, when the token's `auth_time` is before `signed_out_at`, or when the mark is there. It does not look at whether the device has registered, which is the API's check, except for a token issued to `chord-remote` whose sign-in is more than an hour old, which it refuses when the device has no `DEVICE` item; see [A machine without a browser](#a-machine-without-a-browser).

Both the API and the issuer compare `auth_time` and `signed_out_at` in whole seconds and refuse only a token whose `auth_time` is earlier, so a sign-in in the same second as a sign-out everywhere survives it, unless its device had registered and so left a mark when it was removed.

### When a machine finds itself removed

A machine that gets `device_revoked` or `signed_out`, or finds the account without keys, has been told so by the server, and the server is not trusted to say it. Chord drops its tokens and its device keys and stops syncing. It keeps the account key, the ASPK it last trusted and the highest epoch it has seen, and it deletes nothing else. Local settings, sessions and notes stay as they are. On `signed_out` it says the account was signed out everywhere from another machine. A phone does otherwise, as [A phone](#a-phone) describes.

On `401 unauthorized` Chord refreshes its tokens once. When the refresh is refused too, it does the same as above and asks the user to sign in.

The next sign-in names an account id, the `sub` of its tokens. When that is the account the machine kept material for, it compares what the server now holds with what it kept:

| The account has | Chord |
|---|---|
| the ASPK it trusted | registers again with the key it has. No pairing. |
| another ASPK, with rotation statements that verify in a chain from the one it trusted | says the account key was changed on another machine while this one was removed, and asks for the new key or an approval from a machine that has it |
| another ASPK and no such chain, or no keys | says "Your account was reset on another machine", and that it cannot tell this from a server that is lying. It asks before going on. Joining what is there, or setting the account up again with a new key, is the user's choice, and Chord offers neither as a default. |

In the last case no answer hands the server a key. Joining what is there takes that account's key, typed or through a pairing, and setting the account up again uses a key made on this machine. What a yes gives a lying server is a forked account: this machine goes on in an account its user's other machines are not in. The question is there so that a person who made no reset notices.

Once the user has chosen, Chord sets this machine's former account key, the ASPK it trusted, its epoch keys, the highest epoch it has seen and the removal statements it kept aside, under the account's id, before it makes or takes new ones, and drops the device keys that key certified, so that the machine registers again with new ones. Nothing is destroyed by the choice, and a second reset sets aside a second set. What was set aside is kept until the machine is signed out. A record that has since come to trust another key than the one the user was asked about is left as it is.

When the sign-in names another account id, the account the machine was in is gone: it was deleted on another machine, and signing in again made a new, empty one. Chord says "Your account was deleted on another machine", with the same caution that it cannot tell this from a server that is lying, and asks before it sets up the new account from what this machine holds, as its first machine. The material kept for the old account id stays where it is and is compared with nothing.

A machine with no kept key has nothing to compare, and trusts the ASPK the server gives it at its first sign-in until the user types the account key or approves from another machine, either of which proves the ASPK. See [What this does not protect against](#what-this-does-not-protect-against).

### Signing out

- **This machine.** Chord removes its device (`DELETE /v1/devices/me`), revokes its refresh token at `/connect/revoke`, and deletes the account key, the ASPK it trusted, its device keys and its tokens from the keychain, together with anything kept for an account id it is no longer in, the keys set aside after a reset and the count of failed pairings. This is the only time Chord on a computer deletes an account key; a phone also deletes its key when it finds itself removed (see [A phone](#a-phone)). Local settings stay.
- **Everywhere.** `POST /v1/account/sign-out-everywhere` sets `signed_out_at` to now and removes every device. Every machine's tokens fail the checks above within 15 minutes, and none can refresh. Each machine signs in again and registers again; any that still hold the account key need no pairing.
- **Removing a machine.** `DELETE /v1/devices/<id>` from another machine removes its device record and marks it removed. Its tokens fail at once at the API and at the next refresh, and its relay connection and sessions close, as [Removal](#removal) describes. The removing machine signs the removal (see [Signed removals](#signed-removals)) and remembers the device id, as [A new account key](#a-new-account-key) describes. Chord suggests a new account key when the machine was lost or stolen.

### Deleting the account

Chord first signs the user in again, with `max_age=0` so that GitHub is visited and a new ID token is issued, with `only_account` so that a GitHub user without an account is not given one (see [A sign-in for one account](#a-sign-in-for-one-account)), and with its access token as the device hint described in [Tokens](#tokens), so that the new tokens carry the device id the machine is registered under and the request passes the device check. The user types their GitHub login to confirm; Chord checks it against that ID token, since the server does not have it and an older token may hold a login that has since changed. The API refuses `DELETE /v1/account` with `403 sign_in_required` when the access token's `auth_time` is more than ten minutes old. `DELETE /v1/account` then deletes the GitHub link, the account and its keys at once, and queues the rest of its items and objects, which the sweep removes within the hour. There is no grace period. A later sign-in with the same GitHub account creates a new, empty account. The issuer's token entries are left to expire; they name only the account id and no refresh can succeed once the account is gone.

## The first machine and the next

### The first machine

After the first sign-in Chord asks for the account's keys. When there are none, Chord generates the account key, the first epoch key and its own device keys, and sends the ASPK, the keyring and its device registration in one request, `PUT /v1/account/keys`, which succeeds only if the account has no keys. Chord then shows the account key once and asks the user to keep it.

If two machines do this at the same moment, one gets `409 keys_exist` and joins as the next machine instead.

The keys a machine makes stay pending, apart from its account key, until it has seen whether the account holds them: from the answer to its request, or from a later read of the account's keys. Settling them against the account's keys is the only thing that drops them. A key typed on this machine, or opened from a pairing, while pending keys are held is refused until they are settled, so the account never holds keys whose account key is on no machine. A reset is refused in the same way while this machine holds a key or is making one.

The first machine then uploads what it syncs.

### Joining an account that has records

A machine that joins an account that already holds records has settings of its own, and the user says which win. Nothing is merged by time here, because the two sides were never the same thing.

- **Single values**, the kinds there is one of per account. The user chooses "Use the account's" or "Keep this machine's", for all of them at once. With the account's, the machine takes the account's records as they are and sets its own aside. With this machine's, the machine writes its values over the account's, every field with a fresh time, so they win on every other machine too. A field the account has and this machine has no value for is written as removed, with a fresh time, so the account ends up as this machine is. A field this Chord does not know is left as it is, as in any write.
- **Named things**: themes, style sheets, agents, teams, workflows and harness manifests. They are kept from both sides. One that is the same on both, by name and content, is one. Where both sides have one of the same name with different content, Chord asks, per name: both, the account's, or this machine's. Both is the default, and this machine's copy then takes the machine's name, as in "reviewer (MacBook Air)", while the account's keeps its own, so nothing changes on the machines already signed in.
- **Projects, sessions and notes** are joined by id and never clash.

What the side not chosen had can be brought back for 30 days. The account's former values are in the history the server keeps; see [Restoring](#restoring). This machine's former values are kept on this machine, since they were never sent, and Chord offers them in the same list.

Kinds that wait for approval wait here as anywhere: an agent that arrives from the account is shown and applied only when approved.

### The next machine

A machine that signs in to an account with keys needs the account key. It gets it in one of two ways.

- **The user types it.** Chord checks it against the ASPK, signs its own certificate and registers.
- **Another machine approves it.** This is the default.

Approval is a pairing over SPAKE2 with a six-digit code, using the `spake2` crate's Ed25519 group, combined with an X-Wing key so that a recorded pairing cannot be opened by solving discrete logarithms alone:

1. The joining machine draws the code from the operating system's generator: it takes a random u32, draws again while the value is 4,294,000,000 or more, and keeps the value modulo 1,000,000, zero-padded to six digits. It shows the code as two groups of three, `482 913`. The code never leaves the machine.
2. It generates an ephemeral X-Wing key pair, kept in memory only, and chooses a pairing id. It starts SPAKE2 as side A, with the code as password, identity A `lp("chord pairing v2 joiner") || lp(pairing id) || lp(joiner device id) || lp(SHA-256 of the X-Wing public key)` and identity B `lp("chord pairing v1 approver") || lp(pairing id) || lp(account id)`. It posts the pairing id, its SPAKE2 message, the X-Wing public key, its platform and its Chord version to `POST /v1/pairings`. It does not send its name. Since the key's hash is in identity A, a server that swaps the key makes the two sides' SPAKE2 keys differ, as a wrong code does.
3. The joining machine shows the code and tells the user to open Chord on a machine that is signed in. It names no machine and shows no list: device names are encrypted under a key it does not have yet, and the server keeps no record of which machines are running. Every registered machine sees the pairing through the change feed and shows a request with the platform, the Chord version and the time, a field for the code, "Not me" and "Approve".
4. The user types the code shown on the new machine and presses Approve. The approving machine runs SPAKE2 as side B with the same identities, the X-Wing key's hash taken from the pairing, and the typed code, and derives `K = HKDF-SHA256(ikm = SPAKE2 key, salt = pairing id, info = "chord pairing v1 key")`, 32 bytes. It encapsulates to the joining machine's X-Wing key, which gives a 32-byte shared secret and a 1,120-byte ciphertext `enc`, and derives the seal key `S = HKDF-SHA256(ikm = K || X-Wing shared secret, salt = pairing id, info = "chord pairing v2 key")`, 32 bytes. It posts its SPAKE2 message, `enc` and the account key sealed under `S` to `POST /v1/pairings/<id>/answer`. The seal is XChaCha20-Poly1305 with a random nonce, written as the 24-byte nonce followed by the 16-byte ciphertext and the 16-byte tag, 56 bytes, with associated data `lp("chord pairing v1 answer") || lp(account id) || lp(pairing id) || lp(joiner device id) || lp(approver device id)`. A label's version changes only when what it labels changes, so identity B, `K` and the associated data keep `v1` beside the `v2` of identity A and `S`.
5. The joining machine polls its pairing, reads the answer, finishes SPAKE2, derives `K`, decapsulates `enc` with its X-Wing key, derives `S` and opens the seal. If the seal opens and the key derives the account's ASPK, it signs its certificate, registers, and reports `joined`. If not, the code was typed wrong or the answer did not come from a machine that knew it; it reports `mismatch`, and the pairing is over. The SPAKE2 state and the X-Wing key live in memory only, so a restart of the joining machine ends the pairing and the user is shown a new code.

The seal is the key confirmation, in one direction. It opens only under the `S` both sides derive from the same code, so a seal that opens to a key deriving the account's ASPK proves to the joining machine that the answer came from a holder of the account key who knew the code. The approving machine gets its proof afterwards: it reads the pairing, and when the state is `joined` it fetches the new device and verifies its certificate against the ASPK. Only a machine that opened the seal could have signed it. The approving machine says the new machine has joined only after that check, and says the code did not match when the state is `mismatch`.

A pairing has one of these states, kept on the server, plus expired, which is `pending` or `answered` once the pairing's ten minutes have passed and is worked out when the pairing is read. A pairing that ended as `joined`, `mismatch` or `declined` reads as that for as long as it is kept:

| State | Reached from | By | With |
|---|---|---|---|
| `pending` | | the joining device | `POST /v1/pairings` |
| `answered` | `pending` | any registered device | `POST /v1/pairings/<id>/answer` |
| `joined` | `answered` | the joining device, once it has registered | `POST /v1/pairings/<id>/finish` |
| `mismatch` | `answered` | the joining device | `POST /v1/pairings/<id>/finish` |
| `declined` | `pending`, `answered` | any registered device | `POST /v1/pairings/<id>/decline` |

Any other move is refused with `409 pairing_closed`. `finish` is accepted only from the device that started the pairing, by the `did` of its token, and `joined` only when that device has a certificate on the account. `finish` changes the state and nothing else; registering is its own request. Every change of state puts a `pairing` change on the feed, which is how the approving machine learns the outcome without waiting.

A mismatch ends the pairing, and Chord does not start another by itself. The joining machine says the code did not match and offers to try again, and a person starts the next pairing, which has a new code. Chord counts, on the joining machine, every pairing it started that did not end `joined`: a mismatch, a decline, or one that ran out, so a pairing whose messages the server swapped and then let expire is counted too. After three in an hour it offers only typing the account key until the hour has passed. A pairing the machine abandoned counts too, since it cannot cancel one: the server lets a joining device decline its own pairing only once it is registered, so the pairing is left to run out. The count is kept per account id, by this machine's clock and never a time the server gave, and it survives a dropped session and a new sign-in to the same account. Signing this machine out clears it. The count is the machine's own and nothing on the server depends on it; the server's bound is the limit on starting pairings.

"Not me" declines the pairing and marks the joining device removed, registered or not, so its tokens stop working at the API at once and at the issuer at the next refresh. The approving machine tells the user that someone else has signed in to their GitHub account. The joining machine is told that the request was declined on another machine, and not which, since a pairing records no device for a decline. A decline marks the joining device removed, so its next poll is answered `device_revoked`, which the joining machine reads as a decline. The declining machine remembers the device id as one it removed.

A joining device has no certificate until it opens the seal. So "Not me" and "Approve" both refuse a pending pairing whose joining device is the machine itself, or is listed with a certificate that verifies against the ASPK the machine trusts: that is a server lying, and nothing is sent to it and no device is remembered as removed. Declining it would have the server remove a device of the account, and approving it would let the machine say a new machine joined on the strength of a certificate that was there before. The machine reads the device list for this check, and when it cannot, it does neither and the pairing runs out.

A decline of an `answered` pairing can reach the server after the joining machine has read the answer and opened the seal. That machine then holds the account key, removed or not, and the declining machine cannot tell whether it does. So after "Not me" on a pairing that was `answered`, Chord suggests a new account key. It does so when this machine answered the pairing itself, when the server reports the pairing as answered, closed or declined by a device, and when the decline finds it closed already. What the server reports is not trusted to be whole: it can hide an answer given by another of the user's machines, and then no suggestion is made.

A pairing takes one answer. An approving machine notes the pairing id when it answers, and answers a given id at most once, whatever state the server reports and however often it shows the pairing as pending again with a new SPAKE2 message, since each answer would be one more guess at the code for a server that answers in its place. It does not answer a pairing whose ten minutes have passed by its own clock, or a device it has removed. A pairing lives ten minutes, and an account can start five an hour. A server that answers in place of a machine has one guess at the code per pairing, a chance of one in a million. A server that keeps the messages of a pairing, to try every code offline later, needs to break both SPAKE2's group and ML-KEM-768 to open the seal.

Every change of a pairing's state reaches the registered machines connected to the relay as a nudge (see [Nudges from the API](#nudges-from-the-api)), so the request appears while the user walks from one machine to the other and the outcome appears as it happens. A registered machine that is not connected to the relay polls the change feed every three seconds instead of every five minutes while a pairing on the account is `pending` or `answered`, since it hears no nudge. The joining machine, which has no feed until it registers, polls `GET /v1/pairings/<id>` every three seconds.

### A phone

A phone joins the account through a desktop that is already in it. The phone has no GitHub sign-in, so it has no token and no device id until it has joined, and it never gets a refresh token. The desktop shows a code, the phone scans or types it, the two meet in a short-lived mailbox in the API, and both show six digits that depend on everything they exchanged. The person compares them and presses Add on the desktop. The desktop then signs the phone's certificate and hands over the account key, sealed to the phone, and the phone gets its access tokens by signing with its device key, as [A phone's tokens](#a-phones-tokens) describes. A phone has no other way in: it cannot join by typing the account key, since the key gives it no token. A person without a desktop at hand installs Chord on a computer, signs in there with GitHub and the key, and adds the phone from it.

**The code.** The desktop draws 40 bits from the operating system's generator and writes them as 8 characters of Crockford's base 32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), most significant bits first, shown as two groups of four, `HX4F 9KQ2`. Reading a typed code ignores case, spaces and hyphens, and reads `I` and `L` as `1` and `O` as `0`; what is left must be 8 characters of the alphabet. The pairing id is the first 16 bytes of `SHA-256("chord phone pairing v1" || code)`, with the code as its 8 uppercase ASCII characters. The desktop draws again when the API says the id is in use.

The code only names the pairing. The server can work it out from the id by trying every code, so nothing relies on it being secret. It has 40 bits so that a stranger cannot find a live one through the API's limits (see [Limits](#limits)), and a stranger who did would show other digits.

**The QR code** holds `https://<domain>/phone#1.<code>.<commitment>`: the format's version `1`, the code's 8 characters, and the commitment below in base64url. The part after `#` is never sent to a server. The phone accepts only the domain it was built for. A camera outside Chord opens the static page `/phone`, which says to open Chord and scan from there. Chord does not register to open the link, since another app could register for it too.

**The mailbox.** A phone pairing is one item in the API, under `/v1/phone-pairings`. The desktop's side takes its token and needs a registered device, and the pairing belongs to the desktop's account and device: only the device that opened it reads, reveals, answers or cancels it. The phone's side takes no token. It finds the pairing by its id, and once it has joined, proves itself by a poll secret, 32 random bytes whose SHA-256 the join carries.

| Call | Who | Request |
|---|---|---|
| Open | the desktop | `POST /v1/phone-pairings` |
| Read | the desktop | `GET /v1/phone-pairings/<id>` |
| Look up | the phone | `GET /v1/phone-pairings/<id>/offer` |
| Join | the phone | `POST /v1/phone-pairings/<id>/join` |
| Reveal | the desktop | `POST /v1/phone-pairings/<id>/reveal` |
| Answer | the desktop | `POST /v1/phone-pairings/<id>/answer` |
| Poll | the phone, with its poll secret | `POST /v1/phone-pairings/<id>/poll` |
| Finish | the phone, with its poll secret | `POST /v1/phone-pairings/<id>/finish` |
| Cancel | the desktop | `POST /v1/phone-pairings/<id>/cancel` |

A phone pairing has one of these states, plus expired, which is any of the first four once its time has passed and is worked out when the pairing is read. A pairing's `expires` is when its state's time runs out, which for a cancelled one is when it was cancelled:

| State | Reached from | With | Its time |
|---|---|---|---|
| `open` | | open | 5 minutes from the open |
| `joined` | `open` | join | 5 minutes from the join |
| `revealed` | `joined` | reveal | 5 minutes from the join |
| `answered` | `revealed` | answer | 10 minutes from the answer |
| `cancelled` | `open`, `joined`, `revealed`, `answered` | cancel | none: it ends at the cancel |

Any other move is refused with `409 pairing_closed`, and so is a second join: a pairing takes one join, ever, by a write conditioned on the state being `open`. Finish moves an `answered` pairing to nothing: it creates the device and deletes the pairing in one transaction. So the code works for 5 minutes, the person then has 5 minutes from the join to press Add, and the phone has 10 minutes from the answer to finish.

Looking up a pairing that is not there, has expired or was cancelled is answered `404 not_found`, and one that a phone has joined `409 pairing_closed`. Polling or finishing with a poll secret whose SHA-256 is not the one the join carried is answered `404 not_found`, as for a pairing that is not there. A poll answers the state, the reveal once there is one, and the answer once there is one; a pairing the desktop cancelled reads `cancelled` and one that ran out `expired`, for as long as the item is kept, with neither the reveal nor the answer. The desktop reads its pairing every two seconds while it is open, so a phone pairing puts nothing on the change feed; the device the finish creates does, as any new device does. The phone polls every two seconds too.

**The exchange.** `E_D` and `E_P` are one-time X-Wing key pairs, kept in memory only. `H(ASPK)` is the SHA-256 of the ASPK's Ed25519 public key followed by its ML-DSA-65 public key. A name is padded as a device label is: in UTF-8, cut at a character boundary to at most 63 bytes, a byte `0x80`, and zero bytes up to 64. Every seal below is XChaCha20-Poly1305 with a random nonce, written as the 24-byte nonce, the ciphertext and the 16-byte tag. Every key is 32 bytes of HKDF-SHA256 with the pairing id as salt.

1. **The desktop opens.** It draws 32 random bytes `r`, generates `E_D`, and computes the commitment
   ```
   c = SHA-256( lp("chord phone commit v1") || lp(pairing id) || lp(account id) || lp(desktop's device id) || lp(H(ASPK)) || lp(E_D public) || lp(r) )
   ```
   It posts the pairing id, `c` and `E_D`'s public key, and shows the code and the QR code.
2. **The phone looks up before it sends anything.** It reads `c` and `E_D`'s public key. When it scanned, `c` must equal the one in the QR code, or it stops.
3. **The phone joins.** It generates its device keys, `E_P` and the poll secret, and encapsulates to `E_D`, which gives the shared secret `ss1` and the ciphertext `enc1`. It seals, under `HKDF(ikm = ss1, info = "chord phone join v1")` with associated data `lp("chord phone join v1") || lp(pairing id) || c || SHA-256(E_P public) || SHA-256(poll secret)`:
   ```
   DSK Ed25519 public (32) || DSK ML-DSA-65 public (1,952) || DXK public (1,216) || lp(platform) || lp(Chord version) || its name, padded (64)
   ```
   The platform is `android` or `ios` in ASCII, and the name is the phone's model, which the person can change after pairing. The phone makes its keys, `E_P`, the poll secret and this join once per code entered, and takes the first offer it reads for that code and no other. A join it sends again, after an error or no answer, is the same bytes, so a server that fails a join gets no second guess from it. The API answers a join that repeats the one it took, byte for byte, as it answered the first. A join refused with `409 pairing_closed`, or one whose answer never came, is settled by a poll: the poll secret reads the pairing only when this phone's join is the one it took. Anything else ends the attempt, and the person enters a new code from the desktop. It posts `E_P`'s public key, `enc1`, the SHA-256 of the poll secret and the seal. The join's bytes, which the steps below hash, are `E_P public (1,216) || enc1 (1,120) || SHA-256(poll secret) (32) || lp(seal)`.
4. **The desktop reveals.** It takes the first join it reads and no other. It decapsulates `enc1` with `E_D`, opens the seal, and seals, under `HKDF(ikm = ss1, info = "chord phone reveal v1")` with associated data `lp("chord phone reveal v1") || lp(pairing id) || SHA-256(join's bytes)`:
   ```
   r (32) || account id (16) || desktop's device id (16) || H(ASPK) (32) || its name, padded (64)
   ```
   It posts the seal, 200 bytes. The phone opens it and checks that its fields and `E_D` open `c`, or it stops.
5. **Both show six digits:** the first 8 bytes of `SHA-256( lp("chord phone digits v1") || lp(c) || lp(r) || lp(SHA-256(join's bytes)) )` as a big-endian u64, modulo 1,000,000, zero-padded to six digits, shown as two groups of three. The desktop shows them with the phone's name and platform, beside Not me and Add.
6. **The person presses Add.** The desktop asks for the operating system's password or Touch ID first, as showing the account key does. It draws the phone's device id, signs the phone's certificate with the ASK, and encapsulates to `E_P`, which gives `ss2` and `enc2`. It seals, under
   ```
   HKDF(ikm = ss1 || ss2, info = "chord phone answer v1" || SHA-256( lp(c) || lp(E_D public) || lp(join's bytes) || lp(reveal seal) || lp(enc2) ))
   ```
   with associated data `lp("chord phone answer v1") || lp(account id) || lp(pairing id) || lp(phone's device id) || lp(desktop's device id)`, the account key (16), the newest epoch, the epoch of the chain end the desktop trusts, as a 4-byte big-endian integer, then `lp(GitHub login) || lp(avatar URL)`, padded as a record's plaintext is. It posts `enc2`, the seal, and the device to create: the certificate, the platform, the Chord version from the join, and the label, the phone's name sealed under the newest epoch key as any device's label is.
7. **The phone checks and finishes.** It decapsulates `enc2`, derives the key and opens the seal. The account key must derive the ASPK whose hash was revealed, both halves. The certificate must verify against that ASPK and hold the account id revealed and the phone's own DSK and DXK. An epoch of 0 is refused. The phone keeps the account key, the ASPK as the one it trusts at the epoch the answer carried, its device keys, the device id, the certificate and the poll secret, and then calls finish. It opens the epoch keys at its first read of the account's keys, and takes up a newer key through the chain of rotation statements from that ASPK and epoch, as a machine does.

The desktop sends its reveal and its answer once each. When the reply to either is lost it sends the same bytes again, as the phone does its join, and the API answers a repeat of the one it took, byte for byte, as it answered the first.

Not me on the desktop cancels the pairing. Before Add it hands nothing over, so no new account key is suggested. After Add the phone may already have read the answer, and usually has finished, since it polls every two seconds, so the cancel finds no pairing. Either way the phone holds the account key. When the cancel finds no pairing, the desktop reads the device list, and when it shows the device id the desktop drew for the phone, removes that device with a signed removal, as Remove does. Either way it suggests a new account key, as Not me on an answered pairing of a machine does.

**Why a server in the middle cannot pair.** The API carries every message, so it is the one to defend against. It can give each side messages of its own, but the digits then differ, and it cannot steer them. Toward the desktop, it must send its own join before the desktop reveals `r`, and until then it cannot compute the desktop's digits. Toward the phone, it must hand out a commitment before it sees the phone's join, and afterwards it can open only that commitment. Each pairing therefore gives it one guess, right one time in a million. This is why the phone looks up before it posts, and why the desktop takes one join. Digits made from public keys alone would let a server try a million keys until both sides matched.

A scan is stronger still: the phone has the commitment from the desktop's screen, so a server cannot stand in for the desktop toward it at all. The digits are still compared, since the desktop has no such proof of the phone.

A person who presses Add without comparing the digits can hand the account key to a server that stood in for the phone. The digits are the protection, so the desktop shows them beside Add and never adds a phone without that press. On a typed code, a person who ignores digits that differ on the phone can end up in an account the server made up, and nothing of the real account reaches it.

**What the API checks.** Open needs a registered device and a token issued to `chord-desktop`, and counts against the account's phone pairings an hour; an id whose item is still kept is answered `409 pairing_closed`. Join takes exact lengths and a seal of at most 4,096 bytes, and reveal a seal of exactly 200 bytes. Answer checks the device as a registration does (see [Devices](#devices)): the certificate verifies against the ASPK, names this account, and holds a device id with no `DEVICE` item and no `REVOKED` item in force, and the platform is `android` or `ios`. An answer whose device id is in use or was removed is refused with `400 bad_request`. The answer's seal is at most 2,048 bytes. Finish puts the `DEVICE` item, deletes the pairing, raises the devices version and puts a `device` change on the feed, in one transaction conditioned on the pairing still being `answered`, the device id still being free, the account having fewer than its limit of registered devices, the account's generation and newest epoch being those of the answer, and the desktop that answered still being registered. A finish that loses one of these is refused with `409 pairing_closed` and the phone starts again, with two exceptions: one past the device limit is answered `413 quota_exceeded`, as an answer past it is, and one whose account was deleted `401 unauthorized`. Finish answers with the `Device`, 201. The device records the desktop that answered as `added_by`, which the device list shows.

**Restarts.** Before Add, both sides hold the pairing in memory only, and quitting either ends it. The device is created at finish and not at Add, so a phone that stops in between leaves no device behind. The phone keeps what it needs before it calls finish, so it can call again after a restart. Finish deletes the pairing, so a second call finds none; the phone then asks for a ticket (see [A phone's tokens](#a-phones-tokens)), which tells it whether the first call made it a device. The desktop learns of the phone from the device list.

**After pairing.** A phone is a device like any other: it reads and writes records, renames itself with `PATCH /v1/devices/me`, and is removed with Remove, signing out everywhere or a reset, as a machine is. Signing out on the phone removes its own device with a signed removal, then deletes its keys. A phone has no sign-in to come back with, so a phone that finds itself removed, by `device_revoked` from the API or from a ticket request, deletes its tokens, its device keys and the account key, says it was removed from the account, and can come back only by being paired again from a desktop. Unlike a machine (see [When a machine finds itself removed](#when-a-machine-finds-itself-removed)), it keeps no key, since it can do nothing with it but hand it to whoever takes the phone. A sign-out everywhere and a reset remove it in the same way. Removing a lost phone suggests a new account key, as for a lost machine. A phone opens other machines through the relay and is never opened itself. Adding one does not let it open this computer: after a phone is added, the desktop offers the switch that lets other devices open it, with its warning, and never turns it on by itself. What a phone app may do beyond that is a limit of the app and of what the API allows its client (see [The API](#the-api)), not of its keys, since it holds the account key as every device does.

### A lost key

"I have lost my key" on a machine that has none resets the account: `POST /v1/account/reset` deletes the keys, every device, every record, transcript and asset, and keeps the account and its GitHub link. The machine then continues as the first machine. The reset removes the resetting machine's device without marking it removed, so its tokens go on working and it registers again under the same sign-in. A machine that holds or is making a key does not reset. Other machines find their devices removed and do what [a machine that finds itself removed](#when-a-machine-finds-itself-removed) does: they keep their account key and everything local, and at the next sign-in say that the account was reset on another machine.

## Records

### Kinds

Everything that syncs, apart from transcripts and images, is a record. The kinds:

| Kind | Holds | One per account | Waits for approval |
|---|---|---|---|
| `look` | appearance, look, palette, fonts, cards, background settings | yes | no |
| `prefs` | notifications, past and inactive session preferences, compact thresholds, sessions in Chord, the notes and agents switches | yes | no |
| `hints` | which one-time hints were shown on any device, and the switch for them | yes | no |
| `key-chords` | key chords | yes | no |
| `plugins` | which plugins are on, by plugin id | yes | turning one on |
| `hooks` | which hooks are on for every project | yes | yes |
| `project-hooks` | which hooks are on in one project | no | yes |
| `theme` | a saved theme | no | no |
| `style` | a user style sheet | no | no |
| `agent` | an agent and its prompt | no | yes |
| `team` | a team | no | yes |
| `workflow` | a workflow | no | yes |
| `harness` | a harness manifest | no | no, it arrives off |
| `project` | a project's identity | no | no |
| `session` | a session's metadata | no | no |
| `note` | the notes of a session | no | no |
| `notifications` | one phone's choices of what it is notified of, under the phone's device id; see [A phone's choices](#a-phones-choices) | no | no |

A `project-hooks` record has the id of its project's record, so the switches follow the project by its identity and never by its folder. A project with no identity keeps its hook switches on the machine.

A `harness` record is one harness manifest, a file that names a program Chord can run as a harness and the commands it uses, named by the manifest's id. Its one field is the file's text, exactly as it is on disk, so the same bytes are on every machine and a later edit on one machine replaces an earlier one. A file that does not read is not sent, and the record keeps its last good text. The switch that turns a manifest on is not part of the record and never syncs: each machine keeps, apart from the file, the hash of the exact bytes the user turned on there. A manifest that arrives is written to the machine's manifest folder and is off, so it does not wait in the list of changes for approval. Turning it on, which each machine does for itself, is the approval. A manifest that arrives with bytes other than the ones turned on there is off, including a change to one that was on. A deletion of the record removes the file and its switch, and the same bytes arriving again are off. Manifests on a remote machine are not touched. The server sees a `harness` record as it sees any other: its kind, id, version, size and write time, and ciphertext. It cannot read a manifest, and it cannot make one run: it holds no key to forge or open a record, and the switch is not in the account. A server that withholds, deletes or replays an older version of a record can at most remove a manifest or bring back bytes that are off here. Whoever holds the account key can write any manifest, with any device label, since a record is not signed by the device that wrote it; it arrives off, and the commands the user reads before turning it on are all that stands between it and running.

These stay on the machine and never sync: account folders, the hook switches of a project with no identity, Codex profiles, which harnesses are turned on, plugin paths, which workflow is the default, a project's folder, and anything else that names a folder. One path does sync, inside a session's encrypted record: the worktree the session ran in, relative to the project. The kinds are visible to the server; what is in them is not.

### What a machine syncs

Each machine has its own switches for what it syncs. They are kept on the machine and never sent, so one machine can sync everything and another only its look.

| Switch | Covers |
|---|---|
| Look | `look`, `theme`, `style`, and assets |
| Agents and preferences | `prefs`, `key-chords`, `plugins`, `hooks`, `project-hooks`, `agent`, `team`, `workflow`, `harness` |
| Session list and notes | `project`, `session`, `note` |
| Transcripts | transcript segments |

No switch covers `notifications`, which every machine reads; see [A phone's choices](#a-phones-choices). None covers `hints` either: every machine and phone reads and writes it, so a hint shown on one device is not shown on another. A hint that was shown is the field `shown.<name>`, always true and never taken back, and the switch is the field `on`, there once the user has chosen. What two sides hold is joined and never asked about. While a machine is being set up with the account, hints turned off on either side stay off.

A switch that is off works in both directions: the machine sends nothing of those kinds and applies nothing of them that arrives. It still reads the change feed past them, so turning the switch on later starts from a listing of those kinds and not from a gap.

Turning a switch off leaves what the account already holds where it is, and the other machines go on using it. Chord says so when the switch is turned off, and offers to remove those kinds from the account as well. Removing deletes the records, or the transcripts and assets, for every machine; the records can be restored for 30 days, the transcripts and assets cannot.

"Leave out a project" is the same filter for one project on one machine, at one of two levels. With "Notes only", the project's sessions and notes sync and its transcripts do not. With "Nothing", no `session`, `note` or `project-hooks` record of that project and none of its transcripts leave the machine, and none are applied. The filter runs before anything is encrypted or uploaded, and the list of projects left out is kept on the machine. What the account already holds for the project stays until the user removes it, which Chord offers in the same way.

### Records on the server

A record is stored with, in clear: its kind, id, version, schema number, when it was last written, by which device and by which Chord version, whether it is deleted, and its size. The device and the Chord version are what the API saw on the request, the token's `did` and the `Chord-Version` header; a writer does not state them. Its body is an envelope: the record's content, or once it is deleted its tombstone, which a deletion without one leaves absent. A body is at most 256 KiB, and a tombstone at most 1 KiB.

The version starts at 1 and the server adds one on every write. A write names the version it replaces, or 0 to create, and fails with `409 version_conflict`, carrying the current record, when that is not the current version.

### Merging

Every record body is a map from field name to an entry holding the value, a hybrid logical clock time, and the device id that wrote it:

```json
{"fields": {"palette": {"v": "dusk", "t": "0001764316800000-0003", "d": "Q2hvcmQgZGV2aWNlIGlkIDE"}}}
```

The time is the wall clock in milliseconds, zero-padded to 16 digits, a hyphen, and a counter of four hex digits. A machine never issues a time lower than one it has seen within the margin described below. Two entries for the same field are merged by taking the higher time, and the device id breaks a tie. A removed field keeps an entry whose value is null.

The device id inside an entry is the one a machine goes by, for breaking ties and for saying which machine made a change. It is encrypted and authenticated with the body. The device the server reports for a record is shown for nothing a decision rests on.

A machine whose clock is far ahead would otherwise win every field it touches, for as long as its clock stays ahead of everyone's. The margin is ten minutes. A time more than ten minutes ahead of a machine's own wall clock is outside the margin for that machine, and:

- a machine does not move its own clock forward from such a time, so one machine's bad clock does not spread to the others or to other fields;
- it merges an entry with such a time by the ordinary rule, so every machine holds the same value;
- when it changes a field whose current entry is outside the margin, it writes its change with that entry's time and the counter one higher, carrying into the milliseconds when the counter is full. It does this for that field only, and its clock stays where it was.

So a time far ahead wins a field only until the field is next changed, on any machine, and the merge stays one rule that every machine applies alike. An entry whose time does not parse is treated as absent. Chord warns on a machine whose own clock is more than the margin away from the time the API reports in its responses, since that machine's changes to a field win over changes made at the same moment elsewhere until its clock is right.

To write, Chord merges its changes into the copy it last read and writes with that copy's version. On a conflict it merges into the current record the API returned and tries again. Fields it does not know are kept, so a newer Chord's fields survive an older Chord's writes. Writes are debounced by two seconds.

The same rule serves singletons and named things. Two machines that change different fields of an agent both keep their change; two that change the same field keep the later one.

### Approval

When a record of a kind that waits for approval arrives from another machine, Chord shows what changed and applies it only once the user approves it on this machine. There is no "approve all". Chord keeps the SHA-256 of what was approved, locally, so a record already approved is not asked about again. A plugin turned on elsewhere waits for approval like these kinds; one turned off elsewhere is turned off here without asking. A plugin turned on elsewhere that is missing here is offered for install and never installed silently. A deletion of a record of such a kind waits for approval too. A machine acts on a deletion only when its tombstone opens; see [Deleting](#deleting).

### Projects and sessions

A project's identity is its normalised git remote: the scheme, any user, a trailing `.git` and a trailing slash are dropped, an scp-style `git@host:path` becomes `host/path`, and the host is lowercased, so `git@github.com:elva-labs/chord.git` becomes `github.com/elva-labs/chord`. A project with no remote has an id the user links by hand on each machine. The `project` record holds the identity and the name. Which folder a project is in on this machine stays local.

A new `project` record's id is drawn from the project's identity with the account key. The project id key is 32 bytes of HKDF-SHA256 with the account key as input key material, the account id as salt and `chord account v1 project id` as info. The id is the first 16 bytes of HMAC-SHA256 under that key, written as 32 lowercase hex characters, over `lp(remote)` followed by `u8(0)` for a project that is a whole repository, or by `u8(1) || lp(subfolder)` for one that is a folder in it. So two machines with the same account key that switch the same project on write one record, and the server cannot tell the remote from the id.

A rotation replaces the account key and with it the project id key, but a record keeps the id it was made under, since `session`, `note` and `work` records name the project by it. A machine therefore finds a project's record by the identity in its body, and draws an id only for a project that has no record. While the account is at epoch 1, a machine takes a `project` record only when its identity draws its id. After a rotation it cannot check an id drawn with an earlier account key, so it takes a `project` record under any id of that form. The envelope's associated data still ties the body to its id, so the server cannot move a body to another record. A machine that holds a record with one identity never takes another identity for it.

An account can hold several records of one project, made under different account keys, as when a machine switches the project on before it has read the record already there. They count as one project. Each field is taken from the record where it was written last. The exception is the empty `never` that every record is made with: it counts only when no other record has had `never` set, so it does not replace patterns someone chose. It is told apart by its time, which is at most two counter steps after that of `identity` on the same device, while patterns someone cleared have a later time and count as written. The project goes by the id the current account key draws when one of the records has it, and otherwise by the id of the record whose identity was written first, the lower id on a tie. Other records may name the project by any of the ids. A change to the project is written to all of its records, so a version of Chord that takes only the id its own account key draws sees the change too. The project is off when its live records together say so, or when a record of it was deleted and the machine finds no live one. It finds the others by the identity in the deleted record, so a record deleted under an older id, of which the machine kept no copy, counts as off even when another record of the project is live.

A `session` record holds, all of it inside the encrypted body:

| Field | Holds |
|---|---|
| `harness`, `harness_version` | which agent harness ran it |
| `title`, `project` | the session's title and its project record's id |
| `harness_session` | the harness's own session token |
| `harness_account` | which of the harness's accounts it ran under, by the name the user gave it. Another machine offers to resume only when it has an account of that name, and says which is missing when it has not. |
| `started`, `last_turn` | when it started and when its last turn ended |
| `home` | the device id of the machine the session lives on |
| `state` | `running` or `idle`, with the device that said so and when |
| `git` | the branch, the commit at the last turn, whether the working tree had changes that are not committed, the last commit the branch's upstream had, which is absent when the branch has no upstream, and the worktree's path relative to the project when the session ran in a worktree |
| `last_exchanges` | the last few exchanges, cut to 8 KiB, so another machine can show where the session stands without the transcript |
| `takeover` | the device id of a machine that has asked to take the session over, while it waits |
| `transcript` | the transcript's head; see [Transcripts](#transcripts) |

The home machine writes `state` when a turn starts and when it ends. A session whose state has said `running` for longer than the home machine has been seen by the account is shown as last seen running, not as running.

A session is resumed on another machine by moving its home:

1. The machine reads the session record. If `state` is `running`, it offers "Take it over" and "Tell me when it stops". "Tell me when it stops" waits for a change to the record on the feed that says `idle`, and notifies.
2. "Take it over" asks the home machine to stop by writing `takeover`, with its own device id, into the record. The home machine sees it on the feed, lets the current turn end, uploads the transcript and writes `idle`. A home machine that is not reachable does not answer; after the user confirms, the move goes ahead from what the account holds. When the old home next syncs it marks its session as moved, keeps its local copy and uploads nothing more for it.
3. The machine fetches the transcript and checks it against the head in the record. When it is whole, the session resumes from it. When segments are missing, older than the head, or removed for space, Chord says what is missing and offers what it can: resuming from the transcript as far as it goes, or starting from the notes and the last exchanges. It does not refuse.
4. It compares `git` with its own checkout, and warns when the branch or commit differs; when the home machine had changes that were not committed, since those are not here; when the upstream's last commit is not the commit at the last turn, or the branch had no upstream, since the commits after it were never pushed and this machine can start only from the upstream's commit, which it names; and when the session ran in a worktree this machine does not have.
5. It writes `home` as its own device id, conditioned on the version it read. On `409 version_conflict` it reads the record again; when `home` has changed, another machine took the session first, and this one stops and says so.

A `note` record holds the notes of one session, and its id is the id of the session record. These are what the notes database syncs as.

### Restoring

When a record is replaced or deleted, the server keeps the version it replaced for 30 days. Chord lists these and restores one by writing its content as a new version.

A history entry carries the kind, id, version and schema of what it holds, the device that wrote that version, why it was kept (replaced or deleted), and when it expires. What a reset removes is not kept.

### Deleting

A machine deletes a record by writing its tombstone: a `PutRecord` with `deleted` set, naming the version it replaces, whose body is the tombstone as an envelope. The tombstone is sealed with the record's content key and bound to its place as a record is, under its own label, so it opens only as the tombstone of that kind, id and version, and a record's content never opens as a tombstone or the other way round. A tombstone is always sealed and sent with schema 1, whatever the record's schema: the label versions its plaintext, so a later form gets a new label, and a machine decides a deleted record's tombstone before it looks at the schema, never skipping one as newer. Its plaintext is UTF-8 JSON, padded as a record's is, holding the hybrid logical clock time of the deletion:

```json
{"t": "0001764316800000-0003"}
```

The deleting machine gives `t` a time later than every entry of the copy it deletes. When an entry's time is outside its margin, it takes that time with the counter one higher, as when it changes such a field. Fields a machine does not know are ignored. A deletion replaces a record that is not deleted, and its tombstone is never empty. Deleting a deleted record at its version changes nothing, and a record that was never written cannot be deleted.

The deleted record keeps its key and version, holds the tombstone as its body with a size of 0, and is removed after 90 days. A write naming its version makes it live again.

A machine acts on a deletion only when its tombstone opens and its `t` is later than every time the machine holds for that record, in the copy it last read and in changes it has not yet written. The kind, id and version a tombstone is bound to do not name one deletion over time: a named thing's id comes from its name, so a thing made again reuses it, and the version is the server's to say. A tombstone of an earlier deletion, served again at whatever version, is therefore older than the times of anything written since, and the machine treats it as one that does not open. A machine that writes a record back, or makes again a thing that was deleted, gives every field a new time later than the tombstone's `t`, taking `t` with the counter one higher when it is outside its margin. Once the rule holds, the machine removes its copy of the named thing, after approval for a kind that waits for it, unless it has changed the thing and not yet written the change, in which case it writes the record again. Anything else says only that the record is gone from the account: a deleted record with no tombstone, a tombstone that does not open or is not later than every time the machine holds, and a record the machine had from the server that a whole listing of its kind leaves out. The machine then marks the record as gone and keeps its copy. It tells the user, who can remove the copy here as well or write it back to the account, and a change made to the copy here writes it back. A deleted record this machine never held changes nothing, and neither does a deleted single record.

A machine whose feed position is older than 90 days lists every record again. A record it had from the server that the listing leaves out is gone from the account, as above, and a record it never sent is sent.

### Schemas

Each record carries a schema number for its kind. The number goes up only when a kind changes in a way an older Chord cannot merge; adding a field does not change it. The API remembers the highest schema written for each kind on the account and refuses a write with a lower one with `409 schema_newer`, so an older Chord cannot overwrite a newer form. An older Chord that reads a schema it does not know leaves the record alone and asks the user to update.

## Transcripts

A session can be resumed on another machine when its transcript is in the account. The transcript is the harness's files for the session: the Claude Code transcript with its `subagents` and `tool-results` folders, or the Codex rollout file.

### Segments

Chord uploads a transcript as numbered segments, at the end of a turn and at most every few minutes while a turn runs. A segment is an archive of file changes since the last segment, compressed and then encrypted. Each change is:

```
path length (u16) || path (UTF-8, relative to the session's root, forward slashes)
|| op (u8: 0 append at offset, 1 replace the file, 2 delete the file)
|| offset (u64) || length (u64) || bytes
```

A segment is at most 16 MiB of ciphertext; a larger change is split over several. A base holds the whole session rather than a change. It is as many segments as that takes, numbered in a row, each marked `base` and every one but the last marked `more`. A base is complete when its last segment, the one without `more`, is committed; the server then deletes every segment of the session before the base's first. Until then the earlier segments stay, so a base that was never finished costs nothing but its own parts. Chord writes a base when a session has more than 64 segments. Reading a session replays its segments in order from the first segment of the newest complete base.

The server could leave out the last segments of a session, or serve an older run of them, and each segment would still open. So the session record carries the transcript's head, inside its encrypted body: the number of the last segment, and

```
SHA-256( lp("chord transcript head v1") || lp(session id) || for each segment from the first of the newest complete base to the last: seq (u32) || the segment's SHA-256 (32) )
```

The home machine writes the head after each commit, and for a base after its last segment. A reader takes the segments the server lists from the first of the newest complete base at or below the head's number up to the head's number, computes the same hash, and compares. The head decides what the transcript is, and the highest number the server lists does not: a segment numbered above the head is ignored. It is one the home machine committed and has not yet recorded, or one from a machine that is no longer the home. A listing that stops short of the head or hashes differently is not the transcript the home machine wrote, and Chord says so; see [Resuming](#resuming).

### Uploading

1. `POST /v1/transcripts/<session>/segments` with the segment's number, size, SHA-256, epoch, whether it is part of a base and whether more of the base follows. The number is one more than the last committed segment. A size of 0 gets `400 bad_request`. The API answers with a presigned PUT URL that lives 15 minutes, and the headers to send with it. The URL signs `Content-Length` and `x-amz-checksum-sha256` as headers, so S3 refuses a body of another length or content.
2. Chord puts the segment to S3 with those headers.
3. `POST /v1/transcripts/<session>/segments/<n>/commit`. The API reads the object's size and checksum from S3, compares them with what was begun, and counts it. An object that is not there, or whose size or checksum differs, gets `400 bad_request` and leaves the segment begun. Committing a committed segment changes nothing and answers with the transcript as it is and no transcripts removed, even when the first commit removed some, since the first answer already named them.

The SHA-256 is base64url without padding in the request, like every other byte string in the API. S3 wants the checksum header in standard base64 with padding, so the API converts it and the header it returns holds that form; Chord sends the headers as given.

Each begun segment gets an upload id of its own, and its object's key ends in it, so two machines that begin the same number never write the same object. Beginning a number again with the same size, SHA-256, epoch, `base` and `more` returns the upload already begun, with a new URL. Beginning it with anything different replaces the begun segment and leaves the earlier object for the sweep. A number below one more than the last committed, or above it, gets `409 version_conflict`, and so does a number already committed. Commit succeeds for the upload the segment item names and only while the number is still one more than the last committed, so one of two machines wins a number and the other gets `409 version_conflict`.

Only the machine the session record names in `home` uploads segments. A machine reads the session record before it begins a base, and a machine that loses a number reads it again before it does anything else. When `home` names another machine, it stops uploading, keeps its local copy and marks the session as moved. When `home` is still itself, it goes on from the server's listing.

A home machine can find committed segments above its head that it did not write, left by a machine that had not yet learned it was no longer the home. The server cannot read the head and so cannot tell them from the home's own. The home machine uploads a base as its next segments, which removes them. An old home can also commit a base before it reads the record, which deletes the new home's segments on the server; the new home then finds a listing that does not match its head and uploads a base from its own copy.

Every upload begun has an `UPLOAD` item of its own, due a day after it was begun, which names its object, the segment or asset it was begun for, and when its URL was last issued. Beginning the same upload again issues a new URL and moves it a day on. An upload replaced, or an asset deleted, makes its item due once its last URL is dead, 16 minutes after that URL was issued: the URL's 15 minutes and a minute for a PUT under way. S3 checks a URL's expiry when a PUT starts, not when it ends, so an object can still arrive after that; the account's daily search for unnamed objects finds it (see [The sweep](#the-sweep)). A commit deletes it, so the sweep finds an `UPLOAD` item only for an upload that was never committed, was replaced, or belonged to something removed since, and deletes that object, the segment or asset item if it is still begun with that upload, and then the `UPLOAD` item.

A removed transcript starts again at segment 1. Its item stays, in a new life of the transcript, and its earlier segments are left to the sweep; committing the first segment of the new life puts a `transcript` change with `removed` false on the feed.

### The limit

Ciphertext of committed segments counts towards 1 GB per account. Assets have a limit of their own and are not part of it. When a commit takes an account over it, the API removes whole sessions' transcripts, the least recently uploaded first, never the one being committed, until the account is under it, and marks each removed transcript with the time. Each removal puts a `transcript` change on the feed, and other machines show such a session as removed from the account at that time. A single session larger than the limit is refused with `413 quota_exceeded`. After a removal the commit reads the usage again and removes more while commits at the same time keep the account over, for at most eight rounds; what is still over then is left to the next commit.

The API finds the transcripts to remove in the `sweep` index, where an account's transcripts that are not removed are kept in the order of their last upload (see [The account table](#the-account-table)). It reads them from the least recently uploaded a page at a time, and only until it has enough, so what it reads is what it can remove. A removed transcript leaves the index but keeps its item even once its segments are gone, because reading the transcript answers when it was removed, and its life numbers the segments of the next one.

The least recently uploaded is, in practice, the session least recently worked in, which is what "oldest" means to the person: a session uploads when a turn ends, so its last upload is its last activity on a syncing machine. Ordering by upload also needs nothing the server cannot see, where a session's start time is inside its encrypted record.

Usage is kept as counters on the account, changed only by conditional updates in the same transaction as the change they count: a commit adds the segment's size on the condition that the segment is still begun, and a removal subtracts a transcript's bytes on the condition that the transcript item is still there and not yet removed. Two commits at once both add, and whichever runs the removal afterwards sees the sum; a removal that loses its condition was done by another request and is skipped.

The user can set a retention in days; the sweep removes transcripts last uploaded longer ago than that. A session can be kept local only, which is a setting on the machine; its transcript is never uploaded. The user can remove one session's transcript or all those older than a date. A removal counts as a write against the hourly limit, once per request however many transcripts it removes.

Segments older than 30 days and larger than 128 KiB move to S3 Standard-IA.

### Resuming

Chord downloads the segments through presigned GET URLs, checks each against its SHA-256 and the whole against the head in the session record, decrypts and replays them into the harness's folder for the project on this machine, and starts the harness to resume.

Chord warns before resuming, and offers what it can, when:

- the harness on this machine is older than the one the session last ran under. It says which version the session needs and offers to resume anyway;
- the transcript does not match the head, or was removed from the account. It offers to resume from the segments that do verify, when there are any from a base on, and otherwise to start a new session from the notes and the last exchanges;
- the checkout differs, as described in [Projects and sessions](#projects-and-sessions).

It refuses only what it cannot do at all: a session whose harness is not installed, or whose harness account is not on this machine.

## Assets

Background images are assets: encrypted, at least a byte and at most 8 MiB, at most 32 per account, which is 256 MiB at most, uploaded and downloaded by presigned URL like segments. They are counted on their own and not against the transcripts' 1 GB. A `look` record refers to them by asset id. They are never removed to make room; past the count or the bytes, a new asset is refused with `413 quota_exceeded`, at begin and again at commit. An asset is begun again in the same way as a segment, and once committed it never changes: beginning a committed asset gets `409 version_conflict`, and a changed background is a new asset. Beginning one draws on the same 240 an hour as beginning a segment. A begin counts once the request is well formed and within the size limit, before it is checked against what the account holds, so one refused with `409 version_conflict` counts too, as a record write refused for its version does. `DELETE /v1/assets/<id>` deletes a begun or committed asset, answers 204, counts as a write, and leaves the object to the sweep. `GET /v1/assets` lists committed assets only.

## Exporting your data

Export is done by the machine, which is the only place the data can be read. Chord writes a zip to the Downloads folder with the settings as JSON and the notes and transcripts as Markdown, from its own decrypted copies. Transcripts this machine does not hold are fetched and decrypted through the ordinary download endpoints as the export runs. A transcript that was removed from the account and is on no copy this machine has is listed in the export as missing, with the session's title and when it was removed.

The server has no export endpoint and needs none: everything it holds for an account is reachable through the endpoints a machine already uses, and none of it is readable without the machine. What the server knows about an account in clear is listed under [Threats](#the-server). The export includes all of it that the endpoints return: the account with its usage and settings, the device list, the removal log, the kind, id, version, schema, size, write time and writing device of every record and kept version, and the sizes, segment counts and times of every transcript and asset. Eight things the server holds are returned by no endpoint a machine may use and are not in the export: the hash of the GitHub user id, the hourly rate counters, which live two hours, the marks of removed devices, which live 31 days, the requests to add a machine or a phone, `ticket_time`, when a phone last asked for a sign-in token, a phone's push registration, the notification events of the last 24 hours, and the count of them in the current minute and day. See the open questions.

## The relay

Every machine signed in to the account can open the others through a relay, so that a session on one machine is driven from another. The default relay is AWS IoT Core. It carries frames between the account's devices and never holds a key that opens them: every frame that carries content is sealed between two devices with keys from their device keys, and every device key is trusted only through a certificate that verifies against the ASPK the machine trusts, as for everything else.

Inside a session Chord speaks its own protocol between the device that opens the session and the device it opens, the JSON lines it speaks over any connection, with methods, events and resuming as they are there. The relay changes none of it and this document does not describe it. What follows is what a device sends to the relay and to other devices through it.

Nothing in the connection, the topics, the authorizer or the frames depends on the device being a desktop. A phone or a browser with a device certificate is a device like any other: it connects with MQTT over WebSockets, the form a browser can open, opens other machines and is never opened itself, so it never sets bit 0 of its `here`.

### The connection

A device connects to `relay.<domain>` on port 443 over MQTT 5 on TLS 1.3, with the ALPN protocol `mqtt`. Where a network does not pass ALPN, it connects with MQTT 5 over WebSockets on port 443, at the path `/mqtt`, with the same CONNECT. `relay.<domain>` is an IoT domain configuration whose default authorizer is the relay's, with overriding it turned off, so no request names an authorizer and no token goes in a URL. Where to connect comes from `GET /v1/relay`, never from a value built into Chord.

The CONNECT carries:

| Field | Value |
|---|---|
| client id | the device id, as in the token's `did` |
| user name | `?v=<Chord version>`; other query parameters are ignored |
| password | the relay ticket alone when supplied, otherwise the access token |
| Clean Start | 1, with a session expiry of 0: no session is kept on the broker, nothing is queued for a device that is away, and nothing is retained |
| keep-alive | 60 seconds |
| will | the device's `gone` frame (see [Presence](#presence)) on `chord/v1/<account>/all/<device>`, QoS 1, not retained |

Once connected, the device subscribes to `chord/v1/<account>/<device>/+` and `chord/v1/<account>/all/+`, both with a maximum QoS of 1, and publishes its `here`.

Before its first connection and each renewal Chord calls `GET /v1/relay` with its access token. It keeps the returned host and ticket in memory only, never on disk or in a log, and may reconnect with the same ticket until the ticket is due for renewal. A renewal always takes a new ticket. A refusal, a new sign-in or an answer other than `on` drops the ticket. A failed request, a 503 or a refused ticket gives no permission to fall back to an access token; only a successful `on` answer without a ticket does. On a stage without tickets it connects with at least ten minutes left on its access token, refreshing it first as needed.

IoT presents the original password at each policy refresh. [IoT sets the disconnect timer at CONNECT](https://docs.aws.amazon.com/iot/latest/developerguide/custom-auth-lambda.html). With a fresh ticket that gives 900 seconds. Refreshes requested every 300 seconds see 600 and 300 seconds left and cannot extend the timer. At expiry the check refuses. With under 300 seconds left at CONNECT, IoT’s minimum timer can outlast the credential by up to 299 seconds. Chord replaces the connection before the last 120 seconds, before minute 13 for a fresh ticket, measuring `exp - iat` on a monotonic clock from the start of the request. The new connection takes the client id over and the broker closes the old one. A sealed session belongs to the two devices and not to a connection, so it goes on across the change; a frame lost in the change is a gap like any other (see [Ordering and loss](#ordering-and-loss)).

A device reconnects after a dropped connection with a backoff that starts at one second, doubles to at most a minute, and is jittered by up to half, since the broker takes one connect a second per client id. On a refusal it refreshes its access token and calls `GET /v1/relay`. When that says `on`, it goes on with the backoff; when it says the relay is off, blocked or wants a newer Chord, it shows why and tries again only when the answer changes, which it reads again once an hour.

### Topics

```
chord/v1/<account>/<to device>/<from device>     a frame from one device to another
chord/v1/<account>/all/<from device>             a frame to every device of the account
chord/v1/<account>/all/server                    a nudge from the API to every device
chord/v1/<account>/<to device>/server            a hint from the API to one device
```

Ids are their 22 characters of base64url, which hold no `+`, `#` or `/`. The longest topic is 77 bytes, within IoT's 256 bytes and seven slashes. The last level says who sent the frame, and the broker enforces it through the policy below, so a device cannot publish as another device or as the API. `all` and `server` are not 22 characters long and so are never a device id. A device drops a frame on `all` whose last level is its own id, which the broker can deliver back to it.

### Relay tickets

A stage enables tickets with `relayTickets` after provisioning the SecureString `/chord-account/<stage>/relay/ticket`. The API, IoT authorizer and private check function read it. The stage release role provisions and rotates it. Its JSON holds `current` and optionally `previous`, each 32 independent random bytes encoded in standard base64. Only current signs. Each function caches the keys under the [check secret rules](#the-check-for-chords-own-relay). For rotation put the new key in `previous` for 15 minutes, swap the keys, then keep the old one for 30 minutes. This covers a full cache lifetime during an outage and the lifetime of the last ticket signed with the old key.

Without configuration the API omits tickets. When no usable keys remain, `GET /v1/relay` in state `on` returns the configuration without a ticket while tickets are optional. The device can use its access token. A CloudWatch alarm alerts operators on the first such response. When tickets are required the API returns HTTP 503 with `relay_unavailable` and `retry_after` of two seconds. The device retries discovery and never sends its access token to the broker in response to an error.

For a registered device passing [the API checks](#checking-a-token) with relay state `on`, the API signs an HS256 JWT carrying only `aud` (`chord-relay`), `sub`, `did`, the original `auth_time`, `iat` and `exp` exactly 900 seconds later. The API gateway accepts only the issuer’s RSA access tokens for the API audience. A leaked ticket grants no sync access.

Both brokers use independent fixed verifiers. Ticket verification uses only the stage secrets and requires the relay audience and valid ids. The issue time can be up to five seconds ahead of the checker’s clock. Expiry has no leeway. Access verification uses only the issuer’s RSA keys. Headers cannot supply keys or select algorithms. By default either proof suffices. The stage setting `requireRelayTickets` requires ticket proof for all accounts enrolled through `relayAccounts`, regardless of client version. Requiring tickets needs a nonzero relay minimum set to a ticket-capable release. Older devices receive `upgrade_required` and the IoT host, even when the switch selects Chord’s own relay. Both paths apply the same connection and account rules. The private relay enforces grant expiry locally and sends only the admitted identity and sign-in time for rechecks.

### The authorizer

The stage has a relay switch, disabled by default. With it disabled the destination is IoT Core and no switch read is made. With it enabled, `GET /v1/relay` for an eligible account and each admission or refresh read `RELAY` / `SWITCH` with strong consistency. Before the first write, a missing item selects IoT Core at revision zero. An operator’s choice of IoT Core holds until an operator selects Chord’s relay. Only an automatic move permits automatic return. Never delete the item. The relay ignores a revision below one it has already seen. A failed read or invalid destination or revision makes the relay unavailable. The API returns `500 internal` and admission fails. The response is never cached. The switch also selects whole accounts. Only enrolled accounts go to own. Other eligible accounts use IoT. Production requires the first ticket release as a separate setting matching the relay minimum, mandatory ticket issuance and an explicit enrolment. Both the writer and the three readers enforce the gate. A rollback makes an existing own selection ineffective. The monitor restores a manual IoT hold. When the switch is enabled, the API and the authorizer have read-only access to it through `GetItem`, limited to its keys, destination, revision and enrolment.

The IoT authorizer is a Lambda function built from the same program as the API and the sweep. It reads the account table with `dynamodb:GetItem`. With the switch enabled it also has `dynamodb:PutItem` limited to IoT grants. Each successful connection or refresh records the grant before returning permission. A failed write refuses the grant. Apart from the switch it reads only keys whose `pk` begins with `ACCOUNT#`. The attributes it can read there are `pk`, `sk`, `relay_blocked`, `signed_out_at` and `ttl`. IoT calls it at every connect and every refresh, and its event does not say which; the checks are the same for both. IoT gives it the password in base64, and it reads the token from that. It allows the connection only when:

1. the password is a valid [relay ticket](#relay-tickets), or access tokens are allowed and the token is an RS256 JWT that verifies against the issuer's key set, which the function reads once per instance and again for a `kid` it does not know, at most once a minute, without following redirects;
2. for an access token, `iss` is the issuer, `aud` is `chord-account-api`, `exp` has not passed, with no leeway, the scope holds `chord.sync`, and `sub` and `did` are ids, whichever client of the issuer the token was issued to;
3. the client id is the token's `did`;
4. the user name carries a Chord version, ordered as [Older and newer Chord](#older-and-newer-chord) orders versions, that is at least the relay's minimum, a value of configuration apart from the minimum Chord version for the API;
5. strongly consistent reads of `META`, `DEVICE#<did>` and `REVOKED#<did>`, so that a removal that has committed is seen at once, find the account, find `auth_time` not before `signed_out_at`, find no `REVOKED` item whose `ttl` has not passed, and find the device registered, as the API's own checks do (see [Checking a token](#checking-a-token));
6. the relay is on for the account: `relay_blocked` in `META` is absent or 0, and configuration has the relay on for every account or lists this one, and
7. the destination is IoT Core.

Allowed, it answers:

| Field | Value |
|---|---|
| `isAuthenticated` | `true` |
| `principalId` | the account id's 16 bytes and the device id's 16 bytes in lowercase hex, 64 characters, since IoT takes only `[a-zA-Z0-9]{1,128}` |
| `refreshAfterInSeconds` | 300 |
| `disconnectAfterInSeconds` | the seconds until `exp`, and at least 300, IoT's lowest |
| `policyDocuments` | the policy below |

Refused, it answers `{"isAuthenticated": false}`, which the device sees as MQTT's "not authorized" with no reason; `GET /v1/relay` says what it can. The function logs the reason it refused, and never an address, a token or the value of a claim. IoT's own logging is off for the AWS account and region, since its logs carry client addresses.

The policy for account `A` and device `D`, in the AWS account and region the relay runs in:

| Action | Resource |
|---|---|
| `iot:Connect` | `client/D` |
| `iot:Publish` | `topic/chord/v1/A/*/D` |
| `iot:Subscribe` | `topicfilter/chord/v1/A/D/+`, `topicfilter/chord/v1/A/all/+` |
| `iot:Receive` | `topic/chord/v1/A/D/*`, `topic/chord/v1/A/all/*` |

IoT refuses a publish or a subscription outside it with the reason "not authorized" and keeps the connection open. The refresh every 300 seconds is what takes a removal, a sign-out everywhere or a block to a connection that was not closed otherwise. IoT's first refresh comes between 300 and 570 seconds after the connect and then about every 300 seconds, so a connection that nothing else closes is closed within about ten minutes; see [Removal](#removal).

### The check for Chord’s own relay

A stage with the relay switch enabled has a separate Lambda function built from the API program. The check has a separate setting to reserve ten executions, on by default for production and off on dev. Without it the check shares the regional pool. Its role can write its own log, make the same table reads as the IoT authorizer and read the optional ticket parameter and a Parameter Store SecureString, `/chord-account/<stage>/relay/check`. The stage supplies a JSON object with `current` and an optional `previous`, each a secret of at least 32 bytes. Each instance refreshes the digests after a minute. A parameter read has 1.5 seconds without a usable cached value and 400 ms for a refresh. After a failure the function retries on the first request at least two seconds later. It can use the last good digests for up to 15 minutes from the successful read. A removed secret can still work for that long during an outage. Without usable digests the function returns HTTP 503.

The relay posts JSON to the HTTPS function URL without following redirects. The function checks `X-Relay-Secret` against both digests in constant time before parsing the body. Unknown fields are ignored. The request limit is 16 KiB. JSON escaping can expand a CONNECT byte to six bytes. The function recognises admissions up to 97 KiB to return a null grant for an oversized request without checking the password. A bad secret costs no table reads. Each valid request reads the switch once, even an empty recheck. Each table read has 500 ms. An unreadable switch makes the whole request unavailable. The function logs fixed reasons and service error codes without addresses, credentials, claims or ids. Each successful response gives the revision from that read. A destination of IoT refuses every device.

* `admit` takes the raw CONNECT password, device id and version. It applies the [authorizer checks](#the-authorizer) with the destination set to Chord’s own relay. The grant holds the account id, sign-in time and expiry in Unix seconds. A refusal gives a null grant without a reason. An unavailable check gives HTTP 503.
* `recheck` takes up to 100 account id, device id and sign-in time triples. The function repeats the rollout and account checks for up to ten entries at once, with three parallel strong reads per eligible entry. It returns the minimum version for the relay to apply and one decision per entry in request order. True allows and false refuses. A completed read proving refusal takes precedence over a failed read. An undecided entry gets null, including one still pending after two seconds. Only true extends authorization.

### Commands to Chord’s own relay

On a stage with Chord’s own relay enabled, the API sends disconnections and eligible hints to both relays in parallel, whichever destination the switch selects. Hints share one second. Disconnections have three seconds, including IoT’s retries. Chord’s relay gets two attempts of up to 1.4 seconds each with 100 ms between them. The limits include reading the command secret. The API waits at most three seconds for all relay calls from one write.

After three consecutive hint timeouts an API instance skips hints to Chord’s relay for ten seconds. It continues sending disconnections and IoT hints. Devices catch up by reading the feed or mailbox. A failed call leaves the write committed. The log records the relay, operation and failure category without device or account ids.

The API and block workflow can read the stage’s Parameter Store SecureString `/chord-account/<stage>/relay/command`. It holds a JSON object with a `current` secret of at least 32 printable ASCII characters without spaces. The API uses the [check secret cache rules](#the-check-for-chords-own-relay) with a 400 ms limit on every command secret read, including the first. A disconnection with no usable secret retries the read even during the two-second wait. To rotate the secret, first configure the relay to accept both values, then update `current` in Parameter Store. Keep the old value on the relay for at least a minute after that update. During a Parameter Store outage, allow up to 15 minutes for cached copies to expire.

This secret is independent of the check secret. Send it only in `X-Relay-Secret` on an HTTPS POST to `https://link-1.<domain>:8443/command`, with certificate verification enabled and redirects disabled.

Each JSON body names the account in `account`. An `op` of `end` takes up to 24 device ids in `devices`. An `op` of `hint` takes either the feed `position` for all devices or one `device` for a mail hint. The relay builds the frame and topic. HTTP 200 confirms success. No response body or secret goes into logs.

### Dev load measurements

The dev load run requires both relay eligibility and the switch selection for Chord’s own relay to cover every account. The dev stack publishes the deployment commit when the load project is enabled. The runner requires that commit to match the dispatch before starting the worker. The runner and worker read the switch with strong consistency. The run uses up to 1,000 synthetic accounts. Each id has the 14 ASCII bytes `chord-load-dev` and a two-byte big-endian index from zero. The two device ids use `load-device-v1` and their own indices. There is no GitHub link. The worker creates only `META` and `DEVICE` items with an additional `syntheticRelayLoad` run marker and a 28-hour `ttl`. The active worker may replace rows marked by an interrupted load run. It refuses to overwrite an unmarked item and deletes only items with its own marker. Each admission goes through ordinary discovery and the stage’s credential and registration checks.

Only dev installs the statistics credential. Without it the command listener refuses statistics requests. On dev, `GET /stats` requires a separate read-only secret in `X-Relay-Secret`. The stage stores it in the SecureString `/chord-account/dev/relay/stats`. It cannot authorize commands or checks. The response forbids caching and contains only the installed commit, elapsed milliseconds since the first sample, host network byte counters excluding loopback, service memory, open sessions, charged queue bytes and cumulative recheck attempts, failures, entries and elapsed milliseconds. See [measurement limits](own-relay.md#measuring-on-dev).

### Frames

Every MQTT payload is one frame:

```
version (u8, 1) || kind (u8) || session id (16 bytes) || counter (u64) || body
```

The header is the first 26 bytes. A frame is at most 122,880 bytes (120 KiB), within IoT's 128 KB.

| Kind | Name | Sent to | Session id | Counter | Body | QoS |
|---|---|---|---|---|---|---|
| 1 | `here` | `all`, or one device | zero | the connection's number | signed; see [Presence](#presence) | 1 |
| 2 | `open` | the host | the session's | 0 | signed; see [The handshake](#the-handshake) | 1 |
| 3 | `accept` | the client | the session's | 0 | signed | 1 |
| 4 | `data` | the other side | the session's | from 1 | sealed records; see [Sealing](#sealing) | 0 |
| 5 | `close` | the other side | the session's | from 1, or 0 before the keys | sealed, or a refusal; see [Closing a session](#closing-a-session) | 0 |
| 6 | `gone` | `all`, as the will | zero | the connection's number | empty | 1 |
| 7 | `feed` | `all`, from the API | zero | the feed position | empty | 0 |
| 8 | `mail` | one computer, from the API | zero | 0 | empty; see [Telling the computer](#telling-the-computer) | 0 |

`data` and `close` go at QoS 0, since an acknowledgement for each would add 50 to 65 ms to every keystroke's round trip, and a lost frame is handled as [Ordering and loss](#ordering-and-loss) describes. The frames that set things up go at QoS 1. A device drops a frame whose version or kind it does not know, a frame of kind 4 or 5 from a session it does not hold, and a frame that does not parse, without a word.

A **connection's number** is the time the device connected, in milliseconds since the Unix epoch, made one higher than the device's previous number when it is not already higher. A device keeps its last number with its device keys.

### Presence

**`here`** says that a device is connected, and what it is:

```
flags (u8) || frames oldest (u8) || frames newest (u8) || protocol oldest (u32) || protocol newest (u32) || lp(Chord version) || time (u64) || removals seq (u32) || removals head (32) || Ed25519 signature (64) || ML-DSA-65 signature (3,309)
```

Bit 0 of `flags` is set when the device lets itself be opened, and bit 1 when it asks every other device to answer; the other bits are 0 and are ignored. The frames range is the frame versions the device reads, both 1 while 1 is the only version; the protocol range is that of Chord's own protocol; and the removals seq and head are those of the log the device holds (see [Signed removals](#signed-removals)). The device signs, with both halves of its DSK:

```
lp("chord relay here v1") || lp(account id) || lp(device id) || connection number (u64) || flags || frames oldest || frames newest || protocol oldest || protocol newest || lp(Chord version) || time || removals seq || removals head
```

A device publishes a `here` to `all` each time it connects, and again whenever its flags change. Bit 1 is set on every connection but one made to renew the token while the connection before it was still open, since a device that was away has missed the `here` of every device that connected meanwhile. Every device answers a `here` with bit 1 set by publishing its own, with bit 1 clear, to the asking device alone. A receiver takes a `here` only from a device whose certificate verifies, which the device list it last read still shows, and which it holds no removal of, and only when the time is within two minutes of its own clock; it ignores one whose connection number is below the last it took from that device. Beyond what the device list shows the server, a `here` tells it whether the device lets itself be opened and which versions it speaks; see [The server](#the-server). A device's name is never in it: a machine shows names from the device list, which it decrypts.

**`gone`** is the device's will: the header alone, with the connection's number as its counter, which the broker publishes when the connection ends without a DISCONNECT, including when another connection takes the client id over. A receiver marks the device away when the counter is not below the number of the last `here` it took from it. It is not signed, since the broker publishes it, and the topic's last level, which the broker enforces, says whose it is. A `gone` closes no session: a session ends by its own rules.

A device that closes its connection on purpose, on quitting or signing out, sends DISCONNECT with the reason code 0x04, "disconnect with will message", so that the others learn at once.

### Nudges from the API

After a write with a change of type `pairing`, `device` or `keys` commits, the API publishes one `feed` frame, the header alone with the new feed position as its counter, to `chord/v1/<account>/all/server`, when the relay is on for the account and the account is not blocked from it. A device whose feed position is below the counter reads the feed, at most once a second. A nudge is a hint and nothing more: it is not signed, it carries nothing the device acts on but the read, the request that made the change waits at most a second for it, and a publish that fails is logged without an id and left, since the device reads the feed on its timer anyway. This is what lets a machine connected to the relay see a pairing at once without polling, and a host see a removal at once.

### The handshake

A session runs between a client, the device that opens it, and a host, the device it opens. Each has a counter per direction, and its keys come from a signed key exchange with an ephemeral X-Wing key, so a session's keys cannot be recovered from the device keys later.

1. The client C chooses a session id `s`, 16 random bytes, generates an ephemeral X-Wing key pair `e`, and encapsulates to the DXK in the host H's certificate, which it has verified, giving the shared secret `ss1` and the ciphertext `ct1`. It sends `open` to H:

   ```
   time (u64) || purpose (u8) || protocol oldest (u32) || protocol newest (u32) || e public (1,216) || ct1 (1,120) || Ed25519 signature (64) || ML-DSA-65 signature (3,309)
   ```

   signed with both halves of C's DSK over

   ```
   lp("chord relay open v1") || lp(account id) || lp(C) || lp(H) || lp(s) || time || purpose || protocol oldest || protocol newest || e public || ct1
   ```

   An `open` is 5,752 bytes with its header. `purpose` is 1 for a session of Chord's protocol and 2 for a check (see [Checking a record against another machine](#checking-a-record-against-another-machine)); the protocol range is that of the purpose.

2. H takes C from the topic's last level. It verifies C's certificate against the ASPK it trusts, refuses C when it is not allowed (below), checks both signatures, refuses a `time` more than two minutes from its own clock and a session id it has seen from C in the last four minutes, decapsulates `ct1` with its DXK, and encapsulates to `e`, giving `ss2` and `ct2`. It answers `accept`:

   ```
   ct2 (1,120) || protocol oldest (u32) || protocol newest (u32) || lp(Chord version) || Ed25519 signature (64) || ML-DSA-65 signature (3,309)
   ```

   signed with both halves of H's DSK over

   ```
   lp("chord relay accept v1") || SHA-256(the open's signed bytes) || ct2 || protocol oldest || protocol newest || lp(Chord version)
   ```

3. C checks the signatures with the DSK in the certificate it verified, and decapsulates `ct2` with `e`, which it then throws away. Both derive 64 bytes:

   ```
   HKDF-SHA256(ikm = ss1 || ss2, salt = s, info = "chord relay v1 keys" || SHA-256(the open's signed bytes || the accept's signed bytes))
   ```

   The first 32 bytes are the key from C to H, and the last 32 the key from H to C.

A client that has no `accept` ten seconds after its `open` gives the session up. The host sends no `data` until the client's first `data` has arrived and opened, since a `data` frame sent at QoS 0 can overtake the `accept` sent at QoS 1. Until then it holds what it would send, at most 800 frames and 4,096,000 bytes of records, ten seconds of a connection's pace (see [Batching and pace](#batching-and-pace)), and closes the session with reason 5 rather than hold more. A session is known to each side by the other device and the session id together. The ranges in the handshake are for the client to show what it is talking to; the two sides agree on a protocol inside the session, as Chord does over any connection.

**Who may open whom.** A host takes a session from a device of its own account whose certificate verifies against the ASPK the host trusts, which the device list the host last read still shows, which no removal statement the host holds names, and which the host has not removed itself. For purpose 1 the host must also let itself be opened, which is the person's choice on the machine; every device takes purpose 2. A host learns of a removal from the change feed, which a nudge prompts, and closes that device's sessions at once. A client opens a session, of either purpose, only to a device whose certificate verifies, which the device list it last read still shows, which no removal statement it holds names, and which it has not removed itself, so that what a person types never goes to a removed machine. A new account key changes the ASPK and the certificates but not the DSK or the DXK, so open sessions go on, and a new handshake uses the new certificates, verified through the chain of rotation statements.

### Sealing

A `data` frame's body is the sealed plaintext, and a sealed `close` the same. The cipher is ChaCha20-Poly1305 (RFC 8439) with the key of the direction, the 12-byte nonce four zero bytes followed by the frame's counter, and as associated data:

```
lp("chord relay data v1") || lp(account id) || lp(from device) || lp(to device) || the frame's header (26 bytes)
```

The body is the ciphertext followed by the 16-byte tag. Under one key a counter is never used twice: a session ends when a direction reaches 2^32 frames or when it is a day old, and the client opens another. A receiver opens a frame before it holds, delivers or counts it. A frame whose tag does not verify is dropped without a word, and its counter is not taken, so a frame someone else sent cannot keep out the one it imitates.

The plaintext of a `data` frame is a byte saying how the rest is written, then the records:

```
compression (u8: 0 none, 1 zstd) || records, or one zstd frame of them
```

The records of one frame are at most 1 MiB before compression, and a receiver that decompresses more than that closes the session. A receiver decompresses with a window of at most 2 MiB, the most zstd uses at level 3, and closes the session with reason 9 on a zstd frame that declares a larger one, since a decoder sets aside the window a frame declares before it decodes anything. A sender compresses the records with zstd at level 3 when they are more than 512 bytes, and sends the compressed form when it makes the sealed frame fewer 5,120-byte units than the plain form would; otherwise it sends them plain. Compression comes before sealing, since sealed bytes do not compress. A frame whose plain form is one unit cannot be made fewer, so the frames of typing and of most streamed output go plain, and compression applies to bulk: file reads, diffs and a terminal printing fast. Each frame's records are compressed on their own, never with another frame's. A compressed frame's exact size shows how well its records compressed; see [The server](#the-server).

Each record is `type (u8) || length (u32) || bytes`:

| Type | Holds |
|---|---|
| 1 | one line of Chord's protocol, UTF-8 JSON, without its newline |
| 2 | a terminal's output: `lp(terminal id) || offset (u64) || bytes`, sent as raw bytes rather than as base64 inside a JSON line; the receiver makes it into the line it stands for |
| 3 | a part of a record too large for one frame; the next part follows |
| 4 | the last part of such a record |
| 5 | an ask or offer for a direct connection |

Type 5 goes through ordinary packing after both greetings list `directPath` and `frameRepair`. Its body is at most 512 bytes. It starts with version 1 and a kind, one byte each, then a 16-byte ask id. Kind 1 asks. Kind 2 offers and adds a 16-byte link id, a 32-byte secret, a 32-byte Ed25519 public key without DER and a big-endian two-byte lifetime of 1 to 15 seconds.

Both kinds end with a one-byte address count and that many entries. Each entry has a type byte, a length byte and that many value bytes. Type 1 holds four private IPv4 address bytes and a big-endian two-byte TCP port, zero for an ask and at least 1024 for an offer. This version sends one entry. A reader skips other address types by length, requires exactly one type 1 entry and drops an unreadable body or an unknown version or kind without ending the session.

A record too large for the frame it would go in is written whole, type and length included, and cut into parts, each sent as a type 3 record but the last, which is type 4, in consecutive frames and with nothing between them. The receiver joins the parts and reads the result as one record. A record is at most 16 MiB, its type and length included, and a receiver closes the session on a larger one. A receiver skips a record of a type it does not know. It closes the session with reason 9 when an opened frame does not read: a compression byte other than 0 or 1, a zstd frame that does not decode, a record whose length runs past the end of the records, or a part followed by anything other than the next part.

The plaintext of a sealed `close` is its reason, one byte.

### Batching and pace

IoT meters messages in 5 KB units, and nearly every frame of live use is one unit, so what a session costs is the number of its frames. A sender therefore gathers records into frames.

A record is streamed when it is type 2, or type 1 holding an event rather than a request or an answer. A sender sends a frame at once when it holds a record that is not streamed, or when a streamed record arrives and the session sent no frame in the last 100 ms. Otherwise it gathers the streamed records until 100 ms have passed since its last frame, or until they fill a frame, and sends them together. A keystroke is a request, and the first output after a quiet spell, such as its echo, goes at once, so batching adds nothing to typing.

Each connection keeps under 80 publishes a second and 409,600 bytes a second, below IoT's 100 and 512 KB a second, which IoT enforces by slowing the sender down. A sender that would pass either waits. The host already holds a terminal's output back from a client that is behind and sends the rest from its buffer, so a terminal printing fast skips ahead rather than queueing.

### Ordering and loss

IoT does not keep publishes in order, and can deliver one twice. Each direction of a session counts its frames from 1. The receiver:

- delivers frames in counter order;
- drops a frame whose counter it has delivered or holds, without a word, which also refuses a replay;
- holds a frame that arrives early, up to 256 frames or two seconds, and delivers once the gap before it fills;
- closes the session when a gap does not fill in two seconds.

A device keeps at most 800 frames and 4,096,000 bytes that it has received and not yet read, ten seconds of a connection's pace, whichever sessions they belong to. It drops a frame that arrives beyond that, as if IoT had lost it, so the session the frame belongs to closes when its gap does not fill.

A session closed this way is a dropped connection as far as Chord's protocol is concerned. The client opens a new session with a new handshake and resumes as it does after any dropped connection, and the host sends what was missed. There is no retransmission below that.

### Closing a session

A `close` ends the session, and both sides drop its keys. Sealed, with a counter in the direction's sequence, it carries one of these reasons; a reason a device does not know reads as 1:

| Reason | Means |
|---|---|
| 1 | done |
| 2 | not allowed: the device may not open this host, or no longer may |
| 3 | the handshake failed |
| 4 | a gap did not fill |
| 5 | a record, a frame or its decompressed records were too large, or a host held more for the client than it may |
| 6 | the session reached its frames or its day |
| 7 | the host's Chord is quitting |
| 8 | the device was removed |
| 9 | a frame's records could not be read |

Before the keys exist a host refuses an `open` with a `close` whose counter is 0 and whose body is the reason in clear, 2 or 3. It is not authenticated, since a server that can drop the `accept` can stop a handshake anyway, so a client reads it as advice and shows it without acting on it beyond giving the session up. A device that holds the session's keys drops a `close` whose counter is 0.

### Removal

When a device is removed, by any of the ways [Signing out](#signing-out), [The next machine](#the-next-machine) and [A new account key](#a-new-account-key) describe, by a reset or by deleting the account, four things end its use of the relay, the fastest first:

1. The API, once the removal commits, calls IoT's `DeleteConnection` for the device's client id, but only when the removal deleted the device's `DEVICE` item: a client id is the bare device id, so a statement taken for a device no longer registered (see [Signed removals](#signed-removals)) ends no connection. The device sees its connection close within a second, and its next connect is refused at step 5 of the authorizer. A call that fails is logged by its kind and its code, without the device, and left to the next two.
2. Hosts read the change on the feed, which a nudge prompts, and close the device's sessions with reason 8 and refuse new ones. A host that holds the device's signed removal does so whatever the device list says.
3. The authorizer refuses it at the connection's next refresh, within about ten minutes.
4. Its tokens stop working at the API at once and its refresh token at the next refresh, as for any removal.

On Chord’s own relay, a missed disconnection takes effect at the next recheck, within about a minute. When the check is unavailable the relay closes the connection five minutes after the last successful check or at credential expiry, whichever comes first.

A machine that signs in again is a new device with new keys. Blocking an account, below, ends its connections in the same way.

### Checking a record against another machine

A server can show a machine an older version of a record that the machine has never held, and the machine cannot tell it is old (see [Rollback on a new machine](#open-questions)). For the kinds that wait for approval, a machine asks another of the account's machines over the relay before it shows the approval.

Before it shows a record of a kind that waits for approval, for an id it has never held, a machine opens a session of purpose 2 to a device that sent a `here` and whose certificate verifies, and sends one type 1 record:

```json
{"check": 1, "records": [{"kind": "agent", "id": "4f2c..."}]}
```

with at most 100 records. The other machine answers with one type 1 record:

```json
{"check": 1, "records": [{"kind": "agent", "id": "4f2c...", "version": 7, "deleted": false}]}
```

where `version` is the highest version of the record the machine has read from the account, applied or waiting for approval, 0 when it syncs the kind and holds no such record, and absent when it does not sync the kind; then it closes the session with reason 1. Where the other machine holds a higher version, the asking machine reads the record again, and when it is given the older version still, it says that the server is serving an older version than another machine holds, and does not offer to approve it. When no device answers in ten seconds, or none is connected, it shows the approval with a line saying that it could not check the version against another machine. A session record is checked the same way before resuming a session the machine has never held, since its transcript head is only as fresh as the record.

### Limits and cost

| What | Limit |
|---|---|
| a frame | 122,880 bytes |
| a data frame's records before compression | 1 MiB |
| a record | 16 MiB |
| publishes, per connection | 80 a second |
| bytes published, per connection | 409,600 a second |
| frames held for reordering | 256, for at most 2 seconds |
| a session | 2^32 frames in a direction, or a day |
| a handshake's time | within 2 minutes of the host's clock |
| records in one check | 100 |

The broker enforces its own limits per connection: 100 publishes a second, 512 KB a second, a message of 128 KB, one connect a second per client id, and 100 unacknowledged QoS 1 messages each way. Nothing bounds an account as a whole, and the relay is free: there is no per-account cap. What stands against an account that costs too much:

- **`relay_blocked`** in an account's `META`, which the authorizer reads at every connect and refresh. A value other than an absent attribute, 0 or 1 is logged as malformed and counts as a block, for the authorizer and for `GET /v1/relay` alike, so a bad write fails closed on the relay and leaves the account's other requests alone. A workflow started by hand sets or clears the attribute. To block an account it writes the block first, then reads the registered devices and calls IoT’s `DeleteConnection` for each. On a stage with Chord’s own relay it also sends the [end command](#commands-to-chords-own-relay) in parallel. The workflow tries each batch up to three times. Clearing the block allows fresh admission. While it is set, `GET /v1/relay` answers `blocked`.
- **A budget** in AWS Budgets on the AWS account's IoT Core cost and the tagged relay check function and log group where enabled, a monthly amount set in configuration, which notifies the operators when the actual cost passes 80% of it and when the forecast passes all of it.
- **CloudWatch alarms** on IoT's `PublishIn.Success`, `PublishOut.Success` and `Connect.Success`, each at half of its AWS account quota, which in eu-north-1 is 2,000 publishes in, 2,000 out and 100 connects a second. A quota is raised when an alarm fires twice in a week, or before a launch is announced, since a raise takes days.

The authorizer reserves a concurrency of 10 when the deployment reserves concurrency. [The costs](costs.md#the-relay) give what the relay costs per user.

### Versions

- **Frames.** The version byte is 1. Kinds, record types, flags and reasons are added without changing it, since a device drops a kind, skips a record type, ignores a flag and reads a reason it does not know as 1. A change that an older Chord would misread gets a new frame version, which an older Chord drops; the device that sends it learns from the frames range in the other's `here` whether it reads it, and sends `here`, `gone`, `feed` and `mail` as version 1 frames for as long as a version 1 reader may be connected.
- **Labels.** Every signed and sealed byte string begins with a versioned label, `chord relay open v1` and its kin, and a changed form gets a new label, as elsewhere in this design.
- **Topics.** The topics are under `chord/v1/`. A change an older Chord cannot follow goes under `chord/v2/`, and the authorizer's policy grants both while both are in use, as the API keeps `/v1` beside a `/v2`.
- **The relay's minimum Chord version** is configuration of its own, so the relay can refuse a Chord too old for it without refusing that Chord sync. `GET /v1/relay` returns it.
- **The wire crate** holds `RelayConfig` and its state, the topics as functions, the frame header, the kinds, the `here` flags, the purposes, the compression byte, the record types and their framing, the reasons and the removal statement's form, pinned by tests like every other form in it. The sealing and the handshake are cryptography and are in Chord's core.

## Notifications

A phone can tell the person that a session waits for them while Chord on the phone is closed. The machine that runs the session decides that something waits, seals a short description of it and leaves it with the API. The service sends the event’s random id through Firebase Cloud Messaging (FCM) to Android phones. For iPhones it sends the same id with a fixed sentence through Apple Push Notification service (APNs). Each phone fetches the sealed description with its own token.

The service and the phone’s push provider learn that something happened and when. Neither is sent what, in which session or in which project. The service can still often tell the session from the timing of what else the machine sends; [The privacy contract](#the-privacy-contract) lists exactly what each of them gets and can work out.

### Events

An event is one moment at which a session waits for the person. The machine that runs the session, its host, is the only one that creates it. There are three kinds:

| Kind | The session |
|---|---|
| `question` | asked the person something |
| `permission` | asks to be allowed to do something |
| `finished` | ended a turn that the person started or answered |

An event belongs to one session. A `finished` event is about one turn that ended, and a `question` or a `permission` about one request, which is made while a turn runs. Its id is 16 random bytes drawn when it is created. The host seals the event once and writes the id and the sealed envelope to a store on its disk before it sends them. Every retry, also after a restart, sends those same bytes, so a lost answer makes no second event. Sealing again would draw a new nonce and give other bytes, which the API refuses under the same id. Beside the envelope the store holds what the host needs to know that the event has ended, and neither the title nor the line in clear. The envelope goes from the store when the API has answered, and the rest when the event has ended or expired. A new turn that ends and a new request are each a new event. Restoring a session, or marking it unread by hand, is not.

The host creates no event when:

- another session answers for the session, or the request was answered by a rule the person set. A request that a session passes on to the person is one event, at the conversation where the person answers it;
- nothing of the project's sessions leaves the machine, because the project is left out with "Nothing" or the machine's switch for the session list is off (see [What a machine syncs](#what-a-machine-syncs));
- no phone of the account wants it, by the choices each phone keeps (see [A phone's choices](#a-phones-choices));
- the [quiet rule](#the-quiet-rule) holds it back.

A host whose windows are all closed creates events in the same way, and so does `chord-remote`. A host that is off or asleep creates none.

An event is in one of three states, and moves only forward:

| State | Reached by | Means |
|---|---|---|
| `waiting` | creating it | nobody has seen it |
| `seen` | a phone, or the host for itself and for a device connected to it | the person was shown what waits, at a device they were at |
| `resolved` | the host | nothing waits any more: the request was answered or is gone, or the session went on |

The host marks events of every kind seen and resolved by the same rules, so how an event ends does not give its kind away by itself. [The quiet rule](#the-quiet-rule) says when the person is at a device. What the person has seen of a session moves forward in two ways that do not depend on each other:

- **By turn.** The host keeps the latest ended turn the person has seen, by the time it gave the turn itself. Seeing a turn marks the `finished` events of that turn and of the ones before it seen, and none after it. An earlier turn named later changes nothing.
- **By request.** Seeing a request marks the event of that request seen and no other. A turn that was seen says nothing of a request: one asked while a turn runs comes after the last turn that ended, and the person can have seen that turn and not the request.

A request's event is resolved when the request is answered or gone, which it is at the latest when its turn ends. A `finished` event is resolved when the session's next turn starts. Seeing the list of sessions, receiving a notification, or tapping one and not unlocking the app does not make an event seen.

### The quiet rule

No device claims an event, and no device is chosen to sound. An event is held back for one of the reasons below, or it wakes every phone of the account that has registered.

| Reason | Decided by | When |
|---|---|---|
| The computer is in use: its keyboard or pointer was used in the last three minutes | the host | before it creates the event |
| The person is at another device with the conversation open, and was shown there what waits | the host, from what that device reports | before it creates the event |
| The event was seen or resolved after it was created | the sender | before each send |
| The event was seen or resolved after the message left | the phone | when it fetches the event, which can be after iOS shows the fixed alert |
| The phone does not want events of this kind, machine or project | the phone | when it has opened the event |

The host knows when the computer was last used from the operating system's idle time. It keeps that to itself: neither the time nor the fact that an event was held back is sent to the service. A machine with no screen has no such time and is never in use. The rule is the same for every phone and has no switch.

**The person is at a device** when the conversation is visible in Chord there, Chord is unlocked and in front, and the device had input in the last three minutes. All three are needed, for holding an event back and for marking one seen:

| Device | In front | Input |
|---|---|---|
| a computer | the window that shows the conversation has the focus, and the computer is not locked | its keyboard or pointer, by the operating system's idle time. Where the system gives none, input to Chord's own window |
| a phone | Chord is on the screen, the screen is on and the app's lock is open | a touch in Chord |

A conversation that is only left open is not enough. A screen that never locks therefore stops holding events back three minutes after the person left it, and what happens after that wakes the phones. The other side of it is that someone who reads for longer than that without touching the device can be told of something in front of them.

A window of the host's own needs no rule of its own before an event is created, since the input it asks for already holds the event back by the first row of the table above. Once the event exists, the host marks it seen when the person is at such a window.

Another device tells the host with two messages of Chord's own protocol. They go from the device to the host and never to the service. Their shapes are part of that protocol and are described with it, in Chord's repository. What they have to carry is this:

| Message | Carries | Sent |
|---|---|---|
| the open report | the token of the session whose conversation is open, and whether it is open or closed | when the person comes to be at the device with the conversation open, every 10 seconds while that lasts, and once as closed when it ends |
| the seen report | the session's token, and what was shown of it: the time of the latest ended turn, as the host gave it, the id of each request, or both. A turn stands for itself and the turns before it and for no request, and a request for itself alone. It names no event, since the device knows of none and there may be none yet | when the person is at the device and an ended turn or a request is shown, also when it was shown before and they come back to it |

An open report runs out 30 seconds after the host received it, by the host's clock, so a device that lost its connection holds nothing back after that.

When something starts to wait and the computer is not in use, the host looks for an open report that has not run out, of the conversation in which the person answers. Without one it creates the event at once. With one it waits for the first of these, at most five seconds in all:

- a seen report that covers it, by naming the turn that ended or a later one for a `finished` event, or the request for a question or a permission: the event is held back;
- the last such open report is closed or runs out: the host creates the event;
- five seconds have passed: the host creates the event.

After the wait it does not ask the quiet rule again. The one thing that still keeps it from creating the event is that nothing waits any more, because the request was answered or the session went on. A seen report that comes after the event was created makes the host mark it seen at the service, under the event's id, which only the host and the phones know.

An event that was held back is never created later. When the person leaves the computer a minute after a turn ended, no phone tells them of that turn; the list of sessions shows it.

The service cannot check the host's part and does not try. A host that creates events it should have held back wakes phones that did not need waking, up to the [limits](#limits).

### The sealed event

What an event is about is one envelope under the newest epoch key the host holds, with the content key and the associated data that [The envelope](#the-envelope) gives for a notification. Its plaintext is the UTF-8 JSON below, a byte `0x80`, and zero bytes up to 4,051 bytes, which makes the envelope exactly 4,096 bytes.

Every envelope has the same size, so its size says nothing, and the API refuses any other size. The associated data binds it to its event and to the machine that created it, so the service cannot put one event's content under another's id or name another machine as its host.

The plaintext is:

| Field | Holds |
|---|---|
| `version` | 1 |
| `kind` | `question`, `permission` or `finished` |
| `host` | the host's device id |
| `project` | the id of the project's record |
| `session` | the session's token, at most 256 bytes |
| `conversation` | the token of the session where the person answers, at most 256 bytes, when that is another session; absent otherwise |
| `turn` | for `finished`, the turn that ended: its time by the host's clock, in milliseconds, as the host gives the session's last turn in Chord's own protocol. Absent for a question or a permission, whose turn has not ended and has no such time yet |
| `request` | the request's id on the host, at most 256 bytes, for a question or a permission; absent for `finished` |
| `title` | the session's title, at most 256 bytes. Always there, and empty for a session without one |
| `text` | for a question or a permission, one line saying what the request asks, at most 640 bytes. Absent for `finished`, which has no request, and when there is no line. Part of a longer line is cut; a transcript is never put here |
| `created`, `expires` | the host's time when it created the event, and 24 hours later |

The line is the field that tells the most, since it can quote a command, a path or a question. It is there only for an event about a request, and on these conditions:

- It is sealed in the event's envelope, under the epoch key as the rest of the event is, and is at most 640 bytes.
- It is removed, with the envelope, in the same write that marks the event seen or resolved, and is gone within 24 hours at most. The table it is in has no point-in-time recovery, no backup and no stream.
- The host puts it in no record, and so it is in neither the change feed nor the history. A transcript or the last exchanges that the person syncs can hold the same words, sealed, by the rules for those.
- The host leaves it out when no phone that wants the event has `text` on among [its choices](#a-phones-choices).

The host leaves control characters out of the text fields and cuts the title and the line at a character boundary. With every field at its limit the JSON still fits. The names of the machine and the project are not in it, since the phone has them from the device list and the project's record.

A reader takes `version` first. A field that is added is optional and leaves the version as it is. The version goes up only when a reader of the version before would misread the content, and a phone that finds a version or a kind it does not know treats the event as one it cannot read. [On the phone](#on-the-phone) says when that shows the generic notification and when it shows nothing.

Like a record, an event is not signed by the device that made it. Whoever holds the account key and a registered device can make one that opens. It can only ever open a conversation: the phone takes an event for a place to go and never for a permission, reads the request from the host itself after the tap, and answers it there.

### Registrations

A phone that has notifications on registers where messages for it go. There is one registration per phone, held in the phone's own device item, so registering again replaces it and it cannot outlive the device. It holds:

| Field | Holds |
|---|---|
| `provider` | `fcm` for Firebase Cloud Messaging or `apns` for Apple Push Notification service |
| `environment` | the Firebase project (`dev` or `production`) or the APNs service (`sandbox` or `production`) that issued the token |
| `address_version` | For `fcm`, 1 is a registration token and 2 is reserved for a Firebase installation id, which no sender takes. For `apns`, 1 is a device token |
| `address` | at most 1,024 bytes. An FCM address is opaque. An APNs address holds one or more bytes, each written as two ASCII hexadecimal digits in either case, without separators |

The phone takes the APNs environment from the signed app's [`aps-environment` entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/aps-environment). Development means `sandbox`. TestFlight uses `production` even for an app that talks to the dev stage. Apple issues [tokens of variable length](https://developer.apple.com/documentation/uikit/uiapplicationdelegate/application%28_%3Adidregisterforremotenotificationswithdevicetoken%3A%29) and takes [their bytes in hexadecimal](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns). The wire limit applies to the encoded address.

The API lists a stage’s Firebase project and each configured APNs environment independently. At startup it checks the metadata of each named Apple secret for a current version. An absent, empty, deleted or unreachable secret leaves that environment off. The API cannot read or validate the key. On subsequent invocations the instance rechecks unavailable secrets at most once a minute. It keeps each successful check until it stops. With no senders, notifications are off.

The API takes a registration only from a token issued to `chord-phone`, for the device the token names, and only for a provider, an environment and an address version it has a sender for, which it lists in `GET /v1/account`. Nothing in a request for an event names an address or a phone.

The phone registers when the person turns notifications on and the system allows them, each time the push library gives it a new address, at the app's start, and when `refresh_by` in the last answer has passed, 30 days after it last registered. Registering what is already held within a day of the last time changes nothing. After a day it moves the time of the last refresh and keeps the time the address was first registered, which is the `registered` of the answer. Another address begins both again. A registration not refreshed for 270 days is removed by the sender when it next meets it. FCM itself gives up an Android address after that long without use.

A phone removes its registration when the person turns notifications off, or when it finds that the system no longer allows them. The sender removes one when the provider confirms the address is no longer registered, on the condition that the whole registration still matches what it read. Any other refusal leaves it in place, since it can be about the message or the service and not the address.

A registration is neither a change in the feed nor a change to the devices version. No endpoint returns one, and the device list does not say which phones have one.

### The inbox

The API derives the account and the calling device from the token, as everywhere, and looks an event up in that account alone.

| Request | Who may call it | What it does |
|---|---|---|
| `PUT /v1/push/registration` | a phone, for itself | sets its registration |
| `DELETE /v1/push/registration` | a phone, for itself | removes it; removing none is no error |
| `POST /v1/notifications` | a computer: `chord-desktop` or `chord-remote` | creates an event, with the caller as its host |
| `GET /v1/notifications` | a phone | lists the account's events |
| `GET /v1/notifications/<id>` | a phone | reads one |
| `POST /v1/notifications/<id>/seen` | a phone, or the device that created the event | marks it seen |
| `POST /v1/notifications/<id>/resolve` | a computer: the one that created the event, or any for an id the account does not hold | marks it resolved |

A client that may not call an endpoint is answered `403 client_not_allowed`, and so is a client the API does not know, on all seven. An event that is not in the account, has expired, was created by a device that is no longer registered, or was created before a reset is one the account does not hold. Reading it or marking it seen is answered `404 not_found`, and so is a computer that marks seen or resolves an event another device created. A computer that is not the event's host has no way to learn its id, since only phones may read the inbox. It tells the host what the person has seen, as [The quiet rule](#the-quiet-rule) describes, and the host tells the service. A phone is never a host, so it may resolve nothing, whether or not the account holds the id.

**Creating.** The request holds the id and the envelope. The host is the token's `did`, and the creation time and the expiry, 24 hours later, are the API's; a host states none of them. The API checks that the envelope is 4,096 bytes and has the version byte `0x01`, and can check nothing else of it. The answer is the event without its envelope. The request does not say which phones to wake. If it ever does, it is in an optional list, and an API that does not know the list wakes every phone, as without it.

Creating is idempotent by the event's id. A request with the id, the host and the envelope of an event the API holds is answered as the event is now, creates nothing, wakes nobody and counts towards no limit. An event that was seen or resolved has no envelope to compare, so the id and the host decide. The same id with another host or envelope is refused with `400 bad_request`.

Two machines of one account can create events at the same moment. Each transaction is conditioned on the account's count as it was read, so one of them fails. The API then reads the event and the count again and tries again, after a pause that grows, up to eight times in all. An event is therefore never left out of the count. When the count read again has reached a limit the answer is `429 rate_limited`, and when the tries are used up it is `500 internal`, after which the host sends the event again as after no answer. A write that marks an event seen or resolved is tried again in the same way when the event changed since it was read.

A host sends an event it has no answer for again, the same bytes each time and waiting longer each time, until the API answers, the event is seen or resolved at the host, or an hour has passed. An event refused with `429 rate_limited`, `400 bad_request` or `404 not_found` is dropped and not sent later. A host that signs in again has a new device id, which the envelopes it kept are not bound to, so it drops them.

**Reading.** An event that is `waiting` carries its envelope. One that is `seen` or `resolved` does not, since the API removes the envelope in the write that moves the state. The listing holds every event of the last 24 hours in the order of their ids as the wire writes them, at most 200 a page, which is about 1.2 MB. `next` is there when there may be more, and is passed back as `after`. The API passes over events the account no longer holds, so a page can hold fewer than 200 or none and still carry `next`, and the event `next` names need not be in the page or still be there. The listing ends at the page without it. An `after` that is no id is refused with `400 bad_request`.

**Ending.** Marking an event seen or resolved takes no body and answers 204. A state never moves back: marking a `resolved` event seen, or an event the state it already has, writes nothing and answers 204. An ended event stays without its envelope until it expires, so a phone that shows it learns that it ended.

**Resolving an event the API may not hold.** A create whose answer was lost may have been taken, may have failed, or may still arrive. When such an event is seen or resolved at the host, the host sends no more creates for it and resolves it, and repeats that until it is answered or the event's 24 hours have passed. It does the same for an event it gave up creating after an hour. It resolves also when the event was only seen, since a resolve is the one call the API takes for an id it does not hold. The API then puts an ended event in its place: `resolved`, with the calling computer as its host, without an envelope, and with the API's own times. It answers 204 as for any resolve. A create that arrives later finds that event and is answered with it as `resolved`, which wakes nobody. The other way would be for the host to finish the create first and resolve after it, and that would wake the phones for something that no longer waits.

An ended event put this way counts towards the limits like one that was created. Past them the resolve is answered `429 rate_limited`, which also says that the API holds no event under the id, and the host tries again after `retry_after`. A resolve of an event the API holds is never refused by a limit. A create and a resolve that meet are settled by the condition that no event has the id: the one that fails on it reads the event again and is answered by what is there.

**The answers**, beside those any request can get:

| Request | Case | Answer |
|---|---|---|
| create | taken, or sent again with the same bytes | 201 with the event as it is now |
| create | its id was resolved first | 201 with the event as `resolved` |
| create | the envelope is shorter or longer than 4,096 bytes, or its first byte is not `0x01` | `400 bad_request`, as for every field of an exact length |
| create | the id is held with another host or envelope | `400 bad_request` |
| create | the account is past a limit | `429 rate_limited` |
| create, register | the state in `GET /v1/account` is `off` | `404 not_found`, as from a service without notifications. While it is `paused` both are taken |
| register | a provider, an environment or an address version the service has no sender for, whether the API knows the name or not, or an empty address | `400 bad_request`, and the registration the phone had stays |
| register | an address over 1,024 bytes | `413 too_large` |
| seen, resolve | the event is held and the caller may end it, whatever its state | 204 |
| seen | the account does not hold the id | `404 not_found` |
| resolve | the account does not hold the id | 204 as above, `429 rate_limited` past a limit, and `404 not_found` while the state is `off` |
| seen, resolve | a computer, for an event another device created | `404 not_found` |
| resolve | a phone, for any id | `403 client_not_allowed` |

Reading, ending and removing a registration work in every state, so that what was there when notifications went off can still end.

No event is in the change feed, which would keep its time for 90 days. An event that ends sends no message to the phones either. A phone withdraws the notifications of ended events when it next reads the listing: at each message, when the app is opened, and with its ordinary syncing.

### Waking the phones

The event and the intent to send are written together, and the sending happens after:

1. The transaction that creates an event puts the event and an `OUTBOX` item for it. It checks that the account is there and has had no reset since it was read, and that the host is still registered, and it counts the event. While the stop switch is on it puts no `OUTBOX` item.
2. Once it has committed, the API reads the account's devices, queues one message for each phone that has a registration, and deletes the `OUTBOX` item. A message holds the account id, the event id and the phone's device id.
3. An `OUTBOX` item still there after a minute, because the API stopped between the two, is handled in the same way by the [inbox worker](#the-inbox-worker). A phone can then be woken twice for one event. It shows an event id once, so the second message does nothing.
4. The sender, a function made from the API's program that the queue invokes, takes messages one at a time, at most five at once for the whole service. For each it reads the stop switch, the event's state, the account, the phone and the host. It drops the message without sending when the switch is on, the event is not `waiting` or was created more than 15 minutes ago, the account is gone or was reset since, either device is no longer registered, or the phone has no registration.
5. It checks the registration against the sender list and uses only the matching provider and environment. For Android it sends FCM the address, `data.id` with the event's id in base64url, the Android priority `HIGH`, and a time to live of what is left of the event's 15 minutes. There is no `notification` block, title, topic, collapse key or analytics label.

The messages are queued before the `OUTBOX` item is deleted, so no message is lost: whatever stops the API or the worker between the two leaves the item, and the next run of the worker queues them. Each handling of the item queues one message per phone, and an item is handled by the API once and by the worker at most once a minute until it is deleted. The worker deletes an item alone once its event is no longer `waiting` or is more than 15 minutes old, and the queue keeps a message 15 minutes at most, so the copies of a message are bounded by the event's 15 minutes. SQS may also deliver a message twice. Every copy is checked again before it is sent, and the phone shows an event once.

FCM is asked for high priority because ordinary messages wait while a phone sleeps. Android lowers the priority of an app that is often woken and shows nothing, which is why the host holds events back before it creates them and why an event that ends sends nothing.

For an iPhone the sender uses [Apple’s HTTP/2 interface](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns). Each environment has its own connection pool, topic-specific key and [ES256 provider token](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns). The sender reads the key from Secrets Manager when it needs a token. Each read has a five-second limit including retries. A timeout or temporary failure returns the message to the queue for another attempt within its lifetime. An unusable key or denied access pauses key reads for that environment on that instance for 20 minutes.

Instances round the issue time down to the same 20-minute boundary and replace a token once its issue time is 50 minutes old. That gives 30 to 50 minutes of use and keeps the token younger than Apple’s one-hour limit. Each new token starts a new connection pool. A 403 with `ExpiredProviderToken` or `InvalidProviderToken` discards the token. The sender reads the key again and retries once, at most once per environment and instance in 20 minutes.

The sender posts to `/3/device/<address>` at `api.sandbox.push.apple.com` for sandbox and `api.push.apple.com` for production. The topic is the app’s bundle id. The push type is `alert`, priority 10 for immediate attention. The expiry is the event’s creation time plus 900 seconds, in seconds since 1970. The collapse id is the event id, so retries of one alert can merge. The body holds only `aps.alert` with “A session needs you”, `aps.sound` with `default` and `id` with the event id in base64url.

[APNs accepts](https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns) a message with 200. A 410 with `Unregistered` or `ExpiredToken` ends a registration unless the phone refreshed it after Apple’s invalidation time. The sender waits on a 429 as for FCM and keeps the same provider token. Apple’s wait of 15 minutes after a server error leaves no time for another try. The sender counts it for the alarm and replaces the connection pool on `503 Shutdown` for the next message. A bad address, request, topic or key ends the attempt without removing the registration. A frozen Lambda instance cannot send keep-alive pings. After a timeout or connection failure without a response, the sender replaces the pool and makes one more attempt while the event has time left. A second failure goes back to the queue as for FCM. The phone can receive the message twice.

What FCM answers decides what happens to the message:

| Answer | The sender |
|---|---|
| accepted | is done. Whether the phone got it is not known, and the sender does not ask |
| the address is not registered | removes the registration, as [Registrations](#registrations) describes |
| 429, 500 or 503 | tries again no sooner than `Retry-After` says, or after 60 seconds for a 429 and 10 for the others, with a random part added and longer each time |
| no answer | tries again in the same way. The phone may get the message twice |
| any other refusal | counts it and is done |

The queue delivers a message to the sender at most five times. Each delivery can wake the phone only during the event’s first 15 minutes. Between tries the message is left on the queue, hidden for the wait. One that fails five times goes to a dead-letter queue, kept for a day, whose depth raises an alarm. The inbox is the record of an event. A phone that got no message finds the event in the listing.

The sender holds no Google key. It exchanges its AWS role for a Google access token that lives an hour and may only send messages, as [the push proof](push-proof.md) describes. Each stage that sends through FCM has a Firebase project of its own, owned by the company that runs the service, whose trust names that stage's sender role alone. A stage with neither provider has no queue or sender.

**The stop switch** stops every message to every phone. It is one item, set and cleared by a workflow started by hand, so it takes effect without a deployment. The API and the sender read it each time they need it. An absent item means that messages go out, and any value but 0 stops them, so a bad write stops them too. While it is on, events are created, read and ended as before, `GET /v1/account` says `paused`, and messages already queued are dropped. Nothing is sent for those events when the switch is cleared.

### On the phone

On an iPhone, iOS can show the fixed alert before Chord reads the event. An alert can remain visible after the event ends until the app opens. APNs can keep just one pending message for the app while the phone is offline. Expiration is best effort. The alert contains no details, even when the screen is unlocked.

**On Android** the message starts work on the phone that does not open the app or its lock. It renews the phone's access token as [A phone's tokens](#a-phones-tokens) describes, reads the event, reads the account's keys when the envelope's epoch is one it does not hold, opens the envelope in memory, and shows a notification. It can do nothing else: it returns nothing to the app's pages, marks nothing seen and answers nothing.

The phone shows an event only when its state is `waiting`, neither its `expires` nor the API's has passed, the host inside the envelope is the one the API names, that device's certificate verifies and no removal the phone holds names it, the phone's choices take the event, and it has not shown the id before. When the API answers that the event is not there or has ended, it shows nothing.

When it cannot reach the API in the time Android gives it, it knows nothing of the event, since the message holds an id alone. It then goes by its own choices:

- A phone that wants every kind, machine and project shows the generic notification, "A session needs you", with its sound, and puts the details in its place without a sound once it has them.
- A phone that has any kind, machine or project off shows nothing and makes no sound, because the event may be one it does not want. It tries again when it has a connection, while the event's 15 minutes last, and then shows the event if its choices take it. Android decides when the retry runs. A phone that lies unused is in Doze, which puts such work off, so the retry can come after the 15 minutes. It then shows nothing, and the person finds the event in the listing when they open the app.

An envelope that it fetched and cannot open, or whose version or kind it does not know, leaves it without the kind and the project but not without the machine, which the API's answer names. The phone shows nothing when that machine, any kind or any project is off, and the generic notification with its sound otherwise. Another machine being off does not keep it silent. It does not try such an event again. A tap on a generic notification opens the list of sessions.

**The lock screen shows "A session needs you" and no more**, whether or not the details were fetched. The notification is private to the system and its public version holds that text alone. With the phone unlocked the notification shows the kind, the title, the line, and the machine's and the project's names. There is no setting to show them on the lock screen. A phone with no screen lock shows the generic notification everywhere.

**The notification has one action, Open.** Nothing is answered or approved from it. Tapping it keeps the event's id until the app's lock is open, then opens the conversation in which the person answers, which shows the request as the host gives it at that moment.

Until the phone has been unlocked once after a restart its keys cannot be read. The work then waits for that unlock; the keys are not moved to storage that is open before it.

### A phone's choices

Each phone has a record of its own choices, of the kind `notifications`, whose id is the phone's device id. It is a record like any other: encrypted, merged by field, and read by every machine of the account. Its fields:

| Field | Holds | When absent |
|---|---|---|
| `on` | whether the phone wants notifications | off |
| `question`, `permission`, `finished` | whether it wants events of that kind | on |
| `machines` | the device ids of the machines that are off for it | none |
| `projects` | per machine, by device id, the ids of the projects that are off for it there | none |
| `text` | whether it wants the line that says what the session waits for | on |

A machine that is off silences all its projects, whose own choices are kept. A project is known by any of the ids its records have (see [Projects and sessions](#projects-and-sessions)). A machine that signs in again has a new device id, and with it starts as on.

A host reads these records to decide whether any phone wants an event, and takes only those whose id is a phone in the device list. When none of the phones that want it has `text` on, the host leaves the line out. When one has, the line is in the event, and a phone that has `text` off does not show it.

The choices are sealed, so the service cannot act on them: an event that one phone wants wakes every phone that has registered, and each of the others drops it without a sound once it has read it. [On the phone](#on-the-phone) says what they do when they cannot read it.

A phone applies a change of its own at once and writes it after. A host that has not read the change yet can still wake the phone, which then shows nothing. The record is written by the phone it belongs to, and by a machine that rewrites every record under a new account key, which is why the API does not limit who writes it. A machine that removes a phone deletes the phone's record.

The record is read by every machine whatever its switches say, since a host that did not read it would wake phones that want nothing. Whether the system allows Chord's notifications on the phone is not in it. It stays on the phone, which has no registration while they are not allowed.

### Keeping and deleting

| What | Kept |
|---|---|
| an envelope | until the event is seen or resolved, and at most 24 hours |
| the rest of an event | 24 hours from its creation |
| an `OUTBOX` item | until its messages are queued, at most about a minute |
| a queued message | at most 15 minutes |
| a message in the dead-letter queue | at most a day |
| the count of an account's events | until the UTC day it counts has ended |
| a registration | until the phone removes it, the phone is removed, the provider no longer knows it, or 270 days without a refresh |

Events are in a table of their own, without point-in-time recovery, so a deleted envelope is in no history of the table. A registration is in the account table, whose history keeps what was deleted for 35 days; see [The account table](#the-account-table).

An event past its expiry is absent to every read from that second, and the inbox worker deletes it on its next run. DynamoDB's own expiry is set as well, as a second line, and nothing relies on it.

| When | What happens |
|---|---|
| a phone is removed, or signs out | its registration goes in the write that removes its device, its token is refused at once, and messages queued for it are dropped by the sender. The phone deletes what it fetched, its notifications, its keys and its address at the push service once it learns of the removal |
| a host is removed, or signs out | its events are absent to every read at once and are not sent. They are deleted when they expire |
| sign-out everywhere | both of the above, for every device |
| a reset | every registration goes with its device, and every event is absent, since its generation is below the account's |
| the account is deleted | every request is refused and nothing is sent, and the sweep deletes the account's events with its other items within the hour |
| a new account key | nothing is sealed again. The keyring opens the events there are, and the next are under the new epoch |

### The privacy contract

This is what each party gets from notifications, beyond what [Threats](#threats) says of the account as a whole. Each claim names what makes it hold.

**The service stores:**

- for a phone with notifications on: the provider, the environment, the address version, the address, when it registered and last refreshed, and for two hours how many times it changed its registration in an hour. The account table's history keeps a registration for 35 days after it is gone;
- for an event: its random id, the device id of its host, its state, when the API took it, when it expires, the account's generation, and an envelope of 4,096 bytes whose version, epoch and nonce are in clear;
- while a message waits: the account id, the event id and the phone's device id;
- for an account: how many events it made in its latest minute and in that UTC day, in one item that each event writes over, so no series of counts is kept;
- for a phone's choices: what it stores of any record. The kind, the id, which is the phone's device id, the times and the padded size are in clear, and the size grows with the number of machines and projects that are off.

**The service sees and does not store:** which device creates, fetches, sees or resolves an event and when, the address the request comes from, and what the provider answered. From this and the above, whoever runs it can tell when the account's sessions wait for the person, how soon the person reacts and on which device. Fixed sizes and random ids hide the content and not the rhythm of work.

**The service can link an event to a session and often tell its kind.** The event names neither. What gives them away is what the same machine sends at the same moment:

- When a turn starts and when it ends, the host writes the session's record. When a turn ends it also uploads the transcript's next segments, if transcripts sync. The record's id and the transcript's session id are in clear and stay the same for as long as the session lives. An event from that host in the same second as such a write is a `finished` event of that session.
- A question or a permission comes while a turn runs and with no such write, so the timing tells these two from `finished`. When the host has one session with a turn under way, they can be put to that session as well.
- A turn that ends with no event shows that the event was held back or that no phone wants it, which often means that the person was at the computer.

What the service does not get this way is the session's title, its project, any words, or whether a request was a question or a permission. The design limits how long the link can be made and cannot prevent it. The time of an event is kept for 24 hours at most, in no feed, history or log, so later it cannot be matched with the times of records and segments from what is stored. Whoever watches the requests as they come, or copies the table, can make the link and keep it. Hiding it from them would take delaying events by minutes, until they are lost among other writes, and a notification is of use only at once. No setting of the person's avoids it either, since a machine that does not sync its session list creates no events.

**Google sees:** the Firebase project and app a message is for, the phone's address, the event id, the priority, the time to live and the time of every message, and what its own services on the phone tell it, such as whether the message was delivered, the device and its network address. Two phones of one account get the same id at the same moment, so Google can tell that they belong together. Google does not get the account id or a device id, since a message has no field that holds one.

Google can also know whose phone it is. The address is made through Google's own services on the phone, where a person is usually signed in with a Google account, and Google can tie the two together. It can then tell that a named person uses Chord, and from the time of each message when sessions of theirs waited. Nothing in the message prevents this, and only a phone without notifications on avoids it.

**Apple sees** the app’s bundle id, environment, team and signing key ids, the device token, the event id in the message and as its collapse id, the fixed sentence, the push type, priority, expiry and time. Apple can associate the device token with a phone and see its network and delivery activity. The same event id links iPhones that receive it. Apple gets no Chord account or device id. An iPhone push goes directly to Apple.

**Neither the service nor either provider can read** the kind of an event, the session's title or token, the line of text, the project, the machine's name, or the phone's choices. They are in envelopes that only a holder of the account key opens, and only the random id and, for Apple, the fixed sentence go in the message. None is sent that an event was held back, or the reports that devices make to a host. Neither provider receives the account’s sync traffic. The service can work out the part described above.

**Logged of notifications:** how many events were created, refused by a limit and deleted, how many messages were accepted, refused, tried again and dropped, with the provider’s status and selected public error codes, and errors of the service's own. The counts are for the whole service, without an account or a device beside them. **Never logged:** an account, device or event id, an address, an envelope, any token or signing key, a request's path or body, or a network address. The HTTP API keeps no access log, and the code that talks to either provider gives errors that hold none of these. The Firebase projects have Analytics and the export of delivery data off. That is a setting at Google, which the code cannot enforce and whoever sets the project up has to check.

**Someone with a stolen locked phone** sees that Chord is installed and, for as long as the phone gets messages, when a session waited. The phone's own lock screen version enforces this, so it holds for an unmodified phone. They do not see a title, a project or a machine. The keys are in the phone's protected store. Before the first unlock after a restart they cannot be read at all. After it the background work can use them without the app's lock, so someone who breaks the operating system of a phone that was unlocked since it started has what [someone with a stolen phone](#someone-with-a-stolen-phone) has. Someone who can unlock an Android phone but not the app reads the details of the notifications in its shade. Removing the phone from another device stops all of this for new events.

**A removed phone** gets no new message, since its registration went with its device, and can fetch nothing, since the API refuses its token. A message on its way when it was removed can still arrive, even past its requested expiry, and holds an id the phone can no longer fetch. At most it shows the generic notification, when it cannot reach the API to be told of the removal. It keeps what it fetched before until it learns of the removal, and a phone altered to ignore that keeps it for good, with the account key. That key opens envelopes made until the account has a new one, for someone who also gets them from the service. This is why removing a lost phone suggests a new account key. **A removed computer** can create and end nothing, and its waiting events are gone.

**Someone with a stolen access token** has the device's part for at most 15 minutes. With a phone's they can read envelopes they cannot open, mark events seen, which silences them, and put an address of their own in the phone's registration. They then get the ids and times of events, and the phone gets no messages, until the phone registers again, at its app's next start at the latest. They can resolve nothing with it. With a computer's they can create events, which open on no phone and show there as the generic notification at most. They can also end that computer's own events, if they know the ids, and put ended events under ids the account does not hold, which wake nobody. What they create and put counts towards the limits.

**Whoever runs the service** can withhold, delay or repeat messages, hide that an event ended, and wake phones with events of their own making. An event they make opens on no phone and shows as the generic notification at most. They cannot move sealed content to another event or machine. Whoever controls an APNs signing key and has an address can send arbitrary alerts for its topic and environment. iOS displays those words without verifying an event.

### The inbox worker

The inbox worker is a function made from the API's program, as the sweep is, which runs every minute. It reads the `due` index of the notifications table, and then that of the messages table, for what is due. For an `OUTBOX` item it queues the messages as the API would have and deletes the item, or deletes it alone when the event is no longer `waiting` or is more than 15 minutes old. To find the phones it reads the keys of the account's `DEVICE` items that hold a registration, and nothing else of them. It deletes an event past its expiry, and a count whose day has ended, on the condition that the item is still due.

A message that waits is due once a day and when its time runs out. The worker deletes one the account no longer holds, because of a reset or because its phone or computer was removed. It moves one whose time ran out to `expired` and deletes its envelope. An expiry gives the message's room back in the same transaction. A reset has already done so. For a removed device the worker checks [the count](#the-messages-table) first. It also lets a message wait whose parts have all arrived, and deletes the parts of one that ended, as [The parts of a message](#the-parts-of-a-message) describes. Of a message the account no longer holds it deletes the parts first, and keeps the item until no upload of them can still end. An ended message it deletes when it is due, and the count of an account's messages once its day has ended and no message waits.

A run handles at most 2,000 items, starts none after 45 seconds and leaves the rest due. An alarm is raised when two of three runs in a row find something that has been due for more than 15 minutes, cannot read the index, or fail to queue an item's messages; another when the worker fails or times out in two minutes of three; and another when it has not run for five minutes. The worker's role reaches the accounts' partitions of the notifications table and the messages table and their indexes, may put messages on the queue, and of the account table may read only the keys of the accounts' items, whether they hold `push`, and the account's `generation`.

### What an older Chord does

`GET /v1/account` says whether the service has notifications, in `notifications`:

| Field | Holds |
|---|---|
| `state` | `on`; `paused`, while the stop switch is on; `off`, when they are not on for the account. An enum with an unknown value, which Chord reads as `off` |
| `senders` | what the service sends to: a provider, an environment and the address versions it takes, one entry for each pair |

A service from before notifications, or one deployed without the notifications table, leaves the field out. Chord reads it before it offers notifications or creates an event, and again once an hour.

- **A newer Chord and an older service.** Without the field, Chord creates no events, the phone registers nothing and asks for no permission, and it says "Notifications need a newer account service". A `404 not_found` from `PUT /v1/push/registration` or `POST /v1/notifications` means the same, as when the service was set back to an older version or its state went to `off`, until the field is read again. The record of a phone's choices is an ordinary record that an older API stores, so a choice made is kept. When `senders` holds nothing for the phone's provider, environment and address version, the phone registers nothing and says that this service cannot send to it.
- **A newer phone and an older host.** The host creates no events. A host says in Chord's own protocol, as a capability beside the others and without a new protocol number, whether it creates them. The phone follows the sessions of a host that does not say so as before, and says that notifications from that machine need a newer Chord there.
- **An older phone** registers nothing and is never woken. Other phones of the account are not affected.
- **An older desktop beside newer ones** shows its own notices by its own rules and knows nothing of events. It creates none for the sessions it runs. When it reads a session that runs on a newer host, it sends that host the read mark it always has. The host clears the session's unread mark by it and ends no event, since an older Chord sends the same mark for a window that was only left open. The notification then stays on the phones until the event ends in another way or expires. It cannot report that a conversation is open either, so it can show a notice of its own for something a phone is also woken for. That is a second notice and not a fault to prevent, since no device is chosen to sound.
- **An older Chord and a newer service** skips `notifications` in the account and the record kind, as it skips any field and kind it does not know.

The service is deployed with notifications before a Chord that uses them is released, and the minimum Chord version does not move.

## Messages

A phone can leave a message for one of the account's computers while that computer is asleep, off or out of reach. The phone seals the message, signs it and deposits it with the API. The computer collects it when it is back. Until the computer has taken it, the phone can take it back.

A computer says that it collects messages with `collects_messages`, when it registers and beside the Chord version it reports. A version reported without it says that the computer does not, so a computer that goes back to a Chord without messages loses the mark, and a phone never has it. In the same way it says with `collects_parts` that it also collects messages with images, which a computer that collects no messages cannot say. The device list shows both marks, and a phone leaves messages only for a computer that has the first, and messages with images only for one that has both. The API does not check it at a deposit, since a message for a computer that has just lost it waits as any other does.

The service stores and counts messages. It cannot read one, make one that a computer accepts, or put one under another id or computer.

### What a message holds

A message is one envelope under the newest epoch key the phone holds, with the content key and the associated data that [The envelope](#the-envelope) gives. It is at most 64 KiB. Its plaintext is UTF-8 JSON padded as a record's is:

| Field | Holds |
|---|---|
| `version` | 1, or 2 for a message with images |
| `kind` | `message`, words for the session's agent, or `answer`, an answer to one of its questions or requests. A computer refuses a kind it does not know |
| `session` | the id of the session it is written to |
| `text` | the words, empty in an answer |
| `at` | the phone's local time when it was written, in RFC 3339 with its offset |
| `after` | the id of the message before it from the same phone to the same session, absent for the first |
| `answer` | what is answered and how, in an answer and in no other kind |
| `images` | the images that go with the words, in the order the person put them, left out when there are none. Each has its `media_type`, its `size` in bytes and its number of `parts` |

`answer` names the request and holds what the person gave it:

| Field | Holds |
|---|---|
| `request` | the request's id |
| `run` | the run of the session it was asked in |
| `instance` | the instance of the computer's Chord it was asked in |
| `asked` | a mark the computer makes each time it puts a request, which the phone gives back unchanged. A restored request can have the id of another in the same run, and the mark tells them apart |
| `choice` | for a permission: `allow`, this call only; `allowSession`, also what the offer remembers while the session lives; `allowAlways`, also what it remembers from then on; `deny`, not this call; or `cancel`, not this call and the turn stops |
| `message` | for a permission, the person's words to the agent, left out when there are none |
| `answers` | for a question, a list for each of its parts, with what was picked or written there. `null` declines the question |

An answer holds either `choice` or `answers`. A content with both or neither, with `message` beside `answers`, or with a choice the reader does not know is unreadable. So is an answer without `answer` or with words in `text`, and any other kind with `answer`. The computer refuses an unreadable message and gives nothing of it to the agent, so an unknown choice never allows anything.

The computer uses an answer only while the very request it names is open, by all of `request`, `run`, `instance` and `asked`. It refuses any other with `request_over`.

The bytes of an image are not in the envelope. They are cut into pieces of at most 917,503 bytes, and each piece is padded and sealed as an envelope of its own: a part. A piece of that size makes a part of 917,549 bytes. The parts of a message are numbered from 1 through all its images, so the first image has the first parts and the next those that follow. A part's number is in its associated data, so the service cannot swap two of them. A message has at most 24 parts of at most 900 KiB each, and is at most 16 MiB with its envelope.

A reader that knows only version 1 would give the agent the words and drop the images, so a message with images has version 2, which it refuses as unreadable. Images in a message of version 1 or of another kind, and an image without a part, make a message unreadable. So do images whose numbers of parts do not add up to the parts the phone signed, or whose pieces do not add up to their `size`.

Every device of the account holds the epoch keys, so the envelope alone does not say who wrote it. The phone therefore signs the message with both halves of its DSK, over:

```
lp("chord message sent v1") || lp(account id) || lp(message id) || lp(phone's device id) || lp(computer's device id) || written (u64) || SHA-256(envelope) || number of parts (u32) || SHA-256 of each part
```

`written` is when the message was written, by the phone's clock. The hashes are of the sealed parts, in the order of their numbers. Of a message without parts, their number is 0. A phone that signs a message with parts signs their sizes too, under a label of its own:

```
lp("chord message sent v2") || the same fields || size of each part (u64)
```

The API checks the signature against the DSK it holds for the phone. The computer checks it again, against the phone's certificate and the removals it knows, before it opens the envelope. A message whose signature does not verify is given to no one.

### Where a message stands

| State | Means |
|---|---|
| `arriving` | the API has the message, and has not seen that all of its parts are there. The computer is not told of it |
| `waiting` | the API has the message, and the computer has not collected it |
| `taken` | the computer has it |
| `taken_back` | the phone took it back before the computer had it |
| `refused` | the computer could not give it to anyone |
| `expired` | its time ran out before the computer collected it |

A message begins as `waiting`, or as `arriving` when it has parts, and each of the last four is an end it never leaves. The write that ends a message is conditioned on the state the message was read in, so of a claim, a take-back, a refusal and an expiry that meet, exactly one wins. Each of the others reads the message again and is answered with it as it is then.

Whoever reads a message from `expires` on is told that it expired. A write begun just before could still commit after that, so in the last 75 seconds a message is given no other end and does not begin to wait. A claim, a take-back, a refusal or a deposit that comes then ends the message as `expired` and is answered so, also for an id the API does not hold. The 75 seconds are more than a request may take, which is 29, and more than a run of the inbox worker may, which is 60.

The envelope and the signature are deleted in the write that ends the message, and its parts [after it](#the-parts-of-a-message).

### The parts of a message

The phone puts each part straight to S3 by a presigned URL, as Chord does a [transcript segment](#transcripts), so no part passes through the API. The deposit carries the SHA-256 and the size of every part. The API records the message as `arriving` and answers with a URL and its headers for each part. The URL signs the length and the SHA-256, so it can put those very bytes and nothing else.

A URL lives 15 minutes and needs no token, so a phone can hand it to its operating system to upload while the app is not running. The phone gets new URLs by sending the same deposit again, which it can do at any time in the message's 3 days and without a token. The API then reads the size and the checksum of the object of each part it has not found before, and answers with URLs for the parts that are missing alone, so an upload goes on part by part. It keeps which parts it found. A deposit sent again for a message that arrives counts towards [a limit](#limits) of its own. When none is missing the same write makes the message `waiting`, and the API hints to the computer.

The phone's app may not run again after the last part is put. The inbox worker therefore looks for the parts of an arriving message that were not found before, and makes the message `waiting` when all are there. It looks a minute after the deposit, after new URLs were given and after a part was found, and from then on waits as long as nothing new has arrived, up to a day. It sends no hint, and the computer learns of the message from the `mail` of its next read of the feed.

A message that is still `arriving` when its 3 days have passed becomes `expired`, as any other does.

The computer the message is for reads each part by a presigned URL of its own, which `GET /v1/messages/<id>/parts/<n>` gives while the message is `waiting`. It checks each part against the SHA-256 and the size in the signature before it opens it. Such a URL lives 2 minutes, in which a download has to begin; S3 lets one that has begun finish.

A URL given before the message was taken back, its phone was removed or its time ran out goes on working for what is left of its 2 minutes, unless the part is deleted before. For that long the computer that asked for it can still read the sealed part. Its claim no longer takes the message, so it gives it to no one.

A claim ends the message, and its parts go with that. A computer therefore reads all of them and writes them to its own disk before it claims, and says so with `parts_read` in the claim. A claim without it changes nothing and is answered with the message as it stands. A computer that stops at any point before its claim finds the message waiting with its parts, and one that stops after it has them on its disk.

The parts of a message that has ended in any way are deleted by the inbox worker at its next run. A URL to put one may still work then, and S3 checks a URL when a PUT begins, so one that began in time can end later. The worker therefore deletes the parts again an hour after the last URL is dead, 76 minutes after it was given, and the message names them until that is done. In an hour the largest part arrives at 256 bytes a second. The time is written before a URL is given, and a URL is signed as of the time it is reckoned from. The parts of a message the account no longer holds are deleted in the same way, from the worker's next visit to it, which is within a day.

A message that never ends its upload has the parts that did arrive in S3 until it expires, so for up to 3 days. [The sweep](#the-sweep) deletes any part no message names. Behind both is a lifecycle rule for parts older than 7 days, which S3 applies about once a day and not at an exact hour. The API itself cannot delete an object.

### Requests about a message

| Request | Who may call it | What it does |
|---|---|---|
| `POST /v1/messages` | the phone, by its signature | deposits a message |
| `POST /v1/messages/<id>/take-back` | the phone that wrote it, by its signature | takes it back |
| `GET /v1/messages?after=<message id>` | a computer | lists what it has to collect |
| `GET /v1/messages?ids=<id>,<id>` | a phone | says how the messages it names stand |
| `GET /v1/messages/<id>/parts/<n>` | the computer the message is for | a URL to read part `n` of a waiting message, from 1 |
| `POST /v1/messages/<id>/claim` | the computer the message is for | takes it |
| `POST /v1/messages/<id>/refuse` | the computer the message is for | ends it, with a sealed reason |

Every answer about one message is the message as it is now, without its envelope and the hashes and sizes of its parts. A request about a message that has already ended is no error: its answer says how it ended.

**Depositing.** The request takes no token, since an access token lives 15 minutes and a message written without a network has to be able to leave hours later. The signature is the permission. The phone makes the whole request ready when the message is written, and sends the same bytes until it is answered. A deposit with the id and the signed bytes of a message the API holds creates nothing and is answered with that message. Other content, another phone, computer or `written` under an id in use is refused with `400 bad_request`. Someone who copies the request can only deposit the same message again, or put the parts it names.

The API checks that the envelope is of version `0x01` and within its size, and that there is a size for each part within [the limits](#what-a-message-holds). It can check nothing else of what they hold.

**Taking back.** This takes no token either. The phone signs with both halves of its DSK, over:

```
lp("chord message taken back v1") || lp(account id) || lp(message id) || lp(phone's device id) || lp(computer's device id) || written (u64)
```

A message that arrives or waits becomes `taken_back`. For an id the API does not hold it records the message as `taken_back`, so a deposit still on its way finds it ended. A message the computer has taken stays `taken`. The API then marks it as asked back, shows it so in the computer's listing, and hints to the computer.

**Claiming.** A computer writes a message to its own disk, claims it, and gives it to the agent only when the answer is `taken`. The answer is the same when the computer claims it again, so a lost answer costs nothing. A message can also reach the computer directly over the relay, before its deposit has reached the API. The claim names the phone and `written`, and for an id the API does not hold it records the message as `taken`. The deposit that comes later is answered with the message as `taken`, and it can no longer be taken back. Claiming a message that was asked back after it was taken removes it from the listing. A message with parts is claimed [with `parts_read`](#the-parts-of-a-message), also when it reached the computer directly and still arrives at the API.

**Refusing.** A computer refuses a waiting message it can give to no one, such as one for a session it no longer has. The reason is an envelope of exactly 512 bytes: the JSON of `version`, which is 1, `reason`, which is `session_gone`, `session_moved`, `request_over` or `unreadable`, and an optional `moved_to`, then a byte `0x80`, and zero bytes up to 467. Every refusal is therefore the same size, which does not tell the service the reason. A phone shows a reason it does not know as a message that was refused.

`session_moved` says that the session went to another of the account's machines before the computer claimed the message, and `moved_to` is the device id of that machine, left out when the computer does not know it. `moved_to` belongs to this reason alone, and a reader ignores it beside any other. The phone can seal and sign the words again as a new message for that machine, since the refused one opens for no other computer. The reason is sealed under the epoch key and not signed, so it shows that a device of the account wrote it and not which one. The phone therefore sends the words only to a computer whose certificate it has verified and that collects messages.

`request_over` says that the request an [answer](#what-a-message-holds) names is no longer open, since it was answered elsewhere or is gone.

**Listing.** A computer gets the messages to it that wait, each with its envelope, its signature and the hashes and sizes of its parts, and the ones it took that were asked back. A message with parts is left out for a computer without `collects_parts`, and waits until that computer has it or its time runs out. They come in the order of their ids as text, at most 200 and 4 MiB a page. `next` is there when there may be more, and is passed back as `after`. A page can hold fewer messages or none and still carry `next`. A phone names at most 100 of its own messages, and one the API does not hold is left out of the answer.

**The answers**, beside those any request can get:

| Request | Case | Answer |
|---|---|---|
| deposit | taken, or sent again | 201 with the message as it is now, and while it arrives with URLs for the missing parts |
| deposit, take-back, claim | written 3 days ago or longer, and not held | 201 for a deposit and 200 for the others, with the message as `expired`. Nothing is stored |
| deposit, take-back, claim | written more than a day ahead of the API's time, and not held | `400 clock_skew` |
| deposit, take-back, claim | the id is in use with another phone, computer or `written`, or was used before a reset | `400 bad_request` |
| deposit | the id is held with other content; the envelope is of another version; the parts and their sizes differ in number; a part is under 45 bytes, the least an envelope has | `400 bad_request` |
| deposit | the envelope is over 64 KiB, or the request over 96 KiB; there are over 24 parts, one is over 900 KiB, or the message is over 16 MiB with them | `413 too_large` |
| part | the message is for another computer, does not wait or has no such part, or its phone is no longer one of the account's | `404 not_found` |
| deposit, take-back, claim | a new message past a [limit](#limits) | `429 rate_limited` |
| deposit | sent again for a message that arrives, past [its limit](#limits) | `429 rate_limited` |
| deposit, take-back | the signature does not verify | `401 unauthorized` |
| deposit, take-back | the phone is not one of the account's, was removed, or the account is gone | `401 device_revoked` |
| deposit, take-back | the computer is not one of the account's | `404 recipient_gone` |
| claim, refuse | the phone is no longer one of the account's | `404 not_found` |
| refuse | the message is for another computer, or is not held | `404 not_found` |
| claim, refuse, part | made by a phone | `403 client_not_allowed` |

### Telling the computer

After a deposit that makes a message wait, and after a message was asked back, the API publishes a `mail` frame to the computer's own topic on the relay, `chord/v1/<account>/<computer>/server`, when the relay is on for the account and the account is not blocked from it. The frame is the header alone and names no message. It is a hint: it is not signed, the phone's answer waits at most a second for it, and one that fails is logged by its kind and its code, without an id, and not sent again. The computer does nothing on it but list its messages. It lists them also each time it connects to the relay, and when a read of [the change feed](#the-change-feed) carries `mail`, so a lost hint delays a message and loses none.

### How long a message is kept

| What | Kept |
|---|---|
| an envelope and its signature | until the message ends, and at most 3 days from when the message was written |
| its parts, also of a message whose upload was never finished | until the message ends, and so at most 3 days from when it was written, and then until the inbox worker's next run. One whose upload was still under way then goes when the worker deletes them again, [76 minutes](#the-parts-of-a-message) after the last URL to put one was given |
| the rest of a message, also of one that was claimed or taken back before its deposit | until 30 days after it ended, or after it was written when that is later by the API's clock |
| the count of an account's messages | until the UTC day it counts has ended and none waits |

A message can be collected for 3 days from when it was written, however late it was deposited, and is never delivered after that. `expires` of a waiting message is therefore 3 days after the earlier of `written` and the time of the deposit, so a `written` ahead of the API's clock does not make it wait longer. A phone can work the time out itself from `written`. An ended message is kept for longer so that a phone that was off can still learn how it ended, and so that a copy of its deposit, sent again, finds it ended. It is always kept until that deposit is too old to be taken, which is 3 days after the message was written.

| When | What happens |
|---|---|
| a phone is removed, or signs out | its messages are absent to the computer at once, and are never delivered. The inbox worker deletes the waiting ones within a day, and [their parts](#the-parts-of-a-message) with them |
| a computer is removed or signs out | its messages are absent at once. The phone gets `recipient_gone` on a deposit or take-back. The inbox worker deletes the messages that wait or arrive and their parts as for a removed phone |
| a reset | every message is absent, since its generation is below the account's |
| the account is deleted | every request is refused, and the sweep deletes the messages and their parts with the account's other items, from 16 minutes after the deletion. It looks once more when every upload begun before the deletion has ended, 76 minutes after it |
| a new account key | nothing is sealed again. The keyring opens the messages that wait |

Messages are not among the changes of the feed, which would keep their times for 90 days.

### What the service sees of a message

**It stores** the random id, which phone wrote to which computer, when the message was written, deposited and ended and how it ended, whether it was asked back, a checksum of what the phone signed, the padded size of the envelope with its parts and, until it ends, the envelope, the signature and the parts, with the number, the padded sizes and the checksums of those. Of the envelope and of each part the version, the epoch and the nonce are in clear. For an account it stores how many messages it began in its latest minute and in that UTC day, and how many wait with their size.

From the parts it learns that a message has images and about how large they are together, and S3 sees the network address a part is put or read from. No log is kept of that.

**It does not get** the words, the images, how many images there are or of what type, the session, the project, whether it was a message or an answer, or why a computer refused it. A refused message followed by one from the same phone to another computer can still suggest that the session moved, and a [notification](#notifications) that is resolved just after a message was taken can suggest that the message was an answer.

Which phone wrote to which computer, and when, is something the service learns from nothing else it stores. A message can be there for 3 days from when it was written, and what is left of it for 30 more, so the link is kept for up to 33 days. From the time of a message and what the computer syncs just after it, the service can often tell which session the message was for, as [The privacy contract](#the-privacy-contract) says of an event.

**Whoever runs the service** can withhold a message, delay it, delete it, or say that it was taken, taken back or expired when it was not. They can send the computer a message again, and the computer has to drop one whose id it has taken before. They cannot change a message, its `written` included, since the signature fails, and cannot make one, since that takes a phone's DSK.

**Logged of messages:** that one was deposited, that all parts of one arrived, how many parts of one S3 did not show, that one was refused by a limit, the inbox worker's counts, and errors of the service's own. **Never logged:** an account, device or message id, an envelope, a signature, or a request's path or body.

### Which accounts have messages

`GET /v1/account` says whether the service takes messages, in `messages`. Its `state` is `on`, `paused` or `off`, an enum with an unknown value that Chord reads as `off`. `on` means that the mailbox is on for the account, `off` that it is not, and `paused` that a phone keeps its messages and tries again. The API answers `on` or `off`. `parts` beside it says that the service takes messages with parts, and a phone deposits none with a service that does not say so. A service without the messages table leaves the field out.

While the state is `off`, a deposit is answered `404 not_found`, and so is a claim or a take-back of a message the API does not hold. What the API holds can still be listed, claimed, refused and taken back.

## The API

### Conventions

Every request carries `Chord-Version: <the app's version>`, and every one but those of the phone's side of a phone pairing, of `POST /v1/device-tickets`, and of the deposit and take-back of a message carries `Authorization: Bearer <access token>`. Bodies are JSON. Unknown fields are ignored in both directions, and every field added later is optional or has a default, with the one exception named in [Older and newer Chord](#older-and-newer-chord).

An error is a status and a body:

```json
{"error": "version_conflict", "message": "The record has changed since it was read."}
```

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` | the request is malformed |
| 400 | `clock_skew` | with `time`, the API's own: a device ticket was asked for with a time more than two minutes from it, or a message was written more than a day ahead of it |
| 401 | `unauthorized` | the token is missing or invalid, or the account is gone |
| 401 | `signed_out` | the account was signed out everywhere after this token's sign-in |
| 401 | `device_revoked` | this device was removed |
| 403 | `device_required` | the endpoint needs a registered device |
| 403 | `sign_in_required` | the endpoint needs a sign-in made in the last ten minutes |
| 403 | `client_not_allowed` | the endpoint takes no token issued to this client |
| 404 | `not_found` | |
| 404 | `no_keys` | the account has no keys yet |
| 404 | `recipient_gone` | the computer a message is for is not one of the account's |
| 409 | `version_conflict` | with `current`, the record as it is now |
| 409 | `keys_exist` | |
| 409 | `schema_newer` | |
| 409 | `pairing_closed` | the pairing is not in a state the request can move it from, or has expired |
| 409 | `time_reused` | a device ticket was asked for with a time not later than the last one the API took from the device |
| 409 | `devices_changed` | the devices, their labels or the keys changed since the request's devices version |
| 410 | `cursor_expired` | the feed position is older than the feed keeps |
| 413 | `too_large` | a body, record, segment, asset or field is over its limit |
| 413 | `quota_exceeded` | a count or the storage limit would be exceeded |
| 426 | `upgrade_required` | with `min_version`, the oldest Chord the API accepts |
| 429 | `rate_limited` | with `retry_after`, in seconds |
| 500 | `internal` | |
| 503 | `relay_unavailable` | a required relay ticket is temporarily unavailable, with `retry_after` in seconds |

A Chord that does not know an `error` acts on the status.

### Endpoints

The body of each request and response is a type in the wire crate, named after the endpoint's resource.

**Account**

| Request | Body | Answer | Needs a device |
|---|---|---|---|
| `GET /v1/account` | | `Account`: id, created, terms version, usage, limits, settings, feed position, and whether the service has notifications and messages | no |
| `PUT /v1/account/settings` | `AccountSettings` | `AccountSettings` | yes |
| `POST /v1/account/sign-out-everywhere` | `SignOutEverywhere`, optional | 204 | yes |
| `POST /v1/account/reset` | | 204 | no |
| `DELETE /v1/account` | | 204 | yes |

The API keeps a list of clients and what each is refused, with `403 client_not_allowed`:

| Client | Refused |
|---|---|
| `chord-desktop` | `PUT` and `DELETE /v1/push/registration`, `GET /v1/notifications`, `GET /v1/notifications/<id>` |
| `chord-remote` | `POST /v1/account/reset`, `DELETE /v1/account`, `PUT /v1/account/keys`, and what `chord-desktop` is refused |
| `chord-phone` | `POST /v1/account/reset`, `DELETE /v1/account`, `PUT /v1/account/keys`, `POST /v1/account/keys/rotate`, `POST /v1/devices`, `POST /v1/phone-pairings`, `POST /v1/notifications`, `POST /v1/notifications/<id>/resolve`, `POST /v1/messages/<id>/claim`, `POST /v1/messages/<id>/refuse`, `GET /v1/messages/<id>/parts/<n>` |

`POST /v1/phone-pairings` is also refused to `chord-remote`: only `chord-desktop` adds a phone. A phone that held the account key could otherwise play both sides of a pairing, adding a second device of its own without the Touch ID or password that Add asks for, which would outlive its own removal. A machine without a screen has no one to compare the digits at it. Every other call of the desktop's side is made by the device that opened the pairing, so these are refused it too. `POST /v1/devices` and `PUT /v1/account/keys` refuse the platforms `android` and `ios` with `400 bad_request` from any client, so a phone is a device only through a phone pairing, and only a phone gets device tickets.

For `chord-remote`, `PUT /v1/account/keys` is there because making the keys registers a device, which would let a token from an approval someone tricked a person into outlive its hour on an account that has no keys yet. A phone joins only through a desktop, and never resets, deletes or replaces the keys of the account, so none of these is needed by it.

**Keys**

| Request | Body | Answer | Needs a device |
|---|---|---|---|
| `GET /v1/account/keys?after_epoch=<n>` | | `AccountKeys`: ASPK, keyring, the rotation statements for every epoch above `n`, in order; all of them without `after_epoch` | no |
| `PUT /v1/account/keys` | `CreateKeys`: ASPK, keyring, this device's registration | `Device`, 201 | no |
| `POST /v1/account/keys/rotate` | `RotateKeys`: statement, keyring, certificates, sealed keys, the devices version | `AccountKeys`, with the new statement alone | yes |
| `GET /v1/devices/me/sealed-key` | | `SealedAccountKey` | yes |

**Devices**

| Request | Body | Answer | Needs a device |
|---|---|---|---|
| `GET /v1/devices` | | `DeviceList`: the devices, the devices version, and the head of the removal log as `removals`, its `seq` and `hash` | yes |
| `POST /v1/devices` | `RegisterDevice`: certificate, platform, Chord version, label, whether it collects messages and their parts | `Device`, 201 | no |
| `PATCH /v1/devices/me` | `UpdateDevice`: label, Chord version, whether it collects messages and their parts | `Device` | yes |
| `PATCH /v1/devices/<id>` | `UpdateDevice`, the label alone | `Device` | yes |
| `DELETE /v1/devices/me` | `RemoveDevice`, optional: the removal statement | 204 | yes |
| `DELETE /v1/devices/<id>` | `RemoveDevice`, optional | 204 | yes |
| `GET /v1/devices/removals?after=&limit=` | | `RemovalPage`: the removal statements after `after`, each with its removing device's certificate, and the next page's cursor | yes |

A removal statement in a request or an answer carries `seq`, `previous`, `removed`, `by`, `created` and `signature`, the last with both halves as a certificate carries them, and not the account id, which the signed bytes take from the account it is read under. In an answer it also carries `by_certificate`, the removing device's certificate in the form `Device` gives it, which a request leaves out. `POST /v1/pairings/<id>/decline` takes a `DeclinePairing` with an optional `removal`, and `POST /v1/account/sign-out-everywhere` a `SignOutEverywhere` with an optional list `removals`, one for each device, in order. Without a body each removes as before and adds nothing to the log. [Signed removals](#signed-removals) says what the API checks.

**Relay**

| Request | Body | Answer | Needs a device |
|---|---|---|---|
| `GET /v1/relay` | | `RelayConfig` | yes |

`RelayConfig` holds:

| Field | Holds |
|---|---|
| `state` | `on`; `off`, when the relay is not on for the account; `blocked`, when the account has `relay_blocked`; `upgrade_required`, when the request's `Chord-Version` is below the relay's minimum. An enum with an unknown value, which a Chord reads as the relay being unavailable, so a state can be added later |
| `host` | `link-1.<domain>` for `on` with destination `own`, otherwise `relay.<domain>` |
| `port` | 443 |
| `websocket_path` | `/mqtt` |
| `authorizer` | the authorizer's name, absent when the host's default authorizer applies, as it does at `relay.<domain>` |
| `topic_prefix` | `chord/v1` |
| `max_publishes_per_second` | 80 |
| `max_bytes_per_second` | 409,600 |
| `max_frame_bytes` | 122,880 |
| `min_chord_version` | the relay's minimum Chord version |
| `ticket` | optional [relay ticket](#relay-tickets), only in state `on` |

Every field is present in every state apart from `authorizer` and `ticket`.

**Records**

| Request | Body | Answer |
|---|---|---|
| `GET /v1/records?kind=&after=` | | `RecordPage`: records, the next page's cursor, the feed position when the listing began |
| `GET /v1/records/<kind>/<id>` | | `Record` |
| `PUT /v1/records/<kind>/<id>` | `PutRecord`: the version replaced, schema, body, whether it deletes | `WriteResult`: version, feed position |
| `GET /v1/history?kind=&id=&limit=&cursor=` | | `HistoryList`: entries, the next page's cursor |
| `GET /v1/history/<kind>/<id>/<version>` | | `Record` |
| `GET /v1/changes?since=<n>&limit=` | | `Changes` |

**Pairings**

| Request | Body | Answer | Needs a device |
|---|---|---|---|
| `POST /v1/pairings` | `StartPairing` | `Pairing`, 201 | no |
| `GET /v1/pairings` | | `PairingList`, those pending or answered | yes |
| `GET /v1/pairings/<id>` | | `Pairing`, with the answer (`msg_b`, `enc` and `sealed`) for the device that started it alone | no |
| `POST /v1/pairings/<id>/answer` | `AnswerPairing` | `Pairing` | yes |
| `POST /v1/pairings/<id>/decline` | `DeclinePairing`, optional | `Pairing` | yes |
| `POST /v1/pairings/<id>/finish` | `FinishPairing` | `Pairing` | no, but only the device that started it |

**Phone pairings and device tickets**

The calls are those of [A phone](#a-phone) and [A phone's tokens](#a-phones-tokens). The routes marked no token are outside API Gateway's token check.

| Request | Body | Answer | Caller |
|---|---|---|---|
| `POST /v1/phone-pairings` | `OpenPhonePairing` | `PhonePairing`, 201 | a registered device |
| `GET /v1/phone-pairings/<id>` | | `PhonePairing`, with the join once there is one | the device that opened it |
| `POST /v1/phone-pairings/<id>/reveal` | `RevealPhonePairing` | `PhonePairing` | the device that opened it |
| `POST /v1/phone-pairings/<id>/answer` | `AnswerPhonePairing` | `PhonePairing` | the device that opened it |
| `POST /v1/phone-pairings/<id>/cancel` | | `PhonePairing` | the device that opened it |
| `GET /v1/phone-pairings/<id>/offer` | | `PhonePairingOffer` | no token |
| `POST /v1/phone-pairings/<id>/join` | `JoinPhonePairing` | 204 | no token |
| `POST /v1/phone-pairings/<id>/poll` | `PhonePairingSecret` | `PhonePairingStatus` | no token |
| `POST /v1/phone-pairings/<id>/finish` | `PhonePairingSecret` | `Device`, 201 | no token |
| `POST /v1/device-tickets` | `RequestDeviceTicket` | `DeviceTicket` | no token |

**Notifications**

[The inbox](#the-inbox) says who may call each and what it checks. All need a registered device.

| Request | Body | Answer |
|---|---|---|
| `PUT /v1/push/registration` | `PushRegistration`: provider, environment, address version, address | `PushRegistered`: when it was registered, and by when to refresh it |
| `DELETE /v1/push/registration` | | 204 |
| `POST /v1/notifications` | `CreateNotification`: id, envelope | `Notification` without its envelope, 201 |
| `GET /v1/notifications?after=<event id>` | | `NotificationPage`: the events of the last 24 hours, and the `after` of the next page |
| `GET /v1/notifications/<id>` | | `Notification`: id, host, state, created, expires, and the envelope while it is `waiting` |
| `POST /v1/notifications/<id>/seen` | | 204 |
| `POST /v1/notifications/<id>/resolve` | | 204 |

**Messages**

[Requests about a message](#requests-about-a-message) says who may call each and what it checks. The routes marked no token are outside API Gateway's token check. The others need a registered device, and refuse a client the API does not know.

| Request | Body | Answer | Caller |
|---|---|---|---|
| `POST /v1/messages` | `DepositMessage`: account, id, phone, computer, written, envelope, the hash and size of each part, signature | `Message` without its envelope, and while it arrives a URL for each missing part, 201 | no token |
| `POST /v1/messages/<id>/take-back` | `TakeBackMessage`: account, phone, computer, written, signature | `Message` | no token |
| `GET /v1/messages?after=<message id>` | | `MessagePage`: the messages to collect, with their envelopes, signatures and the hashes and sizes of their parts, and the `after` of the next page | a computer |
| `GET /v1/messages?ids=<id>,<id>` | | `MessagePage`: the messages named, without their envelopes | a phone |
| `GET /v1/messages/<id>/parts/<n>` | | `Download`: a URL to read the part | a computer |
| `POST /v1/messages/<id>/claim` | `ClaimMessage`: phone, written, whether it has read the parts | `Message` | a computer |
| `POST /v1/messages/<id>/refuse` | `RefuseMessage`: the sealed reason | `Message` | a computer |

**Transcripts and assets**

| Request | Body | Answer |
|---|---|---|
| `GET /v1/transcripts?after=` | | `TranscriptPage`: transcripts in order of session id, removed ones included, without their segments, and the next page's cursor |
| `GET /v1/transcripts/<session>` | | `Transcript` with its committed segments from the first to the last |
| `POST /v1/transcripts/<session>/segments` | `BeginSegment` | `Upload`: URL, headers, expiry |
| `POST /v1/transcripts/<session>/segments/<n>/commit` | | `CommitResult`: the transcript, the sessions removed to make room |
| `GET /v1/transcripts/<session>/segments/<n>` | | `Download`: URL, expiry |
| `DELETE /v1/transcripts/<session>` | | 204 |
| `POST /v1/transcripts/evict` | `EvictTranscripts`: older than | `EvictResult` |
| `GET /v1/assets` | | `AssetList` |
| `POST /v1/assets` | `BeginAsset` | `Upload` |
| `POST /v1/assets/<id>/commit` | | `Asset` |
| `GET /v1/assets/<id>` | | `Download` |
| `DELETE /v1/assets/<id>` | | 204 |

Endpoints without the column need a registered device.

### The change feed

Every change to an account gets the next number in the account's feed: a record written or deleted, a device added, renamed or removed, new keys, a pairing started or moved to another state, a transcript removed, or the account's settings changed. The number is allocated in the same transaction as the change, conditioned on the previous number, so numbers have no gaps and a reader never sees a later change without the earlier ones.

`GET /v1/changes?since=<n>` returns the changes after `n` in order, with the current form of each changed record inline, each record once, up to `limit` (default 200, at most 500) and up to 4 MiB of response, whichever comes first, since a Lambda response is at most 6 MB. A page can hold fewer changes than were asked for. A change to a record that the sweep has since removed is left out, so a page can hold none and still move the position on. `more` says whether there are more. Each change has a `type`, one of `record`, `device`, `keys`, `pairing`, `transcript` and `account`; a Chord skips types it does not know. A `transcript` change names the session whose transcript was removed, whether by the limit, the retention or the user, with `removed` true, or one that a commit brought back after a removal, with `removed` false. The feed keeps 90 days; an older `since` gets `410 cursor_expired`, and Chord lists every record again.

The answer also carries `mail`, true when the caller is a computer with a [message](#messages) to collect and left out otherwise. It is no change and has no position: it says what waits at the time of the read, on a page with changes and on one without. It is said only while the mailbox is on for the account, and a mailbox that cannot be read leaves it out and does not hold the feed up.

A new machine lists the records with `GET /v1/records`, in pages bounded by count and by bytes in the same way, which also returns the feed position when the listing began, and follows the feed from there. `GET /v1/transcripts` is paged in the same way, up to 1,000 transcripts and 4 MiB, with `next` passed back as `after`. A page of these listings or of the history reads at most 4,000 items and 32 queries, counting the items a reset left that it passes over, so a page can hold few records or none and still carry a cursor; the listing ends at the page without one.

`GET /v1/history` returns the entries of the account, of a kind or of one record in the order of their sort keys, by kind, then id, then version. It is paged in the same way: up to `limit` entries (default 500, at most 500) and up to 4 MiB, with `next` an opaque cursor that is passed back as `cursor` and is absent on the last page.

Chord reads the feed at launch, when its window gains focus (at most every five seconds), every five minutes, after its own writes, on a nudge from the relay (at most once a second), and, while it is not connected to the relay, every three seconds while a pairing is pending or answered.

### Older and newer Chord

- The path carries the API's major version. A change an older Chord cannot read goes under `/v2`, and `/v1` stays.
- The wire crate is versioned by git tag, `wire-v<version>`, and Chord depends on a tag. Its serialized forms are pinned by tests and change only in ways the version before can read.
- Wire 0.2.0 is the one exception to both rules, made before the 1.0 launch while the account had no users. It changed pinned forms under `/v1` and added required fields: the hybrid signing keys and signatures, the X-Wing exchange key and sealed key, and the pairing's X-Wing key and encapsulation. A Chord built with an older wire crate is refused with `426 upgrade_required` through the minimum Chord version, and the accounts made before it are not read, since they are kept in an account table and a bucket that the deployment no longer uses. No account was made before it, so a Chord that still holds a record from before reads it as signed out and nothing more. From the 1.0 launch on, the rules hold without exception.
- `Chord-Version` lets the API refuse a Chord too old to be safe with `426 upgrade_required`. The minimum is configuration, not code. Versions are ordered as Semantic Versioning orders precedence, so a pre-release such as `1.0.0-beta.15` is below `1.0.0-beta.16`, and both are below `1.0.0`.
- Wire 0.2.1 adds the sealed tombstone of [Deleting](#deleting): `deleted` on `PutRecord`, and a body on a deleted `Record`. A Chord built with 0.2.0 reads a deleted record with a tombstone as one without, and removes its copy for any deletion. It deletes without a tombstone, so a Chord built with 0.2.1 keeps its copy of what such a deletion removes. An API that does not know `deleted` would store the tombstone as the record's content, which no machine opens, so the API that takes tombstones is deployed before any Chord sends one. The minimum Chord version is `1.0.0-beta.20`, the first Chord release built with 0.2.1, so a Chord built with 0.2.0 is refused with `426 upgrade_required`, and there is no deletion without a tombstone.
- Wire 0.3.0 adds the relay and signed removals: `RelayConfig`, the relay's topics, frame header, kinds, record types and reasons, the removal statement, `RemoveDevice`, `DeclinePairing`, `SignOutEverywhere`, `RemovalPage`, and the removal head in `DeviceList`. Every addition is optional or a new type, so the minimum Chord version does not move. A Chord built with an older wire crate syncs as before, does not use the relay, and removes devices without a statement.
- Wire 0.4.0 adds phones: the platforms `android` and `ios`, the phone pairing's and the device ticket's requests and answers, the errors `clock_skew` and `time_reused`, the error body's `time`, and a device's `added_by`. Every addition is a new type, a new value of an enum that reads an unknown value as unknown, or optional, so the minimum Chord version does not move. A Chord built with an older wire crate shows a phone's platform as unknown, and cannot add a phone.
- Wire 0.5.0 adds notifications: `notifications` in `Account`, the push registration, the event's requests and answers, and the content sealed in an event. Every addition is a new type or optional, so the minimum Chord version does not move. [What an older Chord does](#what-an-older-chord-does) says how the versions behave beside each other.
- Wire 0.6.0 adds APNs to [Registrations](#registrations). A phone or host using 0.5.0 reads `apns` as `Unknown` and still reads the FCM senders. A service using 0.5.0 refuses the unknown provider. The FCM forms stay the same.
- Wire 0.7.0 adds [Messages](#messages): `messages` in `Account`, the deposit, take-back, claim and refusal, the message and its page, the sealed content, the error `recipient_gone`, and the frame kind `mail` with its topic. Every addition is a new type, a new value of an enum that reads an unknown value as unknown, or optional, so the minimum Chord version does not move. A Chord built with an older wire crate deposits nothing, collects nothing, and drops a `mail` frame as one of a kind it does not know. A message to it waits until its time runs out.
- Wire 0.8.0 adds `mail` to the answer of [the change feed](#the-change-feed), and `collects_messages` to a device, its registration and its update. Each is optional, so the minimum Chord version does not move. A computer built with an older wire crate never says that it collects messages, so no phone leaves one for it, and it ignores `mail`.
- Wire 0.9.0 adds the reason `session_moved` and the optional `moved_to` to the sealed content of a [refusal](#requests-about-a-message). The service sees neither, so the minimum Chord version does not move. A phone built with an older wire crate reads the reason as unknown, ignores `moved_to`, and shows a message that was refused.
- Wire 0.10.0 adds `answer` to the sealed content of [a message](#what-a-message-holds) and the reason `request_over` to that of a refusal. The service sees neither, so the minimum Chord version does not move. The content's `version` stays 1, since a reader built with 0.9.0 misreads neither: it finds a message of kind `answer` without words, and a reason it reads as unknown and shows as a message that was refused. A higher version would make every message and refusal unreadable to it.
- Wire 0.11.0 sets the time a message can be collected to 3 days from when it was written, and gives the 30 days its ending is kept a constant of its own. No serialized form changes, so the minimum Chord version does not move. A phone built with an older wire crate gets the time a message runs out in the answer's `expires`, and a message it deposits 3 days or more after writing it is answered as `expired`.
- Wire 0.12.0 adds images to [a message](#what-a-message-holds): `part_sizes` beside the `parts` of a deposit and of a message, the addresses the parts are put to, `parts_read` of a claim, `collects_parts` of a device, `parts` in the account's `messages`, and `images` in the sealed content, whose `version` is then 2. Each is optional or a new type, and a message without images is the same bytes as before, so the minimum Chord version does not move. A phone built with an older wire crate sends no parts. A computer built with one never says that it collects them, so no phone leaves it a message with images, and the API does not list one to it. Were it given one, it would find the signature to be of something else, and its claim, which does not say that it has the parts, would take nothing. A service from before 0.12.0 does not say that it takes parts, so a phone deposits none with it.
- Wire 0.14.0 adds record type 5 for direct connection asks and offers. Older readers skip the record. The frame version and minimum Chord version stay the same.
- Wire 0.15.0 adds the optional device proof in [A new account key](#a-new-account-key) and the optional top-level boolean `rotation_device_proof` on `GET /v1/devices`. Older readers ignore both and the minimum Chord version stays the same. Only after every instance in a stage preserves proofs may the stage set `CHORD_ROTATION_DEVICE_PROOF=true` to advertise `true`. Otherwise the API omits the field. Without a true value a machine warns before rotating that other upgraded computers will need setup. The flag never authorizes a key.
- A Chord ignores kinds it does not know and never deletes them. A feed change of a type it does not know is skipped.
- Schemas are described in [Schemas](#schemas).

### Limits

Per account:

| What | Limit |
|---|---|
| records | 1,000,000 |
| a record's body | 256 KiB |
| a record's tombstone | 1 KiB |
| all record bodies, tombstones not counted | 4 GiB |
| transcripts | 1 GB |
| a segment | 16 MiB |
| assets | 32, 8 MiB each, 256 MiB together |
| registered devices | 20 |
| record writes and deletes, transcript removals and asset deletes | 1,200 an hour |
| segments and assets begun | 240 an hour |
| pairings started | 5 an hour |
| phone pairings opened | 10 an hour |
| device labels written, registering again included, and computers that begin to collect messages | 120 an hour |
| rotations of the account key | 5 an hour |
| resets | 2 an hour |
| removal statements for devices that are not registered | 2 an hour |
| account deletions, per GitHub user | 2 an hour |
| notification events created | 10 a minute, 500 a UTC day |
| changes of a phone's push registration, per phone | 10 an hour |
| messages begun | 30 a minute, 2,000 a UTC day |
| deposits sent again for messages that arrive | 30 a minute, 2,000 a UTC day |
| messages arriving or waiting | 500, 256 MiB of envelopes and parts together |
| a message | an envelope of 64 KiB and 24 parts of 900 KiB, 16 MiB together |
| a request body | 1 MiB |

The records limit is set where notes and the session list never meet it. Each session is two records, its own and its notes. Fifty sessions a day for ten years is 182,500 sessions and 365,000 records, and at a few KiB a record that is under 2 GiB. A deleted record counts until the sweep removes it, 90 days after its deletion. At the limit, a write that creates a record is refused with `413 quota_exceeded`, while writes to records that exist and deletes go on, so nothing already synced stops syncing. Chord keeps what it could not send on the machine, says that the account is full and what holds the most, and sends it once there is room.

The API counts writes, uploads begun, pairings, phone pairings opened, device labels written, rotations, resets and removal statements for devices that are not registered in hourly counters on the account and answers `429 rate_limited` past them. Rotations, labels and those removal statements are counted in the write that makes them, so one that is refused uses none of the limit, and a rotation refused because a device changed meanwhile can be made again at once. The others are counted when they are asked for. A push registration is counted in the write that makes it, in an hourly counter of the phone's own, and removing one is never refused. Events are counted in the write that creates them, in one item per account that holds the latest minute and day alone (see [The notifications table](#the-notifications-table)). An ended event put for a resolve of an id the API does not hold is counted as well. Past either limit the API answers `429 rate_limited`, with `retry_after` the seconds until the minute ends, or until the day does when that limit is reached as well; the host drops the event, and the session shows in the list as waiting all the same. The two figures are starting values, kept as configuration. A message is counted in the write that makes its item, as events are, whether by a deposit or by a claim or take-back that came before it. Past a rate the API answers `429 rate_limited` with `retry_after` as for events. A deposit sent again for a message that arrives makes the API ask S3 for its parts, so it is counted before that, in the same item but apart from new messages, and refused in the same way. While the account has as many messages waiting as it may, or as many bytes, a deposit is answered `429 rate_limited` with `retry_after` 300, since room comes when a computer collects. Removing a phone or computer normally gives back the room of its waiting and arriving messages, including their parts, in the write that removes it. When [the recount](#the-messages-table) fails, the inbox worker gives back the room later. Signing out everywhere empties the mailbox. Neither changes how many messages the account began in the minute or day. The phone keeps the message and tries again. A claim, refusal or take-back of a message the API holds is never refused by a limit. Account deletions are counted under the `GITHUB#<hash>` partition instead, since each deletion lets the next sign-in create a new account, and a count on the account would go with it. The counters of records, bytes and assets say what the account holds now; what a reset left is counted nowhere until the sweep removes it, and the limit on resets bounds how much of it there can be.

Some fields have limits of their own, in bytes: a device's label 1,024, a Chord version 64, a SPAKE2 message 64, an address at a push service 1,024, a notification's envelope exactly 4,096, a message's envelope 65,536, the envelope of a refusal's reason exactly 512, a phone's sealed join 4,096, the sealed answer to a phone 2,048, and the sealed reveal exactly 200. A request to a route that takes no token is at most 16 KiB, and the deposit of a message at most 96 KiB. Every key, signature, X-Wing ciphertext and sealed account key has its exact length and no other: an Ed25519 key 32 and signature 64, an ML-DSA-65 key 1,952 and signature 3,309, an X-Wing public key 1,216 and ciphertext 1,120, the account key sealed in a pairing 56, and the ciphertext of an account key sealed in a rotation 32. A certificate is about 8.8 KiB in JSON, a rotation statement about 7.2 KiB without a device proof or 11.7 KiB with one and a removal statement about 4.6 KiB, so a rotation that keeps 24 devices is about 265 KiB with a proof and a short keyring and a sign-out everywhere with 24 statements about 110 KiB, within the limit on a request body. The limit on registered devices can be set no higher than 24, because a sign-out everywhere with a statement for each device removes them all in one transaction, and a DynamoDB transaction holds 100 items.

Each rotation adds a statement to `GET /v1/account/keys` and an older key to the keyring. Each older key takes about 130 bytes in JSON, including its epoch and the 77-byte envelope encoded as base64url. At five rotations an hour the full response grows by about 1.4 MiB a day with proofs. Asking with `after_epoch` skips earlier statements but always returns the whole keyring.

Released versions of Chord read at most 1 MiB from this endpoint. Including the growing keyring, a full history fits about 86 rotations with proofs or 140 without. Chord raises its own read limit for device proofs. The function's 6 MiB response limit fits roughly 500 rotations with proofs or 820 without. A reset clears the history and replaces the keyring.

In front of that are three coarser bounds. CloudFront's web ACL limits each IP address to 100 requests in five minutes on `/connect/*` and `/auth/*`, of which 10 on `/connect/device` and `/connect/verify` together, and 1,500 on `/v1/*`, of which 600 on the paths of the routes that take no token: the phone's side of a phone pairing, `/v1/device-tickets`, `/v1/messages` and the take-back of a message. The listing of messages takes a token and is counted with them, since it shares the path of the deposit. The limits match each path URL-decoded, normalized and in any case, since the issuer matches its paths in any case. Each HTTP API throttles its stage to a burst of 2,000 and 1,000 requests a second; that throttle is one bucket for every caller, so it is set well above ordinary traffic and is there to bound cost, not to be fair. When the deployment reserves concurrency, each function has a reserved concurrency, which is the ceiling on what a flood can cost. When it does not, the functions apart from the check share the account's concurrency limit, so a flood on one can use it up and throttle the others; the web ACL, the stage throttle and that limit are then the bounds. The reservation is to be switched on once the account's limit allows it.

## Storage

### The account table

The API and the issuer share one DynamoDB table with a string partition key `pk`, a string sort key `sk`, a time to live attribute `ttl`, and one global secondary index, `sweep`, on `sweep_pk` and `sweep_due`, which projects the keys only. Items for the sweep are in it under `SWEEP`, ordered by when they are due, and an account's transcripts that are not removed are in it under `HELD#<account id>#<generation>`, ordered by their last upload. Numbers in sort keys are zero-padded to 20 digits so they sort. Point-in-time recovery is on for it, so it can be restored to any moment in the last 35 days, and what is deleted from it stays in that history for as long.

| `pk` | `sk` | Holds | Expires |
|---|---|---|---|
| `RELAY` | `SWITCH` | the only item in this partition. `destination` is a string, `iot` or `own`. `revision` is a nonnegative integer that increases on every destination write. `enrolment` holds either `*` or up to 32 comma-separated lowercase SHA-256 digests of canonical account id strings. Only dev treats a missing enrolment as all accounts. The relay monitor stores its sequence in `serialNo` and a JSON string in `monitor` with the move time, whether the move was automatic, active warnings and their last report times, health streak, outage and automatic return days, pending notifications and their attempt times, drain status and transfer totals. | |
| `IOT#<UTC hour>` | `<device>` | The latest IoT grant for that client id in this hour since the Unix epoch. `ownerHash` is the same account digest used for enrolment. The return to own queries the current and preceding hours, newest first, skipping expired grants and accounts staying on IoT. | `ttl` at 20 minutes from the grant, covering the 15 minute credential and IoT’s minimum disconnect timer |
| `RELAY_LOAD` | `RUN` | dev only. The workflow run and attempt in `owner`, `commit`, switch `revision`, load settings and ticket mode in `plan`, `workerBuild`, fixed deadline `endsAt` and full load time `ready` in Unix seconds, and the aggregate `report`. The workflow removes it after writing the summary or to stop an active run. | seven days after the deadline |
| `GITHUB#<hash>` | `LINK` | the account id, created | |
| `ACCOUNT#<id>` | `META` | the account; see below | |
| `ACCOUNT#<id>` | `KEYS` | the ASPK, its Ed25519 half as `aspk` and its ML-DSA-65 half as `aspk_ml_dsa`; the keyring, the newest epoch | |
| `ACCOUNT#<id>` | `ROTATION#<to epoch>` | a rotation statement: the epochs, created, the new ASPK as `aspk` and `aspk_ml_dsa`, and the signature's Ed25519 half as `signature` and its ML-DSA-65 half as `signature_ml_dsa`. The optional `device_proof` map holds `device_id` (S), `signature` (B) and `signature_ml_dsa` (B) | |
| `ACCOUNT#<id>` | `DEVICE#<device>` | a registered device; see below | |
| `ACCOUNT#<id>` | `REVOKED#<device>` | removed at | after 31 days |
| `ACCOUNT#<id>` | `REMOVAL#<seq>` | a removal statement: `previous`, the removed and the removing device, created, `signature` and `signature_ml_dsa`, and the removing device's certificate as its `DEVICE` item holds it, each attribute's name with `by_` before it | |
| `ACCOUNT#<id>` | `REC#<kind>#<record>` | the record, with its size and the Chord version that wrote it; once deleted, its tombstone as its body | |
| `ACCOUNT#<id>` | `HIST#<kind>#<record>#<version>` | a replaced version with its schema and writer, why, when | after 30 days |
| `ACCOUNT#<id>` | `FEED#<n>` | the change | after 90 days |
| `ACCOUNT#<id>` | `PAIRING#<pairing>` | the joiner's device id, platform, Chord version, SPAKE2 messages, the joiner's X-Wing public key as `xwing`, once answered the encapsulation `enc` and the sealed key `sealed`, the answering device, state, created. Its id can start a pairing again once this item's time has passed | a day after it closes |
| `PHONEPAIRING#<pairing>` | `PHONEPAIRING` | a phone pairing: the account id, the device that opened it, the account's generation, the commitment, `E_D`'s public key, the state, created, and once there they are the join with the time it came, the reveal, and the answer with the device to create, the newest epoch and the time it came. Its id can be opened again once this item's time has passed | an hour after its `expires` |
| `TICKET#<hash>` | `TICKET` | a device ticket under the base64url SHA-256 of the ticket's bytes: `account_id` and `device_id` as strings in base64url, `created`, when it was drawn, and `ttl`, when it expires; written by the API, read and deleted by the issuer | 60 seconds after it was drawn |
| `ACCOUNT#<id>` | `TRANSCRIPT#<session>` | the life, the first and last committed segment, bytes, last upload, removed at, a revision, an open base's start and bytes, and while it is not removed `sweep_pk = HELD#<account id>#<generation>` and `sweep_due` its last upload | |
| `ACCOUNT#<id>` | `TRIM#<session>` | segments of the transcript's earlier lives or below its first are left to remove: `sweep_pk = SWEEP` and `sweep_due` | |
| `ACCOUNT#<id>` | `SEG#<session>#<life>#<n>` | size, SHA-256, epoch, base, more, state, upload id, the object's key, `begun`, when its last URL was issued, committed | |
| `ACCOUNT#<id>` | `ASSET#<asset>` | size, SHA-256, epoch, state, upload id, the object's key, `begun`, when its last URL was issued, committed | |
| `ACCOUNT#<id>` | `UPLOAD#<upload>` | an upload begun: its object's key, the sort key of the item it was begun for, when its URL was last issued, `sweep_pk = SWEEP` and `sweep_due` | |
| `ACCOUNT#<id>` | `RATE#<counter>#<hour>` | a count | after two hours |
| `ACCOUNT#<id>` | `RATE#push-<device>#<hour>` | the changes one phone made to its push registration | after two hours |
| `GITHUB#<hash>` | `RATE#deletes#<hour>` | the account deletions of the GitHub user | after two hours |
| `ACCOUNT#<id>` | `RESET#<generation>` | a reset whose leftovers are to remove: `gen`, the generation the reset began, the last object key its search for unnamed objects reached, `sweep_pk = SWEEP` and `sweep_due` | |
| `PURGE#<id>` | `PURGE` | a deleted account to remove, `sweep_pk = SWEEP` and `sweep_due` | |
| `POLL#<hash>` | `POLL` | `last`, the time of a device code's last poll, under the base64url SHA-256 of the device code; written by the issuer alone (see [A machine without a browser](#a-machine-without-a-browser)) | ten minutes after the poll |
| `DEVICECODE` | `<entry id>` | `due`, when the approved device code whose OpenIddict entry has this id stops working; written by the issuer at the approval and deleted with the entry, by the issuer when the code is redeemed and by its scheduled task once `due` has passed | a day after `due` |

Last seen is written at most once an hour per device.

A transcript's life goes up by one each time it is removed, and its segments are keyed by it, so the segments of a transcript removed and begun again never meet those of its earlier life. The life is the server's alone; the wire numbers segments from 1 within the current one.

A deleted `REC` item carries no `ttl`. It carries `sweep_pk = SWEEP` and a `sweep_due` 90 days after the deletion, and the sweep removes it, because the `records` counter has to go down in the same transaction and DynamoDB's own expiry changes no counter.

`REC`, `HIST`, `FEED`, `ROTATION`, `REMOVAL`, `PAIRING`, `TRANSCRIPT`, `SEG` and `ASSET` items carry `gen` N, the account's `generation` when the item was written, and one without `gen` counts as generation 0. A reset raises `generation` by one and removes none of these items itself. From then on an item whose `gen` is below the account's `generation` is absent to every read, and a write that finds one where it would put a new item writes over it and counts it as nothing. The cutoff is a generation and not a time or a feed position, because neither tells an item written before the reset from one written just after it: the two can fall in the same second, and a new item can take the sort key of an old one, as a record written again under its id does, or the next account key's `ROTATION#2`. Every one of these items is written in a transaction conditioned on the feed position in `META`, and the reset moves that position, so a write prepared before the reset cannot commit after it without reading `META`, and with it the new generation, again.

The four items both functions read are fixed attribute by attribute, since each function is written against them separately. The relay's authorizer and the notification sender each read three of them. `S` is a string, `N` a number, `B` bytes, `BOOL` a truth value and `M` a map; times are seconds since 1970.

`LINK`. The issuer writes it when it creates an account and reads it at every sign-in. The API deletes it when the account is deleted.

| Attribute | Type | Holds |
|---|---|---|
| `account_id` | S | the account id, base64url |
| `created` | N | |

`META`. The issuer creates it, and after that writes only `terms_version` and `terms_at`, in an update on the condition `attribute_exists(pk)`, so that a sign-in that races a delete does not leave an item with two attributes and no account. When the condition fails, the issuer reads `LINK` again and goes on from what it finds, which for a deleted account is creating a new one. The API writes everything else, apart from `relay_blocked`, which only the workflow that blocks an account writes. Both read it, and so do the relay's authorizer and the notification sender.

| Attribute | Type | Holds | Written by |
|---|---|---|---|
| `created` | N | | the issuer, once |
| `github_hash` | S | the hash in the `LINK` item's key, so the API can delete the link | the issuer, once |
| `terms_version` | S | the terms the user last accepted | the issuer |
| `terms_at` | N | when | the issuer |
| `signed_out_at` | N | 0 until the account is signed out everywhere | the API |
| `feed` | N | the feed position, 0 at creation; the first change is 1 | the API |
| `feed_floor` | N | the lowest position the feed still holds | the API |
| `generation` | N | the resets the account has had, 0 when absent | the API |
| `devices_version` | N | the devices version, 0 at creation | the API |
| `schemas` | M | kind to the highest schema written, N | the API |
| `records`, `record_bytes` | N | records held, and the bytes of their bodies | the API |
| `transcript_bytes` | N | bytes of committed segments | the API |
| `assets`, `asset_bytes` | N | assets held, and their bytes | the API |
| `devices` | N | registered devices | the API |
| `removals` | N | the removal log's last `seq`, 0 when the log is empty or the attribute absent | the API |
| `removals_head` | B | the SHA-256 of the last statement's signed bytes, absent when the log is empty | the API |
| `relay_blocked` | N | 1 when the account is cut off from the relay, absent otherwise; any other value also counts as a block | the block workflow |
| `settings` | M | the account's settings, such as `transcript_retention_days` N | the API |
| `orphans_after` | S | the last object key the daily search for unnamed objects reached, absent when the next search starts from the first | the API |
| `sweep_pk` | S | `SWEEP` | the issuer, once |
| `sweep_due` | N | when the sweep next visits | the issuer at creation, then the API |

`DEVICE#<device>`. Only the API writes it, at a registration, at the first machine's keys and at a phone pairing's finish. The issuer reads that it is there when it refreshes a token issued to `chord-remote` whose sign-in is more than an hour old, and the relay's authorizer at every connect and refresh. The notification sender reads it before each message, and may remove `push` from it and change nothing else.

| Attribute | Type | Holds |
|---|---|---|
| `dsk` | B | the DSK's Ed25519 public key, 32 bytes |
| `dsk_ml_dsa` | B | the DSK's ML-DSA-65 public key, 1,952 bytes |
| `dxk` | B | the DXK, an X-Wing public key, 1,216 bytes |
| `created` | N | the certificate's time |
| `signature` | B | the certificate's Ed25519 signature, 64 bytes |
| `signature_ml_dsa` | B | the certificate's ML-DSA-65 signature, 3,309 bytes |
| `platform`, `chord_version` | S | |
| `label` | B | the label's envelope |
| `registered`, `last_seen` | N | |
| `added_by` | B | for a phone, the device id of the desktop that added it |
| `collects_messages` | BOOL | true for a computer that collects messages, and false or absent otherwise |
| `collects_parts` | BOOL | true for one that also collects messages with images, and false or absent otherwise |
| `ticket_time` | N | the time of the last device ticket request the API took from the device, absent until the first |
| `push` | M | for a phone with notifications on, its registration: `provider`, `environment` and `address` S, `address_version`, `registered` and `refreshed` N. Absent otherwise. Written by the API, and removed by the API and the notification sender |
| `sealed` | M | after a rotation that kept the device: `epoch` N, and `enc` B and `key` B, the HPKE encapsulated key (1,120 bytes) and the account key sealed with it (32 bytes) |

`REVOKED#<device>`. Only the API writes it, when a device is removed, when a pairing is declined, for every device at a sign-out everywhere, and at a reset for every device but the one that resets, which goes on as the first machine. The API reads it on every request, a device ticket request among them, the issuer when a refresh token or a device ticket is redeemed and when a sign-in carries a device hint, the relay's authorizer at every connect and refresh, and the notification sender before each message.

| Attribute | Type | Holds |
|---|---|---|
| `removed_at` | N | |
| `ttl` | N | `removed_at` plus 31 days, a day longer than a refresh token lives, so no token of the device outlives the mark |

An account is created by the issuer in one `TransactWriteItems`: a put of `LINK` on the condition `attribute_not_exists(pk)`, and a put of `META` with `created`, `github_hash`, every number the API writes at 0 but `removals`, which reads as 0 while absent, `schemas` and `settings` empty, `sweep_pk = SWEEP` and `sweep_due` a day after creation. The terms are written after it, in the update above. When the condition fails, another sign-in for the same GitHub account got there first; the issuer reads `LINK` and uses that account. The link and the account therefore exist together or not at all, and one GitHub account never gets two.

DynamoDB removes an expired item some time after its `ttl`, up to a few days. Nothing relies on the removal: every read of a `REVOKED`, `PAIRING`, `PHONEPAIRING`, `TICKET`, `HIST` or `RATE` item ignores one whose `ttl` has passed, and a `REVOKED` item read late only refuses a token that has expired anyway.

A write of a record is one transaction: the `META` feed position moves from `n` to `n + 1` on the condition that it is `n`; the record is put on the condition that its version is the one the write names; the usage counters are changed by the difference; the feed item `n + 1` is put; and the replaced version is copied to a `HIST` item. A transaction that fails on the feed position is retried. Every transaction that only a registered device may make also checks that the caller's `DEVICE` item is still there, so a device removed while its request was under way writes nothing. A registration, which the device makes before it has a `DEVICE` item, checks instead that the device has no `REVOKED` item in force and that the sign-in is not older than `signed_out_at`, so a removal, a declined pairing or a sign-out everywhere that commits while the registration is under way wins over it.

A removal that carries statements puts their `REMOVAL` items in the transaction that removes the devices, and moves `removals` and `removals_head` in `META`. The transaction's condition on the feed position, which every change to the log moves, holds it to the head the first statement names. A sign-out everywhere with a statement for each device writes four items per device and `META`: 81 for 20 devices, and 97 for 24, within a transaction's 100.

A reset is one transaction: every `DEVICE` item is deleted and a `REVOKED` item put for each but the caller's; `KEYS` is deleted; in `META` the counters of records, transcripts and assets and `schemas` are emptied, `devices` and `removals` go to 0 and `removals_head` is removed, `devices_version` and `generation` go up by one, and `feed_floor` becomes the position of the reset's own change, the one feed item it puts; and a `RESET#<generation>` item is put for the sweep, with the new generation as `gen` and a `sweep_due` 16 minutes on, when every URL issued before the reset is dead. The account is consistent from the moment the transaction commits, and the request deletes nothing else.

A deletion of the account is one transaction as well: `META`, `KEYS` and `LINK` are deleted and the `PURGE` item is put, due 16 minutes on, when every URL issued before the deletion is dead, with `until` an hour later, when every PUT begun through one has ended. With `META` gone every token of the account is refused, and the sweep removes what is left.

### The notifications table

Notification events are in a DynamoDB table of their own, with `pk`, `sk` and `ttl` as in the account table, and one global secondary index, `due`, on `due_pk` and `due`, which projects the keys only. It has no point-in-time recovery, no backup and no stream, so nothing keeps what is deleted from it. A transaction can hold items of both tables, and the ones below that only a registered device may make check its `DEVICE` item in the account table.

| `pk` | `sk` | Holds | Due |
|---|---|---|---|
| `ACCOUNT#<id>` | `EVENT#<event>` | the host's device id, state, created, expires, the account's `gen` when it was created, and while it is `waiting` the envelope | at `expires` |
| `ACCOUNT#<id>` | `OUTBOX#<event>` | nothing more: the event's messages are still to be queued | a minute after it was put |
| `ACCOUNT#<id>` | `COUNT` | the latest minute and UTC day in which the account created an event, and how many it created in each. An event that comes with an earlier time than the last counts in the latest minute and day, so a clock that is behind begins no count again | when that day ends |
| `SENDER` | `STOP` | `stopped` N, the stop switch; absent or 0 when messages go out, and any other value stops them | |

Every item but `STOP` carries `due_pk = DUE`, its `due`, and a `ttl` an hour after it. An event whose `gen` is below the account's `generation`, or whose host has no `DEVICE` item, is absent to every read.

Creating an event is one transaction: a check that `META` is there with the generation read, a check of the host's `DEVICE` item, a put of the event on the condition that no item has its id or that the one there is absent to every read, the new `COUNT` on the condition that it is as it was read, and a put of the `OUTBOX` item. Resolving an id the account does not hold is the same transaction, with the event `resolved` and without an envelope, and with no `OUTBOX` item. Marking an event seen or resolved is one transaction too: a check of the caller's `DEVICE` item, and an update that moves the state forward and removes the envelope.

### The messages table

Messages are in a DynamoDB table of their own, with the keys, the `ttl` and the `due` index of the notifications table, and like it without point-in-time recovery, a backup or a stream, so nothing keeps an envelope that is deleted.

| `pk` | `sk` | Holds | Due |
|---|---|---|---|
| `ACCOUNT#<id>` | `MESSAGE#<message>` | the phone's device id as `from`, the computer's as `to`, state, written, created, expires, the account's `gen` when it was created, the size of the envelope with its parts, `digest`, the SHA-256 of the bytes the phone signed, `reason`, the sealed reason of a refused message, `take_back` when it was asked back after it was taken, and until its parts are deleted `parts`, the SHA-256 and the size of each, `upload`, the id that ends their keys in S3, `puts_until`, when the last URL to put one is dead, `found`, which of them were seen in S3, and `moved`, when the message was deposited, URLs were last given or a part was last found | while it waits, a day after it was created or last visited and at `expires`; while it arrives, after as long as has passed since `moved`, from a minute to a day, and at `expires`; once ended, at once while it has `parts`, then an hour after `puts_until`, and then at `expires` |
| `ACCOUNT#<id>` | `MAIL#<computer>#<message>` | what the computer has to collect: `from`, written, created, expires, `gen`, and for a waiting message the envelope as `sealed`, the signature and `parts`. Without an envelope it says that a message the computer took was asked back | |
| `ACCOUNT#<id>` | `ARRIVING#<message>` | what the `MAIL` item of an arriving message will hold | |
| `ACCOUNT#<id>` | `COUNT` | the latest minute and UTC day in which the account began a message and how many it began in each, as for events, the same under names that begin with `again_` for the deposits of arriving messages sent again, `gen`, and as `waiting` and `bytes` how many messages of that generation arrive or wait and the bytes of their envelopes and parts, with `released` true when messages of removed devices are excluded | when that day ends, and then once a day while a message waits |

The envelope is in an item of its own so that a computer's listing reads what waits for it and none of what has ended. The listing reads the table and not an index, so it holds every message whose deposit was answered before the listing began. `expires` is when a waiting message runs out, and once a message has ended, when it is deleted. `ttl` follows the end alone and not the daily visit, so a worker that stands still loses no message. An arriving message's envelope is under a key the listing does not read, so the computer finds nothing of it. A `MAIL` or `ARRIVING` item has no `due`: it goes in the write that ends its message, or with the ended message when it says that it was asked back.

A message whose `gen` is below the account's `generation`, or whose phone or computer has no `DEVICE` item, is absent to every read.

Beginning a message is one transaction: checks that `META` is there with the generation read and that both `DEVICE` items are there, a put of the message on the condition that no item has its id, the `COUNT` on the condition that its rates are as they were read and that there is room, and for a deposit the `MAIL` item, or the `ARRIVING` item of a message with parts. When its parts are there, one transaction puts the message as `waiting`, puts the `MAIL` item and deletes the `ARRIVING` item. Ending a message is one transaction too: the two device checks, a put of the ended message on the condition that the item is still in the state it was read in, the deletion of its `MAIL` or `ARRIVING` item, and the `COUNT` lowered. A transaction that fails on a condition is tried again from new reads, up to eight times.

A removal reads `COUNT` and, when messages wait and at least two devices remain, reads the account's `MESSAGE` items with strong consistency. It counts only messages of this generation that wait or arrive between devices that remain. The transaction that removes the devices sets `waiting` and `bytes` to those totals on the condition that the generation, rates of new messages, totals and presence of `released` are as read, or checks that an absent `COUNT` is still absent. A deposit changes the rates and a claim lowers the totals, so either can make the removal read again. A deposit needs no further read.

A new count and a successful recount carry `released` set to true. The API gives the recount up to three attempts and three seconds in all. When either runs out or a read or calculation fails, the removal goes ahead without changing the totals. It removes only `released` from `COUNT` on condition that the item exists. When it is absent the API retries the removal without writing a count.

Without `released` the worker gives back the room of a removed device's message when it deletes it. A message excluded by a previous recount can then give its room back twice, leaving the count temporarily too low until the next successful recount or the count expires. A worker lowering the count checks the same fields as a recount, including whether `released` is true or absent, so a change while it works makes it try again on a later visit.

### The sweep

The sweep is a function of its own, made from the API's program, which runs every hour on a schedule. It reads the `sweep` index for items due and, for each account: raises the feed floor to the first feed item younger than 89 days, removes transcripts past the account's retention, searches the next part of the account's objects for ones no item names, and sets the next visit a day later once no transcript past the retention is left. The daily search lists the account's keys in order from `orphans_after` in `META`, reads the items each key could be named by in one batch per page, and deletes the keys none of them names, as the `RESET` item's search does. It handles what the visit's bound leaves after the retention, sets `orphans_after` to the last key it listed, and removes it on the visit whose listing reaches the end, so the next search starts from the first key again. For each deleted record that is due it deletes the item and lowers `records` by one, in one transaction on the conditions that the item is still a deleted record, that its `gen` is the account's `generation`, and that `META` still has that generation; a deleted record of an earlier generation is left to the `RESET` item. For each `RESET` item that is due it deletes the account's `REC`, `HIST`, `FEED`, `ROTATION`, `REMOVAL`, `PAIRING`, `TRANSCRIPT`, `SEG` and `ASSET` items whose `gen` is below the `RESET` item's, each on the condition that its `gen` is still below it, then each object that no item left names, then the `RESET` item. It finds those objects by listing the account's keys in order from where the `RESET` item says the last visit stopped, reading the items each key could be named by in one batch per page, and deleting the keys none of them names; it deletes the `RESET` item on the visit whose listing reaches the end. It changes no counter in doing so, since the reset emptied them, and touches no `META`, `KEYS`, `DEVICE`, `REVOKED` or `RATE` item. For each due `TRIM` item it deletes the segments of the transcript's earlier lives and those before its first, with their objects, reading only those, since they sort below every segment the transcript holds; once none are left it deletes the `TRIM` item on the condition that it is still due when it was read, so a removal or base since puts it again for later. `UPLOAD` and `TRIM` items carry no `gen` and outlive a reset, since each is what leads to objects. An `UPLOAD` item is written over freely, and the sweep conditions its deletion on the upload it names and on `sweep_due`, never on a generation; a `TRIM` item whose transcript is of an earlier generation is deleted with nothing else, as the `RESET` item removes those segments. For each due `UPLOAD` item it deletes the item alone when what it was begun for was committed with it; otherwise it deletes the segment or asset item, in a transaction on the conditions that it is still begun with that upload and the `UPLOAD` item is still due when it was read, then the object, then the `UPLOAD` item. For each `PURGE` item it deletes the account's remaining objects and items, those in the notifications table and the messages table included, and deletes the `PURGE` item once a visit finds nothing left and `until` has passed; a visit that finds nothing before then makes the item due at `until`.

Nothing that leads the sweep to an object comes due while a URL to put that object may still be used: an `UPLOAD` item, a `TRIM` item, a `RESET` item and a `PURGE` item are each due no sooner than 16 minutes after the last URL issued for what they cover. A PUT that S3 accepted before its URL expired can still end later, after the item that named its object is gone; the daily search finds such an object within the days its listing of the account takes, and deletes it. A deleted account has no daily search, and its `PURGE` item stays for the hour such a PUT may take. A message keeps naming its parts for as long. Every object is put after the item that names it is written, and an item goes only after its object, so the search can run while URLs are in use and an object it finds unnamed is always one left over. The sweep deletes an object before the item that names it, and every deletion is conditioned on what was read. The one exception is a deleted account's items, which the `PURGE` duty deletes without a condition: with `META` gone no request writes to the partition. A run stopped at any point therefore leaves items that are still due and an object at most already gone, and the next run goes on from there. A visit handles at most 2,000 items or objects and leaves the rest due, and a run makes at most 5,000 visits and starts none after 240 seconds. An item a run could not finish is logged by its kind, such as `TRIM`, and never by its key, which names an account. The API never deletes an object. The sweep's role may, and the inbox worker's may delete the parts of messages.

### Other tables

- **The alarm mail table**, keyed by a string `category`, holds the [delivery identifiers and daily counts](#alarm-mail).
- **The issuer's OpenIddict table**, with the key schema and indexes the `Community.OpenIddict.AmazonDynamoDB` package defines, holding applications, scopes, authorizations and token entries.
- **The issuer's key table**, keyed by a string `id`, holding the Data Protection key ring, readable only by the issuer. Each item is one element of the ring: its name in `id` and its XML in `xml`, with the key's secret wrapped by KMS `Encrypt` under the encryption context `purpose = chord-issuer-data-protection`. The issuer reads the table with `Scan`. The first key comes to exist when the first instance finds the ring empty: it stores the key under the fixed `id` `first-key` with `PutItem` on `attribute_not_exists(id)`, so of instances that start on an empty ring at once only one key is stored, and each instance takes that key once it reads the ring again. Later keys are stored under their own names.

### S3

One private bucket holds transcripts, assets and the parts of messages:

```
t/<account id>/<session id>/<transcript's life, 10 digits>-<segment number, 10 digits>-<upload id>
a/<account id>/<asset id>-<upload id>
m/<account id>/<message id>/<number of the part>-<upload id>
```

The upload id is 16 random bytes in base64url, chosen by the API when the upload is begun and kept on the segment's, asset's or message's item, which is the only way to the object. The parts of a message share one. A key holds everything in the keys of the items that can name its object: the `SEG` or `ASSET` item and the `UPLOAD` item, or the `MESSAGE` item, which is in the messages table.

Public access is blocked, encryption is SSE-S3, requests without TLS are refused, and a lifecycle rule moves objects larger than 128 KiB to Standard-IA after 30 days. Another deletes the parts of messages after 7 days, as a backstop that S3 runs about once a day. Objects are put and got only by presigned URL. The API holds no `s3:ListBucket`, so S3 answers its read of a missing object with 403 rather than 404; the API reads either as missing and logs the 403 without the key, since a fault in its own permissions answers the same. For the parts of a message, which are often missing when they are read, it logs only how many were refused. The static pages are in a second bucket that only CloudFront can read.

## Deployment

The CDK app, in C#, has two stacks.

- **The edge stack**, in us-east-1: the certificate for `<domain>`, the web ACL, which keeps no log, samples no request and answers a caller past one of its [limits](#limits) with 429, and the budgets of the relay and of notifications, since AWS Budgets is not in eu-north-1, each with an SNS topic for its notifications.
- **The main stack**, in eu-north-1: the account table and the issuer's tables, the bucket, the KMS signing key, the KMS key that wraps the Data Protection key ring, the secrets (the GitHub hash key, 32 random letters and digits whose ASCII bytes are the key, generated once and retained, the GitHub App credentials, and the origin secret), the issuer's and the API's functions and their HTTP APIs, the sweep's function and its hourly schedule, the issuer's device code prune and its schedule of five minutes, the pages bucket and its content, the CloudFront distribution, the Route 53 records, a metric filter on the issuer's log that counts unknown device codes with its alarm, and the relay: the authorizer's function, the IoT authorizer that calls it with token signing off, the permission for IoT to invoke it, a certificate for `relay.<domain>` in eu-north-1, the IoT domain configuration with the authorizer as its default, overriding turned off and the TLS 1.3 security policy, its Route 53 record, which points at the AWS account's IoT data endpoint, the CloudWatch alarms and an SNS topic for them, and the role the block workflow runs as, which GitHub's OIDC provider lets only the stage's environment of this repository assume and which may only write `relay_blocked` in `META`, query the keys under an `ACCOUNT#` partition and call `DeleteConnection`, with the additional parameter read described under [Commands to Chord’s own relay](#commands-to-chords-own-relay) where enabled. A stage other than production also has the bucket that holds the OpenTofu state of what Google holds for the push proof, which no function or role of the service may reach, and the relay probe's role, which may sign with the stage's signing key and write the probe's own two accounts, and can have a function, off unless asked for, that shows its role can send through Firebase Cloud Messaging without a stored Google key. Nothing invokes that function but the role the Push proof workflow assumes, which GitHub's OIDC provider lets only the stage's environment of this repository assume and which may only invoke it. The function runs as the notification sender's role, since Google trusts that role by name, and has the following access in common with it: read `META`, `DEVICE` and `REVOKED` items in the account table for their keys, `generation`, `push` and `ttl`, and remove `push` from a `DEVICE` item; read the stop switch and every attribute of an event but its envelope in the notifications table; receive, delete and hide messages of the notifications queue; and write the sender's log and its own. It writes nothing to a table or the queue itself. The [push proof](push-proof.md) describes it. The Deploy dev workflow applies what Google holds, with a login that Google gives to the dev environment alone and the deploy role, which that bucket's policy lets touch only the state object and its lock file.

The main stack also holds the messages table of [Messages](#messages), which the API, the sweep and the inbox worker reach in the accounts' partitions alone. The mailbox is on only for the accounts the deployment lists.

With the relay switch enabled, the main stack includes the [check function](#the-check-for-chords-own-relay), its public HTTPS function URL, invocation permissions, role and log group. The API and sweep can read the command parameter and neither can write the switch. In production the relay probe can only read the main stack outputs. It checks health and refusals on both carriers. Only the dev probe can sign test credentials.

The main stack also holds what [Notifications](#notifications) needs: the notifications table, the queue and its dead-letter queue, both encrypted with SQS's own keys, the sender's function, which takes at most five messages at once, the inbox worker and its schedule of a minute, alarms on the depth of the dead-letter queue, on the sender's failures, on provider and credential refusals and on the inbox worker as [The inbox worker](#the-inbox-worker) says, and the role of the workflow that sets the stop switch, which may write items in the partition `SENDER`, with no attribute but the keys and `stopped`, and read the main stack's outputs to find the table. IAM cannot narrow the grant to the one sort key `STOP`, and nothing reads any other item in that partition. A stage has the queue and sender when it has a Firebase project or at least one configured APNs environment. Each Apple key is in a separate secret in the stage’s Secrets Manager. The owner supplies the secret before configuring its ARN and app topic. The API can describe the named secrets. Only the sender can read their values. Its role allows this only for calls with the sender function’s ARN as their source, so the push proof cannot read them. The sender's role has a fixed name, since Google trusts it by name, and the push proof's function, where there is one, runs as it too. It may read `META`, `DEVICE` and `REVOKED` items in the account table and remove `push` from a `DEVICE` item, and may read the stop switch and every attribute of an event but its envelope. The API's role may put messages on the queue and not take them, and may write the accounts' partitions of the notifications table and not the stop switch. A budget in the edge stack, of 50 dollars a month, covers the table, the queues and the two functions by a cost tag they share, and notifies the operators when the actual cost passes 80% of it and when the forecast passes all of it. The tag counts only once it is activated as a cost allocation tag, by hand, once for each AWS account, after the first deploy that tags a resource and once billing lists the key, up to a day later; until then the budget counts nothing. What notifications add to the API's own function and the account table is not told apart in AWS's bill and is outside it.

Notifications are on only for the accounts the deployment lists, and `GET /v1/account` gives the state `off` to every other account, so no phone of it registers and no event of it is taken. Synthesis refuses a list of accounts on a stage without a sender or when the privacy page lacks a marked entry for any configured provider. The page says what each gets as described in [The privacy contract](#the-privacy-contract).

On the pages path alone, CloudFront functions serve `/` from `index.html` and a path such as `/sign-in` from `sign-in.html`, and answer a path with no file with `404.html` and the status 404. The error answers of the issuer and the API pass through unchanged. The pages are sent with a content security policy that allows no script and nothing from another origin. Its `form-action` names the account's own origin, `https://github.com` and `http://127.0.0.1:*`, because a browser may apply it to every redirect that follows a form post, and signing in redirects to GitHub and to Chord's loopback. The icon has a policy of its own, which allows its inline style.

The functions run on `provided.al2023` on arm64. The API is a static musl binary, and the sweep's and the relay authorizer's functions are made from the same one. The authorizer has 256 MB and five seconds, the most IoT waits for it; at 256 MB a new instance answers its first connect in about 0.4 seconds, against 0.8 at 128 MB. The API's role may call IoT's `DeleteConnection` on any client and publish to `chord/v1/*/*/server`, the topics no device may publish to, and nothing else in IoT. The deployment does not create IoT's logging setting, which is one for the AWS account and region, and leaves it off. The sweep has five minutes to run in and is called with the event `{"source":"chord.sweep"}`. The API's function has 29 seconds, since API Gateway gives up on a request after 30.

The issuer is published with Native AOT for `provided.al2023`, for its start time. OpenIddict, ASP.NET Data Protection and the DynamoDB stores lean on reflection, and the signing goes through a custom provider, yet the publish gives no trim or AOT warnings. It treats them as errors, and CI runs it on every change. That the binary runs a token round trip under the Lambda runtime emulator (pushed request, sign-in, code, tokens signed through the KMS signature provider, and refresh) was shown once by hand on 2026-11-29. That API Gateway's authorizer accepts those tokens is shown at the first deployment.

What the relay relies on IoT Core for was shown against a test deployment in eu-north-1 on 2026-12-12: a device cannot publish to, subscribe to or receive from another account's topics, publish as another device, or connect with another device's client id; a refresh hands the authorizer the token given at the connect, and a refusal at a refresh closes the connection at once; `DeleteConnection` closes a connection within a second; a second connect with the same client id closes the first and works; and frames arrived out of order but none was lost or repeated over 4,800 frames at QoS 0.

The API's HTTP API checks the token on every route but those of the phone's side of a phone pairing, `POST /v1/device-tickets`, and the deposit and take-back of a message, which reach the function without it. The function refuses a token on none of those and needs none, and holds them to their own body limit. The issuer's role may get and delete `TICKET` items in the account table, as it may the `POLL` items, and the issuer registers `chord-phone` when it starts, as it does the other clients.

In the same way, the first thing proved in the API is the presigned PUT: that S3 refuses an upload whose length or SHA-256 differs from what was signed, and accepts one that matches.

CloudFront sends a secret header to both HTTP APIs, and the functions behind them refuse a request without it. This keeps a request that did not come through CloudFront from being served. It does not keep it from arriving: each HTTP API also answers at its own `execute-api` address, which the web ACL does not cover, and on `/v1/*` the JWT authorizer runs before the function sees the header. A caller who finds that address skips the web ACL's per-address limits and is bounded by the stage throttle and, when reserved concurrency is on, the function's reserved concurrency alone; with it off, the account's concurrency limit stands in for it. Turning the default endpoint off needs a custom domain on the API, which is as public as the address it replaces. See the open questions.

A request reaches the issuer at its HTTP API's own host, because CloudFront sends API Gateway's host rather than the viewer's. The issuer therefore builds every absolute address it gives out, the ones in its discovery document among them, from its configured URL and never from the host a request arrived at.

API Gateway reads the issuer's discovery document and key set at the domain when it creates or updates the JWT authorizer, and refuses the authorizer when they do not answer. A stack dependency orders creation but does not wait for a new distribution or new records to answer, so the main stack holds a custom resource that waits, after the distribution and the records, until the issuer answers at the domain: the discovery document names the issuer, its key set is under the issuer's URL, and the key set holds a key. It waits up to 12 minutes, and fails at once when the document names an address elsewhere. The authorizer depends on it.

Nothing is deployed from a laptop. The Deploy workflow builds the API and the issuer and deploys both stacks from `main` once the repository's variables are set; the [deploy notes](deploy.md) list them and what the AWS account needs. A dev stage, a second deployment in an AWS account of its own, is deployed from any branch by a workflow started by hand; it shares only the GitHub App with production, and the deploy notes say how it is set up.

### Alarm mail

Each stage has a single email subscription on its edge budget topic. The stage’s three alarm topics and two budget inputs invoke one Lambda function in us-east-1. The function publishes only to that stage’s email topic. Its own delivery alarm publishes there directly. Failed asynchronous invocations go to a dead-letter queue. The [deployment checks](deploy.md#alarm-mail) verify the subscriptions and invocation permissions.

For alarm mail alone, the function may send a recognised category, stage, state, UTC time and bounded numeric metric fields to Amazon Ergo 1.0 through the global inference profile in Stockholm. Processing may take place outside the EU. The request excludes raw message text, alarm names, dimensions, log lines, identifiers and user data. The model supplies short wording, likely impact and action. Code supplies the stage, identities, timestamps, state, figures and destinations. A reply outside the schema, an unavailable model or an exhausted allowance gives plain mail. A separate DynamoDB table counts attempts per UTC day with a conditional increment before each call. The count expires after the next day.

The forwarder skips the first move from `INSUFFICIENT_DATA` to `OK`. The alarms count missing samples as breaching or nonbreaching, so a gap in samples does not put an active alarm back in `INSUFFICIENT_DATA`. Relay moves and daily reminders use fixed wording and bypass the model. The same table records SNS message identifiers. A conditional write claims one identifier for a minute and successful publication extends its expiry to thirty days to cover delivery retries. The expiry doubles as the table TTL. A table outage allows delivery, so duplicates are possible.

## Threats

### The server

Whoever runs the server, or reaches its AWS account, sees: account ids, the GitHub hash and the key that makes it, so they can tell whether a given GitHub account has an account; when each device registered and was last seen, with its platform and Chord version and whether it collects messages; the kinds, ids, versions, sizes and write times of records; the size, segment count and upload times of each session's transcript; pairing times, phone pairings included, with the phone's platform and Chord version from the answer on; which device made each rotation that carries a device proof; the removal log, which names which device removed which and when; through the relay, which devices are connected and when, which of them let themselves be opened and which versions each speaks, which device sends frames to which, whether a session is of Chord's protocol or a check, and the size and time of every frame; what [The privacy contract](#the-privacy-contract) lists for notifications; which phone left a message for which computer, when and of what size, and what became of it, as [What the service sees of a message](#what-the-service-sees-of-a-message) lists; and the IP addresses of requests and relay connections as they pass, which no table or log keeps. Frame sizes and times show the rhythm of use, and in a terminal the rhythm of typing, since a keystroke goes at once; batching blurs streamed output and not keystrokes. Anyone on the network between a device and the relay sees the same sizes and times, since TLS does not hide them.

A compressed frame's size also says how well its records compressed. Someone who sees sizes and can put text of their choosing into the same frame as a secret, such as lines in a log a terminal prints beside a token, can in principle learn the secret a little at a time from how the size changes over many such frames, as attacks on compression before encryption in TLS did. The exposure is held to frames of more than one unit, the bulk that [Sealing](#sealing) describes, and to records within one frame. See the open questions.

They cannot read any record, label, transcript, asset, notification, message or relay frame, cannot derive the account key, and cannot forge a record, a message or a frame, because the envelopes and frames are authenticated and bound to their place. A relay session's keys come from an exchange signed by both devices' DSKs and from an ephemeral key that is thrown away, so a server that records frames cannot open them later even with a device's keys.

Through the relay they can drop, delay, reorder or repeat frames. A repeated frame is dropped by its counter, and a gap that does not fill closes the session, which Chord resumes as after any dropped connection, so what they get is a session that fails, never one that delivers something out of place. They can hold back the nudges from the API, which only makes machines read the feed later, and the unauthenticated refusal of an `open`, which only ends a handshake they could have stopped anyway.

Anyone who learns the public check URL can interrupt checks by exhausting concurrency, even without the secret. A reservation isolates the check from the IoT authorizer. With shared concurrency the same traffic can throttle the authorizer and monitor too. A stolen check secret also permits admission and account policy queries. A stolen command secret permits false hints and disconnections. Neither grants table access or opens a frame.

The relay's authorizer reads the account table, at keys under `ACCOUNT#` and at the enabled switch, and can write only short-lived IoT grants where the switch is enabled. A flaw in it could let a connection through that should be refused, which reaches the relay and no frame's content, since opening a session needs a device's DSK and a host's checks.

The issuer's role can read and write every item in an account's partition and the `POLL` items, and read and delete the `TICKET` items, where what is synced is held only as ciphertext, beside public keys, counters and the metadata above. A flaw in the issuer can therefore destroy or withhold what is synced, but cannot read it.

They can delete or withhold anything. They cannot make a machine remove its copy of a synced thing: a machine removes one only for a tombstone a device sealed, bound to the record's kind, id and version, and later than every time the machine holds for that record, and a deletion the server makes itself, or a record it leaves out of a listing, leaves every copy where it is; see [Deleting](#deleting). They can serve an older version of a record; a machine that has seen a newer one ignores it, and a new machine cannot tell. A tombstone is such a version: served to a machine that has seen nothing written after it, such as one that was offline from before the deletion until after the thing was made again, it removes that machine's copy. A machine that holds anything written after the tombstone does not act on it. They cannot add a device of their own, because a certificate needs the ASK and every machine verifies a certificate itself before it seals a key to it or trusts a key from it. They can go on listing a device the user removed, whose certificate still verifies. A new account key is kept from such a device when the rotating machine made the removal itself, or when the user takes it out of the list shown before the key is sent; see [A new account key](#a-new-account-key).

They can lie about the account's keys, and what that gets them depends on what the machine holds. A machine that has the account key keeps it, with the ASPK it trusted, through anything the server says: told that it was removed, that the account has no keys, or that the keys are different, it stops syncing and deletes nothing, and at the next sign-in it finds an ASPK that no chain of rotation statements connects to its own. It then says the account was reset on another machine and asks before it goes on. A server that swaps an account's keys therefore gets no key and nothing it can read. The most it gets, when a person on a machine that still holds the real key agrees to go on after a reset they did not make, is that machine in a forked account, apart from the user's other machines.

A machine that has never held the key trusts the ASPK the server first gives it. This is trust on first use, and it lasts until the user types the account key or approves from another machine, both of which fail against a false ASPK. A server that tells a first machine the account is empty when it is not is handed nothing: that machine makes keys of its own. Answering a pairing themselves gives them one guess at a six-digit code.

A server that lies twice, once by showing a pending pairing that names another of the user's machines and once by leaving that machine out of the device list it serves, can have a user who presses "Not me" make this machine remember that machine as removed. Its rotations then leave it out for good, and the user can take machines out of the list but not put one back. This costs availability and no secrecy, and the server can already leave a device out of any one rotation's list. Closing it needs the machine to remember the devices it has seen with a certificate that verifies, which it does not.

A server can forge a removal that a machine cannot verify, by naming a removing device certified under an account key the machine does not know; see [Signed removals](#signed-removals). It works only on a machine that holds no removal it has verified. The machine then refuses the device the statement names and leaves it out of a new account key, after which it remembers the device as one it removed. It still counts the head that device says it holds, so the forgery cannot hide a removal that device made. The machine's log forks from the other machines', and until it signs in again they and it open and accept no relay session and make no new account key. Leaving the device out of the list it serves, marking it removed or withholding frames gets the server the same, so the forgery costs availability and no secrecy. A device refused in this way comes back by signing in again, which gives it a new device id.

A server can withhold a signed removal, so that a host goes on taking sessions from a removed machine, or a rotation seals the new key to it. It has to withhold the statement from every machine that would act on it, and keep every `here` of the machine that made the removal from them, since each carries the head of its log; see [Signed removals](#signed-removals). A server that does both, together with the removed machine's keys, reaches every host that lets itself be opened.

### A device that can open another

Opening a machine is running commands on it, by design. Who may do it rests on certificates signed by the account signing key and on removal: every device of the account whose certificate verifies may open every machine of the account that lets itself be opened, and a desktop lets itself be opened only once the person turns that on there. A host tells the person the first time a given device opens it, shows which devices are attached, and can close them. Removing a device ends its sessions as [Removal](#removal) describes.

### Someone with a stolen access token

Until the access token expires they can ask for a fresh [relay ticket](#relay-tickets), giving them up to another 15 minutes of relay access. Where the relay accepts the token directly they can also use it to connect. The [IoT disconnect timer](#the-connection) can extend either connection past expiry. They can receive the frames sent to that device, which they cannot open, and the account's `here` frames, which say little beyond what the device list says. They cannot open or answer a session, which needs the device's DSK, nor publish a `here` as the device. Their connection takes the client id over from the device's own, and the device takes it back when it reconnects, so for as long as the token lives they can keep the device off the relay. What the token gives them of notifications is in [The privacy contract](#the-privacy-contract). With a phone's token they can see how a message stands when they know its id, and can neither deposit one nor take one back, which needs the phone's DSK. With a computer's they can list the messages to it, whose envelopes they cannot open, and claim or refuse them, which keeps them from the computer: it finds a message it never got as `taken`. The phone then shows a message as taken that no agent was given.

### Someone signed in to the GitHub account

They can sign in and get a token for a device that is not registered. With it they can read the ASPK and the keyring, which are of no use without the account key, and start pairings, which a person must approve by typing the code shown on the attacker's machine. They cannot read records, transcripts or the device list, cannot register a device, and cannot connect to the relay, whose authorizer refuses a device that has not registered.

They can reset the account, which deletes everything synced. Every machine keeps its local copy and its account key, learns of the reset when its device is found removed, and says so at its next sign-in. A person who sees a pairing they did not start presses "Not me", which removes that device and tells them to secure their GitHub account.

### Someone who gets a person to enter a code

Someone who runs `chord-remote sign-in` and gets a person to enter the code it prints, by a message or a page of their own, has the person sign their machine in. The person has to type the code on our page, sign in with GitHub, and press "Sign in the machine" on a page that names their account, says that a command-line machine asked for the code, and warns them not to go on with a code someone sent them, all within the ten minutes the code lives.

What a person who does all that gives away is bounded. The tokens are those of a device that has not registered, as for [someone signed in to the GitHub account](#someone-signed-in-to-the-github-account): they read the ASPK and the keyring, which are of no use without the account key, and can start pairings. They cannot read records, transcripts or the device list, cannot register a device, cannot connect to the relay, and cannot reset or delete the account or make its keys when it has none, all of which the API refuses for a token issued to `chord-remote`. They cannot refresh past an hour, since the device never registers. A sign-out everywhere ends them at once. The account key is never in them.

What remains is a second deception: a pairing started with those tokens appears on every machine of the account, and a person who types into it the code the other side shows them hands over the account key. That is the same step someone signed in to the GitHub account needs, and "Not me" answers it the same way.

The other way round, a person who approves their own machine's code with a GitHub account they did not mean, or whose code someone else guessed and approved first, has their machine signed in to another account. `chord-remote` prints the login it signed in as and goes on only when its user confirms it, and the machine cannot join that account without the pairing code it shows its own user, so it never hosts for it unless its user both confirms a login that is not theirs and gives that code away.

### Someone with a stolen machine

If they can open the machine's keychain, or on a machine without one can read the user's files, they have the account key, the device keys and a refresh token, so they can read everything synced and keep reading. Removing the machine from another one stops its tokens at once. Making a new account key then stops the old key from registering a new device and from opening anything written afterwards, as long as the new key is sealed neither to the stolen machine nor to a device the thief registered with the old key. The rotating machine leaves out the devices it removed itself and shows the rest for the user to check; a device the thief registered is in that list, under a label and a time the user does not recognise. Until the rotating machine has rewritten every record, older records are still under epochs the thief can open, but the thief can no longer fetch them without a registered device. If the thief also holds the GitHub session, they can sign in again, but cannot register without the new key. Until the machine is removed, the thief can open every machine of the account that lets itself be opened, and run commands there; the removal closes its relay connection and its sessions within seconds.

A thief who can use Chord on the machine can also add a phone of their own, with no GitHub sign-in: the password or Touch ID that Add asks for is Chord's own check, and someone who opened the keychain may well know the password. That phone is a device of its own and is not removed with the machine. So when a machine is removed, Chord lists the phones whose `added_by` is that machine, and every phone whose `added_by` is no device of the account, since a machine that signs in again has a new device id, and offers to remove them too, and the new account key leaves out every device the person takes out of the list.

Showing the account key on a machine asks for the operating system's password or Touch ID first.

### Someone at an unlocked computer

A phone joins without a GitHub sign-in, so anyone at a computer that is signed in could add their own phone and read the account. Add therefore asks for the operating system's password or Touch ID first, as showing the account key does, and the desktop never adds a phone without that press.

### Someone with a stolen phone

A phone keeps the account key, its device keys and its last access token, in the phone's own protected store, and no refresh token. Someone who can open that store can read everything synced, ask for tickets, leave messages for the account's computers in the person's name, and open every machine of the account that lets itself be opened, as with a stolen machine. Removing the phone from another device stops its tickets and its access token at once, at the API and on the relay, as [Removal](#removal) describes, and a new account key is suggested as for any lost device. A thief without that store has nothing the server takes. What a locked phone shows, and what a removed one can still get, is in [The privacy contract](#the-privacy-contract).

### Someone with the account key alone

Without the GitHub account they cannot fetch anything: every request needs a token apart from those of a phone pairing, a device ticket and a phone's deposit or take-back of a message, which need a pairing a desktop opened or a device's signing key, and the data endpoints need a registered device. With the GitHub account as well they can register a device and read everything, and open every machine of the account that lets itself be opened, so a person who thinks their key has been seen makes a new one, and looks through the list of machines that will keep it for one they do not know. A host's notice the first time a device opens it is where such a device shows itself first.

## Open questions

Each has the recommendation this design follows.

1. **Typing the code instead of comparing it.** The mockups show the same number on both machines and an Approve button. Comparing invites approving out of habit, and needs a commitment step to be as strong. Typing proves the person is at both machines, and works with any number of approving machines. Recommendation: type the code, and change the mockup to a code field.
2. **The account key's length.** The mockups show five groups of four characters, which is 100 bits with no checksum. Recommendation: seven groups, 128 bits and a checksum.
3. **Resetting with only GitHub.** A person signed in to the GitHub account can wipe what is synced. Recommendation: allow it, since it is the only way back for someone who has lost their key and the machines keep their copies. Add a delay that a registered machine can cancel if it is ever abused.
4. **The joining machine's name.** It is not shown while approving, because the server would see it. Recommendation: keep it so; the platform, version and time are enough to recognise a machine one is sitting at.
5. **Rewriting records after a new key.** Recommendation: the rotating machine rewrites records in the background and leaves transcripts and assets on their epoch, since they are large and the old key no longer reaches the server.
6. **Rollback on a new machine.** Resolved: a machine that is about to show a record of a kind that waits for approval, or to resume a session, that it has never held, asks another of the account's machines through the relay which version it holds, and does not offer an older one for approval; see [Checking a record against another machine](#checking-a-record-against-another-machine). It holds when another machine is connected. When none is, the approval says the version could not be checked, and a server can still show an older version to a machine alone on the relay. Kinds that do not wait for approval are not checked, since a preference shown old costs little and the next write corrects it.
7. **The page after Chord has quit.** When Chord is no longer listening, the browser shows its own connection error rather than a page of ours. Recommendation: accept it; serving a page there would need the redirect to pass through the server.
8. **Polling during a pairing.** Resolved: the API nudges every machine connected to the relay after each change of a pairing's state, and a machine polls every three seconds only while it is not connected; see [Nudges from the API](#nudges-from-the-api). The joining machine has no relay connection until it registers and goes on polling its pairing.
9. **The free limits.** The limits above are starting values. Recommendation: keep them as configuration so a paid plan can raise them per account.
10. **Keeping replaced versions.** Every write keeps a copy for 30 days. Recommendation: keep it, with Chord's two-second debounce, and revisit if storage per account grows.
11. **Hook switches per project.** They sync, as `project-hooks` records keyed by the project's identity, and wait for approval like the other kinds that change what an agent does. The other choice is to keep them on each machine, as hook switches for a project with no identity are. Recommendation: sync them; a project's hooks are part of how the project is worked on, and the approval keeps a machine from running one it was not shown.
12. **Which transcripts go first at the limit.** The least recently uploaded. The other choice is the oldest by when the session started, which the server cannot see. Recommendation: least recently uploaded, which is the session least recently worked in.
13. **Reaching the APIs around CloudFront.** The `execute-api` addresses skip the web ACL, as [Deployment](#deployment) says. Recommendation: accept it with the stage throttle and reserved concurrency as the bound, or the account's concurrency limit while reserved concurrency is off. If it is abused, move the issuer and the API to Lambda function URLs that only CloudFront can call, through origin access control, and check tokens in the API function in place of the API Gateway authorizer.
14. **Mockups this design departs from.** Each needs the mockup changed:
    - Approval, frame 6, shows the account's copy of a clashing name renamed. Here the copy from the machine that is joining takes that machine's name and the account's keeps its own, as the welcome frames draw it.
    - Welcome, frame 05, lists the account's machines for the joining machine to pick from. The joining machine cannot read their names and the server must not, so it says "Open Chord on a machine that is signed in".
    - "Chord is open" beside a machine. The server keeps no presence, only a last seen time written at most once an hour, so no machine can say another is open now.
    - The decline message that names the machine that declined. The joining machine is told the request was declined on another machine.
    - A new account key has no frame that lists the machines that will keep the key. The rotation needs one, with a way to take a machine out and a confirmation.
    - Sessions elsewhere, frame 4, says "Its last 2 commits were never pushed". The record carries the upstream's last commit and not the count, so the line names the commit this machine starts from without a number.
15. **Removals the rotating machine did not make.** Resolved: a removal is a statement signed by the removing device, in a log the account keeps, which every machine verifies, and a rotation leaves out every device it holds a signed removal of; see [Signed removals](#signed-removals). What is left is a server that withholds a statement from every machine and keeps the removing machine off the relay, which [The server](#the-server) describes.
16. **What a machine keeps of a deleted account.** After the account is deleted elsewhere, a machine still holds that account's key and local copies. Recommendation: keep them until the user signs the machine out, as for any removed machine, since the local data is theirs and the key opens nothing on the server any more.
17. **What the export leaves out.** The GitHub hash, the rate counters and the marks of removed devices are returned by no endpoint. Recommendation: leave the counters and marks out, as they expire within a month and say nothing the device list and the account do not, and decide with whoever answers for data protection whether the hash has to be given on request.
18. **Listings without pages.** Resolved: `GET /v1/transcripts` is paged with a cursor like `GET /v1/history`, as `TranscriptPage`.
19. **Deletions without a tombstone.** Resolved: the API takes none. The minimum Chord version is the first release built with wire 0.2.1, so every machine that connects seals its tombstones and checks them. A deleted record without a tombstone is one the server made itself, or one a Chord built with wire 0.2.0 deleted before it was refused, and a machine treats it as gone from the account; see [Deleting](#deleting).
20. **Reconnecting after sleep and a network change.** Not measured: how soon a device notices a dropped connection after a laptop sleeps for a minute, half an hour or a night, or after it moves to another network, and how soon it is back. Keep-alive is 60 seconds, so the broker notices within 90. Recommendation: Chord also reconnects at once when the operating system reports a wake or a change of network, rather than waiting for keep-alive, and the time is measured before the relay is on for everyone.
21. **The mix of use the costs assume.** The relay's cost is the number of frames, and how much of an hour of driving another machine streams output was assumed, not recorded (see [the costs](costs.md#the-relay)). Recommendation: record a week of real use through the relay, with frame counts and no content, before the relay is on for everyone, and set the budget from it.
22. **Distance from the relay.** The relay is in eu-north-1, and a keystroke's echo takes at least two round trips to it: about 100 ms at the 95th percentile from Sweden, and over 300 ms between two machines in the United States. Recommendation: accept it in one region. If it matters, add a relay in a second region, which the topics and frames allow, or connect devices directly with the relay as the fallback, under the same frames and handshake.
23. **Large answers.** At 409,600 bytes a second a 4 MiB file takes about ten seconds to arrive, and an 8 MiB image about twenty. Recommendation: accept it, and if it proves common, send large answers through S3: the host uploads the sealed body with a presigned URL and the frame carries the reference. A record type for raw media bytes would also take off the quarter base64 adds.
24. **A meter per account.** Nothing counts a single account's relay use, and the relay has no cap per account. An IoT rule that samples one publish in a hundred into an hourly counter per account would cost under a sixth of the messages it samples from. Recommendation: do not build it until the budget alarm fires; `relay_blocked` is the remedy meanwhile, and a cap comes with paid plans.
25. **Networks without ALPN.** MQTT on port 443 needs the ALPN protocol `mqtt`, which a TLS-inspecting proxy strips; MQTT over WebSockets works there. A domain configuration of type `SECURE_MQTT` with custom authentication may take MQTT on 443 without ALPN, and was not tried. Recommendation: WebSockets as the fallback, as described.
26. **Tokens checked through the issuer.** That the authorizer accepts a token the issuer signed, for a device registered in the account table, has not been shown; its checks have run with tokens signed by test keys, against test accounts, with the same three reads. Neither has whether the `disconnectAfterInSeconds` an authorizer answers at a refresh counts from the connect or from the refresh, which decides whether a refresh can cut a connection short before the device renews it. Recommendation: the first deployment of the relay connects a signed-in Chord with a real token and holds the connection through two renewals before the relay is turned on for any account.
27. **Compression and frame sizes.** Compressing before sealing lets someone who sees frame sizes and can place text of their choosing beside a secret in one bulk frame learn about the secret over many frames; see [The server](#the-server). Leaving type 2 records, a terminal's output, uncompressed would remove the case most likely to mix a secret with text from elsewhere, at the cost of a terminal printing fast using about thirteen times the units. Recommendation: compress as described, since it needs both sight of sizes and control over text in the same frame many times over, and leave terminal output plain if a terminal's floods prove rare in the recorded use of question 21.
28. **The machine's name when approving a code.** The confirmation for `chord-remote` shows the platform, the version and how long ago the code was asked for, and no name, since a name the machine gives proves nothing and the server would hold it. Recommendation: keep it so, as for a pairing in question 4.
29. **A link that carries its code.** RFC 8628 allows a link with the code in it, which saves typing and can be shown as a QR code, and which is also what a message that tricks a person sends. Recommendation: no such link; eight characters are quick to type.
30. **A `chord-remote` sign-in that does not register.** Its refreshes end after an hour, so a machine signed in to an account that has no keys yet signs in again once the account is set up. Recommendation: accept it, since it is what bounds a sign-in someone got a person to approve.
31. **Guessing codes.** The limit of 10 requests in five minutes per address and the alarm at 1,000 unknown codes an hour are starting values. Recommendation: keep them as configuration, and lower the alarm once the usual rate of mistyped codes is known.
32. **The login in an approved device code.** Resolved: OpenIddict keeps a device code's claims in its entry between the approval and the poll that redeems it, the ID token's login and avatar among them, encrypted with Data Protection, since `chord-remote` needs the login to ask its user to confirm it. The issuer deletes the entry when the code is redeemed, and a scheduled task deletes it within five minutes of its expiry when it is not, so no login stays in a table past the code's life; see [A machine without a browser](#a-machine-without-a-browser).
33. **One event id for every phone.** Two phones of an account get the same id, which tells a provider serving both that they belong together. An id for each phone would need the API to keep which id stands for which event, and the two messages would still leave at the same moment. Recommendation: one id for an event.
34. **The line of text in an event.** It can hold a command or a question, sealed, for at most 24 hours. Leaving it out would keep it off the service altogether, and the notification would then say only that a named session waits. Recommendation: keep it, since it is what lets a person judge from the notification whether to open the session, and delete the envelope as soon as the event ends.
