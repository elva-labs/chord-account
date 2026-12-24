//! Messages with parts: how they arrive, who reads the parts, and when the
//! parts are deleted. The bucket is a map, so a test puts a part there as a
//! phone would through its address.

use chord_account_wire::{Download, PartUpload};

use super::*;

const PARTS: [u64; 3] = [921_600, 2_000, 45];
const SIZE: u64 = 100 + 921_600 + 2_000 + 45;
/// From when an address to put a part is given until no PUT begun through it
/// can still end.
const PUTS_OVER: u64 = URL_DEAD + PUT_SECONDS;

/// The hash of the part `number` of the message `n`.
fn part_hash(n: u8, number: usize) -> [u8; 32] {
    let mut hash = [n; 32];
    hash[0] = u8::try_from(number).unwrap();
    hash
}

impl Account {
    /// The message `n` with [`PARTS`] from PHONE to COMPUTER, written now.
    fn album(&self, n: u8) -> DepositMessage {
        signed(DepositMessage {
            parts: (1..=PARTS.len())
                .map(|number| part_hash(n, number).into())
                .collect(),
            part_sizes: PARTS.to_vec(),
            ..self.letter(n)
        })
    }

    /// Says that COMPUTER collects parts.
    async fn collects_parts(&self) {
        let update = UpdateDevice {
            collects_messages: Some(true),
            collects_parts: Some(true),
            ..UpdateDevice::default()
        };
        self.send(device(COMPUTER), "PATCH", "/v1/devices/me", update)
            .await
            .ok::<Value>(200);
    }

    /// Puts what each address is for, as the phone would.
    fn put_parts(&self, message: &DepositMessage, uploads: &[PartUpload]) {
        for upload in uploads {
            let at = usize::try_from(upload.part).unwrap() - 1;
            let key = upload.upload.url.strip_prefix("memory:put:").unwrap();
            self.bucket.put(
                key,
                Object {
                    size: message.part_sizes[at],
                    sha256: Some(*message.parts[at].as_bytes()),
                },
            );
        }
    }

    /// Deposits the message `n` with its parts and checks that it waits.
    async fn deposited_album(&self, n: u8) -> DepositMessage {
        let album = self.album(n);
        let arriving: Message = self.deposit(&album).await.ok(201);
        assert_eq!(arriving.state, MessageState::Arriving);
        self.put_parts(&album, &arriving.uploads);
        let waiting: Message = self.deposit(&album).await.ok(201);
        assert_eq!(waiting.state, MessageState::Waiting);
        album
    }

    async fn claim_with_parts(&self, message: &DepositMessage) -> Message {
        let path = format!("{MESSAGES}/{}/claim", message.id);
        let claim = ClaimMessage {
            from: message.from,
            written: message.written,
            parts_read: true,
        };
        self.send(message.to, "POST", &path, claim).await.ok(200)
    }

    async fn part(&self, computer: u8, n: u8, number: &str) -> Answer {
        let path = format!("{MESSAGES}/{}/parts/{number}", message_id(n));
        self.get(device(computer), &path).await
    }
}

fn arriving(n: u8) -> String {
    format!("ARRIVING#{}", message_id(n))
}

fn numbers(uploads: &[PartUpload]) -> Vec<u32> {
    uploads.iter().map(|upload| upload.part).collect()
}

#[tokio::test]
async fn a_message_with_parts_from_deposited_to_taken() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.collects_parts().await;
    let album = account.album(9);
    let answer: Message = account.deposit(&album).await.ok(201);
    assert_eq!(answer.state, MessageState::Arriving);
    assert_eq!(answer.expires, NOW + MESSAGE_SECONDS);
    assert_eq!(numbers(&answer.uploads), [1, 2, 3]);
    for (upload, (size, hash)) in answer.uploads.iter().zip(PARTS.iter().zip(&album.parts)) {
        assert_eq!(upload.upload.headers["content-length"], size.to_string());
        let checksum = base64::engine::general_purpose::STANDARD.encode(hash.as_bytes());
        assert_eq!(upload.upload.headers["x-amz-checksum-sha256"], checksum);
        assert_eq!(upload.upload.expires, NOW + 15 * MINUTE);
    }

    // Until every part is there the computer is told nothing of it, and the
    // phone reads that it arrives. It takes up its room from the start.
    let nothing_told = async || {
        assert_eq!(account.collected().await, []);
        assert!(!account.told_of_mail(COMPUTER).await);
        assert_eq!(account.hints(), []);
        assert_eq!(account.standing(9).await, Some(MessageState::Arriving));
        account
            .part(COMPUTER, 9, "1")
            .await
            .error(404, ErrorCode::NotFound);
    };
    nothing_told().await;
    assert_eq!(
        account.mailbox_keys().await,
        [arriving(9), "COUNT".to_owned(), stored(9)]
    );
    assert_eq!(account.tally().await, [1, 1, SIZE]);

    account.put_parts(&album, &answer.uploads[..2]);
    let missing: Message = account.deposit(&album).await.ok(201);
    assert_eq!(missing.state, MessageState::Arriving);
    assert_eq!(numbers(&missing.uploads), [3]);
    nothing_told().await;

    // The last part and the same request again let it wait, once.
    account.put_parts(&album, &missing.uploads);
    for _ in 0..2 {
        let waiting: Message = account.deposit(&album).await.ok(201);
        assert_eq!(waiting.state, MessageState::Waiting);
        assert_eq!(waiting.uploads, []);
    }
    assert_eq!(account.hints().len(), 1);
    assert!(account.told_of_mail(COMPUTER).await);
    assert_eq!(
        account.mailbox_keys().await,
        ["COUNT".to_owned(), mail(9), stored(9)]
    );
    assert_eq!(account.tally().await, [1, 1, SIZE]);

    // The computer has what the phone signed, and an address for each part.
    let collected = account.collected().await;
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].parts, album.parts);
    assert_eq!(collected[0].part_sizes, PARTS);
    let hash: [u8; 32] = sha2::Sha256::digest(&album.sealed.0).into();
    let hash = Fixed::from(hash);
    let bytes = collected[0].signing_bytes(&account.id, &hash);
    assert_eq!(bytes, album.signing_bytes(&hash));
    let keys = account.bucket.keys();
    assert_eq!(keys.len(), 3);
    for (number, key) in keys.iter().enumerate() {
        let number = (number + 1).to_string();
        let download: Download = account.part(COMPUTER, 9, &number).await.ok(200);
        assert_eq!(download.url, format!("memory:get:{key}"));
        assert_eq!(download.expires, NOW + 2 * MINUTE);
    }
    for number in ["0", "4", "one", "-1"] {
        account
            .part(COMPUTER, 9, number)
            .await
            .error(404, ErrorCode::NotFound);
    }
    account
        .part(OTHER_COMPUTER, 9, "1")
        .await
        .error(404, ErrorCode::NotFound);
    let path = format!("{MESSAGES}/{}/parts/1", album.id);
    account
        .call_as("chord-phone", device(PHONE), "GET", &path, None)
        .await
        .error(403, ErrorCode::ClientNotAllowed);

    // A claim that does not say the parts are read takes nothing, so a
    // computer that stops before it has them finds them again.
    let still: Message = account.claim(&album).await.ok(200);
    assert_eq!(still.state, MessageState::Waiting);
    account.work().await;
    assert_eq!(account.bucket.keys().len(), 3);
    let taken = account.claim_with_parts(&album).await;
    assert_eq!(taken.state, MessageState::Taken);
    assert_eq!(account.claim_with_parts(&album).await, taken);
    assert_eq!(account.tally().await, [1, 0, 0]);
    account
        .part(COMPUTER, 9, "1")
        .await
        .error(404, ErrorCode::NotFound);

    // The parts go with the next run, and once more when a PUT that began
    // just before the last address ran out has ended.
    account.work().await;
    assert!(account.bucket.keys().is_empty());
    account.app.clock.advance(PUTS_OVER - 1);
    account.work().await;
    account.put_parts(&album, &missing.uploads);
    let item = account.mailbox_item(&stored(9)).await.unwrap();
    assert!(item.contains_key("parts"));
    account.app.clock.advance(1);
    account.work().await;
    assert!(account.bucket.keys().is_empty());
    let item = account.mailbox_item(&stored(9)).await.unwrap();
    assert!(!item.contains_key("parts"));
    assert_eq!(number(&item, "due"), Some(NOW + MESSAGE_RECORD_SECONDS));
    let late: Message = account.deposit(&album).await.ok(201);
    assert_eq!((late.state, late.uploads), (MessageState::Taken, vec![]));
    account.app.clock.advance(MESSAGE_RECORD_SECONDS);
    account.work().await;
    assert!(account.mailbox_items().await.is_empty());
}

#[tokio::test]
async fn an_upload_taken_up_again() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.collects_parts().await;
    let album = account.album(1);
    let first: Message = account.deposit(&album).await.ok(201);
    let puts_until = async || {
        let item = account.mailbox_item(&stored(1)).await.unwrap();
        number(&item, "puts_until").unwrap()
    };
    assert_eq!(puts_until().await, NOW + URL_DEAD);
    account.put_parts(&album, &first.uploads[1..2]);

    // Hours later the same request has new addresses for what is missing,
    // to the same objects, and the time they work until is kept.
    account.app.clock.advance(5 * 60 * MINUTE);
    let now = NOW + 5 * 60 * MINUTE;
    let again: Message = account.deposit(&album).await.ok(201);
    assert_eq!(numbers(&again.uploads), [1, 3]);
    assert_eq!(again.uploads[0].upload.url, first.uploads[0].upload.url);
    assert_eq!(again.uploads[0].upload.expires, now + 15 * MINUTE);
    assert_eq!(puts_until().await, now + URL_DEAD);

    // S3 is asked for each until it is seen, and not again.
    let looks = account.bucket.looks();
    assert_eq!(looks, 3);
    let again: Message = account.deposit(&album).await.ok(201);
    assert_eq!(numbers(&again.uploads), [1, 3]);
    assert_eq!(account.bucket.looks(), looks + 2);

    // An object of another length or checksum is not the part.
    let key = again.uploads[0].upload.url.strip_prefix("memory:put:");
    for (size, sha256) in [
        (PARTS[0] - 1, Some(*album.parts[0].as_bytes())),
        (PARTS[0], Some([0; 32])),
        (PARTS[0], None),
    ] {
        account.bucket.put(key.unwrap(), Object { size, sha256 });
        let wrong: Message = account.deposit(&album).await.ok(201);
        assert_eq!(numbers(&wrong.uploads), [1, 3]);
    }
    account.put_parts(&album, &again.uploads);

    // Several of the same request at once let it wait once.
    let same = || account.deposit(&album);
    let (a, b, c) = tokio::join!(same(), same(), same());
    for answer in [a, b, c] {
        assert_eq!(answer.ok::<Message>(201).state, MessageState::Waiting);
    }
    assert_eq!(account.hints().len(), 1);
    assert_eq!(account.collected().await.len(), 1);
    assert_eq!(account.tally().await, [1, 1, SIZE]);

    // Other parts under the id are another message.
    let mut other = album.clone();
    other.parts[0] = Fixed::from([7; 32]);
    let mut resized = album.clone();
    resized.part_sizes[0] -= 1;
    for other in [other, resized] {
        account
            .deposit(&signed(other))
            .await
            .error(400, ErrorCode::BadRequest);
    }
}

#[tokio::test]
async fn parts_put_while_the_app_never_runs() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.collects_parts().await;
    let album = account.album(1);
    let answer: Message = account.deposit(&album).await.ok(201);
    account.put_parts(&album, &answer.uploads[..2]);
    account.app.clock.advance(MINUTE);
    account.work().await;
    assert_eq!(account.standing(1).await, Some(MessageState::Arriving));
    assert_eq!(account.work().await["visited"], 0);

    // The worker finds the last part within a minute, and the computer reads
    // of the message where it would of any other.
    account.put_parts(&album, &answer.uploads[2..]);
    account.app.clock.advance(MINUTE);
    account.work().await;
    assert_eq!(account.standing(1).await, Some(MessageState::Waiting));
    assert!(account.told_of_mail(COMPUTER).await);
    let collected = account.collected().await;
    assert_eq!(collected[0].sealed.as_ref(), Some(&album.sealed));
    assert_eq!(collected[0].signature.as_ref(), Some(&album.signature));
    assert_eq!(collected[0].parts, album.parts);
    assert_eq!(
        account.mailbox_keys().await,
        ["COUNT".to_owned(), mail(1), stored(1)]
    );
    assert_eq!(account.tally().await, [1, 1, SIZE]);
}

#[tokio::test]
async fn parts_looked_for_less_often_while_none_arrives() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let album = account.album(1);
    let answer: Message = account.deposit(&album).await.ok(201);
    // Each wait is as long as nothing has arrived, and a part that was seen
    // is not asked for again.
    let mut looks = account.bucket.looks();
    let mut quiet = MINUTE;
    let look = async |wait: u64, asked: usize, looks: &mut usize| {
        account.app.clock.advance(wait - 1);
        account.work().await;
        assert_eq!(account.bucket.looks(), *looks);
        account.app.clock.advance(1);
        account.work().await;
        *looks += asked;
        assert_eq!(account.bucket.looks(), *looks);
    };
    look(MINUTE, 3, &mut looks).await;
    for _ in 0..4 {
        look(quiet, 3, &mut looks).await;
        quiet *= 2;
    }
    account.put_parts(&album, &answer.uploads[..1]);
    look(quiet, 3, &mut looks).await;
    // One that arrived has the others looked for soon again.
    look(MINUTE, 2, &mut looks).await;
    look(MINUTE, 2, &mut looks).await;
    account.put_parts(&album, &answer.uploads[1..]);
    look(2 * MINUTE, 2, &mut looks).await;
    assert_eq!(account.standing(1).await, Some(MessageState::Waiting));
}

#[tokio::test]
async fn an_arriving_message_deposited_without_end() {
    let limits = [
        ("CHORD_LIMIT_MESSAGES_PER_MINUTE", "2"),
        ("CHORD_LIMIT_MESSAGES_PER_DAY", "3"),
    ];
    let Some(account) = mailbox(&limits).await else {
        return;
    };
    let (one, other) = (account.album(1), account.album(2));
    for album in [&one, &other] {
        account.deposit(album).await.ok::<Message>(201);
    }
    account.app.clock.advance(MINUTE / 4);
    account.deposit(&one).await.ok::<Message>(201);
    account.deposit(&other).await.ok::<Message>(201);
    let looks = account.bucket.looks();
    let refused = account.deposit(&one).await;
    let refused = refused.error(429, ErrorCode::RateLimited);
    let now = account.app.clock.now();
    let left = MINUTE - now % MINUTE;
    assert_eq!(refused.retry_after, Some(left));
    // S3 was not asked. New messages are counted apart, and one that waits
    // is answered without S3.
    assert_eq!(account.bucket.looks(), looks);
    account.app.clock.advance(left);
    let letter = account.deposited(3).await;
    for _ in 0..4 {
        account.deposit(&letter).await.ok::<Message>(201);
    }
    account.deposit(&one).await.ok::<Message>(201);
    // The third was the day's last.
    account.app.clock.advance(MINUTE);
    let refused = account.deposit(&one).await;
    let refused = refused.error(429, ErrorCode::RateLimited);
    let now = account.app.clock.now();
    assert_eq!(refused.retry_after, Some(DAY - now % DAY));
    account.app.clock.advance(DAY - now % DAY);
    account.deposit(&one).await.ok::<Message>(201);
}

#[tokio::test]
async fn the_last_part_of_a_message_about_to_expire() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.collects_parts().await;
    let albums = [1, 2, 3].map(|n| account.album(n));
    for album in &albums {
        let answer: Message = account.deposit(album).await.ok(201);
        account.put_parts(album, &answer.uploads);
    }
    let looks = account.bucket.looks();
    account.app.clock.advance(MESSAGE_SECONDS - CLOSING);
    // The worker leaves it to run out, and a request ends it so.
    account.work().await;
    assert_eq!(account.standing(1).await, Some(MessageState::Arriving));
    let late: Message = account.deposit(&albums[0]).await.ok(201);
    assert_eq!((late.state, late.uploads), (MessageState::Expired, vec![]));
    let late: Message = account.claim(&albums[1]).await.ok(200);
    assert_eq!(late.state, MessageState::Expired);
    let late = account.claim_with_parts(&albums[2]).await;
    assert_eq!(late.state, MessageState::Expired);
    assert_eq!(account.bucket.looks(), looks);
    account.work().await;
    assert!(account.bucket.keys().is_empty());
}

#[tokio::test]
async fn the_parts_of_a_message_that_ends() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.collects_parts().await;
    // Each way to end it, for an odd one that waits and an even one that
    // still arrives.
    let gone = async |n: u8, state| {
        assert_eq!(account.standing(n).await, Some(state));
        account.work().await;
        assert!(account.bucket.keys().is_empty(), "{state:?}");
        let keys = account.mailbox_keys().await;
        assert!(!keys.contains(&mail(n)) && !keys.contains(&arriving(n)));
        // The count goes too once its day has ended.
        if keys.contains(&"COUNT".to_owned()) {
            assert_eq!(account.tally().await[1..], [0, 0]);
        }
    };
    let begun = async |n: u8| {
        if n % 2 == 1 {
            return account.deposited_album(n).await;
        }
        let album = account.album(n);
        let answer: Message = account.deposit(&album).await.ok(201);
        account.put_parts(&album, &answer.uploads[..1]);
        album
    };
    for n in [1, 2] {
        let album = begun(n).await;
        account.take_back(&album).await.ok::<Message>(200);
        gone(n, MessageState::TakenBack).await;
    }
    for n in [3, 4] {
        let album = begun(n).await;
        account.refuse_as(COMPUTER, &album).await.ok::<Message>(200);
        gone(n, MessageState::Refused).await;
    }
    // One that reached the computer directly is taken while it arrives.
    let album = begun(6).await;
    let still: Message = account.claim(&album).await.ok(200);
    assert_eq!(still.state, MessageState::Arriving);
    let taken = account.claim_with_parts(&album).await;
    assert_eq!(taken.state, MessageState::Taken);
    gone(6, MessageState::Taken).await;
    // Asked back while its parts are still to go, it stays asked back.
    let marked: Message = account.take_back(&album).await.ok(200);
    assert!(marked.take_back);
    account.app.clock.advance(PUTS_OVER);
    account.work().await;
    let marked: Message = account.take_back(&album).await.ok(200);
    assert!(marked.take_back);

    for n in [7, 8] {
        let album = begun(n).await;
        account.app.clock.advance(MESSAGE_SECONDS);
        assert_eq!(account.standing(n).await, Some(MessageState::Expired));
        account
            .part(COMPUTER, n, "1")
            .await
            .error(404, ErrorCode::NotFound);
        // One run ends it and the next deletes its parts.
        account.work().await;
        gone(n, MessageState::Expired).await;
        let late: Message = account.deposit(&album).await.ok(201);
        assert_eq!((late.state, late.uploads), (MessageState::Expired, vec![]));
    }
}

#[tokio::test]
async fn parts_of_what_the_account_no_longer_holds() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.collects_parts().await;
    account.deposited_album(1).await;
    let begun = account.album(2);
    let answer: Message = account.deposit(&begun).await.ok(201);
    account.put_parts(&begun, &answer.uploads[..1]);
    account.remove(PHONE).await;
    assert_eq!(account.tally().await, [2, 0, 0]);
    account
        .part(COMPUTER, 1, "1")
        .await
        .error(404, ErrorCode::NotFound);

    // The one that arrives is found within a minute. Its item stays until no
    // PUT can still end, so that what is put until then is deleted.
    account.app.clock.advance(MINUTE);
    account.work().await;
    assert_eq!(account.bucket.keys().len(), 3);
    account.app.clock.advance(PUTS_OVER - MINUTE - 1);
    account.work().await;
    account.put_parts(&begun, &answer.uploads);
    account.app.clock.advance(1);
    account.work().await;
    assert_eq!(account.bucket.keys().len(), 3);
    assert_eq!(account.tally().await[1..], [0, 0]);
    // The other goes within a day.
    account.app.clock.advance(DAY);
    account.work().await;
    assert!(account.bucket.keys().is_empty());
    assert!(account.mailbox_keys().await.is_empty());
}

#[tokio::test]
async fn the_sweep_and_the_parts() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.collects_parts().await;
    account.deposited_album(1).await;
    let held = account.bucket.keys();
    let unnamed = format!("m/{}/{}/1-gone", account.id, message_id(1));
    let unknown = format!("m/{}/{}/1-gone", account.id, message_id(8));
    account.orphan(&unnamed);
    account.orphan(&unknown);
    account.app.clock.advance(DAY);
    account.sweep().await;
    assert_eq!(account.bucket.keys(), held);

    // Those from before a reset go with the worker, also one that a PUT begun
    // before it puts an hour after its address ran out.
    let album = account.album(2);
    let answer: Message = account.deposit(&album).await.ok(201);
    let reset = account.call(device(COMPUTER), "POST", "/v1/account/reset", None);
    reset.await.ok::<Value>(204);
    account.app.clock.advance(MINUTE);
    account.work().await;
    account.app.clock.advance(PUTS_OVER - MINUTE - 1);
    account.work().await;
    account.put_parts(&album, &answer.uploads);
    account.app.clock.advance(1);
    account.work().await;
    assert!(account.bucket.keys().is_empty());
}

#[tokio::test]
async fn a_deleted_accounts_parts() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.deposited_album(1).await;
    let album = account.album(2);
    let answer: Message = account.deposit(&album).await.ok(201);
    let deleted = account.call(device(COMPUTER), "DELETE", "/v1/account", None);
    deleted.await.ok::<Value>(204);
    account.app.clock.advance(URL_DEAD);
    for _ in 0..3 {
        account.sweep().await;
    }
    assert!(account.bucket.keys().is_empty());
    assert!(account.mailbox_items().await.is_empty());
    // A PUT begun before the deletion can end after the first visits, so a
    // last one comes when none can.
    account.put_parts(&album, &answer.uploads);
    account.app.clock.advance(PUTS_OVER - URL_DEAD);
    for _ in 0..3 {
        account.sweep().await;
    }
    assert!(account.bucket.keys().is_empty());
    let purge_pk = format!("PURGE#{}", account.id);
    assert!(account.item(&purge_pk, "PURGE").await.is_none());
}

#[tokio::test]
async fn a_computer_that_does_not_collect_parts() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    // It is shown the others, and neither its listing nor its feed tells of
    // the one with parts. Its claim, which says nothing of them, takes
    // nothing.
    let album = account.deposited_album(1).await;
    assert_eq!(account.collected().await, []);
    assert!(!account.told_of_mail(COMPUTER).await);
    let still: Message = account.claim(&album).await.ok(200);
    assert_eq!(still.state, MessageState::Waiting);
    account.deposited(2).await;
    let collected = account.collected().await;
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].id, message_id(2));

    // A mark for parts alone is none.
    let update = account.app.db.update_item();
    update
        .table_name(&account.app.config.table)
        .key("pk", AttributeValue::S(account.pk()))
        .key(
            "sk",
            AttributeValue::S(format!("DEVICE#{}", device(COMPUTER))),
        )
        .update_expression("SET collects_parts = :yes")
        .expression_attribute_values(":yes", AttributeValue::Bool(true))
        .send()
        .await
        .expect("the mark is written");
    assert_eq!(account.collected().await.len(), 1);

    // A newer Chord there finds it.
    account.collects_parts().await;
    assert_eq!(account.collected().await.len(), 2);
}

#[tokio::test]
async fn the_room_parts_take() {
    let bytes = (2 * SIZE - 1).to_string();
    let limits = [("CHORD_LIMIT_MESSAGE_BYTES_WAITING", bytes.as_str())];
    let Some(account) = mailbox(&limits).await else {
        return;
    };
    // Parts count from the deposit, before any of them is there.
    let first = account.album(1);
    account.deposit(&first).await.ok::<Message>(201);
    let second = account.album(2);
    account
        .deposit(&second)
        .await
        .error(429, ErrorCode::RateLimited);
    account.take_back(&first).await.ok::<Message>(200);
    account.deposit(&second).await.ok::<Message>(201);
    let capability: chord_account_wire::Account =
        account.get(device(COMPUTER), "/v1/account").await.ok(200);
    assert!(capability.messages.unwrap().parts);
}

#[tokio::test]
async fn removing_a_computer_releases_waiting_and_arriving_parts() {
    let bytes = (2 * SIZE).to_string();
    let Some(account) = mailbox(&[
        ("CHORD_LIMIT_MESSAGES_WAITING", "2"),
        ("CHORD_LIMIT_MESSAGE_BYTES_WAITING", &bytes),
    ])
    .await
    else {
        return;
    };
    let waiting = account.deposited_album(1).await;
    let arriving = account.album(2);
    let begun: Message = account.deposit(&arriving).await.ok(201);
    let other = signed(DepositMessage {
        to: device(OTHER_COMPUTER),
        ..account.album(3)
    });
    account
        .deposit(&other)
        .await
        .error(429, ErrorCode::RateLimited);
    account
        .call(
            device(OTHER_COMPUTER),
            "DELETE",
            &format!("/v1/devices/{}", device(COMPUTER)),
            None,
        )
        .await
        .ok::<Value>(204);
    assert_eq!(account.tally().await, [2, 0, 0]);
    for message in [waiting, arriving.clone(), account.letter(4)] {
        account
            .deposit(&message)
            .await
            .error(404, ErrorCode::RecipientGone);
    }
    account.deposit(&other).await.ok::<Message>(201);
    account.put_parts(&arriving, &begun.uploads);
    account.app.clock.advance(DAY);
    account.work().await;
    assert!(account.bucket.keys().is_empty());
    assert_eq!(account.tally().await[1..], [1, SIZE]);
}
