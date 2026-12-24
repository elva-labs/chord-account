//! The mailbox and what the inbox worker does with it. Each test has an
//! `Account` with a messages table beside the account table, two computers
//! and two phones, and a clock that moves only when the test moves it.

use chord_account_wire::{
    ClaimMessage, DepositMessage, MESSAGE_BYTES, MESSAGE_ENVELOPE_BYTES, MESSAGE_PART_BYTES,
    MESSAGE_PARTS, MESSAGE_RECORD_SECONDS, MESSAGE_SECONDS, Message, MessagePage, MessageState,
    MessagesState, REFUSAL_ENVELOPE_BYTES, RefuseMessage, TakeBackMessage,
};

use super::*;

mod parts;

const MINUTE: u64 = 60;
/// How long before its time runs out a message can only expire.
const CLOSING: u64 = 75;
const MESSAGES: &str = "/v1/messages";
const COMPUTER: u8 = 1;
const OTHER_COMPUTER: u8 = 2;
const PHONE: u8 = 3;
const OTHER_PHONE: u8 = 4;

type Item = HashMap<String, AttributeValue>;

async fn mailbox(limits: &[(&str, &str)]) -> Option<Account> {
    let table = format!(
        "chord-api-test-messages-{}-{}",
        std::process::id(),
        TABLES.fetch_add(1, Ordering::SeqCst)
    );
    let mut vars = vec![
        ("CHORD_MESSAGES_TABLE", table.as_str()),
        ("CHORD_MESSAGES_ACCOUNTS", "*"),
        ("CHORD_RELAY_HOST", "relay.example.com"),
        ("CHORD_RELAY_ACCOUNTS", "*"),
    ];
    vars.extend_from_slice(limits);
    let account = account(&vars).await?;
    create_table(&account.app.db, &table, "due", ["due_pk", "due"]).await;
    account.first_machine(device(COMPUTER)).await;
    account.register(device(OTHER_COMPUTER)).await;
    for phone in [PHONE, OTHER_PHONE] {
        account
            .pair_phone(device(COMPUTER), device(100 + phone), device(phone))
            .await;
    }
    Some(account)
}

fn message_id(n: u8) -> Id {
    Id::from([n; 16])
}

fn envelope(n: u8, size: usize) -> Bytes {
    let mut sealed = vec![n; size];
    sealed[0] = 1;
    Bytes::from(sealed)
}

fn unsigned() -> HybridSignature {
    HybridSignature {
        ed25519: Fixed::from([0; 64]),
        ml_dsa_65: Fixed::from([0; 3309]),
    }
}

fn reason() -> Bytes {
    envelope(9, REFUSAL_ENVELOPE_BYTES)
}

impl Account {
    /// The message `n` of 100 bytes from PHONE to COMPUTER, written now.
    fn letter(&self, n: u8) -> DepositMessage {
        let message = DepositMessage {
            account_id: self.id,
            id: message_id(n),
            from: device(PHONE),
            to: device(COMPUTER),
            written: self.app.clock.now(),
            sealed: envelope(n, 100),
            parts: vec![],
            part_sizes: vec![],
            signature: unsigned(),
        };
        signed(message)
    }

    /// The same, written at `written`.
    fn letter_of(&self, n: u8, written: u64) -> DepositMessage {
        signed(DepositMessage {
            written,
            ..self.letter(n)
        })
    }

    async fn deposit(&self, message: &DepositMessage) -> Answer {
        self.tokenless("POST", MESSAGES, message).await
    }

    /// Deposits the message `n` and checks that it waits.
    async fn deposited(&self, n: u8) -> DepositMessage {
        let letter = self.letter(n);
        let message: Message = self.deposit(&letter).await.ok(201);
        assert_eq!(message.state, MessageState::Waiting);
        letter
    }

    async fn take_back(&self, message: &DepositMessage) -> Answer {
        self.answer(self.take_back_event(message)).await
    }

    fn take_back_event(&self, message: &DepositMessage) -> Value {
        let path = format!("{MESSAGES}/{}/take-back", message.id);
        let body = serde_json::to_value(taking_back(message)).unwrap();
        self.tokenless_event("POST", &path, Some(body))
    }

    fn claim_event(&self, message: &DepositMessage) -> Value {
        let path = format!("{MESSAGES}/{}/claim", message.id);
        let claim = ClaimMessage {
            from: message.from,
            written: message.written,
            parts_read: false,
        };
        let body = serde_json::to_value(claim).unwrap();
        self.event(message.to, "POST", &path, Some(body))
    }

    async fn claim(&self, message: &DepositMessage) -> Answer {
        self.answer(self.claim_event(message)).await
    }

    async fn refuse_as(&self, computer: u8, message: &DepositMessage) -> Answer {
        let path = format!("{MESSAGES}/{}/refuse", message.id);
        let refusal = RefuseMessage { reason: reason() };
        self.send(device(computer), "POST", &path, refusal).await
    }

    async fn collected_by(&self, computer: u8, query: &str) -> MessagePage {
        let path = format!("{MESSAGES}{query}");
        self.get(device(computer), &path).await.ok(200)
    }

    /// The messages COMPUTER has to collect.
    async fn collected(&self) -> Vec<Message> {
        let page = self.collected_by(COMPUTER, "").await;
        assert_eq!(page.next, None);
        page.messages
    }

    /// How a phone's messages stand, of those it names.
    async fn stands(&self, phone: u8, ids: &[Id]) -> Vec<Message> {
        let ids: Vec<String> = ids.iter().map(Id::to_string).collect();
        let path = format!("{MESSAGES}?ids={}", ids.join(","));
        let page: MessagePage = self
            .call_as("chord-phone", device(phone), "GET", &path, None)
            .await
            .ok(200);
        page.messages
    }

    async fn standing(&self, n: u8) -> Option<MessageState> {
        let messages = self.stands(PHONE, &[message_id(n)]).await;
        messages.first().map(|message| message.state)
    }

    /// The `mail` frames published, each with its topic.
    fn hints(&self) -> Vec<(String, Vec<u8>)> {
        let mut frames = self.relay.published();
        frames.retain(|(_, frame)| frame[1] == 8);
        frames
    }

    fn mailbox_table(&self) -> &str {
        self.app.config.messages.table.as_deref().unwrap()
    }

    /// Every item of the account in the messages table.
    async fn mailbox_items(&self) -> Vec<Item> {
        self.app
            .db
            .query()
            .table_name(self.mailbox_table())
            .key_condition_expression("pk = :pk")
            .expression_attribute_values(":pk", AttributeValue::S(self.pk()))
            .consistent_read(true)
            .send()
            .await
            .expect("the mailbox is read")
            .items
            .unwrap_or_default()
    }

    async fn mailbox_keys(&self) -> Vec<String> {
        self.mailbox_items()
            .await
            .iter()
            .map(|item| item["sk"].as_s().unwrap().clone())
            .collect()
    }

    async fn mailbox_item(&self, sk: &str) -> Option<Item> {
        self.mailbox_items()
            .await
            .into_iter()
            .find(|item| item["sk"].as_s().unwrap() == sk)
    }

    /// The messages counted today, and those that wait with their bytes.
    async fn tally(&self) -> [u64; 3] {
        let count = self.mailbox_item("COUNT").await.expect("a count");
        ["day_count", "waiting", "bytes"].map(|name| number(&count, name).unwrap())
    }

    async fn remove(&self, removed: u8) {
        let path = format!("/v1/devices/{}", device(removed));
        self.call(device(COMPUTER), "DELETE", &path, None)
            .await
            .ok::<Value>(204);
    }

    async fn mailbox_state(&self) -> Option<MessagesState> {
        let account: chord_account_wire::Account =
            self.get(device(COMPUTER), "/v1/account").await.ok(200);
        account.messages.map(|capability| capability.state)
    }
}

/// The message signed by the phone it names as its writer.
fn signed(mut message: DepositMessage) -> DepositMessage {
    let hash: [u8; 32] = sha2::Sha256::digest(&message.sealed.0).into();
    let bytes = message.signing_bytes(&Fixed::from(hash));
    message.signature = dsk(message.from).sign(&bytes, [9; 32]);
    message
}

fn taking_back(message: &DepositMessage) -> TakeBackMessage {
    let mut request = TakeBackMessage {
        account_id: message.account_id,
        from: message.from,
        to: message.to,
        written: message.written,
        signature: unsigned(),
    };
    request.signature = dsk(message.from).sign(&request.signing_bytes(&message.id), [9; 32]);
    request
}

fn stored(n: u8) -> String {
    format!("MESSAGE#{}", message_id(n))
}

fn mail(n: u8) -> String {
    format!("MAIL#{}#{}", device(COMPUTER), message_id(n))
}

#[tokio::test]
async fn a_message_from_deposited_to_taken() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.letter(9);
    let deposited: Message = account.deposit(&letter).await.ok(201);
    let expected = Message {
        id: letter.id,
        from: letter.from,
        to: letter.to,
        state: MessageState::Waiting,
        written: NOW,
        created: NOW,
        expires: NOW + MESSAGE_SECONDS,
        take_back: false,
        sealed: None,
        signature: None,
        parts: vec![],
        part_sizes: vec![],
        uploads: vec![],
        reason: None,
    };
    assert_eq!(deposited, expected);
    assert_eq!(
        account.mailbox_keys().await,
        ["COUNT".to_owned(), mail(9), stored(9)]
    );
    assert_eq!(account.tally().await, [1, 1, 100]);
    // Nothing of it is in the account table, so it is in no feed or history.
    for item in account.items().await {
        let text = format!("{item:?}");
        assert!(!text.contains(&letter.id.to_string()), "{text}");
    }

    // The computer is told, and reads the envelope and a signature it can
    // check itself.
    let mut frame = vec![0; 26];
    (frame[0], frame[1]) = (1, 8);
    let topic = format!("chord/v1/{}/{}/server", account.id, device(COMPUTER));
    assert_eq!(account.hints(), [(topic, frame)]);
    let collected = account.collected().await;
    assert_eq!(
        collected,
        [Message {
            sealed: Some(letter.sealed.clone()),
            signature: Some(letter.signature.clone()),
            ..expected.clone()
        }]
    );
    let hash: [u8; 32] = sha2::Sha256::digest(&letter.sealed.0).into();
    let bytes = collected[0].signing_bytes(&account.id, &Fixed::from(hash));
    let signature = collected[0].signature.as_ref().unwrap();
    assert!(signing::verifies(
        &dsk(device(PHONE)).public(),
        &bytes,
        signature
    ));
    // It is for that computer alone, and the phone reads only its state.
    assert_eq!(
        account.collected_by(OTHER_COMPUTER, "").await,
        MessagePage::default()
    );
    assert_eq!(
        account.stands(PHONE, &[letter.id]).await,
        std::slice::from_ref(&expected)
    );
    assert_eq!(account.stands(OTHER_PHONE, &[letter.id]).await, []);

    // Taken, its envelope is gone, and it no longer takes up room.
    account.app.clock.advance(MINUTE);
    let taken: Message = account.claim(&letter).await.ok(200);
    let expected = Message {
        state: MessageState::Taken,
        expires: NOW + MINUTE + MESSAGE_RECORD_SECONDS,
        ..expected
    };
    assert_eq!(taken, expected);
    assert_eq!(account.claim(&letter).await.ok::<Message>(200), expected);
    assert_eq!(
        account.mailbox_keys().await,
        ["COUNT".to_owned(), stored(9)]
    );
    assert_eq!(account.tally().await, [1, 0, 0]);
    assert_eq!(account.collected().await, []);
    assert_eq!(account.standing(9).await, Some(MessageState::Taken));
    assert_eq!(account.hints().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deposit_repeated() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.letter(1);
    // Sent several times at once and again later, it is one message.
    let same = || account.deposit(&letter);
    let (a, b, c) = tokio::join!(same(), same(), same());
    let answers = [a, b, c].map(|answer| answer.ok::<Message>(201));
    assert!(answers.iter().all(|answer| *answer == answers[0]));
    account.app.clock.advance(5 * MINUTE);
    assert_eq!(
        account.deposit(&letter).await.ok::<Message>(201),
        answers[0]
    );
    assert_eq!(account.tally().await, [1, 1, 100]);
    assert_eq!(account.collected().await.len(), 1);
    assert_eq!(account.hints().len(), 1);

    // Other bytes under the id are refused, whatever differs.
    for other in [
        DepositMessage {
            sealed: envelope(2, 100),
            ..letter.clone()
        },
        DepositMessage {
            written: letter.written + 1,
            ..letter.clone()
        },
        DepositMessage {
            to: device(OTHER_COMPUTER),
            ..letter.clone()
        },
        DepositMessage {
            from: device(OTHER_PHONE),
            ..letter.clone()
        },
    ] {
        let refused = account.deposit(&signed(other)).await;
        refused.error(400, ErrorCode::BadRequest);
    }

    // Once the message has ended the same request is answered with its end.
    account.claim(&letter).await.ok::<Message>(200);
    let again: Message = account.deposit(&letter).await.ok(201);
    assert_eq!(again.state, MessageState::Taken);
    assert_eq!(account.collected().await, []);
    assert_eq!(account.tally().await, [1, 0, 0]);
}

#[tokio::test]
async fn deposits_of_the_wrong_form_or_signature() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.letter(1);
    let sealed = |sealed| {
        signed(DepositMessage {
            sealed,
            ..letter.clone()
        })
    };
    let parts_of = |sizes: &[u64]| {
        signed(DepositMessage {
            parts: vec![Fixed::from([1; 32]); sizes.len()],
            part_sizes: sizes.to_vec(),
            ..letter.clone()
        })
    };
    let mut over = vec![MESSAGE_PART_BYTES; 18];
    over.push(MESSAGE_BYTES - 18 * MESSAGE_PART_BYTES - 100 + 1);
    let mut version = envelope(1, 100);
    version.0[0] = 2;
    for (message, status, code) in [
        (sealed(version), 400, ErrorCode::BadRequest),
        (sealed(envelope(1, 44)), 400, ErrorCode::BadRequest),
        (
            sealed(envelope(1, MESSAGE_ENVELOPE_BYTES + 1)),
            413,
            ErrorCode::TooLarge,
        ),
        (
            signed(DepositMessage {
                parts: vec![Fixed::from([1; 32])],
                ..letter.clone()
            }),
            400,
            ErrorCode::BadRequest,
        ),
        (parts_of(&[44]), 400, ErrorCode::BadRequest),
        (
            parts_of(&[MESSAGE_PART_BYTES + 1]),
            413,
            ErrorCode::TooLarge,
        ),
        (parts_of(&[45; MESSAGE_PARTS + 1]), 413, ErrorCode::TooLarge),
        // Within each limit but that of the message, by one byte.
        (parts_of(&over), 413, ErrorCode::TooLarge),
        // A signature over something else, or by another device.
        (
            DepositMessage {
                written: letter.written - 1,
                ..letter.clone()
            },
            401,
            ErrorCode::Unauthorized,
        ),
        (
            DepositMessage {
                from: device(OTHER_PHONE),
                ..letter.clone()
            },
            401,
            ErrorCode::Unauthorized,
        ),
        // A computer deposits nothing, nor does a device nobody knows, or
        // one of an account nobody knows.
        (
            signed(DepositMessage {
                from: device(OTHER_COMPUTER),
                ..letter.clone()
            }),
            401,
            ErrorCode::DeviceRevoked,
        ),
        (
            signed(DepositMessage {
                from: device(77),
                ..letter.clone()
            }),
            401,
            ErrorCode::DeviceRevoked,
        ),
        (
            signed(DepositMessage {
                account_id: Id::from([0xA1; 16]),
                ..letter.clone()
            }),
            401,
            ErrorCode::DeviceRevoked,
        ),
        // A message is for one of the account's computers.
        (
            signed(DepositMessage {
                to: device(77),
                ..letter.clone()
            }),
            404,
            ErrorCode::RecipientGone,
        ),
        (
            signed(DepositMessage {
                to: device(OTHER_PHONE),
                ..letter.clone()
            }),
            404,
            ErrorCode::RecipientGone,
        ),
    ] {
        account.deposit(&message).await.error(status, code);
    }
    let mut other = taking_back(&letter);
    other.signature = letter.signature.clone();
    account
        .tokenless(
            "POST",
            &format!("{MESSAGES}/{}/take-back", letter.id),
            other,
        )
        .await
        .error(401, ErrorCode::Unauthorized);
    assert!(account.mailbox_items().await.is_empty());

    // A refusal quotes nothing of a body that does not read.
    let mut body = serde_json::to_value(&letter).unwrap();
    body["written"] = json!("what the person wrote");
    let refused = account.tokenless("POST", MESSAGES, body).await;
    assert!(!refused.body.to_string().contains("person"));
    refused.error(400, ErrorCode::BadRequest);

    // The largest envelope is within the body's limit, with the most parts.
    let largest = signed(DepositMessage {
        parts: vec![Fixed::from([0xff; 32]); MESSAGE_PARTS],
        part_sizes: vec![500_000; MESSAGE_PARTS],
        ..sealed(envelope(1, MESSAGE_ENVELOPE_BYTES))
    });
    account.deposit(&largest).await.ok::<Message>(201);
}

#[tokio::test]
async fn a_message_taken_back() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.deposited(1).await;
    for _ in 0..2 {
        let taken_back: Message = account.take_back(&letter).await.ok(200);
        assert_eq!(taken_back.state, MessageState::TakenBack);
    }
    assert_eq!(account.collected().await, []);
    assert_eq!(account.tally().await, [1, 0, 0]);
    let late: Message = account.claim(&letter).await.ok(200);
    assert_eq!(late.state, MessageState::TakenBack);

    // Before its deposit, which then finds it ended and wakes nobody.
    let letter = account.letter(2);
    let taken_back: Message = account.take_back(&letter).await.ok(200);
    assert_eq!(taken_back.state, MessageState::TakenBack);
    let late: Message = account.deposit(&letter).await.ok(201);
    assert_eq!(late, taken_back);
    assert_eq!(account.collected().await, []);
    assert_eq!(account.tally().await, [2, 0, 0]);
    assert_eq!(account.hints().len(), 1);
}

#[tokio::test]
async fn a_claim_before_the_deposit() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.letter(1);
    account.app.clock.advance(MINUTE);
    let claimed: Message = account.claim(&letter).await.ok(200);
    assert_eq!(claimed.state, MessageState::Taken);
    // It is kept as long as any other that ended.
    let ended = letter.written + MINUTE;
    assert_eq!(claimed.expires, ended + MESSAGE_RECORD_SECONDS);

    // The deposit finds it collected: nothing waits and nobody is told.
    assert_eq!(account.deposit(&letter).await.ok::<Message>(201), claimed);
    assert_eq!(account.collected().await, []);
    assert_eq!(account.tally().await, [1, 0, 0]);
    assert_eq!(account.hints(), []);
    // It can't be taken back, though the computer hears that it was asked.
    let asked: Message = account.take_back(&letter).await.ok(200);
    assert_eq!((asked.state, asked.take_back), (MessageState::Taken, true));

    // A deposit too old to be taken finds the record while there is one.
    let now = account.app.clock.now();
    account.app.clock.advance(claimed.expires - 1 - now);
    let late: Message = account.deposit(&letter).await.ok(201);
    assert_eq!(late.state, MessageState::Taken);
    account.app.clock.advance(1);
    account.work().await;
    assert!(account.mailbox_items().await.is_empty());
    let late: Message = account.deposit(&letter).await.ok(201);
    assert_eq!(late.state, MessageState::Expired);
    assert!(account.mailbox_items().await.is_empty());
}

#[tokio::test]
async fn a_taken_message_asked_back() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.deposited(1).await;
    account.claim(&letter).await.ok::<Message>(200);
    for _ in 0..2 {
        let asked: Message = account.take_back(&letter).await.ok(200);
        assert_eq!((asked.state, asked.take_back), (MessageState::Taken, true));
    }
    // The computer is told once, by a hint and in its listing.
    assert_eq!(account.hints().len(), 2);
    let collected = account.collected().await;
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].state, MessageState::Taken);
    assert!(collected[0].take_back && collected[0].sealed.is_none());
    assert_eq!(account.tally().await, [1, 0, 0]);

    // Claiming it again tells it the same and clears the listing.
    for _ in 0..2 {
        let known: Message = account.claim(&letter).await.ok(200);
        assert!(known.take_back);
        assert_eq!(account.collected().await, []);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_claim_and_a_take_back_that_meet() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    // The take-back lands between the claim's read and its write, and wins.
    let letter = account.deposited(1).await;
    let (app, status) = account.with_between(account.take_back_event(&letter));
    let lost: Message = account.with_app(app).claim(&letter).await.ok(200);
    assert_eq!(status.load(Ordering::SeqCst), 200);
    assert_eq!(lost.state, MessageState::TakenBack);

    // The claim lands between the take-back's.
    let letter = account.deposited(2).await;
    let (app, status) = account.with_between(account.claim_event(&letter));
    let lost: Message = account.with_app(app).take_back(&letter).await.ok(200);
    assert_eq!(status.load(Ordering::SeqCst), 200);
    assert_eq!((lost.state, lost.take_back), (MessageState::Taken, true));

    // At once, held or not, both hear of the same end.
    for n in 3..=14 {
        let letter = if n % 2 == 0 {
            account.deposited(n).await
        } else {
            account.letter(n)
        };
        let (claimed, taken_back) =
            tokio::join!(account.claim(&letter), account.take_back(&letter));
        let claimed: Message = claimed.ok(200);
        let taken_back: Message = taken_back.ok(200);
        assert_eq!(claimed.state, taken_back.state, "{n}");
        assert!(matches!(
            claimed.state,
            MessageState::Taken | MessageState::TakenBack
        ));
        assert_eq!(account.standing(n).await, Some(claimed.state));
    }
    assert_eq!(account.tally().await, [14, 0, 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deposit_that_meets_another_request() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    // A claim or a take-back lands between the deposit's read and its write.
    for (n, state) in [(1, MessageState::Taken), (2, MessageState::TakenBack)] {
        let letter = account.letter(n);
        let event = if state == MessageState::Taken {
            account.claim_event(&letter)
        } else {
            account.take_back_event(&letter)
        };
        let (app, status) = account.with_between(event);
        let late: Message = account.with_app(app).deposit(&letter).await.ok(201);
        assert_eq!(status.load(Ordering::SeqCst), 200);
        assert_eq!(late.state, state);
    }
    assert_eq!(account.collected().await, []);
    assert_eq!(account.tally().await, [2, 0, 0]);

    // The phone or the computer is removed there.
    for (removed, status, code) in [
        (PHONE, 401, ErrorCode::DeviceRevoked),
        (COMPUTER, 404, ErrorCode::RecipientGone),
    ] {
        let mut letter = account.letter(3);
        if removed == COMPUTER {
            letter.from = device(OTHER_PHONE);
            letter = signed(letter);
        }
        let path = format!("/v1/devices/{}", device(removed));
        let remove = account.event(device(OTHER_COMPUTER), "DELETE", &path, None);
        let (app, answered) = account.with_between(remove);
        let refused = account.with_app(app).deposit(&letter).await;
        assert_eq!(answered.load(Ordering::SeqCst), 204);
        refused.error(status, code);
    }
    assert_eq!(account.tally().await, [2, 0, 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_while_a_message_is_deposited() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let reset = account.event(device(COMPUTER), "POST", "/v1/account/reset", None);
    let (app, status) = account.with_between(reset);
    let refused = account.with_app(app).deposit(&account.letter(1)).await;
    assert_eq!(status.load(Ordering::SeqCst), 204);
    refused.error(401, ErrorCode::DeviceRevoked);
    assert!(account.mailbox_items().await.is_empty());
}

#[tokio::test]
async fn a_refused_message() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.deposited(1).await;
    let refused = account.refuse_as(OTHER_COMPUTER, &letter).await;
    refused.error(404, ErrorCode::NotFound);
    let path = format!("{MESSAGES}/{}/refuse", letter.id);
    let short = RefuseMessage {
        reason: envelope(1, REFUSAL_ENVELOPE_BYTES - 1),
    };
    account
        .send(device(COMPUTER), "POST", &path, short)
        .await
        .error(400, ErrorCode::BadRequest);

    for _ in 0..2 {
        let refused: Message = account.refuse_as(COMPUTER, &letter).await.ok(200);
        assert_eq!(refused.state, MessageState::Refused);
        assert_eq!(refused.reason, Some(reason()));
    }
    let held = account.stands(PHONE, &[letter.id]).await;
    assert_eq!(held[0].reason, Some(reason()));
    assert_eq!(account.collected().await, []);
    assert_eq!(account.tally().await, [1, 0, 0]);

    // Only a message that waits is refused.
    let taken = account.deposited(2).await;
    account.claim(&taken).await.ok::<Message>(200);
    let answer: Message = account.refuse_as(COMPUTER, &taken).await.ok(200);
    assert_eq!((answer.state, answer.reason), (MessageState::Taken, None));
    let unknown = account.letter(3);
    let refused = account.refuse_as(COMPUTER, &unknown).await;
    refused.error(404, ErrorCode::NotFound);
}

#[tokio::test]
async fn who_may_collect() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.deposited(1).await;
    // Another computer names the message and does not get it.
    let mut other = account.claim_event(&letter);
    other["requestContext"]["authorizer"]["jwt"]["claims"]["did"] =
        json!(device(OTHER_COMPUTER).to_string());
    let refused = account.answer(other).await;
    refused.error(400, ErrorCode::BadRequest);

    let claim = json!({"from": letter.from, "written": letter.written});
    let refusal = json!({"reason": reason()});
    for client in ["chord-phone", "chord-other"] {
        let caller = if client == "chord-phone" {
            device(PHONE)
        } else {
            device(COMPUTER)
        };
        for (action, body) in [("claim", &claim), ("refuse", &refusal)] {
            let path = format!("{MESSAGES}/{}/{action}", letter.id);
            account
                .call_as(client, caller, "POST", &path, Some(body.clone()))
                .await
                .error(403, ErrorCode::ClientNotAllowed);
        }
    }
    account
        .call_as("chord-other", device(COMPUTER), "GET", MESSAGES, None)
        .await
        .error(403, ErrorCode::ClientNotAllowed);
    // A phone names what it asks for, as ids and not too many.
    let many: Vec<String> = (0..101).map(|n| message_id(n).to_string()).collect();
    for query in [
        String::new(),
        "?ids=not-an-id".into(),
        format!("?ids={}", many.join(",")),
    ] {
        let path = format!("{MESSAGES}{query}");
        account
            .call_as("chord-phone", device(PHONE), "GET", &path, None)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    // chord-remote is a computer as any other.
    let path = format!("{MESSAGES}/{}/claim", letter.id);
    let taken: Message = account
        .call_as("chord-remote", letter.to, "POST", &path, Some(claim))
        .await
        .ok(200);
    assert_eq!(taken.state, MessageState::Taken);

    // Another account's phone and computer see none of it.
    let stranger = account.seen_as(account.app.clone(), Id::from([0xA1; 16]));
    put_meta(&account.app.db, &account.app.config.table, stranger.id).await;
    stranger.first_machine(device(COMPUTER)).await;
    stranger
        .pair_phone(device(COMPUTER), device(120), device(PHONE))
        .await;
    account.deposited(2).await;
    assert_eq!(stranger.collected().await, []);
    assert_eq!(stranger.stands(PHONE, &[message_id(2)]).await, []);
}

#[tokio::test]
async fn the_listing_in_pages() {
    let Some(account) = mailbox(&[("CHORD_LIMIT_MESSAGES_PER_MINUTE", "300")]).await else {
        return;
    };
    // Large messages are cut by bytes: 4 MiB hold 45 of 64 KiB.
    for n in 1..=50 {
        let letter = signed(DepositMessage {
            sealed: envelope(n, MESSAGE_ENVELOPE_BYTES),
            ..account.letter(n)
        });
        account.deposit(&letter).await.ok::<Message>(201);
    }
    let mut seen = Vec::new();
    let mut query = String::new();
    let mut pages = 0;
    loop {
        let page = account.collected_by(COMPUTER, &query).await;
        pages += 1;
        seen.extend(page.messages.iter().map(|message| message.id));
        match page.next {
            Some(next) => query = format!("?after={next}"),
            None => break,
        }
    }
    assert_eq!(pages, 2);
    let mut expected: Vec<Id> = (1..=50).map(message_id).collect();
    expected.sort_by_key(Id::to_string);
    assert_eq!(seen, expected);
    account
        .get(device(COMPUTER), &format!("{MESSAGES}?after=x"))
        .await
        .error(400, ErrorCode::BadRequest);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_limits_on_messages() {
    let limits = [
        ("CHORD_LIMIT_MESSAGES_PER_MINUTE", "4"),
        ("CHORD_LIMIT_MESSAGES_PER_DAY", "8"),
        ("CHORD_LIMIT_MESSAGES_WAITING", "3"),
        ("CHORD_LIMIT_MESSAGE_BYTES_WAITING", "350"),
    ];
    let Some(account) = mailbox(&limits).await else {
        return;
    };
    let refused = async |letter: &DepositMessage| {
        let refused = account.deposit(letter).await;
        refused.error(429, ErrorCode::RateLimited).retry_after
    };
    // Bytes and messages that wait, whichever is full first.
    let first = account.deposited(1).await;
    account.deposited(2).await;
    let large = signed(DepositMessage {
        sealed: envelope(3, 151),
        ..account.letter(3)
    });
    assert_eq!(refused(&large).await, Some(300));
    account.deposited(3).await;
    assert_eq!(refused(&account.letter(4)).await, Some(300));
    assert_eq!(account.tally().await, [3, 3, 300]);
    // What waits already is still answered, and one that is taken makes room.
    account.deposit(&first).await.ok::<Message>(201);
    account.claim(&first).await.ok::<Message>(200);
    account.deposited(4).await;

    // The minute is full: for a deposit, and for a claim and a take-back of
    // messages not held, which are records as well.
    let next = account.letter(5);
    assert_eq!(refused(&next).await, Some(MINUTE));
    for answer in [account.claim(&next).await, account.take_back(&next).await] {
        answer.error(429, ErrorCode::RateLimited);
    }
    // Those that wait are taken all the same.
    for n in 2..=4 {
        let letter = signed(DepositMessage {
            sealed: envelope(n, 100),
            ..account.letter(n)
        });
        account.claim(&letter).await.ok::<Message>(200);
    }
    account.app.clock.advance(MINUTE);
    for n in 5..=8 {
        let letter = account.letter(n);
        account.claim(&letter).await.ok::<Message>(200);
    }
    account.app.clock.advance(MINUTE);
    let day_ends = (NOW / DAY + 1) * DAY;
    assert_eq!(
        refused(&account.letter(9)).await,
        Some(day_ends - account.app.clock.now())
    );
    assert_eq!(account.tally().await, [8, 0, 0]);

    // The next day two deposits meet at the last place that is left.
    account.app.clock.advance(day_ends);
    account.deposited(10).await;
    account.deposited(11).await;
    let (one, other) = (account.letter(12), account.letter(13));
    let (a, b) = tokio::join!(account.deposit(&one), account.deposit(&other));
    let mut statuses = [a.status, b.status];
    statuses.sort_unstable();
    assert_eq!(statuses, [201, 429]);
    assert_eq!(account.tally().await, [3, 3, 300]);
}

#[tokio::test]
async fn a_message_at_its_expiry() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.deposited(1).await;
    account.app.clock.advance(MESSAGE_SECONDS - 1);
    assert_eq!(account.collected().await.len(), 1);
    // Without the worker, it reads as expired and can't be taken.
    account.app.clock.advance(1);
    assert_eq!(account.collected().await, []);
    assert_eq!(account.standing(1).await, Some(MessageState::Expired));
    let late: Message = account.claim(&letter).await.ok(200);
    assert_eq!(late.state, MessageState::Expired);
    let late: Message = account.deposit(&letter).await.ok(201);
    assert_eq!(late.state, MessageState::Expired);

    // The worker removes its envelope and its place in the count.
    account.work().await;
    assert_eq!(
        account.mailbox_keys().await,
        ["COUNT".to_owned(), stored(1)]
    );
    assert_eq!(account.tally().await[1..], [0, 0]);
    assert_eq!(account.standing(1).await, Some(MessageState::Expired));
    // The count goes when it is next visited and holds nothing.
    account.app.clock.advance(MESSAGE_RECORD_SECONDS - 1);
    account.work().await;
    assert_eq!(account.mailbox_keys().await, [stored(1)]);
    account.app.clock.advance(1);
    account.work().await;
    assert!(account.mailbox_items().await.is_empty());
    assert_eq!(account.standing(1).await, None);
}

#[tokio::test]
async fn a_message_about_to_expire() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    // Read just before its time runs out, a claim, a take-back or a refusal
    // could commit after someone was told that the message expired. Each
    // ends it as expired instead, held or not.
    let letters = [1, 2, 3, 4, 5, 6].map(|n| account.letter(n));
    for letter in &letters[..4] {
        account.deposit(letter).await.ok::<Message>(201);
    }
    account.app.clock.advance(MESSAGE_SECONDS - CLOSING - 1);
    let taken: Message = account.claim(&letters[0]).await.ok(200);
    assert_eq!(taken.state, MessageState::Taken);
    account.app.clock.advance(1);
    assert_eq!(account.standing(2).await, Some(MessageState::Waiting));
    assert_eq!(account.collected().await.len(), 3);
    for answer in [
        account.claim(&letters[1]).await.ok::<Message>(200),
        account.take_back(&letters[2]).await.ok(200),
        account.refuse_as(COMPUTER, &letters[3]).await.ok(200),
        account.claim(&letters[4]).await.ok(200),
        account.take_back(&letters[5]).await.ok(200),
        account.deposit(&account.letter_of(7, NOW)).await.ok(201),
    ] {
        assert_eq!(answer.state, MessageState::Expired);
        assert_eq!(answer.reason, None);
    }
    assert_eq!(account.collected().await, []);
    assert_eq!(account.tally().await[1..], [0, 0]);
    // Whoever asks from then on hears the same.
    account.app.clock.advance(CLOSING);
    for (n, letter) in (2..).zip(&letters[1..]) {
        assert_eq!(account.standing(n).await, Some(MessageState::Expired));
        let late: Message = account.deposit(letter).await.ok(201);
        assert_eq!(late.state, MessageState::Expired);
    }
    assert_eq!(account.standing(1).await, Some(MessageState::Taken));
}

#[tokio::test]
async fn messages_written_long_ago_or_ahead() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let written = |n: u8, written: u64| {
        signed(DepositMessage {
            written,
            ..account.letter(n)
        })
    };
    let old = written(1, NOW - MESSAGE_SECONDS);
    for answer in [
        account.deposit(&old).await.ok::<Message>(201),
        account.claim(&old).await.ok::<Message>(200),
        account.take_back(&old).await.ok::<Message>(200),
    ] {
        assert_eq!(answer.state, MessageState::Expired);
    }
    for ahead in [NOW + DAY + 1, u64::MAX] {
        let refused = account.deposit(&written(1, ahead)).await;
        assert_eq!(refused.error(400, ErrorCode::ClockSkew).time, Some(NOW));
    }
    assert!(account.mailbox_items().await.is_empty());

    // Just within both, it waits until its time from when it was written has
    // passed. Written ahead, it waits no longer than from the deposit.
    for (n, at, expires) in [
        (1, NOW - MESSAGE_SECONDS + CLOSING + 1, NOW + CLOSING + 1),
        (2, NOW + DAY, NOW + MESSAGE_SECONDS),
    ] {
        let message: Message = account.deposit(&written(n, at)).await.ok(201);
        assert_eq!(message.state, MessageState::Waiting);
        assert_eq!(message.expires, expires);
    }
    // One that ended is kept from when it was written, if that is later.
    let ahead = written(2, NOW + DAY);
    let taken: Message = account.claim(&ahead).await.ok(200);
    assert_eq!(taken.expires, NOW + DAY + MESSAGE_RECORD_SECONDS);
}

#[tokio::test]
async fn a_message_deposited_long_after_it_was_written() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.letter(1);
    account.app.clock.advance(MESSAGE_SECONDS - 2 * MINUTE);
    let waiting: Message = account.deposit(&letter).await.ok(201);
    assert_eq!(waiting.expires, NOW + MESSAGE_SECONDS);
    account.app.clock.advance(2 * MINUTE - 1);
    let collected = account.collected().await;
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].expires, waiting.expires);
    // Two minutes after its deposit it is too old to be given to anyone.
    account.app.clock.advance(1);
    assert_eq!(account.collected().await, []);
    let late: Message = account.claim(&letter).await.ok(200);
    assert_eq!(late.state, MessageState::Expired);
    account.work().await;
    assert_eq!(
        account.mailbox_keys().await,
        ["COUNT".to_owned(), stored(1)]
    );
    assert_eq!(account.tally().await[1..], [0, 0]);
}

#[tokio::test]
async fn an_ended_message_until_its_deposit_is_too_old() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    // Written as far ahead as is taken, and ended before the deposit, after
    // it, and by running out.
    let ahead = |n: u8| {
        signed(DepositMessage {
            written: NOW + DAY,
            ..account.letter(n)
        })
    };
    let letters = [1, 2, 3, 4, 5].map(ahead);
    for letter in &letters[2..] {
        account.deposit(letter).await.ok::<Message>(201);
    }
    account.claim(&letters[0]).await.ok::<Message>(200);
    account.take_back(&letters[1]).await.ok::<Message>(200);
    account.claim(&letters[2]).await.ok::<Message>(200);
    account.take_back(&letters[3]).await.ok::<Message>(200);

    // At the last second a copy of the deposit could be taken, and when it
    // no longer can, it finds how the message ended.
    account.app.clock.advance(DAY + MESSAGE_SECONDS - 1);
    for _ in 0..2 {
        account.work().await;
        let mut states = Vec::new();
        for letter in &letters {
            let copy: Message = account.deposit(letter).await.ok(201);
            states.push(copy.state);
        }
        assert_eq!(
            states,
            [
                MessageState::Taken,
                MessageState::TakenBack,
                MessageState::Taken,
                MessageState::TakenBack,
                MessageState::Expired,
            ]
        );
        assert_eq!(account.collected().await, []);
        account.app.clock.advance(1);
    }
}

#[tokio::test]
async fn a_message_stored_with_a_longer_wait() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.deposited(1).await;
    let ends = NOW + 30 * DAY;
    for (sk, ttl) in [(stored(1), ends + 30 * DAY), (mail(1), ends)] {
        let mut item = account.mailbox_item(&sk).await.unwrap();
        for (name, value) in [("expires", ends), ("ttl", ttl + 3_600)] {
            item.insert(name.into(), AttributeValue::N(value.to_string()));
        }
        let put = account.app.db.put_item().set_item(Some(item));
        let put = put.table_name(account.mailbox_table()).send().await;
        put.expect("the item is put");
    }

    // It waits as long as it was stored to, and a copy of its deposit finds
    // it.
    account.app.clock.advance(30 * DAY - 1);
    account.work().await;
    assert_eq!(account.collected().await.len(), 1);
    let copy: Message = account.deposit(&letter).await.ok(201);
    assert_eq!((copy.state, copy.expires), (MessageState::Waiting, ends));

    // Then it expires and is forgotten as any other.
    account.app.clock.advance(1);
    account.work().await;
    assert_eq!(account.collected().await, []);
    assert_eq!(account.tally().await[1..], [0, 0]);
    assert_eq!(account.standing(1).await, Some(MessageState::Expired));
    account.app.clock.advance(MESSAGE_RECORD_SECONDS);
    account.work().await;
    assert!(account.mailbox_items().await.is_empty());
}

#[tokio::test]
async fn the_worker_and_the_mailbox() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let kept = account.deposited(1).await;
    let to_other = signed(DepositMessage {
        to: device(OTHER_COMPUTER),
        ..account.letter(2)
    });
    account.deposit(&to_other).await.ok::<Message>(201);
    let from_other = signed(DepositMessage {
        from: device(OTHER_PHONE),
        ..account.letter(3)
    });
    account.deposit(&from_other).await.ok::<Message>(201);
    assert_eq!(account.work().await["visited"], 0);

    // The messages of a removed phone and to a removed computer are absent
    // at once.
    account.remove(OTHER_COMPUTER).await;
    account.remove(OTHER_PHONE).await;
    let collected = account.collected().await;
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].id, kept.id);
    let gone = [kept.id, to_other.id];
    assert_eq!(account.stands(PHONE, &gone).await.len(), 1);
    account
        .claim(&from_other)
        .await
        .error(404, ErrorCode::NotFound);
    account
        .refuse_as(COMPUTER, &from_other)
        .await
        .error(404, ErrorCode::NotFound);
    account
        .deposit(&to_other)
        .await
        .error(404, ErrorCode::RecipientGone);
    account
        .deposit(&from_other)
        .await
        .error(401, ErrorCode::DeviceRevoked);

    // Removal gives their room back. The worker must leave the count
    // of the surviving message alone when it deletes them.
    assert_eq!(account.tally().await, [3, 1, 100]);
    account.app.clock.advance(DAY);
    account.work().await;
    assert_eq!(
        account.mailbox_keys().await,
        ["COUNT".to_owned(), mail(1), stored(1)]
    );
    assert_eq!(account.tally().await[1..], [1, 100]);
    let item = account.mailbox_item(&stored(1)).await.unwrap();
    assert_eq!(number(&item, "due"), Some(NOW + 2 * DAY));
    // DynamoDB's own expiry stays at the message's end.
    assert_eq!(
        number(&item, "ttl"),
        Some(NOW + MESSAGE_SECONDS + MESSAGE_RECORD_SECONDS + 3_600)
    );
    assert_eq!(account.work().await["visited"], 0);
    assert_eq!(account.collected().await.len(), 1);

    // Asked back after it was taken, both its items go at its end.
    account.claim(&kept).await.ok::<Message>(200);
    account.take_back(&kept).await.ok::<Message>(200);
    account.app.clock.advance(MESSAGE_RECORD_SECONDS);
    account.work().await;
    assert!(account.mailbox_items().await.is_empty());
}

#[tokio::test]
async fn a_message_the_count_does_not_hold() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    // A count that lost a message does not hold the message.
    let letter = account.deposited(1).await;
    let mut key = account.mailbox_item("COUNT").await.unwrap();
    key.retain(|name, _| name == "pk" || name == "sk");
    let delete = account.app.db.delete_item();
    let delete = delete.table_name(account.mailbox_table());
    delete.set_key(Some(key)).send().await.unwrap();
    let taken: Message = account.claim(&letter).await.ok(200);
    assert_eq!(taken.state, MessageState::Taken);
    account.deposited(2).await;
    assert_eq!(account.tally().await, [1, 1, 100]);
}

#[tokio::test]
async fn a_reset_and_the_messages_before_it() {
    let Some(account) = mailbox(&[("CHORD_LIMIT_MESSAGES_WAITING", "1")]).await else {
        return;
    };
    let letter = account.deposited(1).await;
    let reset = account.call(device(COMPUTER), "POST", "/v1/account/reset", None);
    reset.await.ok::<Value>(204);
    account
        .deposit(&letter)
        .await
        .error(401, ErrorCode::DeviceRevoked);

    // The computer begins again with the same device id and finds nothing.
    account.first_machine(device(COMPUTER)).await;
    let phone = 5;
    account
        .pair_phone(device(COMPUTER), device(110), device(phone))
        .await;
    assert_eq!(account.collected().await, []);
    account
        .refuse_as(COMPUTER, &letter)
        .await
        .error(404, ErrorCode::NotFound);

    // What waited before takes no room now, and the worker deletes it
    // without touching the count.
    let new = signed(DepositMessage {
        from: device(phone),
        ..account.letter(2)
    });
    account.deposit(&new).await.ok::<Message>(201);
    assert_eq!(account.tally().await[1..], [1, 100]);
    account.app.clock.advance(DAY);
    account.work().await;
    assert_eq!(
        account.mailbox_keys().await,
        ["COUNT".to_owned(), mail(2), stored(2)]
    );
    assert_eq!(account.tally().await[1..], [1, 100]);
}

#[tokio::test]
async fn a_deleted_accounts_messages() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.deposited(1).await;
    account.deposited(2).await;
    let deleted = account.call(device(COMPUTER), "DELETE", "/v1/account", None);
    deleted.await.ok::<Value>(204);
    account
        .deposit(&letter)
        .await
        .error(401, ErrorCode::DeviceRevoked);

    account.app.clock.advance(URL_DEAD + PUT_SECONDS);
    let purge_pk = format!("PURGE#{}", account.id);
    let mut visits = 0;
    while account.item(&purge_pk, "PURGE").await.is_some() {
        visits += 1;
        assert!(visits < 20);
        assert_eq!(account.sweep_items(4).await["failed"], 0);
    }
    assert!(account.items().await.is_empty());
    assert!(account.mailbox_items().await.is_empty());
}

impl Account {
    /// Whether a feed read by `computer` says that it has something to
    /// collect, the same from a page with changes and one without.
    async fn told_of_mail(&self, computer: u8) -> bool {
        let computer = device(computer);
        let all: Changes = self.get(computer, "/v1/changes?since=0").await.ok(200);
        let path = format!("/v1/changes?since={}", all.next_since);
        let none: Changes = self.get(computer, &path).await.ok(200);
        assert!(!all.changes.is_empty() && none.changes.is_empty());
        assert_eq!(all.mail, none.mail);
        all.mail
    }
}

#[tokio::test]
async fn a_feed_read_that_says_a_message_waits() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    assert!(!account.told_of_mail(COMPUTER).await);
    let first = account.deposited(1).await;
    let second = account.deposited(2).await;
    // It is said to the computer they are for alone.
    assert!(account.told_of_mail(COMPUTER).await);
    assert!(!account.told_of_mail(OTHER_COMPUTER).await);
    let path = "/v1/changes?since=0";
    let phone = account
        .call_as("chord-phone", device(PHONE), "GET", path, None)
        .await;
    assert!(!phone.ok::<Changes>(200).mail);
    // Nor is a phone told of an item kept as mail for it, which no deposit
    // makes, since a phone collects nothing.
    let mut item = account.mailbox_item(&mail(1)).await.unwrap();
    let key = format!("MAIL#{}#{}", device(PHONE), message_id(1));
    item.insert("sk".into(), AttributeValue::S(key));
    let put = account.app.db.put_item().set_item(Some(item));
    let put = put.table_name(account.mailbox_table()).send().await;
    put.expect("the item is put");
    let phone = account
        .call_as("chord-phone", device(PHONE), "GET", path, None)
        .await;
    assert!(!phone.ok::<Changes>(200).mail);

    // Until each is collected, and again when one of them is asked back.
    account.claim(&first).await.ok::<Message>(200);
    assert!(account.told_of_mail(COMPUTER).await);
    account.claim(&second).await.ok::<Message>(200);
    assert!(!account.told_of_mail(COMPUTER).await);
    account.take_back(&first).await.ok::<Message>(200);
    assert!(account.told_of_mail(COMPUTER).await);
    account.claim(&first).await.ok::<Message>(200);
    assert!(!account.told_of_mail(COMPUTER).await);

    // Nothing of a phone that was removed, or past its time, is told of,
    // though the worker has not been to it.
    let letter = DepositMessage {
        from: device(OTHER_PHONE),
        ..account.letter(3)
    };
    account.deposit(&signed(letter)).await.ok::<Message>(201);
    assert!(account.told_of_mail(COMPUTER).await);
    account.remove(OTHER_PHONE).await;
    assert!(!account.told_of_mail(COMPUTER).await);
    account.deposited(4).await;
    assert!(account.told_of_mail(COMPUTER).await);
    account.app.clock.advance(MESSAGE_SECONDS);
    assert!(!account.told_of_mail(COMPUTER).await);
}

#[tokio::test]
async fn a_feed_read_where_no_message_is_told_of() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.deposited(1).await;
    // The mailbox is off for the account, or the service has none.
    let mut app = account.app.clone();
    app.config.messages.accounts = chord_account_api::config::Accounts::Listed(HashSet::new());
    assert!(!account.with_app(app).told_of_mail(COMPUTER).await);
    let mut app = account.app.clone();
    app.config.messages.table = None;
    assert!(!account.with_app(app).told_of_mail(COMPUTER).await);
    // A mailbox that can't be read does not hold the feed up.
    let mut app = account.app.clone();
    app.config.messages.table = Some("no-such-table".into());
    assert!(!account.with_app(app).told_of_mail(COMPUTER).await);
    assert!(account.told_of_mail(COMPUTER).await);
}

#[tokio::test]
async fn hints_that_are_not_sent() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    // A relay that fails changes nothing for the phone.
    account.relay.fail(true);
    account.deposited(1).await;
    account.relay.fail(false);
    // An account cut off from the relay gets none, and its mailbox works.
    account.set_number("META", "relay_blocked", 1).await;
    account.deposited(2).await;
    account.set_number("META", "relay_blocked", 0).await;
    // Nor does one the relay is not on for.
    let mut app = account.app.clone();
    app.config.relay.accounts = chord_account_api::config::Accounts::Listed(HashSet::new());
    account.with_app(app).deposited(3).await;
    assert_eq!(account.hints(), []);
    assert_eq!(account.collected().await.len(), 3);
}

#[tokio::test]
async fn a_mailbox_that_is_off() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    assert_eq!(account.mailbox_state().await, Some(MessagesState::On));
    let ids = [1, 2, 3];
    let mut held = Vec::new();
    for n in ids {
        held.push(account.deposited(n).await);
    }

    // Turned off, it takes nothing new, and what it holds can still leave.
    let mut app = account.app.clone();
    app.config.messages.accounts = chord_account_api::config::Accounts::Listed(HashSet::new());
    let off = account.with_app(app);
    assert_eq!(off.mailbox_state().await, Some(MessagesState::Off));
    let new = off.letter(4);
    for answer in [
        off.deposit(&new).await,
        off.claim(&new).await,
        off.take_back(&new).await,
    ] {
        answer.error(404, ErrorCode::NotFound);
    }
    assert_eq!(off.collected().await.len(), 3);
    let taken: Message = off.claim(&held[0]).await.ok(200);
    assert_eq!(taken.state, MessageState::Taken);
    let taken_back: Message = off.take_back(&held[1]).await.ok(200);
    assert_eq!(taken_back.state, MessageState::TakenBack);
    let refused: Message = off.refuse_as(COMPUTER, &held[2]).await.ok(200);
    assert_eq!(refused.state, MessageState::Refused);

    // A service without the table says nothing of messages.
    let mut app = account.app.clone();
    app.config.messages.table = None;
    let without = account.with_app(app);
    assert_eq!(without.mailbox_state().await, None);
    for answer in [
        without.deposit(&new).await,
        without.take_back(&new).await,
        without.claim(&new).await,
        without.get(device(COMPUTER), MESSAGES).await,
    ] {
        answer.error(404, ErrorCode::NotFound);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn removal_and_claim_in_either_order() {
    for removal_first in [true, false] {
        let Some(account) = mailbox(&[]).await else {
            return;
        };
        let letter = account.deposited(1).await;
        let other = signed(DepositMessage {
            from: device(OTHER_PHONE),
            ..account.letter(2)
        });
        account.deposit(&other).await.ok::<Message>(201);
        let path = format!("/v1/devices/{}", device(PHONE));
        let remove = account.event(device(COMPUTER), "DELETE", &path, None);
        if removal_first {
            let (app, status) = account.with_between(remove);
            account
                .with_app(app)
                .claim(&letter)
                .await
                .error(404, ErrorCode::NotFound);
            assert_eq!(status.load(Ordering::SeqCst), 204);
        } else {
            let (app, status) = account.with_between(account.claim_event(&letter));
            account.with_app(app).answer(remove).await.ok::<Value>(204);
            assert_eq!(status.load(Ordering::SeqCst), 200);
        }
        account
            .deposit(&account.letter(3))
            .await
            .error(401, ErrorCode::DeviceRevoked);
        assert_eq!(account.tally().await, [2, 1, 100]);
        assert_eq!(account.collected().await[0].id, other.id);
    }
}

#[tokio::test]
async fn signing_out_empties_the_mailbox() {
    for device_id in [PHONE, COMPUTER] {
        let Some(account) = mailbox(&[]).await else {
            return;
        };
        let letter = account.deposited(1).await;
        account
            .call(device(device_id), "DELETE", "/v1/devices/me", None)
            .await
            .ok::<Value>(204);
        assert_eq!(account.tally().await, [1, 0, 0]);
        if device_id == PHONE {
            assert!(account.collected().await.is_empty());
            account
                .deposit(&letter)
                .await
                .error(401, ErrorCode::DeviceRevoked);
        } else {
            assert!(account.stands(PHONE, &[letter.id]).await.is_empty());
            account
                .deposit(&letter)
                .await
                .error(404, ErrorCode::RecipientGone);
        }
    }
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    account.deposited(1).await;
    let other = signed(DepositMessage {
        from: device(OTHER_PHONE),
        to: device(OTHER_COMPUTER),
        ..account.letter(2)
    });
    account.deposit(&other).await.ok::<Message>(201);
    account
        .call(
            device(COMPUTER),
            "POST",
            "/v1/account/sign-out-everywhere",
            None,
        )
        .await
        .ok::<Value>(204);
    assert_eq!(account.tally().await, [2, 0, 0]);
    account
        .deposit(&other)
        .await
        .error(401, ErrorCode::DeviceRevoked);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deposit_between_the_removals_read_and_write() {
    for existing in [false, true] {
        let Some(account) = mailbox(&[]).await else {
            return;
        };
        if existing {
            account.deposited(1).await;
        }
        let letter = signed(DepositMessage {
            to: device(OTHER_COMPUTER),
            ..account.letter(2)
        });
        let deposit = account.tokenless_event("POST", MESSAGES, Some(json!(letter)));
        let (app, status) = account.with_between(deposit);
        account.with_app(app).remove(OTHER_COMPUTER).await;
        assert_eq!(status.load(Ordering::SeqCst), 201);
        account
            .deposit(&letter)
            .await
            .error(404, ErrorCode::RecipientGone);
        assert_eq!(
            account.tally().await,
            if existing { [2, 1, 100] } else { [1, 0, 0] }
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_between_the_workers_read_and_expiry() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let expiring = signed(DepositMessage {
        to: device(OTHER_COMPUTER),
        ..account.letter_of(1, NOW - MESSAGE_SECONDS + 120)
    });
    let answer: Message = account.deposit(&expiring).await.ok(201);
    assert_eq!(answer.state, MessageState::Waiting);
    account.deposited(2).await;
    account.app.clock.advance(120);
    let path = format!("/v1/devices/{}", device(OTHER_COMPUTER));
    let remove = account.event(device(COMPUTER), "DELETE", &path, None);
    let (app, status) = account.with_between(remove);
    account.with_app(app).work().await;
    assert_eq!(status.load(Ordering::SeqCst), 204);
    assert_eq!(account.tally().await[1..], [1, 100]);
    account.work().await;
    assert!(account.mailbox_item(&stored(1)).await.is_none());
    assert_eq!(account.tally().await[1..], [1, 100]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_depositing_on_every_removal_attempt_is_still_removed() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let phone = account.with_app(account.app.clone());
    let mut n = 0;
    let app = account.before_each(async move || {
        n += 1;
        phone.deposited(n).await;
    });
    account.with_app(app).remove(PHONE).await;
    account
        .deposit(&account.letter(10))
        .await
        .error(401, ErrorCode::DeviceRevoked);
    let [begun, waiting, bytes] = account.tally().await;
    assert!((1..=4).contains(&begun));
    assert_eq!([waiting, bytes], [begun, begun * 100]);
    assert!(
        !account
            .mailbox_item("COUNT")
            .await
            .unwrap()
            .contains_key("released")
    );
    account.app.clock.advance(DAY);
    account.work().await;
    if account.mailbox_item("COUNT").await.is_some() {
        assert_eq!(account.tally().await[1..], [0, 0]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_recount_does_not_prevent_removal_with_or_without_a_count() {
    for disappears in [false, true] {
        let Some(account) = mailbox(&[]).await else {
            return;
        };
        account.deposited(1).await;
        // A message whose sender cannot be read makes the recount fail.
        let mut broken = account.mailbox_item(&stored(1)).await.unwrap();
        broken.remove("from");
        account
            .app
            .db
            .put_item()
            .table_name(account.mailbox_table())
            .set_item(Some(broken))
            .send()
            .await
            .unwrap();
        if disappears {
            let db = account.app.db.clone();
            let table = account.mailbox_table().to_owned();
            let pk = account.pk();
            let app = account.between(async move || {
                db.delete_item()
                    .table_name(table)
                    .key("pk", AttributeValue::S(pk))
                    .key("sk", AttributeValue::S("COUNT".into()))
                    .send()
                    .await
                    .unwrap();
            });
            account.with_app(app).remove(PHONE).await;
            assert!(account.mailbox_item("COUNT").await.is_none());
        } else {
            account.remove(PHONE).await;
            assert_eq!(account.tally().await, [1, 1, 100]);
            assert!(
                !account
                    .mailbox_item("COUNT")
                    .await
                    .unwrap()
                    .contains_key("released")
            );
        }
        account
            .deposit(&account.letter(2))
            .await
            .error(401, ErrorCode::DeviceRevoked);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expiry_retries_when_only_released_changes() {
    let Some(account) = mailbox(&[]).await else {
        return;
    };
    let letter = account.letter_of(1, NOW - MESSAGE_SECONDS + 120);
    account.deposit(&letter).await.ok::<Message>(201);
    account.app.clock.advance(120);
    let mut count = account.mailbox_item("COUNT").await.unwrap();
    assert!(count.remove("released").is_some());
    let db = account.app.db.clone();
    let table = account.mailbox_table().to_owned();
    let app = account.between(async move || {
        db.put_item()
            .table_name(table)
            .set_item(Some(count))
            .send()
            .await
            .unwrap();
    });
    account.with_app(app).work().await;
    assert_eq!(account.tally().await, [1, 1, 100]);
    account.work().await;
    assert_eq!(account.tally().await, [1, 0, 0]);
}
