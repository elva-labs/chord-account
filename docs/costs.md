# Hosting costs

What one user and an unused service cost in AWS per month. Prices are for eu-north-1 (Stockholm), CloudFront in Europe, in US dollars before tax, looked up on 2026-11-29 and for the relay on 2026-12-12, without the free tier. Transcripts, assets, the sweep and the relay are costed as [the design](design.md) describes them; they are not built yet.

## Short answer

| Per month | Transcript sync on | Transcript sync off |
|---|---:|---:|
| Power User | $1.44 | $0.92 |
| Developer by Trade | $0.48 | $0.30 |
| Hobbyist | $0.09 | $0.06 |
| Fixed, zero users, today | $11.63 | $11.63 |
| Fixed, zero users, from 2027-02-01 | $10.93 | $10.93 |

Per-user figures come on top of the fixed cost and include storage as it stands after twelve months. DynamoDB is the largest part, about 60% for the Power User and the Developer with sync on. All usage is assumed.

The relay comes on top of these: $2.33, $0.58 and $0.08 a month for a Power User, a Developer and a Hobbyist who drive another machine through it 60, 15 and 2 hours a month, and a few cents or less for one who stays connected without driving. See [The relay](#the-relay).

## Usage

All usage here is assumed. The Power User profile is sized after heavy daily use of coding agents, and the other two personas are scaled down from it. A turn is one message from the user. Compression is zstd level 3.

### Power User profile

| Per month of 30 days | |
|---|---:|
| Sessions | 900 (30 a day) |
| Turns | 5,000 |
| Segments, cut at each turn and every 5 minutes | 10,000 |
| Raw transcript | 4.5 GB (150 MB a day) |
| Compression ratio | 5.0 |

### Per persona

| Input | Power User | Developer | Hobbyist |
|---|---:|---:|---:|
| Volume factor `f` (sessions, turns, segments, bytes) | 1 | 1/3 | 1/20 |
| Machines `m` | 2.5 (2 to 3) | 2 | 2 |
| Hours a day Chord is open on each `h` | 16 | 9 | 3 |
| Days a month `d` | 30 | 22 | 20 |
| Feed reads on window focus, a day | 100 | 33 | 5 |
| Sessions resumed on another machine, a month | 90 | 30 | 5 |

All personas: 3 note writes per session, a 10 KiB session record, a 2 KiB note, a timed feed read every 5 minutes, a token refresh every 15 minutes with 2 signatures.

### What that turns into, per month

| | Formula | Power User on / off | Developer on / off | Hobbyist on / off |
|---|---|---:|---:|---:|
| Sessions | 900 `f` | 900 | 300 | 45 |
| Turns | 5,000 `f` | 5,000 | 1,667 | 250 |
| Segments `g` | 10,000 `f`; off: 0 | 10,000 / 0 | 3,333 / 0 | 500 / 0 |
| Session record writes `s` | on: turns + `g`; off: 2 × turns | 15,000 / 10,000 | 5,000 / 3,333 | 750 / 500 |
| Note writes `n` | 3 × sessions | 2,700 | 900 | 135 |
| Record writes `w` | `s` + `n` | 17,700 / 12,700 | 5,900 / 4,233 | 885 / 635 |
| Machine hours `H` | `m` × `h` × `d` | 1,200 | 396 | 120 |
| Feed reads | `H` × 12 + focus × `d` + `w` | 35,100 / 30,100 | 11,378 / 9,711 | 2,425 / 2,175 |
| Token refreshes `t` | `H` × 4 | 4,800 | 1,584 | 480 |
| Resumes `u` | table above; off: 0 | 90 / 0 | 30 / 0 | 5 / 0 |
| API requests `a` | feed reads + `w` + 2 `g` + 3 `u` | 73,070 / 42,800 | 24,035 / 13,945 | 4,325 / 2,810 |
| All requests `q` | `a` + `t` | 77,870 / 47,600 | 25,619 / 15,529 | 4,805 / 3,290 |

Each segment is followed by one write of the session record, and the write at the end of a turn is merged with the last of these.

## Cost by service

### Quantities

| Line | Quantity per month |
|---|---|
| CloudFront, WAF, HTTP API, Lambda requests | `q` |
| CloudFront data out | feed reads and, for each other machine, `w` × 600 B; record bytes × `m` × 1.37; `t` × 4 KiB |
| CloudFront to origin | record bytes × 1.37 + `q` × 800 B |
| Lambda duration, GB-s | `a` × 0.5 GB × 0.030 s + `t` × 1 GB × 0.5 s |
| DynamoDB write units | `s` × 47 + `n` × 15 + `g` × 13 + `H` + `t` × 12 |
| DynamoDB read units | `a` × 3 + 2 × (`s` × 3 + `n`) + `w` + (`m` − 1) × (`s` × 4 + `n` × 2) + `g` × 4 + `u` × 10 + `t` × 16 |
| DynamoDB storage | 12 months of sessions × 12 KiB; 30 days of replaced versions; 90 days of feed items at 500 B; sign-in tokens, `t` × 3 × 2 KiB × 3 |
| DynamoDB point-in-time recovery | the storage above without the sign-in tokens |
| KMS requests | `t` × 4: two signatures, one public key read, one decrypt |
| Secrets Manager calls | `t` × 2 |
| Logs | `q` × 400 B, kept one month |
| S3 PUT | `g` + 100 `f` for new bases |
| S3 GET and HEAD | `g` + `u` × 10 |
| S3 storage | 4.5 GB × `f` / 5 a month, at most 1 GB; 15% of segments move to Infrequent Access, 70% of bytes older than a month are there |
| S3 downloads | `u` × 1 MB |

Record bytes are `s` × 10 KiB + `n` × 2 KiB. A record write of `k` KB takes 7 + 4`k` write units, which is 47 for a session record and 15 for a note. Every API request takes 3 read units to check the account. A segment takes 5 write units to begin and 8 to commit. The Lambda durations, log bytes, sign-in table units (12 each way per refresh), response sizes and the S3 class split are estimates. Every refresh is counted as a cold start of the issuer for KMS and Secrets Manager, which is the upper bound.

### Sync on

| Line | Price | Power User quantity | $ | Developer quantity | $ | Hobbyist quantity | $ |
|---|---|---:|---:|---:|---:|---:|---:|
| CloudFront requests | $0.012 per 10,000 | 77,870 | 0.093 | 25,619 | 0.031 | 4,805 | 0.006 |
| CloudFront data out | $0.085 per GB | 0.602 GB | 0.051 | 0.162 GB | 0.014 | 0.026 GB | 0.002 |
| CloudFront to origin | $0.020 per GB | 0.280 GB | 0.006 | 0.093 GB | 0.002 | 0.015 GB | 0.000 |
| WAF requests | $0.60 per million | 77,870 | 0.047 | 25,619 | 0.015 | 4,805 | 0.003 |
| HTTP API requests | $1.06 per million | 77,870 | 0.083 | 25,619 | 0.027 | 4,805 | 0.005 |
| Lambda requests | $0.20 per million | 77,870 | 0.016 | 25,619 | 0.005 | 4,805 | 0.001 |
| Lambda duration, arm64 | $0.0000133334 per GB-s | 3,496 | 0.047 | 1,153 | 0.015 | 305 | 0.004 |
| DynamoDB writes | $0.67 per million | 934,300 | 0.626 | 311,237 | 0.209 | 49,655 | 0.033 |
| DynamoDB reads | $0.1345 per million | 548,110 | 0.074 | 170,581 | 0.023 | 31,630 | 0.004 |
| DynamoDB storage | $0.269 per GB-month | 0.407 GB | 0.109 | 0.135 GB | 0.036 | 0.025 GB | 0.007 |
| Point-in-time recovery | $0.21 per GB-month | 0.318 GB | 0.067 | 0.106 GB | 0.022 | 0.016 GB | 0.003 |
| KMS requests | $0.03 per 10,000 | 19,200 | 0.058 | 6,336 | 0.019 | 1,920 | 0.006 |
| Secrets Manager calls | $0.05 per 10,000 | 9,600 | 0.048 | 3,168 | 0.016 | 960 | 0.005 |
| Log ingestion | $0.54 per GB | 0.031 GB | 0.017 | 0.010 GB | 0.006 | 0.002 GB | 0.001 |
| Log storage | $0.028 per GB-month | 0.031 GB | 0.001 | 0.010 GB | 0.000 | 0.002 GB | 0.000 |
| S3 PUT | $0.005 per 1,000 | 10,100 | 0.051 | 3,367 | 0.017 | 505 | 0.003 |
| S3 GET and HEAD | $0.0004 per 1,000 | 10,900 | 0.004 | 3,633 | 0.001 | 550 | 0.000 |
| S3 transitions | $0.01 per 1,000 | 1,515 | 0.015 | 505 | 0.005 | 76 | 0.001 |
| S3 Standard storage | $0.023 per GB-month | 0.930 GB | 0.021 | 0.510 GB | 0.012 | 0.194 GB | 0.004 |
| S3 Infrequent Access storage | $0.0125 per GB-month | 0.070 GB | 0.001 | 0.490 GB | 0.006 | 0.347 GB | 0.004 |
| S3 downloads | $0.09 per GB | 0.090 GB | 0.008 | 0.030 GB | 0.003 | 0.005 GB | 0.000 |
| **Total** | | | **1.44** | | **0.48** | | **0.09** |

### Sync off

The same formulas with `g` and `u` at zero.

| Service | Power User | Developer | Hobbyist |
|---|---:|---:|---:|
| DynamoDB | $0.577 | $0.191 | $0.033 |
| CloudFront, WAF, HTTP API | $0.175 | $0.055 | $0.011 |
| Lambda | $0.050 | $0.016 | $0.004 |
| KMS and Secrets Manager | $0.106 | $0.035 | $0.011 |
| Logs | $0.011 | $0.004 | $0.001 |
| **Total** | **$0.919** | **$0.301** | **$0.060** |

## What dominates

Session record writes are the largest single item: 15,000 writes of 47 units are $0.47 of the Power User's $1.44. Their cost follows the record's size, which is mostly the last exchanges it carries, and how often it is written. Transcript sync adds $0.52, of which about $0.10 is S3 and the rest is the extra requests and record writes that segments cause.

| Change, Power User with sync on | Per month | Difference |
|---|---:|---:|
| Session record of 2 KiB | $0.97 | -$0.47 |
| Session record of 30 KiB | $2.63 | +$1.19 |
| Segments every 60 seconds, taken as 20,000 | $2.18 | +$0.74 |
| Segments every 15 minutes, taken as 7,500 | $1.26 | -$0.18 |
| Timed feed read every 30 seconds | $1.95 | +$0.51 |
| Timed feed read every minute | $1.67 | +$0.23 |
| Timed feed read every 15 minutes | $1.40 | -$0.04 |
| Chord open 24 hours a day | $1.58 | +$0.14 |
| Chord open 8 hours a day | $1.30 | -$0.14 |
| Token refresh every 60 minutes | $1.27 | -$0.17 |
| One KMS signature per refresh | $1.43 | -$0.01 |
| 500 focus reads a day | $1.49 | +$0.05 |
| API requests taking 100 ms | $1.48 | +$0.04 |
| 3 machines | $1.51 | +$0.07 |
| 2 machines | $1.37 | -$0.07 |
| Logs kept 12 months | $1.45 | +$0.01 |
| Logs kept 36 months | $1.47 | +$0.03 |
| 2 KB of logs per invocation | $1.51 | +$0.07 |
| No point-in-time recovery | $1.37 | -$0.07 |

- **Transcript retention** matters little. The 1 GB cap fills in about a month for the Power User. Keeping a year of transcripts, about 11 GB, would cost about $0.14 a month in storage, mostly in Infrequent Access.
- **Segment interval** sets the number of segments far more than the 16 MiB size limit does. A shorter interval also brings a busy hour closer to the limit of 240 segments begun an hour.
- **WAF** is $8 of the fixed cost and $0.05 of the Power User's requests. A CloudFront flat-rate plan includes WAF, and its free plan allows 1 million requests a month, about 12 Power Users. Whether it supports the rate-based rules and this setup was not checked.
- **KMS calls** are 4% of the Power User's cost. Reusing the public key and the decrypted key ring while the issuer stays warm lowers them further.

## Messages

What a [message](design.md#messages) from a phone adds, on top of everything above. These are estimates from the prices above for a message of a few hundred words, and nothing was measured.

| One message | Assumed | $ per million |
|---|---|---:|
| Requests | 4: the deposit, the computer's listing, its claim and the phone's look at how it stands, at $3.06 in front of the function and $0.20 for its time | 13 |
| DynamoDB writes | about 45 units: transactions count twice, and most is the envelope with its signature, 5 KB, put and then deleted | 30 |
| DynamoDB reads | about 25 units | 3 |
| Hint over the relay | 2 messages, one in and one out | 2 |
| **Sum** | | **about 50** |

A message is therefore about $0.00005: $0.15 a month at 100 messages a day, and $0.03 at 20. One that waits costs a few units more for each day.

An image adds to that, here one of 2 MB in three parts:

| One image | Assumed | $ per million |
|---|---|---:|
| S3 downloads | 2 MB, read once by the computer | 180 |
| DynamoDB writes | about 50 units: the envelope kept apart until the parts are there, and the message written again as they arrive and are deleted | 33 |
| S3 PUT | 3 | 15 |
| Requests | 4: the deposit sent again, and an address for each part | 13 |
| S3 GET and HEAD | about 12: the API and the inbox worker look for the parts not found before, and the computer reads them | 5 |
| **Sum** | | **about 250** |

An image is therefore about $0.00025, or $0.08 a month at 10 a day. Storage is next to nothing, since an envelope and its parts go when the message is taken. The most an account may have waiting, 256 MiB, is about $0.07 a month, and less where most of it is parts, which are in S3.

### The most an account can cause

The [limits on messages](design.md#limits) hold what an account can have S3 asked: 2,000 messages begun and 2,000 deposits sent again a day, 500 messages open at once, and 24 parts a message. This is an account at all of them every day, with the largest envelopes and with parts that never arrive. It is estimated from the prices above, not measured:

| Per month | Quantity | $ |
|---|---|---:|
| S3 HEAD by the API | 24 for each deposit sent again: 1.4 million | 0.58 |
| S3 HEAD by the inbox worker | 24 a visit. After a deposit, or one sent again, it looks after 1, 2, 4, 8 minutes and so on; with 4,000 a day over 500 messages that is 8 visits each: 960,000 visits, 23 million | 9.22 |
| DynamoDB for those visits | about 6 write units and 6 read units each | 4.63 |
| The worker's time | 100 ms a visit at 256 MB | 0.32 |
| Requests | 6,000 a day, with the take-backs that make room | 0.59 |
| DynamoDB for those requests | about 300 write units for a message of 64 KiB put and deleted, 15 for a deposit sent again, and 25 read units a request | 13.27 |
| **Sum** | | **about 29** |

If each of those parts is put as well, 1.4 million PUTs add $7.20. Requests past the limits are refused before S3 is asked, and cost what any refused request does. How often a computer downloads the parts of a message that waits for it has no limit: reading a message of 16 MiB a thousand times is about $1.50.

While the mailbox is on for an account, each feed read also looks for messages, one read unit when there are none: $0.005 a month for the Power User.

## Fixed costs

| Item | Today | From 2027-02-01 |
|---|---:|---:|
| WAF web ACL and its three rules | $8.00 | $0.00 |
| WAF protected resource, $0.01 an hour | $0.00 | $7.30 |
| Two KMS keys, $1 each | $2.00 | $2.00 |
| Three secrets, $0.40 each | $1.20 | $1.20 |
| Hourly sweep, 730 runs | $0.01 | $0.01 |
| Device code prune every 5 minutes, 8,640 runs | $0.02 | $0.02 |
| Custom metric and alarm on unknown device codes | $0.40 | $0.40 |
| **Total** | **$11.63** | **$10.93** |

Yearly rotation of the key ring key adds $1 a month after the first rotation and another $1 after the second. The DNS zone ($0.50 a month, shared with whatever else the domain serves), the deployment tooling's own storage and unsolicited traffic are not included. AWS's announced WAF pricing from February keeps requests at $0.60 per million.

The [inbox worker](design.md#the-inbox-worker) adds about $0.32 a month, which the totals do not include: $0.30 for its three alarms, and about $0.02 for 43,800 runs, taken as 50 ms each at 256 MB.

On a stage with a sender, the [queue and the sender](design.md#waking-the-phones) add $0.30 a month for their three alarms, which the totals do not include either. The metric that counts Google's refusals of the sender has data only in a month with a refusal, and costs nothing in one without. Lambda polls the queue even when it is empty, with long polls of up to 20 seconds; taken as five pollers, that is about 650,000 requests a month, inside the million SQS requests a month that are free for the AWS account, and $0.26 at $0.40 a million once past it. Each message sent adds a few SQS requests, a few DynamoDB reads and one short run of the sender. The budget of 50 dollars a month on the notifications' cost tag, which [the deploy notes](deploy.md#the-budget) describe, has no actions and costs nothing. It counts nothing until the tag is activated by hand in each AWS account, after the first deploy that tags a resource and once billing lists the key, up to a day later.

## At 100, 1,000 and 10,000 users

The mix is 10% Power Users, 60% Developers and 30% Hobbyists, which averages about $0.46 per user with sync on and $0.29 with it off. Totals include today's $11.63; subtract $0.70 from February 2027.

| Users | Sync on | Sync off |
|---:|---:|---:|
| 100 | $58 | $41 |
| 1,000 | $474 | $302 |
| 10,000 | $4,637 | $2,915 |

At 10,000 users the volumes stay within the first price tiers used above.

## The relay

What the [relay](design.md#the-relay) adds, on top of everything above, for the same personas. IoT Core charges for connection time and for messages, which it meters in 5 KB units and counts once as a device publishes and once for each device it is delivered to: $0.096 per million connection minutes and $1.20 per million messages, for the first billion messages a month. The authorizer's runs are not charged by IoT; the Lambda requests, duration and DynamoDB reads they cause are.

### What is measured and what is assumed

Measured against a test deployment in eu-north-1 on 2026-12-12, with traffic of the shapes Chord sends and stand-in content:

- Nearly every frame of live use is one unit, so the cost is the number of frames, and size and compression change it little. Compression matters for bulk: a 4 MiB file read is 212 units compressed against 880 plain, about $0.0005 each way.
- A reply streaming at 30 deltas a second is 7.7 frames a second with 100 ms batching, and 17.7 with 25 ms. A build log printing 20 times a second is 10 frames a second at 100 ms.
- The authorizer at 256 MB takes 3.4 ms at the median and 20 ms at the 95th percentile warm, and starts in about 120 ms.

Assumed:

| Input | Power User | Developer | Hobbyist |
|---|---:|---:|---:|
| Hours a month driving another machine `r` | 60 | 15 | 2 |
| Machines `m`, and machine hours `H`, as above | 2.5, 1,200 | 2, 396 | 2, 120 |

- **The mix of an hour of driving**: 30% a reply streaming, 5% a build printing, 10% typing at about three frames a key (the keystroke, its answer and its echo), and 55% idle at 0.2 frames a second. With 100 ms batching that is 4.4 frames a second while driving, each one unit, counted in and out. This mix is the weakest number here: nothing was recorded from real use.
- A desktop is connected to the relay whenever Chord is open, `H` hours a month. It connects again with a fresh token four times an hour, and each connection's authorizer runs about three times, at the connect and at two refreshes: 12 runs a connected hour, at 256 MB and 5 ms, with four read units each, since its three reads are strongly consistent.
- Each connect publishes the device's `here` and, for the connection it replaces, its `gone`, each delivered to the account's other devices: `2m` units a connect.
- The [nudges](design.md#nudges-from-the-api) after a change of the account's devices, keys or pairings are left out: each is `1 + m` units, and an account has a few a month.
- A session to another machine is opened twice an hour of driving, at three units for its `open` and `accept`, counted in and out.

### Per user

| Per month | Power User | Developer | Hobbyist |
|---|---:|---:|---:|
| Frames while driving, `r` × 3,600 × 4.4 | 950,400 | 237,600 | 31,680 |
| Live messages, twice that in units | $2.281 | $0.570 | $0.076 |
| Presence and handshakes, units | 24,720: $0.030 | 6,516: $0.008 | 1,944: $0.002 |
| Connection minutes, `H` × 60 | 72,000: $0.007 | 23,760: $0.002 | 7,200: $0.001 |
| Authorizer runs, `H` × 12 | 14,400: $0.011 | 4,752: $0.004 | 1,440: $0.001 |
| **Total, driving another machine** | **$2.33** | **$0.58** | **$0.08** |
| Connected, never driving | $0.047 | $0.014 | $0.004 |
| A machine that only hosts, connected all month | +$0.02 | +$0.02 | +$0.02 |

An authorizer run is $0.20 per million Lambda requests, 0.00125 GB-s at $0.0000133334 per GB-s, and four read units at $0.1345 per million: about $0.75 per million runs. A machine that only hosts is 720 connected hours: $0.004 of connection time, $0.007 of authorizer runs, and $0.014 of its presence, taken as delivered to one other device.

On the mix of 10% Power Users, 60% Developers and 30% Hobbyists used above, a user who drives another machine averages about $0.61 a month, and one who stays connected without driving about $0.01. If every user drove another machine:

| Users | Relay, per month |
|---:|---:|
| 100 | $60 |
| 1,000 | $607 |
| 10,000 | $5,110 |

At 10,000 users the messages pass a billion units a month, past which they cost $0.96 per million, and $0.84 past five billion; at the first tier's price alone it would be $6,070.

### What dominates

Live messages are 98% of a Power User's relay cost, and they follow the number of frames a second while driving, which batching sets.

| Change, Power User driving another machine | Per month | Difference |
|---|---:|---:|
| Streamed output batched every 25 ms, 7.9 frames a second | $4.14 | +$1.81 |
| Batched every 200 ms, 3.3 frames a second | $1.76 | -$0.57 |
| 2 frames a second | $1.08 | -$1.24 |
| 5.7 frames a second | $3.00 | +$0.67 |
| Driving 30 hours a month | $1.19 | -$1.14 |
| Driving 120 hours a month | $4.61 | +$2.28 |
| Authorizer refreshing every hour instead of 5 minutes | $2.32 | -$0.007 |

The relay has no cap per account. Chord keeps a connection to 409,600 bytes a second, and IoT holds any connection to 512 KB a second. A connection publishing 409,600 bytes a second in full frames for an hour, each delivered once, is 288,000 units in and as many out, about $0.69; two devices doing it at each other, about $1.38 an hour. The budget alarm and blocking the account are what stand against an account that does that for long.

### Fixed

Three CloudWatch alarms on IoT's publish and connect rates are $0.10 each, $0.30 a month, from when the relay is deployed, whether or not it is on for any account; the fixed totals above do not include them. The budget in AWS Budgets has no actions and costs nothing, and the SNS topics cost nothing at the volume of alarms. An idle authorizer and a certificate from ACM cost nothing. The IoT domain configuration's price was not looked up.

### Alarm mail

[Alarm mail](deploy.md#alarm-mail) adds a CloudWatch metric math alarm per stage. At $0.10 per standard metric, four metrics cost $0.40 a month per stage before free allowances. The totals exclude this. SNS delivery, Lambda invocations, DynamoDB requests for delivery identifiers and call counts and SQS dead letters should cost less than a cent each at a few hundred notices a month.

[Amazon Ergo 1.0 on the global profile](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html) costs $1 per million input tokens and $3 per million output tokens, including reasoning. At 100 calls per stage per month with 400 input and 1,000 output tokens each, estimated inference costs are $0.34 per stage, or $0.68 for both.

The forwarder reserves each attempt before calling, including failures. At 10 attempts per UTC day for 31 days, each stage can make 310 calls. At the full 8,192 output tokens each that is 2,539,520 output tokens, or $7.61856. The prompt and event together are limited to 1,024 UTF-8 bytes. Allowing 1,536 input tokens per call including formatting gives a worst-case estimate of **$8.10 per stage** rounded up, or **$16.19 across both stages**. Bedrock does not support counting tokens in advance for this model. The input allowance is a costing assumption, so the estimate is not a billing limit. These figures exclude the fixed monitoring costs above.

## A relay on Lightsail

The [Lightsail relay](own-relay.md) keeps IoT Core as backup. The table shows one stage before tickets.

Prices checked 27 December 2026. Use USD before tax, a full month, one stage and no promotional credits. [Lightsail pricing](https://aws.amazon.com/lightsail/pricing/), the [CPU tables](https://docs.aws.amazon.com/lightsail/latest/userguide/baseline-cpu-performance.html) and the [transfer examples](https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-faq-data-transfer-allowance.html) give these public IPv4 Linux bundles in [Stockholm](https://docs.aws.amazon.com/lightsail/latest/userguide/understanding-regions-and-availability-zones-in-amazon-lightsail.html).

| Bundle | Monthly | RAM | SSD | Transfer | Two vCPUs, sustained average |
|---|---:|---:|---:|---:|---:|
| nano_3_0 | $5 | 512 MB | 20 GB | 1 TB | 5% |
| micro_3_0 | $7 | 1 GB | 40 GB | 2 TB | 10% |

The $5 machine cannot fit the proposed memory ceiling. Even the $7 machine can sustain only about 0.2 CPU cores across both vCPUs without drawing on burst capacity. No MQTT throughput follows from that number. [Regional defaults](https://docs.aws.amazon.com/general/latest/gr/lightsail.html) are 20 instance vCPUs and five static IPs. Reserve room for replacement. An [attached static IPv4](https://docs.aws.amazon.com/lightsail/latest/userguide/understanding-static-ip-addresses-in-amazon-lightsail.html) costs nothing extra. Both directions consume transfer. Allowances pool by region and bundle. Only chargeable outbound traffic beyond the pool costs extra, $0.09/GB here. A rebuild does not reset usage. Use decimal GB and TB for planning.

### Traffic on Lightsail

The [Chord 1166](https://github.com/elva-labs/chord/issues/1166) local 60 s experiments at `0c1dfca6e` with drain measured 144,120 IoT units per visible receiver-hour, 142,320 hidden, 14,400 watch-only and zero idle publishes after discovery. A lost receiver still generated 35,160 units/h of undelivered traffic. A matched stream is about 20 incoming publishes/s including repair ACKs and 20 deliveries/s. A unit is a started 5 KiB per leg. It does not reveal wire bytes. The reported aggregate 3.4 units/s and the historical runaway are unsuitable as per-user averages.

Use the [Developer](#the-relay) example of 396 connected device-hours and 15 driving hours per user per month. Model every driving hour as a stream with one recipient. Assume 500 bytes per leg on average including MQTT, TLS and network overhead, and another 120 MB/month for idle traffic, handshakes, authorization, retries and discovery. That gives 15 × 3,600 × 40 × 500 + 120,000,000 = 1.20 GB per user. At 1,000 bytes per leg it becomes 2.28 GB. At 60 hours and 500 bytes it is 4.44 GB before increasing the idle allowance. Measure both directions and size percentiles including bulk transfers before extrapolating.

### Estimated bill

Use [Stockholm Lambda](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AWSLambda/current/eu-north-1/index.json) at $0.20 per million requests and $0.0000133334 per arm64 GB-second, and [DynamoDB](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonDynamoDB/current/eu-north-1/index.json) at $0.1345/$0.67 per million standard read/write units.

For each user allow 396 × 60 = 23,760 device rechecks and 396 × 5 = 1,980 admissions a month. Assume four strong read units per device as above and one for the switch per request. With batches of 100, that is 238 recheck requests per user on a busy server. At 256 MiB allow 200 ms per batch and 20 ms per admission. Reads cost $0.0141 per user and Lambda about $0.0007. Budget $0.015 per user. Partial batches cost more per device. Measure their duration and fill during the dev test.

Estimated fixed monthly cost for 30 days, before free allowances. Verify durations and log volume against the dev bill.

| Item | Basis | USD |
|---|---|---:|
| Lightsail including IPv4 and 2 TB | $0.0094 per hour, capped at $7 | 7.00 |
| Lambda alarms | 2 missed runs and 6 error alarms at $0.10 | 0.80 |
| Custom metrics and metric writes | None | 0.00 |
| Monitor | 43,200 runs at 1.5 s and 256 MiB | 0.23 |
| Check secret key requests | 43,200 at $0.03 per 10,000 | 0.13 |
| SSH guard | 43,200 runs at 0.6 s and 256 MiB | 0.10 |
| Logs | About 45 MB | 0.03 |
| Check function when idle | 43,200 runs at 20 ms | 0.01 |
| DynamoDB reads and periodic state writes | Rounded estimate | 0.02 |
| Certificate, exports, parameters and schedule | | 0.00 |
| **Total idle** | **$7 host and $1.32 monitoring and light use** | **8.32** |

The guard shares the minute schedule and keeps separate firewall permissions. The monitor sends warnings through SNS. The three existing IoT alarms are already counted above. [ACM pricing](https://aws.amazon.com/certificate-manager/pricing/) lists exportable public certificates and the first 10,000 export calls monthly at no charge. Exclude the shared hosted zone, existing account traffic, build runners, temporary replacement hosts, attacks and actual fallback hours. With tickets add the extra GET requests at the account rates above, about 1,980 per user per month at five renewals an hour less any GETs already counted. Allow $0.10 per month for the fallback alarm while issuance is optional.

[Recent IoT grants](design.md#the-account-table) add no fixed charge. Each IoT admission or refresh writes under 1 KiB. At 12 checks per connected hour for 396 hours, 4,752 writes cost $0.0032 per user for a month entirely on IoT. Own connections make no grant writes. Hourly partitions keep expired records waiting for TTL deletion out of later queries. With 2,000 grants in each of two hours at 160 bytes per record, two strong passes read about 314 units. Even with one strong switch read per disconnect, 4,000 disconnects cost under $0.001 in reads. At 50 per second the two passes and pause take at least 90 seconds. Allow about $0.00032 for 90 seconds of the 256 MiB drain. Measure actual duration and watch the 900 second limit. No index or registration backfill is needed.

| Users | Transfer | Host | Control and checks | Estimated monthly total |
|---:|---:|---:|---:|---:|
| 1 | 1.2 GB | $7 | $1.34 | $8.34 |
| 100 | 120 GB | $7 | $2.82 | $9.82 |
| 1,000 | 1,200 GB | $7 | $16.32 | $23.32 |

These are single-node prices conditional on passing load tests. Add $7 for another full-month instance plus its monitoring. Keeping dev running alongside production incurs its own fixed cost. At 2.28 TB on one host, up to 280 GB of chargeable excess would cost $25.20. Scale before reaching it.

During fallback [IoT metering](https://aws.amazon.com/iot-core/pricing/) and [Stockholm prices](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AWSIoT/current/eu-north-1/index.json) add $1.20 per million message units for the first billion, about $0.173 per visible stream-hour ($4.15 per continuous day) or $17.29 for 100 streams for an hour, plus connection minutes, authorization, extra discovery and ticket renewal. Budget alarms do not stop spending. At 100 simultaneous streams the [Stockholm defaults](https://docs.aws.amazon.com/general/latest/gr/iot-core.html) of 2,000 publishes/s each way are already full. CONNECT and DeleteConnection each allow 100/s per AWS account and one/s per client ID. Verify headroom for reconnects, API limits and authorizer concurrency (currently ten when reserved) and obtain quota increases before expanding rollout.

At 1,000 users over 720 hours the model averages 550 connected sockets and about 21 streams. A single sender at 409,600 bytes/s with one receiver for 30 days accounts for 2.12 TB before overhead. The first version has no monthly cutoff.

### Dev load run

The workflow estimates incremental costs before starting. Use the [CodeBuild example price](https://aws.amazon.com/codebuild/pricing/) of $0.005 per minute for Linux general1.small as a planning rate. Allow an extra hour for building, connecting, cleanup and reporting. That gives $0.38 for a 15-minute step and $0.90 for the two-hour step. The 27-hour project timeout bounds compute at $8.10 at this rate. Verify the regional rate before budgeting. The GitHub job uses a standard public repository runner and waits for the result of either.

At 2,000 connections and 100 streams for two hours, allow 40 legs per stream-second at 500 bytes and 30 KB per admission. Including the extra hour for renewals gives 15.3 GB. At $12 per million admissions for signing, discovery and checks plus four DynamoDB reads per connected minute, allow another $0.55. Excess transfer would add up to $1.38 on that estimate with no allowance left and all bytes billed. Only eligible outbound bytes incur that charge. These estimates exclude tax, other traffic, any transfer charge from CodeBuild and the existing server bill.

For a monthly estimate the summary scales both measured network directions by 15 driving hours divided by measured stream-hours. This includes the idle sockets in the test mix. Scale check invocations, duration and incoming log bytes from complete minutes by 396 divided by measured device-hours. Use the [rates above](#estimated-bill), four reads per device check plus one per request, one month of logs and $4 per million discoveries. Add the fixed $8.32 once for one user or for 100. Read `monthly_usd_1` and `monthly_usd_100` as projections within the transfer allowance. The stage totals include background activity, batching varies with occupancy and Lambda duration excludes cold initialization. Compare with the bill before sizing.

## Free tier

| Service | Free each month | What it covers |
|---|---|---|
| CloudFront | 10 million requests, 1 TB out | About 400 mixed users' requests |
| Lambda | 1 million requests, 400,000 GB-s | About 40 mixed users' requests; duration for about 350 |
| DynamoDB | 25 GB of storage | About 190 mixed users. On-demand reads and writes are not covered |
| CloudWatch | 5 GB of logs | About 500 mixed users |
| S3 and other transfer out | 100 GB | Downloads for about 3,500 mixed users |
| KMS | 20,000 requests | Decrypts only. Keys and signatures are not covered |
| HTTP API | 1 million requests, first 12 months of a new account | About 40 mixed users |
| WAF, Secrets Manager | None found | Nothing |

At 100 users this takes about $10 off the $56. None of it lowers the fixed cost. New accounts can also get up to $200 in credits.

## Not measured or looked up

- All usage is assumed: the personas' sessions, turns, segments, transcript volume and compression, the number of machines, hours open, focus reads, notes, record sizes and resumes.
- Request counts follow from the design, and the Lambda durations, log volume, cold starts, sign-in table traffic and storage class split are estimates.
- Left out: uploading old sessions the first time, eviction at the cap, the sweep's work per user, pairing, sign-ins and assets.
- For the relay, the hours spent driving another machine and the mix of an hour of driving are assumed; the frames each kind of traffic makes, the authorizer's duration and the price per frame were measured. Not counted: the API's nudges and `DeleteConnection` calls, checks of a record against another machine, large reads and images, and the IoT domain configuration.
- Whether the hourly scheduled rule is free was not confirmed. Its price is negligible either way.
- The WAF web ACL covers CloudFront only, so requests sent straight to the API Gateway addresses are billed without passing it.

## Price sources

All read on 2026-11-29 unless the table says otherwise. Price list files are at `https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/<code>/current/eu-north-1/index.json`; for CloudFront, WAF and AWS Budgets the region part is left out.

| Service | Source | Published |
|---|---|---|
| Lambda | `AWSLambda` | 2026-11-25 |
| DynamoDB | `AmazonDynamoDB` | 2026-11-25 |
| HTTP API | `AmazonApiGateway` | 2026-11-23 |
| S3 | `AmazonS3` | 2026-11-29 |
| KMS | `awskms` | 2026-11-25 |
| Secrets Manager | `AWSSecretsManager` | 2026-11-25 |
| CloudWatch | `AmazonCloudWatch` | 2026-11-25 |
| Data transfer | `AWSDataTransfer` | 2026-11-19 |
| DNS | `AmazonRoute53` | 2026-11-18 |
| CloudFront | `AmazonCloudFront` | 2026-10-19 |
| WAF | `awswaf` | 2026-11-23 |
| IoT Core, read 2026-12-12 | `AWSIoT` | 2026-10-03 |
| CloudWatch alarms, read 2026-12-12 | `AmazonCloudWatch` | 2026-12-11 |
| AWS Budgets, read 2026-12-12 | `AWSBudgets` | 2026-09-11 |
| SQS, read 2026-12-20 | `AWSQueueService` | 2026-12-10 |

Pages: [WAF pricing and the February 2027 change](https://aws.amazon.com/waf/pricing/), [CloudFront plans](https://aws.amazon.com/cloudfront/pricing/), [CloudFront free tier](https://aws.amazon.com/cloudfront/pricing/pay-as-you-go/), [Lambda](https://aws.amazon.com/lambda/pricing/), [DynamoDB](https://aws.amazon.com/dynamodb/pricing/on-demand/), [KMS](https://aws.amazon.com/kms/pricing/), [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/) (read in part), [S3](https://aws.amazon.com/s3/pricing/), [API Gateway](https://aws.amazon.com/api-gateway/pricing/), [Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/), [AWS free tier](https://aws.amazon.com/free/).
