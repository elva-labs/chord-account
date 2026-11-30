# Hosting costs

What one user and an unused service cost in AWS per month. Prices are for eu-north-1 (Stockholm), CloudFront in Europe, in US dollars before tax, looked up on 2026-11-29, without the free tier. Transcripts, assets and the sweep are costed as [the design](design.md) describes them; they are not built yet.

## Short answer

| Per month | Transcript sync on | Transcript sync off |
|---|---:|---:|
| Power User | $1.44 | $0.92 |
| Developer by Trade | $0.48 | $0.30 |
| Hobbyist | $0.09 | $0.06 |
| Fixed, zero users, today | $10.21 | $10.21 |
| Fixed, zero users, from 2027-02-01 | $10.51 | $10.51 |

Per-user figures come on top of the fixed cost and include storage as it stands after twelve months. DynamoDB is the largest part, about 60% for the Power User and the Developer with sync on. All usage is assumed.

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
- **WAF** is $7 of the fixed cost and $0.05 of the Power User's requests. A CloudFront flat-rate plan includes WAF, and its free plan allows 1 million requests a month, about 12 Power Users. Whether it supports the rate-based rules and this setup was not checked.
- **KMS calls** are 4% of the Power User's cost. Reusing the public key and the decrypted key ring while the issuer stays warm lowers them further.

## Fixed costs

| Item | Today | From 2027-02-01 |
|---|---:|---:|
| WAF web ACL and its two rules | $7.00 | $0.00 |
| WAF protected resource, $0.01 an hour | $0.00 | $7.30 |
| Two KMS keys, $1 each | $2.00 | $2.00 |
| Three secrets, $0.40 each | $1.20 | $1.20 |
| Hourly sweep, 730 runs | $0.01 | $0.01 |
| **Total** | **$10.21** | **$10.51** |

Yearly rotation of the key ring key adds $1 a month after the first rotation and another $1 after the second. The DNS zone ($0.50 a month, shared with whatever else the domain serves), the deployment tooling's own storage and unsolicited traffic are not included. AWS's announced WAF pricing from February keeps requests at $0.60 per million.

## At 100, 1,000 and 10,000 users

The mix is 10% Power Users, 60% Developers and 30% Hobbyists, which averages about $0.46 per user with sync on and $0.29 with it off. Totals include today's $10.21; add $0.30 from February 2027.

| Users | Sync on | Sync off |
|---:|---:|---:|
| 100 | $56 | $39 |
| 1,000 | $473 | $301 |
| 10,000 | $4,636 | $2,914 |

At 10,000 users the volumes stay within the first price tiers used above.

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
- Whether the hourly scheduled rule is free was not confirmed. Its price is negligible either way.
- The WAF web ACL covers CloudFront only, so requests sent straight to the API Gateway addresses are billed without passing it.

## Price sources

All read on 2026-11-29. Price list files are at `https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/<code>/current/eu-north-1/index.json`; for CloudFront and WAF the region part is left out.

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

Pages: [WAF pricing and the February 2027 change](https://aws.amazon.com/waf/pricing/), [CloudFront plans](https://aws.amazon.com/cloudfront/pricing/), [CloudFront free tier](https://aws.amazon.com/cloudfront/pricing/pay-as-you-go/), [Lambda](https://aws.amazon.com/lambda/pricing/), [DynamoDB](https://aws.amazon.com/dynamodb/pricing/on-demand/), [KMS](https://aws.amazon.com/kms/pricing/), [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/) (read in part), [S3](https://aws.amazon.com/s3/pricing/), [API Gateway](https://aws.amazon.com/api-gateway/pricing/), [Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/), [AWS free tier](https://aws.amazon.com/free/).
