# chord-account

The server side of the optional [Chord](https://github.com/elva-labs/chord) account: sign-in with GitHub, and sync of settings and sessions between your machines.

Everything synced is encrypted on your machine before it leaves, with a key the server never has. The server stores ciphertext, and this repository is public so that anyone can check that.

Chord itself runs without an account, local only.

## Docs

- [The design](docs/design.md): how the account works, what the server stores, and the API Chord speaks.
- [Deploying](docs/deploy.md): what the AWS account and this repository need before the Deploy workflow runs, and the dev stage.
- [Hosting costs](docs/costs.md): what the service costs in AWS per month, per user and with none.
- [A relay on Lightsail](docs/own-relay.md): the design of our own relay, with IoT Core as backup.
