# Contributing

The most useful report is a command that should have been asked about and was not, or the other way round. По-русски тоже можно.

## Bugs and ideas

Open an [issue](https://github.com/drxinfra/agent-guard/issues/new/choose) or write in [Telegram](https://t.me/drxinfra_bot). Issues are public: remove host names, logins, tokens and other private data. Vulnerabilities go [by email](SECURITY.md).

## Code

Discuss a big change in an issue first. Send small fixes right away.

Python 3 is enough, there are no dependencies. Before sending:

```sh
python3 -m unittest discover -s tests
tools/leakcheck.sh
```

What matters:

- A new rule comes with a test for the command it catches and for a similar harmless one it must not catch.
- The hooks use only the Python standard library and make no network requests.
- A failure in a hook must not silently let a dangerous command through.

Code is accepted under the [Apache-2.0](../LICENSE) license.
